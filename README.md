# CloudGuard Lite

A lightweight Infrastructure as Code scanner for Dockerfiles, Terraform, and Kubernetes manifests, built with FastAPI and Trivy.

## Overview

CloudGuard Lite provides a web interface and REST API for auditing IaC files before deployment. Users paste or drag and drop a `Dockerfile`, Terraform (`.tf`), or Kubernetes (`.yaml`) manifest to run static security checks with Trivy alongside a custom static analyzer covering Dockerfile optimization (`OPT001`–`OPT007`), Terraform reliability/cost practices (`TF001`–`TF003`), and Kubernetes workload best practices (`K8S001`–`K8S004`). Each scan returns structured findings, actionable tips with line numbers, an overall score (`0–100`, grade `A–F`), and exportable Markdown or JSON reports.

![CloudGuard Lite scan results](docs/screenshot.png)

## Features

- **IaC Security Scanning (Trivy)**: Detects misconfigurations across Dockerfiles (`USER root`, `:latest` tags, hardcoded secrets in `ENV`, exposed ports, missing `HEALTHCHECK`), Terraform (open Security Groups, mutable ECR repositories, unhardened resources), and Kubernetes manifests (privileged containers, root execution, missing resource limits).
- **Dockerfile Optimization Rules (`OPT001`–`OPT007`)**:
  - `OPT001`: `COPY . .` placed before dependency installation, invalidating layer cache.
  - `OPT002`: Heavy base image in the final stage instead of `-slim` or `-alpine` variants.
  - `OPT003`: Package manager caches (`pip`, `uv`, `apt-get`) left uncleaned or enabled.
  - `OPT004`: `RUN apt-get update` split from `apt-get install`.
  - `OPT005`: Three or more consecutive `RUN` instructions that can be chained.
  - `OPT006`: Build tools (`gcc`, `build-essential`, `git`, etc.) kept in the final stage.
  - `OPT007`: Missing `PYTHONUNBUFFERED=1` in Python final images.
- **Terraform Best-Practice Rules (`TF001`–`TF003`)**:
  - `TF001`: Missing `required_version` in `terraform` block or unpinned `provider` without `required_providers`.
  - `TF002`: Unbounded CloudWatch log retention (`aws_cloudwatch_log_group` without `retention_in_days`) or `aws_ecr_repository` without an `aws_ecr_lifecycle_policy`.
  - `TF003`: Destructive stateful settings (`force_destroy = true` on `aws_s3_bucket`, `skip_final_snapshot = true` on `aws_db_instance` / `aws_rds_cluster`).
- **Kubernetes Best-Practice Rules (`K8S001`–`K8S004`)**:
  - `K8S001`: Container missing `resources.requests` and/or `resources.limits`.
  - `K8S002`: Long-running workload container missing `livenessProbe` or `readinessProbe`.
  - `K8S003`: Container image using `:latest` or omitting an explicit tag/digest.
  - `K8S004`: `Deployment` or `StatefulSet` configured with `replicas: 1`.
- **Health Scoring & Export**: Weighted `0–100` score and `A–F` grade combining Trivy severity counts and optimization impact, with client-side Markdown and JSON export.
- **Application Hardening**:
  - Strict UTF-8 payload validation (50 KB max) and fixed-filename allowlist (`Dockerfile`, `main.tf`, `manifest.yaml`) to prevent path traversal.
  - Isolated `tempfile.TemporaryDirectory` execution via `subprocess.run(..., shell=False, timeout=15)`.
  - In-memory sliding-window rate limiter on `/scan` (15 req/min per IP, reading `X-Forwarded-For` behind an ALB).
  - Security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) and structured JSON logs without logging user payloads.
  - Zero-`innerHTML` frontend rendering (`textContent` only) to mitigate XSS.
  - Non-root container (`appuser`, UID 10001), `no-new-privileges:true`, and built-in Docker `HEALTHCHECK`.

## Architecture

```mermaid
flowchart LR
    Web["Web UI (HTML + Vanilla JS)"] -->|"POST /scan"| API["FastAPI Backend\nValidation, Rate Limit & Headers"]
    API -->|"<= 50 KB UTF-8\nAllowlisted filename"| Trivy["trivy config\nIsolated temp dir (15s timeout)"]
    API -->|"Dockerfile, Terraform,\nKubernetes"| Opt["optimizer.py\nOPT001-007, TF001-003, K8S001-004\n& Scoring"]
    Trivy --> API
    Opt --> API
    API -->|"JSON response"| Web
```

Each scan request is validated by Pydantic before touching disk. The backend writes the payload into a short-lived temporary directory under a fixed allowlisted filename, invokes `trivy config --format json` without a shell, and runs the static analyzer in `optimizer.py` for the selected IaC format. Both results are merged into a single scored response.

## Tech Stack

| Layer | Technology | Purpose |
| --- | --- | --- |
| Backend | Python 3.12, FastAPI, Pydantic v2, Uvicorn | REST API, payload validation, rate limiting, and static file serving |
| Security Engine | Trivy (`0.58.1`) | Static misconfiguration scanning for Dockerfile, Terraform, and Kubernetes |
| Frontend | HTML, Vanilla JavaScript, Tailwind CSS (CDN) | Drag-and-drop web UI, safe DOM rendering, and Markdown/JSON report export |
| Packaging & Tests | `uv`, `pytest`, `httpx`, Docker (multi-stage) | Dependency management, API test suite, and non-root container builds |
| Infrastructure & CI/CD | Terraform, AWS (ECR, VPC, ALB, ECS Fargate, CloudWatch), GitHub Actions | OIDC-based image publishing and on-demand cloud deployment |

## Getting Started

### Docker Compose (Recommended)

```bash
docker compose up --build
```

The application is served at `http://localhost:8000` (OpenAPI docs at `http://localhost:8000/docs`).

### Local Development with `uv`

Requires `uv` and `trivy` available in your `PATH`:

```bash
uv sync
uv run uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/` | Serves the web interface (`/static/*` for CSS, JS, and favicon). |
| `GET` | `/health` | Health check returning `{"status": "ok"}`. |
| `POST` | `/scan` | Audits an IaC payload (`dockerfile`, `terraform`, or `kubernetes`). |

### Example Request

```bash
curl -s -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "file_type": "dockerfile",
    "content": "FROM python:3.12\nWORKDIR /app\nCOPY . .\nRUN pip install -r requirements.txt\nUSER root\nCMD [\"python\", \"app.py\"]\n"
  }'
```

### Example Response

```json
{
  "file_type": "dockerfile",
  "total_findings": 1,
  "severity_counts": { "CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0 },
  "findings": [
    {
      "id": "DS002",
      "title": "Image user should not be 'root'",
      "severity": "HIGH",
      "description": "...",
      "resolution": "Add 'USER <non root user name>' line to the Dockerfile"
    }
  ],
  "total_optimizations": 1,
  "optimizations": [
    {
      "id": "OPT001",
      "title": "COPY . . antes de instalar dependencias rompe la caché de capas",
      "category": "CACHING",
      "impact": "HIGH",
      "line": 3,
      "description": "...",
      "resolution": "..."
    }
  ],
  "score": 75,
  "grade": "B"
}
```

**Error status codes**: `422` (empty payload, exceeds 50 KB UTF-8, or invalid `file_type`), `429` (rate limit exceeded), `503` (Trivy binary unavailable), `504` (15 s scan timeout), `500` (Trivy execution or parsing error).

## Testing

Run the test suite locally:

```bash
uv run pytest
```

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs on pushes and pull requests to `main`:

1. **`test`**: Installs dependencies with `uv` and runs `uv run pytest`.
2. **`security-scan`**: Audits the repository's own `Dockerfile` and Terraform configurations using `aquasec/trivy:0.58.1` mounted read-only (`:ro`).
3. **`docker-smoke-test`**: Builds the production Docker image and verifies live responses from `/health` and `/scan`.
4. **`push-ecr`** *(on `main` only)*: Authenticates to AWS via OIDC (no static credentials) and pushes an immutable image tagged with the commit SHA to Amazon ECR.

## AWS Deployment

Infrastructure is defined in Terraform (`eu-north-1`) and split into two independent stacks so the runtime environment can be torn down without deleting the container registry or CI identity:

1. **Persistent stack (`infra/`)**: Provisions an immutable Amazon ECR repository (scan-on-push enabled, lifecycle policy retaining the last 10 images) and a least-privilege GitHub Actions OIDC provider and IAM role.
2. **Ephemeral stack (`infra/deploy/`)**: Provisions a VPC with two public subnets and an Internet Gateway (no NAT Gateway to avoid hourly costs), chained Security Groups (`Internet:80 -> ALB -> ECS:8000 -> HTTPS:443`), separate ECS Execution and zero-permission Task IAM roles, an Application Load Balancer, CloudWatch Logs (7-day retention), and an ECS Fargate service (`0.25 vCPU / 512 MB`).

Deploy on demand using a commit SHA published to ECR:

```bash
cd infra/deploy
terraform init
terraform apply -var="image_tag=<commit_sha>"
```

Destroy when finished to stop hourly ALB and Fargate charges:

```bash
terraform destroy -var="image_tag=<commit_sha>"
```

## Project Structure

```text
.
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI app, routes, rate limiter, security headers, JSON logging
│   │   ├── schemas.py       # Pydantic models, 50 KB UTF-8 limit, file_type allowlist
│   │   ├── scanner.py       # Trivy subprocess wrapper in TemporaryDirectory
│   │   └── optimizer.py     # IaC rules (OPT001-007, TF001-003, K8S001-004) and A-F scoring
│   └── tests/
│       └── test_api.py      # API, validation, rate limit, and mocked Trivy tests
├── frontend/
│   ├── index.html           # Web UI (Tailwind CDN, no Node/npm build step)
│   ├── app.js               # IaC selector, drag & drop, Markdown/JSON export, textContent rendering
│   ├── styles.css           # Minimal custom styles
│   └── favicon.svg          # App icon
├── infra/                   # Persistent AWS stack: immutable ECR + GitHub Actions OIDC role
│   └── deploy/              # Ephemeral AWS stack: VPC, Security Groups, IAM, ALB, ECS Fargate
├── .github/workflows/
│   └── ci.yml               # CI (pytest, Trivy config scan, Docker smoke test) + CD to ECR
├── Dockerfile               # Multi-stage image (python:3.12-slim + uv + trivy, non-root)
├── docker-compose.yml       # Local container setup
└── pyproject.toml           # Dependencies and pytest configuration
```
