# CloudGuard Lite

Auditor IaC DevSecOps para **Dockerfiles**, **Terraform (`.tf`)** y **Kubernetes (`.yaml`)** con FastAPI, Trivy y un analizador propio de caché/rendimiento. Pegas o arrastras un archivo en la web y obtienes:

- Fallos de seguridad y *misconfigurations* con **Trivy**.
- Problemas de caché de capas, peso de imagen y runtime en Dockerfiles (con número de línea).
- Puntuación global (`A`–`F`, `0–100`) y exportación del informe en **Markdown** o **JSON**.

## Cómo funciona

```mermaid
flowchart LR
    Web["Frontend (HTML + JS)"] -->|"POST /scan"| API["FastAPI (Rate Limit + Headers)"]
    API -->|"<= 50 KB UTF-8"| Trivy["trivy config (carpeta temporal)"]
    API -->|"Solo Dockerfile"| Opt["optimizer.py (reglas caché/peso)"]
    Trivy --> API
    Opt --> API
    API -->|"JSON (textContent)"| Web
```

## Estructura

```text
backend/
  app/
    main.py       # Endpoints (/, /static, /health, /scan), rate limit, headers y logs JSON
    schemas.py    # Modelos Pydantic (file_type allowlist y límite de 50 KB UTF-8)
    scanner.py    # Trivy en TemporaryDirectory con nombres fijos (shell=False, timeout 15s)
    optimizer.py  # Reglas de caché/tamaño para Dockerfiles (OPT001-OPT007) y nota A-F
  tests/
    test_api.py   # Tests de API (validación, rate limit, IaC, mocks Trivy y Dockerfile propio)
frontend/
  index.html      # Interfaz principal (Tailwind CDN, sin Node/npm)
  app.js          # Selector IaC, drag & drop, exportación MD/JSON y renderizado textContent
  styles.css      # Estilos mínimos
  favicon.svg     # Icono
infra/            # Stack persistente AWS (0 €): ECR inmutable + OIDC Role para GitHub Actions
  deploy/         # Stack efímero AWS: VPC, Security Groups, IAM ECS, ALB y ECS Fargate
.github/workflows/
  ci.yml          # CI (pytest, Trivy en contenedor :ro, smoke test Docker) + CD OIDC a ECR
Dockerfile        # Multi-stage (python:3.12-slim + uv + trivy, usuario no-root)
docker-compose.yml
pyproject.toml    # Dependencias y configuración de pytest (uv)
```

## Arrancar en local

### Con Docker Compose (lo más rápido)

```bash
docker compose up --build
```

Abre `http://localhost:8000` (Swagger en `http://localhost:8000/docs`).

### Con `uv`

Necesitas `uv` y `trivy` en tu `PATH`:

```bash
uv sync
uv run uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

## Qué revisa

- **Seguridad IaC (Trivy)**:
  - **Dockerfile**: `USER root`, tags `:latest`, secretos en `ENV`, puertos expuestos, falta de `HEALTHCHECK`.
  - **Terraform**: Security Groups abiertos a `0.0.0.0/0`, ECR mutable, buckets/recursos sin endurecer.
  - **Kubernetes**: contenedores privilegiados, ejecución como `root`, sin límites de recursos.
- **Rendimiento y caché en Dockerfiles (`optimizer.py`)**:
  - `OPT001`: `COPY . .` antes de instalar dependencias (rompe la caché).
  - `OPT002`: imagen base pesada sin `-slim` / `-alpine` en el stage final.
  - `OPT003`: cachés de `pip`, `uv` o `apt-get` sin limpiar/desactivar.
  - `OPT004`: `RUN apt-get update` separado de `apt-get install`.
  - `OPT005`: 3 o más `RUN` seguidos sin encadenar.
  - `OPT006`: compiladores (`gcc`, `build-essential`, `git`...) en la imagen final.
  - `OPT007`: falta `PYTHONUNBUFFERED=1` en imágenes Python.

## Seguridad aplicada en la app

- Validación de tamaño por bytes UTF-8 (máx. 50 KB) y allowlist de tipo (`dockerfile`, `terraform`, `kubernetes`) mapeado a nombres fijos contra *Path Traversal*.
- Trivy corre en un `tempfile.TemporaryDirectory` aislado con `subprocess.run(..., shell=False, timeout=15)`.
- Rate limiting en `/scan` (15 req/min por IP, leyendo `X-Forwarded-For` detrás de ALB), cabeceras HTTP de seguridad y logs estructurados en JSON sin registrar el código del usuario.
- Frontend 100 % con `textContent` (cero `innerHTML`) para evitar XSS.
- Contenedor con usuario no-root (`appuser`), `no-new-privileges:true` y `HEALTHCHECK`.

## API

- `GET /` — interfaz web (`/static/*` para CSS, JS e icono).
- `GET /health` — devuelve `{"status": "ok"}`.
- `POST /scan` — recibe `{"content": "...", "file_type": "dockerfile" | "terraform" | "kubernetes"}` (`file_type` por defecto `"dockerfile"`):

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
      "line": 4,
      "description": "...",
      "resolution": "..."
    }
  ],
  "score": 75,
  "grade": "B"
}
```

Errores: `422` (vacío, >50 KB o tipo inválido), `429` (rate limit), `503` (sin Trivy), `504` (timeout 15 s), `500` (fallo de Trivy).

## Infraestructura AWS (Terraform)

Dividida en **2 stacks independientes** en `eu-north-1` para poder levantar/destruir la app sin borrar nunca el registro de imágenes ni el rol de GitHub:

1. **`infra/` (persistente, 0 €):** Amazon ECR (`IMMUTABLE` + lifecycle policy de 10 imágenes) y proveedor **OIDC + IAM Role** de mínimo privilegio para GitHub Actions (sin Access Keys estáticas).
2. **`infra/deploy/` (efímero, bajo demanda):** VPC con 2 subredes públicas + Internet Gateway (sin NAT Gateway), Security Groups encadenados (`Internet:80 → ALB → ECS:8000 → HTTPS:443`), IAM Roles separados (`Execution Role` vs `Task Role` con 0 permisos), Application Load Balancer, CloudWatch Logs (7 días) y ECS Fargate (`0.25 vCPU / 512 MB`).

```bash
# Levantar bajo demanda usando el SHA publicado por GitHub Actions en ECR
cd infra/deploy
terraform init
terraform apply -var="image_tag=<sha_del_commit>"

# Tumbar al terminar para evitar costes por hora de ALB/Fargate
terraform destroy -var="image_tag=<sha_del_commit>"
```

## Tests y CI/CD

```bash
uv run pytest
```

En GitHub Actions (`.github/workflows/ci.yml`) se ejecutan en cada push/PR a `main`:
1. **`test`**: `uv run pytest`.
2. **`security-scan`**: escaneo del propio repo (`Dockerfile` + Terraform) con el contenedor `aquasec/trivy:0.58.1` en modo solo lectura (`:ro`).
3. **`docker-smoke-test`**: build real de la imagen Docker y prueba contra `/health` y `/scan`.
4. **`push-ecr`** *(solo en `main`)*: autenticación por **OIDC** (sin claves) y push de la imagen inmutable a Amazon ECR.
