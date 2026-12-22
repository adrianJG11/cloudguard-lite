import json
from pathlib import Path
import subprocess
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from backend.app.main import app, rate_limiter
from backend.app.scanner import SCAN_TIMEOUT_SECONDS, _parse_trivy_output
from backend.app.schemas import MAX_DOCKERFILE_BYTES

PROJECT_ROOT = Path(__file__).resolve().parents[2]
client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_rate_limiter() -> None:
    rate_limiter.reset()


SAMPLE_TRIVY_JSON = {
    "SchemaVersion": 2,
    "ArtifactName": "/tmp/cloudguard_mock",
    "ArtifactType": "filesystem",
    "Results": [
        {
            "Target": "Dockerfile",
            "Class": "config",
            "Type": "dockerfile",
            "Misconfigurations": [
                {
                    "ID": "DS026",
                    "Title": "No HEALTHCHECK defined",
                    "Description": "You should add HEALTHCHECK instruction in your docker container images.",
                    "Resolution": "Add HEALTHCHECK instruction in Dockerfile",
                    "Severity": "LOW",
                    "Status": "FAIL",
                },
                {
                    "ID": "DS002",
                    "Title": "Image user should not be 'root'",
                    "Description": "Running containers with 'root' user can lead to a container escape.",
                    "Resolution": "Add 'USER <non root user name>' line to the Dockerfile",
                    "Severity": "HIGH",
                    "Status": "FAIL",
                },
                {
                    "ID": "DS001",
                    "Title": "Using ':latest' tag",
                    "Description": "Using a specific version tag makes builds reproducible.",
                    "Resolution": "Specify a fixed image tag instead of ':latest'",
                    "Severity": "MEDIUM",
                    "Status": "FAIL",
                },
                {
                    "ID": "DS029",
                    "Title": "Secret hardcoded in ENV",
                    "Description": "Secrets should not be stored in Dockerfile ENV instructions.",
                    "Resolution": "Pass secrets at runtime instead of baking them into the image.",
                    "Severity": "CRITICAL",
                    "Status": "FAIL",
                },
                {
                    "ID": "DS099",
                    "Title": "Passed check that must be ignored",
                    "Description": "This check passed and should not appear in findings.",
                    "Resolution": "No action needed",
                    "Severity": "HIGH",
                    "Status": "PASS",
                },
            ],
        }
    ],
}


def test_health_returns_200_ok() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_scan_rejects_empty_and_whitespace_content() -> None:
    for invalid_content in ("", "   ", "\n\t  \n"):
        response = client.post("/scan", json={"content": invalid_content})
        assert response.status_code in (400, 422)


def test_scan_rejects_payload_larger_than_50kb_ascii() -> None:
    oversized_dockerfile = "A" * (MAX_DOCKERFILE_BYTES + 1)
    response = client.post("/scan", json={"content": oversized_dockerfile})
    assert response.status_code in (400, 422)


def test_scan_rejects_payload_larger_than_50kb_utf8_bytes() -> None:
    # Cada carácter "á" ocupa 2 bytes en UTF-8: 26.000 caracteres = 52.000 bytes (> 50 KB)
    oversized_utf8 = "á" * 26_000
    assert len(oversized_utf8) < MAX_DOCKERFILE_BYTES
    assert len(oversized_utf8.encode("utf-8")) > MAX_DOCKERFILE_BYTES

    response = client.post("/scan", json={"content": oversized_utf8})
    assert response.status_code in (400, 422)


def test_parse_trivy_output_counts_and_sorts_findings() -> None:
    parsed = _parse_trivy_output(json.dumps(SAMPLE_TRIVY_JSON))

    assert parsed.total_findings == 4
    assert parsed.severity_counts.CRITICAL == 1
    assert parsed.severity_counts.HIGH == 1
    assert parsed.severity_counts.MEDIUM == 1
    assert parsed.severity_counts.LOW == 1

    # Orden esperado: CRITICAL -> HIGH -> MEDIUM -> LOW (y el check PASS ignorado)
    assert [finding.id for finding in parsed.findings] == [
        "DS029",
        "DS002",
        "DS001",
        "DS026",
    ]
    assert parsed.findings[0].severity == "CRITICAL"
    assert parsed.findings[1].resolution == "Add 'USER <non root user name>' line to the Dockerfile"


def test_scan_endpoint_with_mocked_trivy_subprocess() -> None:
    mock_completed = subprocess.CompletedProcess(
        args=["trivy", "config", "--format", "json", "--quiet", "/tmp/mock"],
        returncode=0,
        stdout=json.dumps(SAMPLE_TRIVY_JSON),
        stderr="",
    )

    with patch("backend.app.scanner.subprocess.run", return_value=mock_completed) as mock_run:
        response = client.post(
            "/scan",
            json={"content": "FROM ubuntu:latest\nUSER root\n"},
        )

    assert response.status_code == 200
    body = response.json()

    assert body["total_findings"] == 4
    assert body["severity_counts"] == {
        "CRITICAL": 1,
        "HIGH": 1,
        "MEDIUM": 1,
        "LOW": 1,
    }
    assert len(body["findings"]) == 4
    assert body["findings"][0]["id"] == "DS029"
    assert body["findings"][0]["severity"] == "CRITICAL"

    # Verifica que subprocess.run se ejecuta de forma segura (lista de args, sin shell y timeout 15s)
    mock_run.assert_called_once()
    called_args, called_kwargs = mock_run.call_args
    command = called_args[0]
    assert isinstance(command, list)
    assert command[:4] == ["trivy", "config", "--format", "json"]
    assert called_kwargs["shell"] is False
    assert called_kwargs["timeout"] == SCAN_TIMEOUT_SECONDS


def test_scan_endpoint_handles_trivy_timeout() -> None:
    with patch(
        "backend.app.scanner.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=["trivy"], timeout=SCAN_TIMEOUT_SECONDS),
    ):
        response = client.post("/scan", json={"content": "FROM python:3.12-slim\n"})

    assert response.status_code == 504


def test_scan_endpoint_handles_missing_trivy_binary() -> None:
    with patch("backend.app.scanner.subprocess.run", side_effect=FileNotFoundError()):
        response = client.post("/scan", json={"content": "FROM python:3.12-slim\n"})

    assert response.status_code == 503


def test_scan_detects_ai_dockerfile_performance_issues() -> None:
    ai_bloated_dockerfile = "\n".join(
        [
            "FROM python:3.12",
            "WORKDIR /app",
            "RUN apt-get update",
            "RUN apt-get install -y build-essential curl",
            "COPY . .",
            "RUN pip install -r requirements.txt",
            "CMD [\"python\", \"app.py\"]",
        ]
    )
    empty_trivy = subprocess.CompletedProcess(
        args=["trivy"], returncode=0, stdout='{"Results": []}', stderr=""
    )

    with patch("backend.app.scanner.subprocess.run", return_value=empty_trivy):
        response = client.post("/scan", json={"content": ai_bloated_dockerfile})

    assert response.status_code == 200
    body = response.json()
    opt_ids = {tip["id"] for tip in body["optimizations"]}

    assert {"OPT001", "OPT002", "OPT003", "OPT004", "OPT006", "OPT007"}.issubset(opt_ids)
    assert body["total_optimizations"] == len(body["optimizations"])
    assert body["score"] < 70
    assert body["grade"] in ("C", "D", "F")


def test_scan_real_project_dockerfile_passes_optimizations() -> None:
    project_dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    empty_trivy = subprocess.CompletedProcess(
        args=["trivy"], returncode=0, stdout='{"Results": []}', stderr=""
    )

    with patch("backend.app.scanner.subprocess.run", return_value=empty_trivy):
        response = client.post("/scan", json={"content": project_dockerfile})

    assert response.status_code == 200
    body = response.json()
    assert body["optimizations"] == []
    assert body["total_optimizations"] == 0
    assert body["score"] == 100
    assert body["grade"] == "A"


def test_security_headers_and_rate_limit() -> None:
    health_resp = client.get("/health")
    assert health_resp.headers["x-content-type-options"] == "nosniff"
    assert health_resp.headers["x-frame-options"] == "DENY"
    assert health_resp.headers["referrer-policy"] == "no-referrer"

    empty_trivy = subprocess.CompletedProcess(
        args=["trivy"], returncode=0, stdout='{"Results": []}', stderr=""
    )
    original_limit = rate_limiter.max_requests
    rate_limiter.max_requests = 2
    try:
        with patch("backend.app.scanner.subprocess.run", return_value=empty_trivy):
            assert client.post("/scan", json={"content": "FROM alpine:3.20"}).status_code == 200
            assert client.post("/scan", json={"content": "FROM alpine:3.20"}).status_code == 200
            blocked = client.post("/scan", json={"content": "FROM alpine:3.20"})
            assert blocked.status_code == 429
            assert "retry-after" in blocked.headers
    finally:
        rate_limiter.max_requests = original_limit


def test_scan_supports_terraform_and_rejects_unknown_file_type() -> None:
    seen_files: list[str] = []

    def fake_trivy_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        temp_dir = Path(cmd[-1])
        seen_files.extend(p.name for p in temp_dir.iterdir())
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout='{"Results": []}', stderr="")

    with patch("backend.app.scanner.subprocess.run", side_effect=fake_trivy_run):
        response = client.post(
            "/scan",
            json={
                "file_type": "terraform",
                "content": 'resource "aws_s3_bucket" "demo" { bucket = "test" }\n',
            },
        )

    assert response.status_code == 200
    body = response.json()
    assert seen_files == ["main.tf"]
    assert body["file_type"] == "terraform"
    assert body["optimizations"] == []

    invalid = client.post("/scan", json={"file_type": "bash", "content": "echo hi"})
    assert invalid.status_code == 422


def test_scan_detects_terraform_best_practice_issues() -> None:
    terraform_config = "\n".join(
        [
            "terraform {",
            "}",
            'provider "aws" {',
            '  region = "eu-north-1"',
            "}",
            'resource "aws_cloudwatch_log_group" "app" {',
            '  name = "/ecs/demo"',
            "}",
            'resource "aws_ecr_repository" "app" {',
            '  name = "demo-app"',
            "}",
            'resource "aws_s3_bucket" "data" {',
            '  bucket        = "demo-bucket"',
            "  force_destroy = true",
            "}",
            'resource "aws_db_instance" "main" {',
            '  engine              = "postgres"',
            "  skip_final_snapshot = true",
            "}",
        ]
    )
    empty_trivy = subprocess.CompletedProcess(
        args=["trivy"], returncode=0, stdout='{"Results": []}', stderr=""
    )

    with patch("backend.app.scanner.subprocess.run", return_value=empty_trivy):
        response = client.post(
            "/scan",
            json={"file_type": "terraform", "content": terraform_config},
        )

    assert response.status_code == 200
    body = response.json()
    opt_ids = {tip["id"] for tip in body["optimizations"]}
    assert opt_ids == {"TF001", "TF002", "TF003"}
    assert body["total_optimizations"] == 6
    assert body["score"] < 70


def test_scan_clean_terraform_passes_best_practices() -> None:
    clean_tf = "\n".join(
        [
            "terraform {",
            '  required_version = ">= 1.6.0"',
            "  required_providers {",
            "    aws = {",
            '      source  = "hashicorp/aws"',
            '      version = "~> 5.0"',
            "    }",
            "  }",
            "}",
            'provider "aws" {',
            '  region = "eu-north-1"',
            "}",
            'resource "aws_cloudwatch_log_group" "app" {',
            '  name              = "/ecs/demo"',
            "  retention_in_days = 7",
            "}",
            'resource "aws_ecr_repository" "app" {',
            '  name = "demo-app"',
            "}",
            'resource "aws_ecr_lifecycle_policy" "app" {',
            "  repository = aws_ecr_repository.app.name",
            '  policy     = "{}"',
            "}",
        ]
    )
    empty_trivy = subprocess.CompletedProcess(
        args=["trivy"], returncode=0, stdout='{"Results": []}', stderr=""
    )

    with patch("backend.app.scanner.subprocess.run", return_value=empty_trivy):
        response = client.post(
            "/scan",
            json={"file_type": "terraform", "content": clean_tf},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["optimizations"] == []
    assert body["score"] == 100
    assert body["grade"] == "A"


def test_scan_detects_kubernetes_best_practice_issues() -> None:
    k8s_manifest = "\n".join(
        [
            "apiVersion: apps/v1",
            "kind: Deployment",
            "metadata:",
            "  name: web-app",
            "spec:",
            "  replicas: 1",
            "  template:",
            "    spec:",
            "      containers:",
            "        - name: api",
            "          image: python:latest",
            "        - name: sidecar",
            "          image: busybox",
        ]
    )
    empty_trivy = subprocess.CompletedProcess(
        args=["trivy"], returncode=0, stdout='{"Results": []}', stderr=""
    )

    with patch("backend.app.scanner.subprocess.run", return_value=empty_trivy):
        response = client.post(
            "/scan",
            json={"file_type": "kubernetes", "content": k8s_manifest},
        )

    assert response.status_code == 200
    body = response.json()
    opt_ids = {tip["id"] for tip in body["optimizations"]}
    assert opt_ids == {"K8S001", "K8S002", "K8S003", "K8S004"}
    assert body["total_optimizations"] == 7
    assert body["score"] < 60


def test_scan_clean_kubernetes_manifest_passes_best_practices() -> None:
    clean_k8s = "\n".join(
        [
            "apiVersion: apps/v1",
            "kind: Deployment",
            "metadata:",
            "  name: web-app",
            "spec:",
            "  replicas: 2",
            "  template:",
            "    spec:",
            "      containers:",
            "        - name: api",
            "          image: ghcr.io/example/api@sha256:0123456789abcdef",
            "          resources:",
            "            requests:",
            '              cpu: "100m"',
            '              memory: "128Mi"',
            "            limits:",
            '              cpu: "250m"',
            '              memory: "256Mi"',
            "          livenessProbe:",
            "            httpGet:",
            "              path: /health",
            "              port: 8000",
            "          readinessProbe:",
            "            httpGet:",
            "              path: /health",
            "              port: 8000",
        ]
    )
    empty_trivy = subprocess.CompletedProcess(
        args=["trivy"], returncode=0, stdout='{"Results": []}', stderr=""
    )

    with patch("backend.app.scanner.subprocess.run", return_value=empty_trivy):
        response = client.post(
            "/scan",
            json={"file_type": "kubernetes", "content": clean_k8s},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["optimizations"] == []
    assert body["score"] == 100
    assert body["grade"] == "A"
