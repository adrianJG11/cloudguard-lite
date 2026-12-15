import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from .schemas import FileType, Finding, ScanResponse, SeverityCounts, SeverityLevel

SCAN_TIMEOUT_SECONDS = 15
TRIVY_BINARY = "trivy"

_IAC_FILENAMES: dict[FileType, str] = {
    "dockerfile": "Dockerfile",
    "terraform": "main.tf",
    "kubernetes": "manifest.yaml",
}

_KNOWN_SEVERITIES: set[str] = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "UNKNOWN": 4,
}


class ScannerError(Exception):
    """Excepción base para errores del escáner Trivy."""


class TrivyNotFoundError(ScannerError):
    """El binario de Trivy no está instalado o no se encuentra en PATH."""


class ScanTimeoutError(ScannerError):
    """El escaneo excedió el tiempo máximo de ejecución permitido."""


class ScanExecutionError(ScannerError):
    """Trivy falló durante la ejecución o devolvió una salida inválida."""


def _normalize_severity(raw_severity: Any) -> SeverityLevel:
    if isinstance(raw_severity, str):
        normalized = raw_severity.strip().upper()
        if normalized in _KNOWN_SEVERITIES:
            return normalized  # type: ignore[return-value]
    return "UNKNOWN"


def _parse_trivy_output(raw_json: str, *, file_type: FileType = "dockerfile") -> ScanResponse:
    if not raw_json.strip():
        return ScanResponse(
            file_type=file_type,
            total_findings=0,
            severity_counts=SeverityCounts(),
            findings=[],
        )

    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise ScanExecutionError("No se pudo parsear la salida JSON de Trivy.") from exc

    if not isinstance(payload, dict):
        raise ScanExecutionError("La salida JSON de Trivy tiene un formato inesperado.")

    findings: list[Finding] = []
    counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }

    results = payload.get("Results") or []
    for result in results:
        if not isinstance(result, dict):
            continue

        misconfigurations = result.get("Misconfigurations") or []
        for item in misconfigurations:
            if not isinstance(item, dict):
                continue

            status = item.get("Status")
            if isinstance(status, str) and status.upper() != "FAIL":
                continue

            severity = _normalize_severity(item.get("Severity"))
            if severity in counts:
                counts[severity] += 1

            finding_id = str(item.get("ID") or item.get("AVDID") or "UNKNOWN")
            title = str(item.get("Title") or item.get("Message") or "Sin título")
            description = str(item.get("Description") or item.get("Message") or "")
            resolution = str(
                item.get("Resolution") or "Revisa la configuración del Dockerfile para corregir este hallazgo."
            )

            findings.append(
                Finding(
                    id=finding_id,
                    title=title,
                    severity=severity,
                    description=description,
                    resolution=resolution,
                )
            )

    findings.sort(key=lambda finding: (_SEVERITY_ORDER.get(finding.severity, 99), finding.id))

    return ScanResponse(
        file_type=file_type,
        total_findings=len(findings),
        severity_counts=SeverityCounts(**counts),
        findings=findings,
    )


def scan_iac(
    content: str,
    *,
    file_type: FileType = "dockerfile",
    trivy_binary: str = TRIVY_BINARY,
    timeout: int = SCAN_TIMEOUT_SECONDS,
) -> ScanResponse:
    """Guarda el archivo IaC en un directorio temporal seguro, ejecuta Trivy y parsea hallazgos."""
    target_filename = _IAC_FILENAMES[file_type]

    with tempfile.TemporaryDirectory(prefix="cloudguard_") as temp_dir:
        target_path = Path(temp_dir) / target_filename
        target_path.write_text(content, encoding="utf-8")

        command = [
            trivy_binary,
            "config",
            "--format",
            "json",
            "--quiet",
            str(temp_dir),
        ]

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            raise TrivyNotFoundError(
                "No se encontró el binario 'trivy' en el sistema. Verifica que esté instalado y en PATH."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise ScanTimeoutError(
                f"El escaneo con Trivy superó el tiempo límite de {timeout} segundos."
            ) from exc
        except OSError as exc:
            raise ScanExecutionError(f"Error del sistema al ejecutar Trivy: {exc}") from exc

        if completed.returncode != 0:
            stderr_msg = (completed.stderr or "").strip()
            detail = f"Trivy finalizó con código {completed.returncode}."
            if stderr_msg:
                detail = f"{detail} {stderr_msg}"
            raise ScanExecutionError(detail)

        return _parse_trivy_output(completed.stdout, file_type=file_type)


# Alias mantenido por compatibilidad
scan_dockerfile = scan_iac
