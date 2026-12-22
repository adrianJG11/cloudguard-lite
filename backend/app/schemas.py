from typing import Literal

from pydantic import BaseModel, Field, field_validator

MAX_DOCKERFILE_BYTES = 50 * 1024  # 50 KB

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
FileType = Literal["dockerfile", "terraform", "kubernetes"]
OptimizationCategory = Literal[
    "CACHING",
    "IMAGE_SIZE",
    "LAYERS",
    "RUNTIME",
    "RELIABILITY",
    "MAINTAINABILITY",
    "COST",
]
OptimizationImpact = Literal["HIGH", "MEDIUM", "LOW"]
ScoreGrade = Literal["A", "B", "C", "D", "F"]


class ScanRequest(BaseModel):
    """Solicitud de escaneo con el contenido de un archivo IaC en texto plano."""

    content: str = Field(
        ...,
        min_length=1,
        max_length=MAX_DOCKERFILE_BYTES,
        description="Contenido del archivo IaC en texto plano (máximo 50 KB).",
    )
    file_type: FileType = Field(
        default="dockerfile",
        description="Tipo de archivo IaC a auditar: dockerfile, terraform o kubernetes.",
    )

    @field_validator("content")
    @classmethod
    def validate_dockerfile_content(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("El contenido del archivo no puede estar vacío.")

        size_bytes = len(value.encode("utf-8"))
        if size_bytes > MAX_DOCKERFILE_BYTES:
            raise ValueError(
                f"El contenido excede el máximo permitido de 50 KB ({size_bytes} bytes)."
            )
        return value


class SeverityCounts(BaseModel):
    """Conteo de hallazgos agrupados por nivel de severidad."""

    CRITICAL: int = Field(default=0, ge=0)
    HIGH: int = Field(default=0, ge=0)
    MEDIUM: int = Field(default=0, ge=0)
    LOW: int = Field(default=0, ge=0)


class Finding(BaseModel):
    """Detalle individual de una vulnerabilidad o misconfiguration detectada."""

    id: str = Field(..., description="Identificador de la regla o hallazgo (por ejemplo, DS002).")
    title: str = Field(..., description="Título resumido del hallazgo.")
    severity: SeverityLevel = Field(..., description="Nivel de severidad del hallazgo.")
    description: str = Field(..., description="Descripción técnica del problema detectado.")
    resolution: str = Field(..., description="Recomendación o solución sugerida.")


class OptimizationTip(BaseModel):
    """Recomendación de rendimiento, caché de capas o reducción de tamaño."""

    id: str = Field(..., description="Identificador de la regla de optimización (por ejemplo, OPT001).")
    title: str = Field(..., description="Resumen de la mejora recomendada.")
    category: OptimizationCategory = Field(..., description="Área de optimización afectada.")
    impact: OptimizationImpact = Field(..., description="Impacto estimado en velocidad o tamaño.")
    line: int | None = Field(default=None, ge=1, description="Número de línea en el archivo IaC.")
    description: str = Field(..., description="Explicación del problema de rendimiento, fiabilidad o coste.")
    resolution: str = Field(..., description="Cambio concreto recomendado para optimizar el archivo IaC.")


class ScanResponse(BaseModel):
    """Resultado consolidado del escaneo de seguridad y rendimiento."""

    file_type: FileType = Field(default="dockerfile", description="Tipo de archivo analizado.")
    total_findings: int = Field(..., ge=0, description="Número total de hallazgos de seguridad.")
    severity_counts: SeverityCounts = Field(
        default_factory=SeverityCounts,
        description="Cantidad de hallazgos de seguridad por severidad.",
    )
    findings: list[Finding] = Field(
        default_factory=list,
        description="Lista detallada de vulnerabilidades y misconfigurations (Trivy).",
    )
    total_optimizations: int = Field(
        default=0,
        ge=0,
        description="Número total de mejoras de rendimiento y caché detectadas.",
    )
    optimizations: list[OptimizationTip] = Field(
        default_factory=list,
        description="Lista de optimizaciones de caché de capas, tamaño y runtime.",
    )
    score: int = Field(default=100, ge=0, le=100, description="Puntuación global del Dockerfile (0-100).")
    grade: ScoreGrade = Field(default="A", description="Nota resumen (A-F).")


class HealthResponse(BaseModel):
    """Respuesta del endpoint de estado del servicio."""

    status: str = Field(default="ok", description="Estado actual del servicio.")
