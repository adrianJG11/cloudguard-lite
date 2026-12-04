from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from .scanner import (
    ScanExecutionError,
    ScanTimeoutError,
    TrivyNotFoundError,
    scan_dockerfile,
)
from .schemas import HealthResponse, ScanRequest, ScanResponse

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_INDEX_PATH = PROJECT_ROOT / "frontend" / "index.html"

LOCAL_DEV_ORIGINS = [
    "http://localhost",
    "http://localhost:3000",
    "http://localhost:5173",
    "http://localhost:8000",
    "http://localhost:8080",
    "http://127.0.0.1",
    "http://127.0.0.1:3000",
    "http://127.0.0.1:5173",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8080",
]

app = FastAPI(
    title="CloudGuard Lite API",
    description="Backend FastAPI para analizar Dockerfiles con Trivy.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=LOCAL_DEV_ORIGINS,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/", include_in_schema=False)
def serve_frontend() -> FileResponse:
    """Sirve el archivo frontend/index.html en la raíz."""
    if not FRONTEND_INDEX_PATH.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No se encontró frontend/index.html.",
        )
    return FileResponse(FRONTEND_INDEX_PATH, media_type="text/html")


@app.get("/health", response_model=HealthResponse, tags=["Health"])
def health_check() -> HealthResponse:
    """Comprueba que el servicio está activo."""
    return HealthResponse(status="ok")


@app.post("/scan", response_model=ScanResponse, tags=["Scanner"])
def scan(request: ScanRequest) -> ScanResponse:
    """Escanea el contenido de un Dockerfile con Trivy y devuelve los hallazgos."""
    try:
        return scan_dockerfile(request.content)
    except TrivyNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except ScanTimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except ScanExecutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
