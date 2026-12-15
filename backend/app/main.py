from collections import defaultdict, deque
import json
import logging
from pathlib import Path
from threading import Lock
import time

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .optimizer import analyze_dockerfile_optimizations, calculate_health_score
from .scanner import (
    ScanExecutionError,
    ScanTimeoutError,
    TrivyNotFoundError,
    scan_iac,
)
from .schemas import HealthResponse, ScanRequest, ScanResponse

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
FRONTEND_INDEX_PATH = FRONTEND_DIR / "index.html"

RATE_LIMIT_MAX_REQUESTS = 15
RATE_LIMIT_WINDOW_SECONDS = 60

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

logger = logging.getLogger("cloudguard")
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
logger.setLevel(logging.INFO)
logger.propagate = False


def _log_event(event: str, **fields: object) -> None:
    """Emite logs JSON de una sola línea listos para CloudWatch Logs Insights."""
    payload = {"event": event, **fields}
    logger.info(json.dumps(payload, ensure_ascii=False))


class InMemoryRateLimiter:
    """Limitador de ventana deslizante en memoria (thread-safe, sin dependencias externas)."""

    def __init__(self, max_requests: int, window_seconds: int) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            timestamps = self._hits[key]
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - timestamps[0])) + 1)
                return False, retry_after

            timestamps.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = InMemoryRateLimiter(
    max_requests=RATE_LIMIT_MAX_REQUESTS,
    window_seconds=RATE_LIMIT_WINDOW_SECONDS,
)


def _get_client_ip(http_request: Request) -> str:
    forwarded_for = http_request.headers.get("x-forwarded-for")
    if forwarded_for:
        first_ip = forwarded_for.split(",")[0].strip()
        if first_ip:
            return first_ip
    if http_request.client and http_request.client.host:
        return http_request.client.host
    return "unknown"


app = FastAPI(
    title="CloudGuard Lite API",
    description="Backend FastAPI para auditar Dockerfiles, Terraform y Kubernetes con Trivy.",
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=LOCAL_DEV_ORIGINS,
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


if FRONTEND_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")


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
def scan(request: ScanRequest, http_request: Request) -> ScanResponse:
    """Escanea seguridad con Trivy y analiza optimizaciones de caché/rendimiento."""
    client_ip = _get_client_ip(http_request)
    allowed, retry_after = rate_limiter.check(client_ip)
    if not allowed:
        _log_event("scan_rate_limited", client_ip=client_ip, retry_after_s=retry_after)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Demasiadas solicitudes de escaneo. Inténtalo de nuevo en {retry_after} s.",
            headers={"Retry-After": str(retry_after)},
        )

    started_at = time.perf_counter()

    try:
        security_result = scan_iac(request.content, file_type=request.file_type)
    except TrivyNotFoundError as exc:
        _log_event("scan_error", reason="trivy_not_found", file_type=request.file_type)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except ScanTimeoutError as exc:
        _log_event("scan_error", reason="timeout", file_type=request.file_type)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except ScanExecutionError as exc:
        _log_event("scan_error", reason="execution_error", file_type=request.file_type)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc

    optimizations = (
        analyze_dockerfile_optimizations(request.content)
        if request.file_type == "dockerfile"
        else []
    )
    score, grade = calculate_health_score(security_result.severity_counts, optimizations)
    duration_ms = round((time.perf_counter() - started_at) * 1000, 1)

    _log_event(
        "scan_completed",
        file_type=request.file_type,
        duration_ms=duration_ms,
        total_findings=security_result.total_findings,
        total_optimizations=len(optimizations),
        score=score,
        grade=grade,
    )

    return ScanResponse(
        file_type=request.file_type,
        total_findings=security_result.total_findings,
        severity_counts=security_result.severity_counts,
        findings=security_result.findings,
        total_optimizations=len(optimizations),
        optimizations=optimizations,
        score=score,
        grade=grade,
    )
