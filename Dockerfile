FROM ghcr.io/astral-sh/uv:0.5.14 AS uv
FROM aquasec/trivy:0.58.1 AS trivy

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH" \
    HOME=/home/appuser \
    TRIVY_CACHE_DIR=/tmp/trivy-cache

WORKDIR /app

# Instalar binarios oficiales de uv y Trivy
COPY --from=uv /uv /uvx /usr/local/bin/
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

# Instalar dependencias de producción desde pyproject.toml (y uv.lock si existe)
COPY pyproject.toml README.md uv.lock* ./
RUN uv sync --no-dev --no-install-project --no-cache

# Crear usuario sin privilegios
RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid appuser --create-home --shell /usr/sbin/nologin appuser

# Copiar el código del proyecto con permisos para el usuario no-root
COPY --chown=appuser:appuser backend ./backend
COPY --chown=appuser:appuser frontend ./frontend

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/health', timeout=3).status == 200 else 1)"]

CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
