# CloudGuard Lite

Auditor de **Dockerfiles** con FastAPI, Trivy y un analizador propio de caché/rendimiento. Pegas un `Dockerfile` en la web y te devuelve:

- Fallos de seguridad y *misconfigurations* con **Trivy**.
- Problemas de caché de capas, peso de imagen y runtime (con número de línea).
- Una puntuación global (`A`–`F`, `0–100`) con la solución recomendada para cada fallo.

## Cómo funciona

```mermaid
flowchart LR
    Web["Frontend (HTML + JS)"] -->|"POST /scan"| API["FastAPI"]
    API -->|"<= 50 KB UTF-8"| Trivy["trivy config (carpeta temporal)"]
    API --> Opt["optimizer.py (reglas caché/peso)"]
    Trivy --> API
    Opt --> API
    API -->|"JSON (textContent)"| Web
```

## Estructura

```text
backend/
  app/
    main.py       # Endpoints (/, /static, /health, /scan) y CORS
    schemas.py    # Modelos Pydantic y límite de 50 KB UTF-8
    scanner.py    # Ejecución de Trivy en TemporaryDirectory (shell=False, timeout 15s)
    optimizer.py  # Reglas de caché/tamaño (OPT001-OPT007) y nota A-F
  tests/
    test_api.py   # Tests de API y verificación del Dockerfile del repo
frontend/
  index.html      # Interfaz principal (Tailwind CDN, sin Node/npm)
  app.js          # Lógica del cliente y renderizado seguro con textContent
  styles.css      # Estilos mínimos
  favicon.svg     # Icono
Dockerfile        # Multi-stage (python:3.12-slim + uv + trivy, usuario no-root)
docker-compose.yml
pyproject.toml    # Dependencias y configuración de pytest (uv)
```

## Arrancar el proyecto

### Con Docker Compose (lo más rápido)

```bash
docker compose up --build
```

Abre `http://localhost:8000` (Swagger en `http://localhost:8000/docs`).

### En local con `uv`

Necesitas `uv` y `trivy` en tu `PATH`:

```bash
uv sync
uv run uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

## Qué revisa

- **Seguridad (Trivy)**: usuario `root`, tags `:latest`, secretos en `ENV`, puertos expuestos, falta de `HEALTHCHECK`, etc.
- **Rendimiento y caché (`optimizer.py`)**:
  - `OPT001`: `COPY . .` antes de instalar dependencias (rompe la caché).
  - `OPT002`: imagen base pesada sin `-slim` / `-alpine` en el stage final.
  - `OPT003`: cachés de `pip`, `uv` o `apt-get` sin limpiar/desactivar.
  - `OPT004`: `RUN apt-get update` separado de `apt-get install`.
  - `OPT005`: 3 o más `RUN` seguidos sin encadenar.
  - `OPT006`: compiladores (`gcc`, `build-essential`, `git`...) en la imagen final.
  - `OPT007`: falta `PYTHONUNBUFFERED=1` en imágenes Python.

## Seguridad aplicada en la app

- Validación de entrada por bytes UTF-8 (máx. 50 KB).
- Trivy corre en un `tempfile.TemporaryDirectory` aislado con `subprocess.run(..., shell=False, timeout=15)`.
- El frontend solo usa `textContent` (sin `innerHTML`) para evitar XSS.
- El contenedor usa usuario sin privilegios (`appuser`), `no-new-privileges:true` y `HEALTHCHECK`.

## API

- `GET /` — interfaz web.
- `GET /health` — devuelve `{"status": "ok"}`.
- `POST /scan` — recibe `{"content": "<dockerfile>"}` y devuelve:

```json
{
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

Errores posibles: `422` (payload vacío o >50 KB), `503` (Trivy no instalado), `504` (timeout de 15 s), `500` (fallo de Trivy).

## Tests y CI

```bash
uv run pytest
```

En GitHub Actions (`.github/workflows/ci.yml`) se ejecutan en cada push/PR a `main`:
1. `uv run pytest`
2. Escaneo del propio repo con el contenedor `aquasec/trivy:0.58.1` en modo solo lectura (`:ro`).
3. Build de la imagen Docker + smoke test real contra `/health` y `/scan`.
