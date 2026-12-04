# CloudGuard Lite

Auditor ligero de seguridad para **Dockerfiles** con estilo dashboard DevSecOps. Permite pegar un `Dockerfile`, analizarlo de forma segura con **Trivy** y visualizar las vulnerabilidades y *misconfigurations* agrupadas por severidad junto con su solución recomendada.

---

## Arquitectura y flujo de funcionamiento

```mermaid
flowchart LR
    U["Usuario / Navegador"] -->|"GET /"| API["FastAPI Backend"]
    API -->|"frontend/index.html"| U
    U -->|"POST /scan JSON"| API
    API -->|"Valida max 50 KB UTF-8"| SCH["Pydantic Schemas"]
    SCH --> SCN["Scanner Trivy"]
    SCN -->|"Crea carpeta aislada"| TMP["tempfile.TemporaryDirectory"]
    SCN -->|"subprocess.run shell=False timeout=15s"| TRV["trivy config --format json"]
    TRV -->|"JSON resultados"| SCN
    SCN -->|"Ordena y agrupa por severidad"| API
    API -->|"JSON + textContent sin XSS"| U
```

### Cómo está organizado el código

```text
cloudguard-lite/
├── backend/
│   ├── app/
│   │   ├── main.py         # Endpoints HTTP (/, /health, /scan), CORS y mapeo de errores
│   │   ├── scanner.py      # Aislamiento en carpeta temporal, ejecución segura de Trivy y parser JSON
│   │   └── schemas.py      # Contratos de entrada/salida con Pydantic (límite 50 KB UTF-8)
│   └── tests/
│       └── test_api.py     # Suite pytest con TestClient y mocks de subprocess/Trivy
├── frontend/
│   └── index.html          # Interfaz SPA oscura (Tailwind CDN + JS vanilla, sin Node/npm)
├── Dockerfile              # Imagen multi-stage (python:3.12-slim + uv + Trivy + usuario no-root)
├── docker-compose.yml      # Despliegue local en el puerto 8000
├── pyproject.toml          # Dependencias (runtime + dev) y configuración de pytest para uv
└── .python-version         # Versión fijada de Python (3.12)
```

---

## Decisiones de seguridad y arquitectura

Este proyecto separa responsabilidades (HTTP vs. lógica de escaneo vs. validación) y aplica controles defensivos en cada capa:

| Capa | Medida aplicada | Por qué importa |
| :--- | :--- | :--- |
| **Validación de entrada** (`schemas.py`) | Límite de **50 KB en bytes UTF-8** y rechazo de entradas vacías. | Evita abusos de memoria/CPU (DoS). Comprobar bytes (y no solo caracteres) cubre caracteres multibyte como tildes o emojis. |
| **Ejecución de Trivy** (`scanner.py`) | `subprocess.run([...], shell=False, timeout=15)` | Pasar argumentos como lista sin shell bloquea ataques de *Command Injection*. El timeout de 15 s impide procesos colgados. |
| **Archivos temporales** (`scanner.py`) | `tempfile.TemporaryDirectory` dentro de un bloque `with` | Cada petición escribe su `Dockerfile` en un directorio aislado (evita colisiones entre peticiones) y se borra automáticamente aunque ocurra un error. |
| **Frontend** (`index.html`) | Renderizado exclusivo con `textContent` (cero `innerHTML`) | Los textos devueltos por Trivy derivan de entrada no confiable; `textContent` impide inyección de HTML/JavaScript (**XSS**). |
| **Contenedor** (`Dockerfile` / Compose) | Multi-stage para binarios (`uv` y `trivy`), usuario no-root (`appuser`), `no-new-privileges:true` y `HEALTHCHECK` | Reduce la superficie de ataque (no instala `curl` ni scripts externos), aplica principio de mínimo privilegio y permite comprobar salud real del servicio. |
| **Errores HTTP** (`main.py`) | Traducción explícita de excepciones de dominio a códigos HTTP | `scanner.py` no depende de FastAPI; `main.py` traduce sus errores a `503` (sin Trivy), `504` (timeout) o `500` (fallo de ejecución). |

---

## Inicio rápido

### Opción 1: Con Docker Compose (recomendado)

No necesitas instalar Python ni Trivy en tu máquina, todo va dentro del contenedor:

```bash
docker compose up --build
```

Abre `http://localhost:8000` en tu navegador.
También tienes la documentación interactiva OpenAPI en `http://localhost:8000/docs`.

---

### Opción 2: Desarrollo local con `uv`

Requisitos previos:
- [uv](https://docs.astral.sh/uv/) instalado
- [Trivy](https://trivy.dev/) instalado y accesible en `PATH` (necesario para escaneos reales, no para los tests mockeados)

```bash
# 1. Crear entorno virtual (.venv) e instalar dependencias de producción y desarrollo
uv sync

# 2. Arrancar el servidor con recarga automática
uv run uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Abre `http://127.0.0.1:8000` en tu navegador.

---

## Referencia de la API

### `GET /`
Sirve la interfaz web ([frontend/index.html](frontend/index.html)).

### `GET /health`
Comprueba que el servicio está activo (usado también por el `HEALTHCHECK` de Docker).

**Respuesta (`200 OK`):**
```json
{
  "status": "ok"
}
```

### `POST /scan`
Analiza el contenido en texto plano de un `Dockerfile` (máximo 50 KB en UTF-8) y devuelve los hallazgos ordenados de mayor a menor severidad.

**Ejemplo de petición:**
```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"content": "FROM ubuntu:latest\nUSER root\n"}'
```

**Ejemplo de respuesta (`200 OK`):**
```json
{
  "total_findings": 2,
  "severity_counts": {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 1,
    "LOW": 0
  },
  "findings": [
    {
      "id": "DS002",
      "title": "Image user should not be 'root'",
      "severity": "HIGH",
      "description": "Running containers with 'root' user can lead to a container escape situation.",
      "resolution": "Add 'USER <non root user name>' line to the Dockerfile"
    },
    {
      "id": "DS001",
      "title": "Using ':latest' tag",
      "severity": "MEDIUM",
      "description": "Using a specific version tag makes builds reproducible.",
      "resolution": "Specify a fixed image tag instead of ':latest'"
    }
  ]
}
```

**Códigos de estado de `POST /scan`:**

| Código | Significado |
| :--- | :--- |
| `200` | Escaneo completado correctamente. |
| `422` | Entrada inválida (vacía, solo espacios o superior a 50 KB en UTF-8). |
| `503` | El binario `trivy` no está instalado o no se encuentra en `PATH`. |
| `504` | Trivy superó el límite de tiempo de 15 segundos. |
| `500` | Trivy falló durante la ejecución o devolvió una salida JSON inválida. |

---

## Tests

Ejecuta la suite completa con:

```bash
uv run pytest
```

### Qué verifica la suite (`backend/tests/test_api.py`)
- **`GET /health`** responde `200 OK` con `{"status": "ok"}`.
- **`POST /scan` validación**: rechaza contenido vacío/espacios y payloads mayores de 50 KB tanto en ASCII como en UTF-8 multibyte.
- **Parser de Trivy**: cuenta severidades, ignora checks en estado `PASS` y ordena los hallazgos (`CRITICAL` → `HIGH` → `MEDIUM` → `LOW`).
- **Seguridad en `subprocess.run`** (mockeado): comprueba que se llama con lista de argumentos, `shell=False` y `timeout=15`.
- **Resiliencia**: simula timeout (`504`) y binario ausente (`503`).

> **Nota sobre tests mockeados vs. prueba real:** `pytest` mockea `subprocess.run` para ser rápido (~0.3 s) y probar fallos difíciles de provocar a mano. Para validar la integración real con el binario de Trivy, levanta el contenedor con `docker compose up --build` y prueba el botón **"Cargar ejemplo vulnerable"** en la web.

---

## CI/CD (GitHub Actions)

El workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) se ejecuta automáticamente en cada `push` o `pull_request` hacia `main` (y manualmente desde la pestaña **Actions**):

1. **`test`**: instala dependencias con `uv` y ejecuta `uv run pytest`.
2. **`security-scan`**: audita el propio `Dockerfile` y configuración del repositorio con Trivy (falla si detecta hallazgos `HIGH` o `CRITICAL`).
3. **`docker-smoke-test`**: si los dos anteriores pasan, construye la imagen Docker, levanta el contenedor y verifica de extremo a extremo `GET /health` y `POST /scan` con Trivy real.
