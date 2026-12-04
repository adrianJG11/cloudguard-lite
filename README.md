# CloudGuard Lite

Auditor DevSecOps y optimizador de rendimiento para **Dockerfiles**. Permite pegar un `Dockerfile` en la web y obtener en una sola pasada:

1. **Seguridad y *misconfigurations*** mediante **Trivy** ejecutado en un directorio temporal aislado.
2. **Optimización de rendimiento, caché de capas y peso de imagen** mediante un motor propio enfocado en anti-patrones frecuentes de Dockerfiles generados por IA.
3. **Puntuación global (`A`–`F` y `0–100`)** con el número de línea exacto y la recomendación de arreglo para cada hallazgo.

---

## Arquitectura y flujo de funcionamiento

```mermaid
flowchart LR
    U["Usuario / Navegador"] -->|"GET / y /static/*"| API["FastAPI Backend"]
    API -->|"frontend (HTML + CSS + JS)"| U
    U -->|"POST /scan JSON"| API
    API -->|"Valida max 50 KB UTF-8"| SCH["Pydantic Schemas"]
    SCH --> SCN["Scanner Trivy"]
    SCH --> OPT["Motor de Optimización"]
    SCN -->|"Carpeta aislada"| TMP["tempfile.TemporaryDirectory"]
    SCN -->|"subprocess.run shell=False timeout=15s"| TRV["trivy config --format json"]
    TRV -->|"Hallazgos seguridad"| API
    OPT -->|"Reglas caché/tamaño + Score A-F"| API
    API -->|"JSON + textContent sin XSS"| U
```

### Cómo está organizado el código

```text
cloudguard-lite/
├── backend/
│   ├── app/
│   │   ├── main.py          # Endpoints (/, /static/*, /health, /scan), CORS y mapeo de errores
│   │   ├── scanner.py       # Directorio temporal seguro, ejecución de Trivy y parser JSON
│   │   ├── optimizer.py     # Motor propio de reglas de caché, tamaño, capas y puntuación A-F
│   │   └── schemas.py       # Contratos Pydantic de entrada/salida (límite 50 KB UTF-8)
│   └── tests/
│       └── test_api.py      # Suite pytest de extremo a extremo vía TestClient
├── frontend/
│   ├── index.html           # Maquetación semántica y resumen visual de capacidades (Tailwind CDN)
│   ├── styles.css           # Estilos complementarios mínimos
│   └── app.js               # Lógica JS vanilla, pestañas, plantillas y renderizado seguro (textContent)
├── .github/workflows/
│   └── ci.yml               # CI: pytest + Trivy en contenedor aislado (:ro) + Docker smoke test
├── Dockerfile               # Imagen multi-stage (python:3.12-slim + uv + Trivy + usuario no-root)
├── docker-compose.yml       # Despliegue local en el puerto 8000
├── pyproject.toml           # Dependencias (runtime + dev) y configuración de pytest para uv
├── uv.lock                  # Lockfile reproducible de dependencias
└── .python-version          # Versión fijada de Python (3.12)
```

---

## Reglas del motor de optimización (`backend/app/optimizer.py`)

Trivy cubre seguridad, pero no revisa la velocidad de build ni el peso final de la imagen. `optimizer.py` parsea el `Dockerfile` por *stages* (`FROM ...`) y detecta los fallos más habituales (especialmente en Dockerfiles generados por IA):

| Regla | Categoría | Impacto | Qué detecta |
| :--- | :--- | :--- | :--- |
| `OPT001` | `CACHING` | `HIGH` | `COPY . .` / `ADD . .` antes de instalar dependencias (`pip`, `uv`, `npm`, `poetry`, `go`), rompiendo la caché en cada cambio de código. |
| `OPT002` | `IMAGE_SIZE` | `HIGH` | Imagen base completa en el stage final (`python:3.12`, `node:20`, `ubuntu`, etc.) sin variante `-slim`, `-alpine` o `distroless`. |
| `OPT003` | `IMAGE_SIZE` | `MEDIUM` | Caché de gestores de paquetes sin desactivar o limpiar (`pip` sin `--no-cache-dir`, `uv` sin `--no-cache`, `apt-get` sin `--no-install-recommends` o `rm -rf /var/lib/apt/lists/*`). |
| `OPT004` | `CACHING` | `HIGH` | `RUN apt-get update` separado de `apt-get install` (cachea índices obsoletos y crea una capa innecesaria). |
| `OPT005` | `LAYERS` | `LOW` | 3 o más instrucciones `RUN` consecutivas sin encadenar con `&&`. |
| `OPT006` | `IMAGE_SIZE` | `MEDIUM` | Compiladores o herramientas de build (`build-essential`, `gcc`, `make`, `git`) instalados en el stage final en lugar de usar multi-stage. |
| `OPT007` | `RUNTIME` | `LOW` | Imagen final Python sin `ENV PYTHONUNBUFFERED=1` (logs retenidos en búfer en `docker logs`). |

---

## Decisiones de seguridad y arquitectura

| Capa | Medida aplicada | Por qué importa |
| :--- | :--- | :--- |
| **Validación de entrada** (`schemas.py`) | Límite de **50 KB en bytes UTF-8** y rechazo de entradas vacías. | Evita abusos de memoria/CPU (DoS). Comprobar bytes (y no solo caracteres) cubre caracteres multibyte como tildes o emojis. |
| **Ejecución de Trivy** (`scanner.py`) | `subprocess.run([...], shell=False, timeout=15)` | Pasar argumentos como lista sin shell bloquea ataques de *Command Injection*. El timeout de 15 s impide procesos colgados. |
| **Archivos temporales** (`scanner.py`) | `tempfile.TemporaryDirectory` dentro de un bloque `with` | Cada petición escribe su `Dockerfile` en un directorio aislado (evita colisiones) y se borra automáticamente aunque ocurra un error. |
| **Frontend** (`frontend/app.js`) | Renderizado exclusivo con `textContent` (cero `innerHTML`) | Los textos devueltos por Trivy derivan de entrada no confiable; `textContent` impide inyección de HTML/JavaScript (**XSS**). |
| **Contenedor** (`Dockerfile` / Compose) | Multi-stage para binarios (`uv` y `trivy`), usuario no-root (`appuser`), `no-new-privileges:true` y `HEALTHCHECK` | Reduce la superficie de ataque, aplica principio de mínimo privilegio y permite comprobar la salud real del servicio. |
| **Errores HTTP** (`main.py`) | Traducción explícita de excepciones de dominio a códigos HTTP | `scanner.py` no depende de FastAPI; `main.py` traduce sus errores a `503` (sin Trivy), `504` (timeout) o `500` (fallo de ejecución). |

---

## Inicio rápido

### Opción 1: Con Docker Compose (recomendado)

No necesitas instalar Python ni Trivy en tu máquina, todo va dentro del contenedor:

```bash
docker compose up --build
```

Abre `http://localhost:8000` en tu navegador (puedes usar los botones **"Cargar ejemplo vulnerable"** y **"Cargar ejemplo optimizado"** para comparar una nota `F` frente a una `A`).
Documentación interactiva OpenAPI en `http://localhost:8000/docs`.

---

### Opción 2: Desarrollo local con `uv`

Requisitos previos:
- [uv](https://docs.astral.sh/uv/) instalado
- [Trivy](https://trivy.dev/) instalado y accesible en `PATH` (necesario para escaneos reales, no para los tests)

```bash
# 1. Crear entorno virtual (.venv) e instalar dependencias de producción y desarrollo
uv sync

# 2. Arrancar el servidor con recarga automática
uv run uvicorn backend.app.main:app --reload --host 127.0.0.1 --port 8000
```

Abre `http://127.0.0.1:8000` en tu navegador.

---

## Referencia de la API

### `GET /` y `GET /static/*`
Sirve la interfaz web (`frontend/index.html`) y sus recursos estáticos (`styles.css`, `app.js`).

### `GET /health`
Comprueba que el servicio está activo (usado también por el `HEALTHCHECK` de Docker).

```json
{
  "status": "ok"
}
```

### `POST /scan`
Analiza seguridad (Trivy) y rendimiento/caché sobre el contenido en texto plano de un `Dockerfile` (máximo 50 KB UTF-8).

**Ejemplo de petición:**
```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "Content-Type: application/json" \
  -d '{"content": "FROM python:3.12\nUSER root\nCOPY . .\nRUN pip install -r requirements.txt\n"}'
```

**Ejemplo de respuesta (`200 OK`):**
```json
{
  "total_findings": 1,
  "severity_counts": {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 0,
    "LOW": 0
  },
  "findings": [
    {
      "id": "DS002",
      "title": "Image user should not be 'root'",
      "severity": "HIGH",
      "description": "Running containers with 'root' user can lead to a container escape situation.",
      "resolution": "Add 'USER <non root user name>' line to the Dockerfile"
    }
  ],
  "total_optimizations": 4,
  "optimizations": [
    {
      "id": "OPT002",
      "title": "Imagen base pesada en el stage final (python:3.12)",
      "category": "IMAGE_SIZE",
      "impact": "HIGH",
      "line": 1,
      "description": "...",
      "resolution": "Cambia a una variante ligera como 'python:<version>-slim'..."
    }
  ],
  "score": 58,
  "grade": "D"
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

```bash
uv run pytest
```

La suite en [`backend/tests/test_api.py`](backend/tests/test_api.py) prioriza pruebas concisas de extremo a extremo a través de `TestClient`:
- `GET /health` (`200 OK`).
- Rechazo de entradas vacías y mayores de 50 KB (tanto ASCII como UTF-8 multibyte).
- Parseo de Trivy, ordenación por severidad, descarte de `PASS`, verificación de `shell=False` / `timeout=15` y manejo de errores (`503`, `504`).
- Detección de fallos típicos de rendimiento/caché en un Dockerfile generado por IA.
- Autoverificación del propio [`Dockerfile`](Dockerfile) del repositorio (`0` optimizaciones pendientes y nota `A`).

---

## CI/CD (GitHub Actions)

El workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) se ejecuta en cada `push` o `pull_request` hacia `main` (y manualmente desde **Actions**):

1. **`test`**: instala dependencias con `uv` y ejecuta `uv run pytest`.
2. **`security-scan`**: audita el propio `Dockerfile` y configuración del repo ejecutando la imagen fijada `aquasec/trivy:0.58.1` en modo solo lectura (`:ro`), sin depender de Actions de terceros. Falla ante hallazgos `HIGH` o `CRITICAL`.
3. **`docker-smoke-test`**: si los dos anteriores pasan, construye la imagen Docker real, levanta el contenedor y verifica de extremo a extremo `GET /health` y `POST /scan` con Trivy real.
