from dataclasses import dataclass
import re

from .schemas import OptimizationTip, ScoreGrade, SeverityCounts

_IMPACT_ORDER: dict[str, int] = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}

_HEAVY_BASE_RE = re.compile(
    r"^(?:docker\.io/)?(?:library/)?(python|node|golang|ruby|php|openjdk|ubuntu|debian)(?::([^\s@]+))?$",
    re.IGNORECASE,
)
_LIGHT_TAG_MARKERS = ("slim", "alpine", "distroless", "minimal", "micro", "scratch", "chainguard")

_DEP_INSTALL_RE = re.compile(
    r"\b(?:pip3?\s+install|uv\s+(?:sync|pip\s+install)|poetry\s+install|"
    r"npm\s+(?:install|ci)|yarn\s+install|pnpm\s+install|go\s+mod\s+download)\b",
    re.IGNORECASE,
)
_BUILD_TOOLS_RE = re.compile(
    r"\b(?:build-essential|gcc|g\+\+|make|cmake|git|cargo|rustc)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _Instruction:
    keyword: str
    args: str
    line: int


def _parse_stages(dockerfile_content: str) -> list[list[_Instruction]]:
    """Parsea el Dockerfile resolviendo continuaciones con '\\' y agrupando por stages (FROM)."""
    instructions: list[_Instruction] = []
    buffer = ""
    start_line: int | None = None

    for line_no, raw_line in enumerate(dockerfile_content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            if not buffer:
                continue
            # Comentario dentro de una instrucción multilínea: se ignora
            continue

        if start_line is None:
            start_line = line_no

        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue

        full_line = (buffer + stripped).strip()
        parts = full_line.split(None, 1)
        keyword = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""
        instructions.append(_Instruction(keyword=keyword, args=args, line=start_line))

        buffer = ""
        start_line = None

    if buffer.strip() and start_line is not None:
        parts = buffer.strip().split(None, 1)
        instructions.append(
            _Instruction(keyword=parts[0].upper(), args=parts[1] if len(parts) > 1 else "", line=start_line)
        )

    stages: list[list[_Instruction]] = []
    current_stage: list[_Instruction] = []
    for inst in instructions:
        if inst.keyword == "FROM":
            if current_stage:
                stages.append(current_stage)
            current_stage = [inst]
        else:
            current_stage.append(inst)
    if current_stage:
        stages.append(current_stage)

    return stages


def _extract_from_image(from_args: str) -> str:
    tokens = from_args.split()
    for token in tokens:
        if token.startswith("--"):
            continue
        return token
    return ""


def _is_broad_copy(inst: _Instruction) -> bool:
    if inst.keyword not in {"COPY", "ADD"}:
        return False
    tokens = [tok for tok in inst.args.split() if not tok.startswith("--")]
    if any(tok.startswith("--from=") for tok in inst.args.split()):
        return False
    if len(tokens) < 2:
        return False
    sources = tokens[:-1]
    return any(src in {".", "./", "*"} for src in sources)


def _stage_has_env(stage: list[_Instruction], env_name: str) -> bool:
    pattern = re.compile(rf"\b{re.escape(env_name)}\s*(?:=|\s)", re.IGNORECASE)
    return any(inst.keyword == "ENV" and pattern.search(inst.args) for inst in stage)


def analyze_dockerfile_optimizations(dockerfile_content: str) -> list[OptimizationTip]:
    """Analiza anti-patrones de caché, peso de imagen y rendimiento (frecuentes en Dockerfiles de IA)."""
    stages = _parse_stages(dockerfile_content)
    if not stages:
        return []

    tips: list[OptimizationTip] = []
    seen_rules: set[tuple[str, int | None]] = set()

    def add_tip(tip: OptimizationTip) -> None:
        key = (tip.id, tip.line)
        if key not in seen_rules:
            seen_rules.add(key)
            tips.append(tip)

    for stage_idx, stage in enumerate(stages):
        is_final_stage = stage_idx == len(stages) - 1
        has_pip_no_cache_env = _stage_has_env(stage, "PIP_NO_CACHE_DIR")
        has_uv_no_cache_env = _stage_has_env(stage, "UV_NO_CACHE")

        first_broad_copy: _Instruction | None = None
        consecutive_runs: list[_Instruction] = []

        def flush_consecutive_runs() -> None:
            if len(consecutive_runs) >= 3:
                first_run = consecutive_runs[0]
                add_tip(
                    OptimizationTip(
                        id="OPT005",
                        title=f"{len(consecutive_runs)} instrucciones RUN consecutivas sin encadenar",
                        category="LAYERS",
                        impact="LOW",
                        line=first_run.line,
                        description=(
                            "Cada instrucción RUN crea una capa nueva en la imagen. Encadenar pasos "
                            "relacionados reduce el número de capas y evita datos temporales atrapados."
                        ),
                        resolution=(
                            "Agrupa los comandos RUN relacionados en una sola instrucción usando '&&' "
                            "(por ejemplo: RUN cmd1 && cmd2)."
                        ),
                    )
                )
            consecutive_runs.clear()

        for inst in stage:
            if inst.keyword == "RUN":
                consecutive_runs.append(inst)
            else:
                flush_consecutive_runs()

            # OPT001: COPY . . antes de instalar dependencias rompe la caché de capas
            if first_broad_copy is None and _is_broad_copy(inst):
                first_broad_copy = inst
            elif (
                inst.keyword == "RUN"
                and first_broad_copy is not None
                and _DEP_INSTALL_RE.search(inst.args)
            ):
                add_tip(
                    OptimizationTip(
                        id="OPT001",
                        title="COPY . . antes de instalar dependencias rompe la caché de capas",
                        category="CACHING",
                        impact="HIGH",
                        line=first_broad_copy.line,
                        description=(
                            f"En la línea {first_broad_copy.line} copias todo el proyecto antes del "
                            f"comando de instalación en la línea {inst.line}. Cualquier cambio en el "
                            "código fuente invalidará la caché y obligará a reinstalar todas las dependencias."
                        ),
                        resolution=(
                            "Copia primero solo el manifiesto de dependencias (pyproject.toml, "
                            "requirements.txt o package.json), ejecuta la instalación y deja 'COPY . .' "
                            "para después."
                        ),
                    )
                )
                first_broad_copy = None  # Reportar una vez por stage

            # Reglas específicas sobre comandos RUN
            if inst.keyword == "RUN":
                cmd = inst.args

                # OPT004: apt-get update aislado sin apt-get install en el mismo RUN
                if re.search(r"\bapt-get\s+update\b", cmd) and not re.search(
                    r"\bapt-get\s+install\b", cmd
                ):
                    add_tip(
                        OptimizationTip(
                            id="OPT004",
                            title="RUN apt-get update separado de apt-get install",
                            category="CACHING",
                            impact="HIGH",
                            line=inst.line,
                            description=(
                                "Separar 'apt-get update' en su propio RUN hace que Docker cachee un índice "
                                "de paquetes obsoleto, causando fallos en builds futuros y una capa innecesaria."
                            ),
                            resolution=(
                                "Combina ambos comandos en un único RUN y limpia las listas al final: "
                                "RUN apt-get update && apt-get install -y --no-install-recommends <paquetes> "
                                "&& rm -rf /var/lib/apt/lists/*"
                            ),
                        )
                    )

                # OPT003: Caché de apt-get sin limpiar o sin --no-install-recommends
                if re.search(r"\bapt-get\s+install\b", cmd):
                    missing_no_recommends = "--no-install-recommends" not in cmd
                    missing_lists_cleanup = "/var/lib/apt/lists" not in cmd
                    if missing_no_recommends or missing_lists_cleanup:
                        add_tip(
                            OptimizationTip(
                                id="OPT003",
                                title="apt-get install sin --no-install-recommends o sin limpiar caché",
                                category="IMAGE_SIZE",
                                impact="MEDIUM",
                                line=inst.line,
                                description=(
                                    "Instalar paquetes recomendados innecesarios y dejar /var/lib/apt/lists "
                                    "engorda la imagen final con decenas o cientos de MB inútiles."
                                ),
                                resolution=(
                                    "Añade '--no-install-recommends' y elimina la caché en el mismo RUN: "
                                    "&& rm -rf /var/lib/apt/lists/*"
                                ),
                            )
                        )

                # OPT003: pip install sin --no-cache-dir
                if (
                    re.search(r"\bpip3?\s+install\b", cmd)
                    and "--no-cache-dir" not in cmd
                    and not has_pip_no_cache_env
                ):
                    add_tip(
                        OptimizationTip(
                            id="OPT003",
                            title="pip install sin --no-cache-dir deja caché de wheels en la imagen",
                            category="IMAGE_SIZE",
                            impact="MEDIUM",
                            line=inst.line,
                            description=(
                                "pip guarda una copia de los paquetes descargados en caché dentro de la capa "
                                "del contenedor, aumentando el tamaño de la imagen sin beneficio en producción."
                            ),
                            resolution=(
                                "Usa 'pip install --no-cache-dir ...' o define 'ENV PIP_NO_CACHE_DIR=1'."
                            ),
                        )
                    )

                # OPT003: uv sync / uv pip install sin --no-cache
                if (
                    re.search(r"\buv\s+(?:sync|pip\s+install)\b", cmd)
                    and "--no-cache" not in cmd
                    and not has_uv_no_cache_env
                ):
                    add_tip(
                        OptimizationTip(
                            id="OPT003",
                            title="uv sin --no-cache conserva caché de descargas en la capa",
                            category="IMAGE_SIZE",
                            impact="MEDIUM",
                            line=inst.line,
                            description=(
                                "Sin '--no-cache', uv almacena archivos descargados dentro de la imagen final."
                            ),
                            resolution="Añade '--no-cache' al comando uv o define 'ENV UV_NO_CACHE=1'.",
                        )
                    )

                # OPT006: Compiladores o herramientas de build en el stage final
                if is_final_stage and _BUILD_TOOLS_RE.search(cmd) and re.search(
                    r"\b(?:apt-get|apk|yum|dnf)\s+(?:install|add)\b", cmd
                ):
                    add_tip(
                        OptimizationTip(
                            id="OPT006",
                            title="Herramientas de compilación instaladas en la imagen final",
                            category="IMAGE_SIZE",
                            impact="MEDIUM",
                            line=inst.line,
                            description=(
                                "Incluir compiladores (gcc, build-essential, make, git) en la imagen final "
                                "aumenta drásticamente el peso y la superficie de ataque en producción."
                            ),
                            resolution=(
                                "Usa un build multi-stage: compila en un stage 'builder' y copia solo los "
                                "artefactos o el virtualenv al stage final ligero."
                            ),
                        )
                    )

        flush_consecutive_runs()

        # Reglas exclusivas del stage final
        if is_final_stage and stage and stage[0].keyword == "FROM":
            from_inst = stage[0]
            base_image = _extract_from_image(from_inst.args)
            base_match = _HEAVY_BASE_RE.match(base_image)
            if base_match:
                image_name = base_match.group(1).lower()
                image_tag = (base_match.group(2) or "").lower()
                if not any(marker in image_tag for marker in _LIGHT_TAG_MARKERS):
                    add_tip(
                        OptimizationTip(
                            id="OPT002",
                            title=f"Imagen base pesada en el stage final ({base_image})",
                            category="IMAGE_SIZE",
                            impact="HIGH",
                            line=from_inst.line,
                            description=(
                                f"La imagen '{base_image}' incluye utilidades y compiladores que no necesitas "
                                "en producción (puede superar los 800 MB - 1 GB frente a ~130 MB de una variante slim)."
                            ),
                            resolution=(
                                f"Cambia a una variante ligera como '{image_name}:<version>-slim' o "
                                f"'{image_name}:<version>-alpine' (o usa un build multi-stage)."
                            ),
                        )
                    )

                # OPT007: Imagen final Python sin PYTHONUNBUFFERED
                if image_name == "python" and not _stage_has_env(stage, "PYTHONUNBUFFERED"):
                    add_tip(
                        OptimizationTip(
                            id="OPT007",
                            title="Falta ENV PYTHONUNBUFFERED=1 en contenedor Python",
                            category="RUNTIME",
                            impact="LOW",
                            line=from_inst.line,
                            description=(
                                "Sin PYTHONUNBUFFERED=1, Python almacena stdout/stderr en búfer y los logs "
                                "pueden tardar en aparecer o perderse si el contenedor falla."
                            ),
                            resolution="Añade 'ENV PYTHONUNBUFFERED=1' (y opcionalmente 'PYTHONDONTWRITEBYTECODE=1').",
                        )
                    )

    tips.sort(key=lambda tip: (_IMPACT_ORDER.get(tip.impact, 99), tip.line or 0, tip.id))
    return tips


def calculate_health_score(
    severity_counts: SeverityCounts,
    optimizations: list[OptimizationTip],
) -> tuple[int, ScoreGrade]:
    """Calcula una puntuación global (0-100) y nota (A-F) combinando seguridad y rendimiento."""
    penalty = (
        severity_counts.CRITICAL * 25
        + severity_counts.HIGH * 15
        + severity_counts.MEDIUM * 8
        + severity_counts.LOW * 3
    )

    impact_weights = {"HIGH": 10, "MEDIUM": 5, "LOW": 2}
    for tip in optimizations:
        penalty += impact_weights.get(tip.impact, 0)

    score = max(0, min(100, 100 - penalty))

    if score >= 90:
        grade: ScoreGrade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return score, grade
