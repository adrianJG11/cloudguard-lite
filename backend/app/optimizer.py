from dataclasses import dataclass
import re

from .schemas import FileType, OptimizationTip, ScoreGrade, SeverityCounts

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


@dataclass(frozen=True)
class _HclBlock:
    kind: str
    labels: tuple[str, ...]
    start_line: int
    body_lines: tuple[tuple[int, str], ...]


_HCL_BLOCK_START_RE = re.compile(
    r'^(terraform|provider|resource)\s*(?:"([^"]+)")?\s*(?:"([^"]+)")?\s*\{'
)


def _strip_hcl_comment(line: str) -> str:
    in_quotes = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            continue
        if not in_quotes:
            if ch == "#":
                return line[:idx]
            if ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
                return line[:idx]
    return line


def _parse_hcl_blocks(terraform_content: str) -> list[_HclBlock]:
    """Extrae bloques de nivel superior (terraform, provider, resource) con números de línea."""
    blocks: list[_HclBlock] = []
    depth = 0
    current_kind: str | None = None
    current_labels: tuple[str, ...] = ()
    current_start = 0
    current_body: list[tuple[int, str]] = []

    for line_no, raw_line in enumerate(terraform_content.splitlines(), start=1):
        clean = _strip_hcl_comment(raw_line).strip()
        if not clean:
            continue

        if depth == 0:
            match = _HCL_BLOCK_START_RE.match(clean)
            if match:
                current_kind = match.group(1)
                current_labels = tuple(lbl for lbl in (match.group(2), match.group(3)) if lbl)
                current_start = line_no
                current_body = [(line_no, clean)]

        elif current_kind is not None:
            current_body.append((line_no, clean))

        depth += clean.count("{") - clean.count("}")
        if depth < 0:
            depth = 0

        if depth == 0 and current_kind is not None:
            blocks.append(
                _HclBlock(
                    kind=current_kind,
                    labels=current_labels,
                    start_line=current_start,
                    body_lines=tuple(current_body),
                )
            )
            current_kind = None
            current_labels = ()
            current_body = []

    return blocks


def analyze_terraform_optimizations(terraform_content: str) -> list[OptimizationTip]:
    """Analiza buenas prácticas de mantenibilidad, coste y fiabilidad en configuraciones Terraform."""
    blocks = _parse_hcl_blocks(terraform_content)
    if not blocks:
        return []

    tips: list[OptimizationTip] = []
    seen_rules: set[tuple[str, int | None]] = set()

    def add_tip(tip: OptimizationTip) -> None:
        key = (tip.id, tip.line)
        if key not in seen_rules:
            seen_rules.add(key)
            tips.append(tip)

    has_required_providers = any(
        block.kind == "terraform"
        and any(re.search(r"\brequired_providers\b", text) for _, text in block.body_lines)
        for block in blocks
    )
    has_ecr_lifecycle = any(
        block.kind == "resource" and block.labels and block.labels[0] == "aws_ecr_lifecycle_policy"
        for block in blocks
    )

    for block in blocks:
        body_text = "\n".join(text for _, text in block.body_lines)

        # TF001: terraform sin required_version o provider sin required_providers
        if block.kind == "terraform" and not re.search(r"\brequired_version\s*=", body_text):
            add_tip(
                OptimizationTip(
                    id="TF001",
                    title="Bloque terraform sin restricción required_version",
                    category="MAINTAINABILITY",
                    impact="MEDIUM",
                    line=block.start_line,
                    description=(
                        "Sin 'required_version', distintas versiones de Terraform pueden modificar el "
                        "estado o fallar con cambios incompatibles entre entornos locales y CI."
                    ),
                    resolution='Fija un rango compatible dentro del bloque terraform (por ejemplo: required_version = ">= 1.6.0").',
                )
            )

        if block.kind == "provider" and not has_required_providers:
            provider_name = block.labels[0] if block.labels else "provider"
            add_tip(
                OptimizationTip(
                    id="TF001",
                    title=f"Provider '{provider_name}' sin versión fijada en required_providers",
                    category="MAINTAINABILITY",
                    impact="MEDIUM",
                    line=block.start_line,
                    description=(
                        "Declarar un provider sin restringir su versión en 'terraform { required_providers { ... } }' "
                        "permite descargas de versiones mayores no probadas al ejecutar 'terraform init'."
                    ),
                    resolution=(
                        "Añade un bloque 'terraform { required_providers { ... } }' con 'source' y "
                        "una restricción de versión (por ejemplo: version = \"~> 5.0\")."
                    ),
                )
            )

        if block.kind != "resource" or not block.labels:
            continue

        resource_type = block.labels[0]

        # TF002: Retención indefinida de logs o repositorio ECR sin lifecycle policy
        if resource_type == "aws_cloudwatch_log_group" and not re.search(
            r"\bretention_in_days\s*=", body_text
        ):
            add_tip(
                OptimizationTip(
                    id="TF002",
                    title="CloudWatch Log Group sin política de retención (retention_in_days)",
                    category="COST",
                    impact="MEDIUM",
                    line=block.start_line,
                    description=(
                        "Por defecto, AWS CloudWatch conserva los logs de forma indefinida, lo que genera "
                        "costes crecientes de almacenamiento con el tiempo."
                    ),
                    resolution="Define 'retention_in_days' acorde a tu necesidad operativa (por ejemplo: 7, 14 o 30 días).",
                )
            )

        if resource_type == "aws_ecr_repository" and not has_ecr_lifecycle:
            add_tip(
                OptimizationTip(
                    id="TF002",
                    title="Repositorio ECR sin política de ciclo de vida (aws_ecr_lifecycle_policy)",
                    category="COST",
                    impact="MEDIUM",
                    line=block.start_line,
                    description=(
                        "Sin una política de ciclo de vida, las imágenes antiguas o sin etiqueta se acumulan "
                        "indefinidamente en Amazon ECR incrementando los costes de almacenamiento."
                    ),
                    resolution=(
                        "Añade un recurso 'aws_ecr_lifecycle_policy' que limite el número de imágenes "
                        "conservadas o expire las imágenes sin etiqueta."
                    ),
                )
            )

        # TF003: Opciones destructivas en recursos con estado
        if resource_type == "aws_s3_bucket":
            for line_no, text in block.body_lines:
                if re.search(r"\bforce_destroy\s*=\s*true\b", text):
                    add_tip(
                        OptimizationTip(
                            id="TF003",
                            title="Bucket S3 con force_destroy = true habilitado",
                            category="RELIABILITY",
                            impact="HIGH",
                            line=line_no,
                            description=(
                                "Habilitar 'force_destroy = true' permite que 'terraform destroy' borre "
                                "todos los objetos del bucket de forma irreversible sin confirmación adicional."
                            ),
                            resolution="Establece 'force_destroy = false' en entornos productivos o protege el recurso con 'lifecycle { prevent_destroy = true }'.",
                        )
                    )

        if resource_type in {"aws_db_instance", "aws_rds_cluster"}:
            for line_no, text in block.body_lines:
                if re.search(r"\bskip_final_snapshot\s*=\s*true\b", text):
                    add_tip(
                        OptimizationTip(
                            id="TF003",
                            title=f"Base de datos ({resource_type}) con skip_final_snapshot = true",
                            category="RELIABILITY",
                            impact="HIGH",
                            line=line_no,
                            description=(
                                "Omitir el snapshot final impide recuperar datos si la instancia RDS se "
                                "destruye o reemplaza accidentalmente durante un cambio de infraestructura."
                            ),
                            resolution="Define 'skip_final_snapshot = false' y especifica 'final_snapshot_identifier' (además de 'deletion_protection = true').",
                        )
                    )

    tips.sort(key=lambda tip: (_IMPACT_ORDER.get(tip.impact, 99), tip.line or 0, tip.id))
    return tips


_K8S_LONG_RUNNING_KINDS = {"pod", "deployment", "statefulset", "daemonset"}
_K8S_SCALABLE_KINDS = {"deployment", "statefulset"}


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _is_unpinned_image(image_ref: str) -> bool:
    cleaned = image_ref.strip().strip('"').strip("'")
    if not cleaned:
        return False
    if "@sha256:" in cleaned:
        return False
    last_segment = cleaned.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[1].lower()
    return tag in {"", "latest"}


def _extract_k8s_containers(doc_lines: list[tuple[int, str]]) -> list[tuple[int, str, list[tuple[int, int, str]]]]:
    """Extrae bloques de contenedores bajo 'containers:' con su línea inicial, nombre y líneas hijas."""
    containers: list[tuple[int, str, list[tuple[int, int, str]]]] = []
    idx = 0
    total = len(doc_lines)

    while idx < total:
        line_no, raw = doc_lines[idx]
        clean = _strip_yaml_comment(raw).rstrip()
        stripped = clean.lstrip()
        if not stripped:
            idx += 1
            continue

        indent = len(clean) - len(stripped)
        if re.match(r"^containers\s*:\s*$", stripped):
            containers_indent = indent
            idx += 1
            item_indent: int | None = None
            current_start = 0
            current_name = "container"
            current_lines: list[tuple[int, int, str]] = []

            while idx < total:
                c_line_no, c_raw = doc_lines[idx]
                c_clean = _strip_yaml_comment(c_raw).rstrip()
                c_stripped = c_clean.lstrip()
                if not c_stripped:
                    idx += 1
                    continue
                c_indent = len(c_clean) - len(c_stripped)
                if c_indent <= containers_indent and not c_stripped.startswith("-"):
                    break
                if c_indent < containers_indent:
                    break

                if c_stripped.startswith("- ") or c_stripped == "-":
                    if item_indent is None or c_indent == item_indent:
                        if current_lines:
                            containers.append((current_start, current_name, current_lines))
                        item_indent = c_indent
                        current_start = c_line_no
                        current_name = "container"
                        rest = c_stripped[1:].strip()
                        current_lines = [(c_line_no, c_indent + 2, rest)] if rest else []
                        name_match = re.match(r'^name\s*:\s*["\']?([^"\']+)["\']?$', rest)
                        if name_match:
                            current_name = name_match.group(1).strip()
                        idx += 1
                        continue

                if item_indent is not None:
                    current_lines.append((c_line_no, c_indent, c_stripped))
                    name_match = re.match(r'^name\s*:\s*["\']?([^"\']+)["\']?$', c_stripped)
                    if name_match and current_name == "container":
                        current_name = name_match.group(1).strip()

                idx += 1

            if current_lines:
                containers.append((current_start, current_name, current_lines))
            continue

        idx += 1

    return containers


def analyze_kubernetes_optimizations(manifest_content: str) -> list[OptimizationTip]:
    """Analiza buenas prácticas de fiabilidad y mantenimiento en manifiestos Kubernetes."""
    documents: list[list[tuple[int, str]]] = [[]]
    for line_no, raw_line in enumerate(manifest_content.splitlines(), start=1):
        if re.match(r"^\s*---\s*$", raw_line):
            documents.append([])
        else:
            documents[-1].append((line_no, raw_line))

    tips: list[OptimizationTip] = []
    seen_rules: set[tuple[str, int | None]] = set()

    def add_tip(tip: OptimizationTip) -> None:
        key = (tip.id, tip.line)
        if key not in seen_rules:
            seen_rules.add(key)
            tips.append(tip)

    for doc_lines in documents:
        if not any(_strip_yaml_comment(raw).strip() for _, raw in doc_lines):
            continue

        kind = ""
        replicas_line: int | None = None
        replicas_value: int | None = None

        for line_no, raw in doc_lines:
            clean = _strip_yaml_comment(raw).strip()
            if not clean:
                continue
            if not kind:
                kind_match = re.match(r'^kind\s*:\s*["\']?([A-Za-z0-9]+)["\']?$', clean)
                if kind_match:
                    kind = kind_match.group(1).lower()
            if replicas_value is None:
                rep_match = re.match(r"^replicas\s*:\s*(\d+)\s*$", clean)
                if rep_match:
                    replicas_line = line_no
                    replicas_value = int(rep_match.group(1))

        # K8S004: Deployment o StatefulSet con una sola réplica
        if kind in _K8S_SCALABLE_KINDS and replicas_value == 1 and replicas_line is not None:
            add_tip(
                OptimizationTip(
                    id="K8S004",
                    title=f"{kind.capitalize()} configurado con una sola réplica (replicas: 1)",
                    category="RELIABILITY",
                    impact="LOW",
                    line=replicas_line,
                    description=(
                        "Ejecutar una única réplica crea un punto único de fallo durante actualizaciones "
                        "rodantes, reinicios del pod o drenado de nodos."
                    ),
                    resolution="Aumenta 'replicas' a 2 o más en producción y considera añadir un PodDisruptionBudget.",
                )
            )

        containers = _extract_k8s_containers(doc_lines)
        for start_line, container_name, c_lines in containers:
            has_resources = any(re.match(r"^resources\s*:", text) for _, _, text in c_lines)
            has_requests = any(re.match(r"^requests\s*:", text) for _, _, text in c_lines)
            has_limits = any(re.match(r"^limits\s*:", text) for _, _, text in c_lines)
            has_liveness = any(re.match(r"^livenessProbe\s*:", text) for _, _, text in c_lines)
            has_readiness = any(re.match(r"^readinessProbe\s*:", text) for _, _, text in c_lines)

            # K8S001: Sin requests o limits de recursos
            if not (has_resources and has_requests and has_limits):
                add_tip(
                    OptimizationTip(
                        id="K8S001",
                        title=f"Contenedor '{container_name}' sin resources.requests y resources.limits completos",
                        category="RELIABILITY",
                        impact="HIGH",
                        line=start_line,
                        description=(
                            "Sin límites y reservas de CPU/memoria, el scheduler no puede dimensionar el "
                            "nodo correctamente y un pico de consumo puede provocar OOMKills o degradar otros pods."
                        ),
                        resolution=(
                            "Define 'resources.requests' y 'resources.limits' (cpu y memory) dentro del "
                            f"contenedor '{container_name}'."
                        ),
                    )
                )

            # K8S002: Sin livenessProbe o readinessProbe en workloads de larga duración
            if (not kind or kind in _K8S_LONG_RUNNING_KINDS) and not (has_liveness and has_readiness):
                missing = []
                if not has_liveness:
                    missing.append("livenessProbe")
                if not has_readiness:
                    missing.append("readinessProbe")
                missing_str = " ni ".join(missing)
                add_tip(
                    OptimizationTip(
                        id="K8S002",
                        title=f"Contenedor '{container_name}' sin {missing_str}",
                        category="RELIABILITY",
                        impact="MEDIUM",
                        line=start_line,
                        description=(
                            "Sin sondas de salud, Kubernetes no detecta procesos bloqueados ni espera a que "
                            "la aplicación esté lista antes de enviarle tráfico."
                        ),
                        resolution=(
                            "Configura 'livenessProbe' y 'readinessProbe' (por ejemplo con httpGet a /health "
                            "o tcpSocket) en la especificación del contenedor."
                        ),
                    )
                )

            # K8S003: Imagen con tag :latest o sin versión fija
            for line_no, _, text in c_lines:
                img_match = re.match(r"^image\s*:\s*(.+)$", text)
                if img_match and _is_unpinned_image(img_match.group(1)):
                    image_val = img_match.group(1).strip().strip('"').strip("'")
                    add_tip(
                        OptimizationTip(
                            id="K8S003",
                            title=f"Imagen sin versión fija en '{container_name}' ({image_val})",
                            category="MAINTAINABILITY",
                            impact="MEDIUM",
                            line=line_no,
                            description=(
                                "Usar ':latest' u omitir el tag impide garantizar despliegues reproducibles "
                                "y puede introducir cambios inesperados al reprogramar pods."
                            ),
                            resolution="Fija una versión inmutable explícita (por ejemplo 'python:3.12-slim' o un digest '@sha256:...').",
                        )
                    )

    tips.sort(key=lambda tip: (_IMPACT_ORDER.get(tip.impact, 99), tip.line or 0, tip.id))
    return tips


def analyze_iac_optimizations(
    content: str,
    file_type: FileType = "dockerfile",
) -> list[OptimizationTip]:
    """Despacha el análisis estático de optimización y buenas prácticas según el tipo de archivo IaC."""
    if file_type == "dockerfile":
        return analyze_dockerfile_optimizations(content)
    if file_type == "terraform":
        return analyze_terraform_optimizations(content)
    if file_type == "kubernetes":
        return analyze_kubernetes_optimizations(content)
    return []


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
