(() => {
  "use strict";

  const MAX_BYTES = 50 * 1024;
  const API_BASE = window.location.protocol === "file:" ? "http://127.0.0.1:8000" : "";

  const FILE_TYPE_CONFIG = {
    dockerfile: {
      label: "Dockerfile",
      buttonText: "Auditar Dockerfile",
      placeholder:
        "FROM python:3.12-slim\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nUSER nobody\nCMD [\"python\", \"app.py\"]",
      vulnerable: [
        "# Ejemplo con fallos típicos de seguridad y rendimiento (muy comunes en Dockerfiles de IA)",
        "FROM python:3.12",
        "",
        "ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "USER root",
        "",
        "WORKDIR /app",
        "RUN apt-get update",
        "RUN apt-get install -y build-essential curl sudo",
        "COPY . .",
        "RUN pip install -r requirements.txt",
        "",
        "EXPOSE 22 8000",
        "CMD [\"python\", \"app.py\"]",
      ].join("\n"),
      secure: [
        "# Ejemplo endurecido y optimizado para caché de capas",
        "FROM python:3.12-slim",
        "",
        "ENV PYTHONDONTWRITEBYTECODE=1 \\",
        "    PYTHONUNBUFFERED=1",
        "",
        "WORKDIR /app",
        "",
        "COPY requirements.txt .",
        "RUN pip install --no-cache-dir -r requirements.txt",
        "",
        "RUN groupadd --gid 10001 appuser \\",
        "    && useradd --uid 10001 --gid appuser --create-home --shell /usr/sbin/nologin appuser",
        "",
        "COPY --chown=appuser:appuser src/ ./src/",
        "",
        "USER appuser",
        "EXPOSE 8000",
        "",
        "HEALTHCHECK --interval=30s --timeout=5s --retries=3 \\",
        "    CMD [\"python\", \"-c\", \"import urllib.request; urllib.request.urlopen('http://localhost:8000/health')\"]",
        "",
        "CMD [\"python\", \"-m\", \"src.main\"]",
      ].join("\n"),
    },
    terraform: {
      label: "Terraform",
      buttonText: "Auditar Terraform",
      placeholder:
        "resource \"aws_s3_bucket\" \"example\" {\n  bucket = \"my-secure-bucket\"\n}",
      vulnerable: [
        "# Ejemplo Terraform vulnerable: SSH abierto a todo Internet y ECR mutable",
        "resource \"aws_security_group\" \"wide_open\" {",
        "  name = \"allow-all-ssh\"",
        "",
        "  ingress {",
        "    from_port   = 22",
        "    to_port     = 22",
        "    protocol    = \"tcp\"",
        "    cidr_blocks = [\"0.0.0.0/0\"]",
        "  }",
        "}",
        "",
        "resource \"aws_ecr_repository\" \"app\" {",
        "  name                 = \"demo-app\"",
        "  image_tag_mutability = \"MUTABLE\"",
        "}",
      ].join("\n"),
      secure: [
        "# Ejemplo Terraform endurecido",
        "terraform {",
        "  required_version = \">= 1.6.0\"",
        "  required_providers {",
        "    aws = {",
        "      source  = \"hashicorp/aws\"",
        "      version = \"~> 5.0\"",
        "    }",
        "  }",
        "}",
        "",
        "resource \"aws_ecr_repository\" \"app\" {",
        "  name                 = \"demo-app\"",
        "  image_tag_mutability = \"IMMUTABLE\"",
        "",
        "  image_scanning_configuration {",
        "    scan_on_push = true",
        "  }",
        "}",
        "",
        "resource \"aws_ecr_lifecycle_policy\" \"app\" {",
        "  repository = aws_ecr_repository.app.name",
        "  policy     = jsonencode({ rules = [] })",
        "}",
      ].join("\n"),
    },
    kubernetes: {
      label: "Kubernetes",
      buttonText: "Auditar Kubernetes",
      placeholder:
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: app\n      image: nginx:1.27",
      vulnerable: [
        "# Ejemplo Kubernetes vulnerable: privilegiado, root y sin límites de recursos",
        "apiVersion: v1",
        "kind: Pod",
        "metadata:",
        "  name: insecure-app",
        "spec:",
        "  containers:",
        "    - name: app",
        "      image: python:latest",
        "      securityContext:",
        "        privileged: true",
        "        runAsUser: 0",
      ].join("\n"),
      secure: [
        "# Ejemplo Kubernetes endurecido",
        "apiVersion: v1",
        "kind: Pod",
        "metadata:",
        "  name: secure-app",
        "spec:",
        "  automountServiceAccountToken: false",
        "  securityContext:",
        "    runAsNonRoot: true",
        "    runAsUser: 10001",
        "    seccompProfile:",
        "      type: RuntimeDefault",
        "  containers:",
        "    - name: app",
        "      image: python:3.12-slim",
        "      securityContext:",
        "        allowPrivilegeEscalation: false",
        "        readOnlyRootFilesystem: true",
        "        capabilities:",
        "          drop: [\"ALL\"]",
        "      resources:",
        "        requests:",
        "          cpu: \"100m\"",
        "          memory: \"128Mi\"",
        "        limits:",
        "          cpu: \"250m\"",
        "          memory: \"256Mi\"",
        "      livenessProbe:",
        "        httpGet:",
        "          path: /health",
        "          port: 8000",
        "      readinessProbe:",
        "        httpGet:",
        "          path: /health",
        "          port: 8000",
      ].join("\n"),
    },
  };

  const SEVERITY_STYLES = {
    CRITICAL: {
      badge: "border-red-500/45 bg-red-500/15 text-red-300",
      border: "border-red-500/30 hover:border-red-500/55",
      bar: "bg-red-500",
    },
    HIGH: {
      badge: "border-orange-500/45 bg-orange-500/15 text-orange-300",
      border: "border-orange-500/30 hover:border-orange-500/55",
      bar: "bg-orange-500",
    },
    MEDIUM: {
      badge: "border-yellow-500/45 bg-yellow-500/15 text-yellow-300",
      border: "border-yellow-500/30 hover:border-yellow-500/55",
      bar: "bg-yellow-400",
    },
    LOW: {
      badge: "border-sky-500/45 bg-sky-500/15 text-sky-300",
      border: "border-sky-500/30 hover:border-sky-500/55",
      bar: "bg-sky-400",
    },
    UNKNOWN: {
      badge: "border-slate-600 bg-slate-800 text-slate-300",
      border: "border-slate-700 hover:border-slate-600",
      bar: "bg-slate-500",
    },
  };

  const GRADE_STYLES = {
    A: "border-emerald-500/45 bg-emerald-500/15 text-emerald-300",
    B: "border-cyan-500/45 bg-cyan-500/15 text-cyan-300",
    C: "border-yellow-500/45 bg-yellow-500/15 text-yellow-300",
    D: "border-orange-500/45 bg-orange-500/15 text-orange-300",
    F: "border-red-500/45 bg-red-500/15 text-red-300",
  };

  const CATEGORY_LABELS = {
    CACHING: "CACHÉ",
    IMAGE_SIZE: "TAMAÑO",
    LAYERS: "CAPAS",
    RUNTIME: "RUNTIME",
    RELIABILITY: "FIABILIDAD",
    MAINTAINABILITY: "MANTENIMIENTO",
    COST: "COSTE",
  };

  const dom = {
    dockerfileInput: document.getElementById("dockerfile-input"),
    dropZone: document.getElementById("drop-zone"),
    uploadBtn: document.getElementById("upload-btn"),
    fileUploadInput: document.getElementById("file-upload-input"),
    loadedFilename: document.getElementById("loaded-filename"),
    fileTypeButtons: Array.from(document.querySelectorAll(".file-type-btn")),

    loadExampleBtn: document.getElementById("load-example-btn"),
    loadOptimizedBtn: document.getElementById("load-optimized-btn"),
    clearBtn: document.getElementById("clear-btn"),
    scanBtn: document.getElementById("scan-btn"),
    scanIcon: document.getElementById("scan-icon"),
    scanSpinner: document.getElementById("scan-spinner"),
    scanBtnLabel: document.getElementById("scan-btn-label"),
    byteCounter: document.getElementById("byte-counter"),

    errorBanner: document.getElementById("error-banner"),
    errorMessage: document.getElementById("error-message"),
    loadingPanel: document.getElementById("loading-panel"),

    resultsSection: document.getElementById("results-section"),
    resultsSubtitle: document.getElementById("results-subtitle"),
    exportMdBtn: document.getElementById("export-md-btn"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    gradeBadge: document.getElementById("grade-badge"),
    scoreValue: document.getElementById("score-value"),

    tabSecurityBtn: document.getElementById("tab-security-btn"),
    tabPerfBtn: document.getElementById("tab-perf-btn"),
    tabSecurityCount: document.getElementById("tab-security-count"),
    tabPerfCount: document.getElementById("tab-perf-count"),
    severityFilters: document.getElementById("severity-filters"),
    filterButtons: Array.from(document.querySelectorAll(".filter-btn")),

    securityPanel: document.getElementById("security-panel"),
    perfPanel: document.getElementById("perf-panel"),
    cleanState: document.getElementById("clean-state"),
    perfCleanState: document.getElementById("perf-clean-state"),
    perfCleanTitle: document.getElementById("perf-clean-title"),
    perfCleanDesc: document.getElementById("perf-clean-desc"),
    findingsList: document.getElementById("findings-list"),
    optimizationsList: document.getElementById("optimizations-list"),

    countCritical: document.getElementById("count-critical"),
    countHigh: document.getElementById("count-high"),
    countMedium: document.getElementById("count-medium"),
    countLow: document.getElementById("count-low"),
    countTotal: document.getElementById("count-total"),
  };

  const state = {
    fileType: "dockerfile",
    findings: [],
    optimizations: [],
    lastResult: null,
    activeFilter: "ALL",
    activeTab: "security",
  };

  function getUtf8ByteLength(text) {
    return new TextEncoder().encode(text).length;
  }

  function updateByteCounter() {
    const bytes = getUtf8ByteLength(dom.dockerfileInput.value);
    dom.byteCounter.textContent = `${bytes.toLocaleString("es-ES")} B / 51.200 B (50 KB)`;

    if (bytes > MAX_BYTES) {
      dom.byteCounter.classList.remove("text-slate-400");
      dom.byteCounter.classList.add("text-red-400", "font-semibold");
    } else {
      dom.byteCounter.classList.remove("text-red-400", "font-semibold");
      dom.byteCounter.classList.add("text-slate-400");
    }
  }

  function showError(message) {
    dom.errorMessage.textContent = message;
    dom.errorBanner.classList.remove("hidden");
    dom.errorBanner.classList.add("flex");
  }

  function hideError() {
    dom.errorMessage.textContent = "";
    dom.errorBanner.classList.add("hidden");
    dom.errorBanner.classList.remove("flex");
  }

  function setLoadedFilename(filename) {
    if (filename) {
      dom.loadedFilename.textContent = filename;
      dom.loadedFilename.classList.remove("hidden");
    } else {
      dom.loadedFilename.textContent = "";
      dom.loadedFilename.classList.add("hidden");
    }
  }

  function setFileType(fileType) {
    if (!FILE_TYPE_CONFIG[fileType]) {
      return;
    }
    state.fileType = fileType;
    const cfg = FILE_TYPE_CONFIG[fileType];

    for (const btn of dom.fileTypeButtons) {
      const isSelected = btn.dataset.fileType === fileType;
      btn.className = isSelected
        ? "file-type-btn rounded-lg bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition"
        : "file-type-btn rounded-lg px-3 py-1.5 text-xs font-semibold text-slate-400 transition hover:text-white";
    }

    dom.dockerfileInput.placeholder = cfg.placeholder;
    if (!dom.scanBtn.disabled) {
      dom.scanBtnLabel.textContent = cfg.buttonText;
    }
  }

  function detectFileTypeFromName(filename) {
    const lower = filename.toLowerCase();
    if (lower.endsWith(".tf")) {
      return "terraform";
    }
    if (lower.endsWith(".yaml") || lower.endsWith(".yml")) {
      return "kubernetes";
    }
    if (lower === "dockerfile" || lower.includes("dockerfile")) {
      return "dockerfile";
    }
    return null;
  }

  async function handleFileLoad(file) {
    hideError();
    if (!file) {
      return;
    }

    if (file.size > MAX_BYTES) {
      showError(
        `El archivo '${file.name}' pesa ${file.size.toLocaleString("es-ES")} bytes y supera el límite de 50 KB.`
      );
      return;
    }

    try {
      const text = await file.text();
      const detectedType = detectFileTypeFromName(file.name);
      if (detectedType) {
        setFileType(detectedType);
      }
      dom.dockerfileInput.value = text;
      setLoadedFilename(file.name);
      updateByteCounter();
      dom.dockerfileInput.focus();
    } catch {
      showError(`No se pudo leer el archivo '${file.name}'.`);
    }
  }

  function setLoading(isLoading) {
    dom.scanBtn.disabled = isLoading;
    dom.uploadBtn.disabled = isLoading;
    dom.loadExampleBtn.disabled = isLoading;
    dom.loadOptimizedBtn.disabled = isLoading;
    dom.clearBtn.disabled = isLoading;

    dom.scanIcon.classList.toggle("hidden", isLoading);
    dom.scanSpinner.classList.toggle("hidden", !isLoading);
    dom.loadingPanel.classList.toggle("hidden", !isLoading);
    dom.scanBtnLabel.textContent = isLoading
      ? "Auditando..."
      : FILE_TYPE_CONFIG[state.fileType].buttonText;
  }

  function extractErrorDetail(payload, fallbackMessage) {
    if (!payload || typeof payload !== "object") {
      return fallbackMessage;
    }
    if (typeof payload.detail === "string" && payload.detail.trim()) {
      return payload.detail;
    }
    if (Array.isArray(payload.detail) && payload.detail.length > 0) {
      const messages = payload.detail
        .map((entry) => (entry && typeof entry.msg === "string" ? entry.msg : ""))
        .filter(Boolean);
      if (messages.length > 0) {
        return messages.join(" | ");
      }
    }
    return fallbackMessage;
  }

  function createChevronSvg() {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("class", "chevron-icon h-5 w-5 shrink-0 text-slate-400 transition-transform duration-200");
    svg.setAttribute("fill", "none");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.8");
    svg.setAttribute("aria-hidden", "true");

    const path = document.createElementNS(svgNS, "path");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");
    path.setAttribute("d", "M19 9l-7 7-7-7");
    svg.appendChild(path);

    return svg;
  }

  function createAccordionCard({ style, badges, title, descLabel, description, fixLabel, fixText, fixColor }) {
    const details = document.createElement("details");
    details.className = `group relative overflow-hidden rounded-xl border bg-slate-900/85 transition ${style.border}`;

    const accentBar = document.createElement("span");
    accentBar.className = `pointer-events-none absolute inset-y-0 left-0 w-1 ${style.bar}`;
    accentBar.setAttribute("aria-hidden", "true");
    details.appendChild(accentBar);

    const summary = document.createElement("summary");
    summary.className = "flex cursor-pointer items-center justify-between gap-4 py-4 pl-5 pr-4 select-none focus:outline-none";

    const headerLeft = document.createElement("div");
    headerLeft.className = "flex min-w-0 flex-wrap items-center gap-2";

    for (const badge of badges) {
      const el = document.createElement("span");
      el.className = badge.className;
      el.textContent = badge.text;
      headerLeft.appendChild(el);
    }

    const titleEl = document.createElement("span");
    titleEl.className = "min-w-0 break-words text-sm font-medium text-slate-100";
    titleEl.textContent = title;
    headerLeft.appendChild(titleEl);

    summary.appendChild(headerLeft);
    summary.appendChild(createChevronSvg());
    details.appendChild(summary);

    const body = document.createElement("div");
    body.className = "space-y-4 border-t border-slate-800/90 bg-slate-950/60 py-4 pl-5 pr-4 text-sm";

    if (description) {
      const descBlock = document.createElement("div");
      const labelEl = document.createElement("h4");
      labelEl.className = "text-xs font-semibold uppercase tracking-wider text-slate-400";
      labelEl.textContent = descLabel;

      const textEl = document.createElement("p");
      textEl.className = "mt-1.5 whitespace-pre-wrap break-words leading-relaxed text-slate-300";
      textEl.textContent = description;

      descBlock.appendChild(labelEl);
      descBlock.appendChild(textEl);
      body.appendChild(descBlock);
    }

    const fixBlock = document.createElement("div");
    fixBlock.className =
      fixColor === "cyan"
        ? "rounded-lg border border-cyan-500/25 bg-cyan-950/30 p-3.5"
        : "rounded-lg border border-emerald-500/25 bg-emerald-950/30 p-3.5";

    const fixLabelEl = document.createElement("h4");
    fixLabelEl.className =
      fixColor === "cyan"
        ? "text-xs font-semibold uppercase tracking-wider text-cyan-400"
        : "text-xs font-semibold uppercase tracking-wider text-emerald-400";
    fixLabelEl.textContent = fixLabel;

    const fixTextEl = document.createElement("p");
    fixTextEl.className =
      fixColor === "cyan"
        ? "mt-1.5 whitespace-pre-wrap break-words leading-relaxed text-cyan-100/90"
        : "mt-1.5 whitespace-pre-wrap break-words leading-relaxed text-emerald-100/90";
    fixTextEl.textContent = fixText;

    fixBlock.appendChild(fixLabelEl);
    fixBlock.appendChild(fixTextEl);
    body.appendChild(fixBlock);

    details.appendChild(body);
    return details;
  }

  function createFindingElement(finding) {
    const severity = typeof finding.severity === "string" ? finding.severity.toUpperCase() : "UNKNOWN";
    const style = SEVERITY_STYLES[severity] || SEVERITY_STYLES.UNKNOWN;

    return createAccordionCard({
      style,
      badges: [
        {
          text: severity,
          className: `inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wide ${style.badge}`,
        },
        {
          text: finding.id ? String(finding.id) : "UNKNOWN",
          className: "rounded-md border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-xs text-slate-300",
        },
      ],
      title: finding.title ? String(finding.title) : "Sin título",
      descLabel: "Descripción del riesgo",
      description: finding.description ? String(finding.description) : "",
      fixLabel: "Recomendación de arreglo",
      fixText: finding.resolution
        ? String(finding.resolution)
        : "Revisa la configuración del archivo para corregir este hallazgo.",
      fixColor: "emerald",
    });
  }

  function createOptimizationElement(tip) {
    const impact = typeof tip.impact === "string" ? tip.impact.toUpperCase() : "LOW";
    const style = SEVERITY_STYLES[impact] || SEVERITY_STYLES.LOW;

    const badges = [
      {
        text: impact,
        className: `inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wide ${style.badge}`,
      },
      {
        text: CATEGORY_LABELS[tip.category] || String(tip.category || "PERF"),
        className: "rounded-md border border-indigo-500/35 bg-indigo-500/10 px-2 py-0.5 font-mono text-[11px] font-medium text-indigo-300",
      },
      {
        text: tip.id ? String(tip.id) : "OPT",
        className: "rounded-md border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-xs text-slate-300",
      },
    ];

    if (typeof tip.line === "number") {
      badges.push({
        text: `Línea ${tip.line}`,
        className: "rounded-md border border-slate-700/80 bg-slate-800/80 px-2 py-0.5 font-mono text-[11px] text-slate-300",
      });
    }

    return createAccordionCard({
      style,
      badges,
      title: tip.title ? String(tip.title) : "Optimización sugerida",
      descLabel: "Por qué afecta al rendimiento o tamaño",
      description: tip.description ? String(tip.description) : "",
      fixLabel: "Cómo optimizarlo",
      fixText: tip.resolution ? String(tip.resolution) : "",
      fixColor: "cyan",
    });
  }

  function renderFindingsList() {
    dom.findingsList.replaceChildren();

    if (state.findings.length === 0) {
      dom.cleanState.classList.remove("hidden");
      return;
    }

    dom.cleanState.classList.add("hidden");

    const filtered =
      state.activeFilter === "ALL"
        ? state.findings
        : state.findings.filter((item) => String(item.severity || "").toUpperCase() === state.activeFilter);

    if (filtered.length === 0) {
      const emptyMsg = document.createElement("div");
      emptyMsg.className = "rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-center text-sm text-slate-400";
      emptyMsg.textContent = `No hay hallazgos con severidad ${state.activeFilter}.`;
      dom.findingsList.appendChild(emptyMsg);
      return;
    }

    const fragment = document.createDocumentFragment();
    for (const finding of filtered) {
      fragment.appendChild(createFindingElement(finding));
    }
    dom.findingsList.appendChild(fragment);
  }

  function renderOptimizationsList(scannedFileType) {
    dom.optimizationsList.replaceChildren();

    if (state.optimizations.length === 0) {
      if (scannedFileType === "terraform") {
        dom.perfCleanTitle.textContent = "Buenas prácticas de Terraform óptimas";
        dom.perfCleanDesc.textContent =
          "No se detectaron problemas de versionado, costes ni opciones destructivas en este archivo Terraform.";
      } else if (scannedFileType === "kubernetes") {
        dom.perfCleanTitle.textContent = "Buenas prácticas de Kubernetes óptimas";
        dom.perfCleanDesc.textContent =
          "No se detectaron ausencias de límites de recursos, sondas de salud ni tags sin fijar en este manifiesto.";
      } else {
        dom.perfCleanTitle.textContent = "Caché y rendimiento óptimos";
        dom.perfCleanDesc.textContent =
          "No se detectaron anti-patrones de caché de capas ni de tamaño de imagen en este Dockerfile.";
      }
      dom.perfCleanState.classList.remove("hidden");
      return;
    }

    dom.perfCleanState.classList.add("hidden");
    const fragment = document.createDocumentFragment();
    for (const tip of state.optimizations) {
      fragment.appendChild(createOptimizationElement(tip));
    }
    dom.optimizationsList.appendChild(fragment);
  }

  function setActiveFilter(filterValue) {
    state.activeFilter = filterValue;
    for (const btn of dom.filterButtons) {
      const isSelected = btn.dataset.filter === filterValue;
      btn.className = isSelected
        ? "filter-btn rounded-lg border border-cyan-500/50 bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-200 transition"
        : "filter-btn rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white";
    }
    renderFindingsList();
  }

  function setActiveTab(tab) {
    state.activeTab = tab;
    const isSecurity = tab === "security";

    dom.tabSecurityBtn.setAttribute("aria-selected", String(isSecurity));
    dom.tabPerfBtn.setAttribute("aria-selected", String(!isSecurity));

    const activeClasses = "inline-flex items-center gap-2 rounded-lg bg-cyan-500/15 px-3.5 py-1.5 text-xs font-semibold text-cyan-200 transition";
    const inactiveClasses = "inline-flex items-center gap-2 rounded-lg px-3.5 py-1.5 text-xs font-semibold text-slate-400 transition hover:text-white";

    dom.tabSecurityBtn.className = isSecurity ? activeClasses : inactiveClasses;
    dom.tabPerfBtn.className = isSecurity ? inactiveClasses : activeClasses;

    dom.securityPanel.classList.toggle("hidden", !isSecurity);
    dom.severityFilters.classList.toggle("hidden", !isSecurity);
    dom.perfPanel.classList.toggle("hidden", isSecurity);
  }

  function renderScanResults(data) {
    const scannedType = typeof data.file_type === "string" ? data.file_type : state.fileType;
    const counts = data.severity_counts || {};
    const findings = Array.isArray(data.findings) ? data.findings : [];
    const optimizations = Array.isArray(data.optimizations) ? data.optimizations : [];
    const total = typeof data.total_findings === "number" ? data.total_findings : findings.length;
    const totalOpts = typeof data.total_optimizations === "number" ? data.total_optimizations : optimizations.length;
    const score = typeof data.score === "number" ? data.score : 100;
    const grade = typeof data.grade === "string" && GRADE_STYLES[data.grade] ? data.grade : "A";

    dom.countCritical.textContent = String(counts.CRITICAL ?? 0);
    dom.countHigh.textContent = String(counts.HIGH ?? 0);
    dom.countMedium.textContent = String(counts.MEDIUM ?? 0);
    dom.countLow.textContent = String(counts.LOW ?? 0);
    dom.countTotal.textContent = String(total);

    dom.tabSecurityCount.textContent = String(total);
    dom.tabPerfCount.textContent = String(totalOpts);

    dom.gradeBadge.textContent = grade;
    dom.gradeBadge.className = `flex h-10 w-10 items-center justify-center rounded-xl border font-mono text-xl font-bold ${GRADE_STYLES[grade]}`;
    dom.scoreValue.textContent = `${score} / 100`;

    const typeLabel = FILE_TYPE_CONFIG[scannedType]?.label || scannedType;
    const nowLabel = new Date().toLocaleTimeString("es-ES", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    dom.resultsSubtitle.textContent = `Auditoría de ${typeLabel} completada a las ${nowLabel} · Haz clic en cada hallazgo para ver la solución.`;

    state.lastResult = data;
    state.findings = findings;
    state.optimizations = optimizations;
    setActiveFilter("ALL");
    renderOptimizationsList(scannedType);
    setActiveTab(findings.length === 0 && optimizations.length > 0 ? "perf" : "security");
    dom.resultsSection.classList.remove("hidden");
  }

  // Exportación de informes (100% en cliente)
  function downloadTextFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function buildMarkdownReport(data) {
    const typeLabel = FILE_TYPE_CONFIG[data.file_type]?.label || data.file_type || "IaC";
    const counts = data.severity_counts || {};
    const lines = [
      `# Informe de Auditoría — CloudGuard Lite`,
      "",
      `- **Tipo de archivo:** ${typeLabel}`,
      `- **Puntuación:** ${data.score ?? 100}/100 (Nota **${data.grade ?? "A"}**)`,
      `- **Hallazgos de seguridad:** ${data.total_findings ?? 0} (CRITICAL: ${counts.CRITICAL ?? 0}, HIGH: ${counts.HIGH ?? 0}, MEDIUM: ${counts.MEDIUM ?? 0}, LOW: ${counts.LOW ?? 0})`,
      `- **Optimizaciones detectadas:** ${data.total_optimizations ?? 0}`,
      "",
      "## Seguridad (Trivy)",
      "",
    ];

    const findings = Array.isArray(data.findings) ? data.findings : [];
    if (findings.length === 0) {
      lines.push("Sin hallazgos de seguridad detectados.", "");
    } else {
      for (const f of findings) {
        lines.push(`### [${f.severity}] ${f.id} — ${f.title}`);
        if (f.description) {
          lines.push(`- **Riesgo:** ${f.description}`);
        }
        if (f.resolution) {
          lines.push(`- **Solución:** ${f.resolution}`);
        }
        lines.push("");
      }
    }

    const optimizations = Array.isArray(data.optimizations) ? data.optimizations : [];
    if (optimizations.length > 0) {
      lines.push("## Rendimiento y Caché", "");
      for (const tip of optimizations) {
        const lineInfo = typeof tip.line === "number" ? ` (Línea ${tip.line})` : "";
        lines.push(`### [${tip.impact}] ${tip.id} (${tip.category})${lineInfo} — ${tip.title}`);
        if (tip.description) {
          lines.push(`- **Detalle:** ${tip.description}`);
        }
        if (tip.resolution) {
          lines.push(`- **Cómo optimizarlo:** ${tip.resolution}`);
        }
        lines.push("");
      }
    }

    return lines.join("\n");
  }

  async function runScan() {
    hideError();
    const content = dom.dockerfileInput.value;

    if (!content.trim()) {
      showError("Introduce, pega o arrastra un archivo antes de auditar.");
      dom.dockerfileInput.focus();
      return;
    }

    const byteSize = getUtf8ByteLength(content);
    if (byteSize > MAX_BYTES) {
      showError(`El contenido supera el límite máximo permitido de 50 KB (${byteSize.toLocaleString("es-ES")} bytes).`);
      return;
    }

    setLoading(true);
    dom.resultsSection.classList.add("hidden");

    try {
      const response = await fetch(`${API_BASE}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, file_type: state.fileType }),
      });

      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }

      if (!response.ok) {
        showError(extractErrorDetail(data, `Error del servidor (HTTP ${response.status}).`));
        return;
      }

      if (!data || typeof data !== "object") {
        showError("La respuesta del servidor no contiene un JSON válido.");
        return;
      }

      renderScanResults(data);
    } catch (err) {
      const fallback = "No se pudo conectar con el backend en /scan. Verifica que FastAPI esté ejecutándose.";
      showError(err instanceof Error && err.message ? `${fallback} (${err.message})` : fallback);
    } finally {
      setLoading(false);
    }
  }

  function loadTemplate(variant) {
    const cfg = FILE_TYPE_CONFIG[state.fileType];
    dom.dockerfileInput.value = variant === "vulnerable" ? cfg.vulnerable : cfg.secure;
    setLoadedFilename("");
    hideError();
    updateByteCounter();
    dom.dockerfileInput.focus();
  }

  // Eventos de tipo de archivo y plantillas
  for (const btn of dom.fileTypeButtons) {
    btn.addEventListener("click", () => setFileType(btn.dataset.fileType || "dockerfile"));
  }

  dom.loadExampleBtn.addEventListener("click", () => loadTemplate("vulnerable"));
  dom.loadOptimizedBtn.addEventListener("click", () => loadTemplate("secure"));

  // Eventos de subida de archivo y drag & drop
  dom.uploadBtn.addEventListener("click", () => dom.fileUploadInput.click());
  dom.fileUploadInput.addEventListener("change", (event) => {
    const file = event.target.files?.[0];
    handleFileLoad(file);
    dom.fileUploadInput.value = "";
  });

  dom.dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dom.dockerfileInput.classList.add("border-cyan-400", "ring-2", "ring-cyan-400/40");
  });

  dom.dropZone.addEventListener("dragleave", () => {
    dom.dockerfileInput.classList.remove("border-cyan-400", "ring-2", "ring-cyan-400/40");
  });

  dom.dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    dom.dockerfileInput.classList.remove("border-cyan-400", "ring-2", "ring-cyan-400/40");
    const file = event.dataTransfer?.files?.[0];
    handleFileLoad(file);
  });

  // Limpiar y exportar
  dom.clearBtn.addEventListener("click", () => {
    dom.dockerfileInput.value = "";
    setLoadedFilename("");
    hideError();
    updateByteCounter();
    dom.resultsSection.classList.add("hidden");
    state.lastResult = null;
    state.findings = [];
    state.optimizations = [];
    dom.findingsList.replaceChildren();
    dom.optimizationsList.replaceChildren();
    dom.dockerfileInput.focus();
  });

  dom.exportMdBtn.addEventListener("click", () => {
    if (!state.lastResult) {
      return;
    }
    const suffix = state.lastResult.file_type || state.fileType;
    downloadTextFile(
      `cloudguard-report-${suffix}.md`,
      buildMarkdownReport(state.lastResult),
      "text/markdown;charset=utf-8"
    );
  });

  dom.exportJsonBtn.addEventListener("click", () => {
    if (!state.lastResult) {
      return;
    }
    const suffix = state.lastResult.file_type || state.fileType;
    downloadTextFile(
      `cloudguard-report-${suffix}.json`,
      JSON.stringify(state.lastResult, null, 2),
      "application/json;charset=utf-8"
    );
  });

  dom.dockerfileInput.addEventListener("input", updateByteCounter);
  dom.dockerfileInput.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      if (!dom.scanBtn.disabled) {
        runScan();
      }
    }
  });

  dom.scanBtn.addEventListener("click", runScan);
  dom.tabSecurityBtn.addEventListener("click", () => setActiveTab("security"));
  dom.tabPerfBtn.addEventListener("click", () => setActiveTab("perf"));

  for (const btn of dom.filterButtons) {
    btn.addEventListener("click", () => setActiveFilter(btn.dataset.filter || "ALL"));
  }

  setFileType("dockerfile");
  updateByteCounter();
})();
