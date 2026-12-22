import {
  createStatusGlyph,
  exportStandaloneSvg,
  renderLengthChart,
  renderTimingChart,
} from "/static/charts.js";

const STATUS_LABELS = {
  likely: "Có khả năng (likely)",
  potential: "Tiềm năng (potential)",
  not_detected: "Không phát hiện (not_detected)",
  inconclusive: "Chưa kết luận (inconclusive)",
  not_tested: "Chưa kiểm tra (not_tested)",
};

const STATUS_SHORT = {
  likely: "likely",
  potential: "potential",
  not_detected: "not_detected",
  inconclusive: "inconclusive",
  not_tested: "not_tested",
};

const PHASE_ORDER = ["baseline", "error", "boolean", "union", "timing", "report"];

const state = {
  view: "report",
  reports: [],
  selectedFilename: null,
  activeDetail: null,
  isLocalReport: false,
  activeParamIndex: 0,
  techFilter: "all",
  searchQuery: "",
  highlightedObsIdx: null,
  expandedObsIndices: new Set(),
  meta: null,
  pollTimer: null,
  pickedCookieText: null,
  pickedCookieName: null,
  useProjectCookieFile: null,
  activeModalChart: null,
};

// ==================== DOM REFS ====================
const els = {
  navReport: document.getElementById("nav-report"),
  navScan: document.getElementById("nav-scan"),
  viewReport: document.getElementById("view-report"),
  viewScan: document.getElementById("view-scan"),
  scopePill: document.getElementById("scope-pill"),
  themeToggle: document.getElementById("theme-toggle"),
  themeToggleLabel: document.getElementById("theme-toggle-label"),

  btnRefreshReports: document.getElementById("btn-refresh-reports"),
  btnOpenLocal: document.getElementById("btn-open-local"),
  localJsonInput: document.getElementById("local-json-input"),
  railMeta: document.getElementById("rail-meta"),
  historyDropdownWrap: document.getElementById("history-dropdown-wrap"),
  historyDropdownBtn: document.getElementById("history-dropdown-btn"),
  historyTriggerContent: document.getElementById("history-trigger-content"),
  historyDropdownPanel: document.getElementById("history-dropdown-panel"),
  historyList: document.getElementById("history-list"),

  reportStateBox: document.getElementById("report-state-box"),
  reportSheet: document.getElementById("report-sheet"),
  reportTarget: document.getElementById("report-target"),
  reportFileLabel: document.getElementById("report-file-label"),
  reportTimeLabel: document.getElementById("report-time-label"),
  reportSourceTag: document.getElementById("report-source-tag"),
  btnDownloadJson: document.getElementById("btn-download-json"),
  btnDownloadCsv: document.getElementById("btn-download-csv"),
  btnPrintReport: document.getElementById("btn-print-report"),

  paramTabs: document.getElementById("param-tabs"),
  activeParamName: document.getElementById("active-param-name"),
  activeStatusBadge: document.getElementById("active-status-badge"),
  verdictObsCount: document.getElementById("verdict-obs-count"),
  manualVerifyNotice: document.getElementById("manual-verify-notice"),
  confidenceNotesList: document.getElementById("confidence-notes-list"),
  signalMatrixBody: document.getElementById("signal-matrix-body"),

  baselineStabilityBadge: document.getElementById("baseline-stability-badge"),
  baselineMetrics: document.getElementById("baseline-metrics"),
  baselineSimilarityWrap: document.getElementById("baseline-similarity-wrap"),

  lengthChartContainer: document.getElementById("length-chart-container"),
  lengthChartSummary: document.getElementById("length-chart-summary"),
  lengthChartReadout: document.getElementById("length-chart-readout"),
  btnExpandLength: document.getElementById("btn-expand-length"),
  timingChartContainer: document.getElementById("timing-chart-container"),
  timingChartSummary: document.getElementById("timing-chart-summary"),
  timingChartReadout: document.getElementById("timing-chart-readout"),
  btnExpandTiming: document.getElementById("btn-expand-timing"),
  chartModal: document.getElementById("chart-modal"),
  chartModalTitle: document.getElementById("chart-modal-title"),
  chartModalSummary: document.getElementById("chart-modal-summary"),
  chartModalCanvas: document.getElementById("chart-modal-canvas"),
  chartModalReadout: document.getElementById("chart-modal-readout"),
  btnExportChartSvg: document.getElementById("btn-export-chart-svg"),
  btnCloseChartModal: document.getElementById("btn-close-chart-modal"),

  techFilterGroup: document.getElementById("tech-filter-group"),
  obsSearch: document.getElementById("obs-search"),
  obsTableBody: document.getElementById("obs-table-body"),
  obsEmptyFilter: document.getElementById("obs-empty-filter"),

  scanForm: document.getElementById("scan-form"),
  scanUrl: document.getElementById("scan-url"),
  detectedParamsBox: document.getElementById("detected-params-box"),
  scanParamsManual: document.getElementById("scan-params-manual"),
  scanCookieUseFile: document.getElementById("scan-cookie-use-file"),
  cookieFileControls: document.getElementById("cookie-file-controls"),
  scanCookieFileInput: document.getElementById("scan-cookie-file-input"),
  btnPickCookieFile: document.getElementById("btn-pick-cookie-file"),
  btnUseProjectCookie: document.getElementById("btn-use-project-cookie"),
  btnClearCookieFile: document.getElementById("btn-clear-cookie-file"),
  cookieFileStatus: document.getElementById("cookie-file-status"),
  scanCookieRaw: document.getElementById("scan-cookie-raw"),
  btnToggleCookieVis: document.getElementById("btn-toggle-cookie-vis"),
  scanMaxRequests: document.getElementById("scan-max-requests"),
  scanDelay: document.getElementById("scan-delay"),
  scanTimeout: document.getElementById("scan-timeout"),
  scanErrorBanner: document.getElementById("scan-error-banner"),
  btnStartScan: document.getElementById("btn-start-scan"),
  btnCancelScan: document.getElementById("btn-cancel-scan"),

  jobStateBadge: document.getElementById("job-state-badge"),
  jobBudgetLabel: document.getElementById("job-budget-label"),
  jobProgressBar: document.getElementById("job-progress-bar"),
  jobProgressFill: document.getElementById("job-progress-fill"),
  phaseSteps: document.getElementById("phase-steps"),
  dryRunResultBox: document.getElementById("dry-run-result-box"),
  fullScanResultBox: document.getElementById("full-scan-result-box"),
  jobEventsList: document.getElementById("job-events-list"),
  scopePolicyList: document.getElementById("scope-policy-list"),
};

// ==================== HELPERS ====================

function fmtDateTime(iso) {
  if (!iso) return "Không rõ thời gian";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("vi-VN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function fmtLatency(sec) {
  const v = Number(sec || 0);
  return v >= 1.0 ? `${v.toFixed(3)}s` : `${(v * 1000).toFixed(1)} ms`;
}

function fmtBytes(n) {
  return `${Math.round(Number(n || 0)).toLocaleString("vi-VN")} B`;
}

function fillStatusBadge(el, status, { compact = false, customText = null } = {}) {
  const safeStatus = STATUS_LABELS[status] ? status : "not_tested";
  el.className = `status-badge status-${safeStatus}${compact ? " status-badge-sm" : ""}`;
  el.replaceChildren(
    createStatusGlyph(safeStatus),
    document.createTextNode(customText || (compact ? STATUS_SHORT[safeStatus] : STATUS_LABELS[safeStatus]))
  );
}

async function apiJson(url, options = {}) {
  const resp = await fetch(url, options);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const err = new Error(data.error || `Máy chủ phản hồi mã lỗi HTTP ${resp.status}`);
    err.status = resp.status;
    err.code = data.code || "http_error";
    throw err;
  }
  return data;
}

// ==================== THEME ====================

function getEffectiveTheme() {
  const stored = localStorage.getItem("sqli_ui_theme_v2");
  if (stored === "light" || stored === "dark") return stored;
  return "light";
}

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  els.themeToggleLabel.textContent = theme === "dark" ? "Giao diện sáng" : "Giao diện tối";
}

function initTheme() {
  applyTheme(getEffectiveTheme());
  els.themeToggle.addEventListener("click", () => {
    const next = getEffectiveTheme() === "dark" ? "light" : "dark";
    localStorage.setItem("sqli_ui_theme_v2", next);
    applyTheme(next);
  });
}

// ==================== URL ROUTING ====================

function syncUrl(view, reportName = null, { replace = false } = {}) {
  const params = new URLSearchParams();
  params.set("view", view);
  if (view === "report" && reportName && !state.isLocalReport) {
    params.set("report", reportName);
  }
  const nextUrl = `?${params.toString()}`;
  if (replace) {
    window.history.replaceState(null, "", nextUrl);
  } else if (window.location.search !== nextUrl) {
    window.history.pushState(null, "", nextUrl);
  }
}

function switchView(view, { pushHistory = true } = {}) {
  state.view = view === "scan" ? "scan" : "report";
  const isReport = state.view === "report";
  els.viewReport.hidden = !isReport;
  els.viewScan.hidden = isReport;
  els.navReport.setAttribute("aria-current", isReport ? "page" : "false");
  els.navScan.setAttribute("aria-current", !isReport ? "page" : "false");
  if (pushHistory) {
    syncUrl(state.view, state.selectedFilename);
  }
}

// ==================== STATE BOX ====================

function showReportState(title, desc, actions = []) {
  els.reportSheet.hidden = true;
  els.reportStateBox.hidden = false;
  els.reportStateBox.replaceChildren();

  const h = document.createElement("p");
  h.className = "state-title";
  h.textContent = title;
  const p = document.createElement("p");
  p.className = "state-desc";
  p.textContent = desc;
  els.reportStateBox.append(h, p);

  if (actions.length > 0) {
    const row = document.createElement("div");
    row.className = "state-actions";
    for (const act of actions) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `btn ${act.primary ? "btn-primary" : "btn-secondary"}`;
      btn.textContent = act.label;
      btn.addEventListener("click", act.onClick);
      row.appendChild(btn);
    }
    els.reportStateBox.appendChild(row);
  }
}

// ==================== REPORT HISTORY DROPDOWN ====================

function setHistoryDropdownOpen(open) {
  els.historyDropdownBtn.setAttribute("aria-expanded", open ? "true" : "false");
  els.historyDropdownPanel.hidden = !open;
}

function updateHistoryTrigger() {
  els.historyTriggerContent.replaceChildren();

  if (state.isLocalReport && state.activeDetail) {
    const tag = document.createElement("span");
    tag.className = "source-tag";
    tag.textContent = "Tệp cục bộ";

    const timeSpan = document.createElement("span");
    timeSpan.className = "history-time";
    timeSpan.textContent = fmtDateTime(state.activeDetail.report?.generated_at);

    const urlSpan = document.createElement("span");
    urlSpan.className = "history-url";
    urlSpan.textContent = state.activeDetail.target_base || state.activeDetail.filename;

    els.historyTriggerContent.append(tag, timeSpan, urlSpan);
    return;
  }

  const activeItem = state.reports.find((r) => r.filename === state.selectedFilename);
  if (activeItem) {
    const timeSpan = document.createElement("span");
    timeSpan.className = "history-time";
    timeSpan.textContent = fmtDateTime(activeItem.generated_at);

    const urlSpan = document.createElement("span");
    urlSpan.className = "history-url";
    urlSpan.textContent = activeItem.target_base || activeItem.filename;

    const right = document.createElement("span");
    right.className = "history-right";
    const badge = document.createElement("span");
    fillStatusBadge(badge, activeItem.overall_status, { compact: true });
    const obsSpan = document.createElement("span");
    obsSpan.className = "history-obs";
    obsSpan.textContent = `${activeItem.total_observations} mẫu`;
    right.append(badge, obsSpan);

    els.historyTriggerContent.append(timeSpan, urlSpan, right);
    return;
  }

  const placeholder = document.createElement("span");
  placeholder.className = "muted-note";
  placeholder.textContent =
    state.reports.length > 0
      ? "Chọn một phiên quét để xem báo cáo..."
      : "Chưa có phiên quét nào trong results/";
  els.historyTriggerContent.appendChild(placeholder);
}

function renderHistoryList() {
  els.historyList.replaceChildren();
  const count = state.reports.length;
  els.railMeta.textContent =
    count > 0
      ? `${count} phiên quét trong results/`
      : "Chưa có tệp báo cáo nào trong results/";

  updateHistoryTrigger();

  if (count === 0) {
    const note = document.createElement("p");
    note.className = "muted-note";
    note.textContent = "Chạy phiên quét mới hoặc bấm Mở JSON để xem báo cáo cục bộ.";
    els.historyList.appendChild(note);
    return;
  }

  for (const item of state.reports) {
    const a = document.createElement("a");
    a.className = "history-item";
    a.href = `?view=report&report=${encodeURIComponent(item.filename)}`;
    a.setAttribute("role", "listitem");
    const isActive = !state.isLocalReport && state.selectedFilename === item.filename;
    if (isActive) {
      a.setAttribute("aria-current", "true");
    }

    const timeSpan = document.createElement("span");
    timeSpan.className = "history-time";
    timeSpan.textContent = fmtDateTime(item.generated_at);

    const urlSpan = document.createElement("span");
    urlSpan.className = "history-url";
    urlSpan.textContent = item.target_base || item.filename;
    urlSpan.title = `${item.target_base || item.filename} (${item.filename})`;

    const right = document.createElement("span");
    right.className = "history-right";
    const badge = document.createElement("span");
    fillStatusBadge(badge, item.overall_status, { compact: true });
    const obsSpan = document.createElement("span");
    obsSpan.className = "history-obs";
    obsSpan.textContent = `${item.total_observations} mẫu`;
    right.append(badge, obsSpan);

    a.append(timeSpan, urlSpan, right);
    a.addEventListener("click", (ev) => {
      if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
      ev.preventDefault();
      setHistoryDropdownOpen(false);
      loadServerReport(item.filename, { pushHistory: true });
    });
    els.historyList.appendChild(a);
  }
}

async function fetchReportList({ autoOpenFilename = null } = {}) {
  els.railMeta.textContent = "Đang tải danh sách...";
  try {
    const data = await apiJson("/api/reports");
    state.reports = data.reports || [];
    renderHistoryList();

    if (state.reports.length === 0) {
      if (!state.isLocalReport) {
        showReportState(
          "Chưa có báo cáo quét nào trong results/",
          "Bạn có thể khởi chạy phiên kiểm thử đầu tiên trong tab Chạy quét mới hoặc nạp trực tiếp một tệp scan_*.json từ máy tính.",
          [
            {
              label: "Chạy phiên quét mới",
              primary: true,
              onClick: () => switchView("scan"),
            },
            {
              label: "Mở tệp JSON cục bộ",
              primary: false,
              onClick: () => els.localJsonInput.click(),
            },
          ]
        );
      }
      return;
    }

    const targetName =
      autoOpenFilename && state.reports.some((r) => r.filename === autoOpenFilename)
        ? autoOpenFilename
        : state.selectedFilename && state.reports.some((r) => r.filename === state.selectedFilename)
          ? state.selectedFilename
          : state.reports[0].filename;

    if (!state.isLocalReport) {
      await loadServerReport(targetName, { pushHistory: false });
    }
  } catch (err) {
    els.railMeta.textContent = "Không thể kết nối máy chủ báo cáo.";
    showReportState(
      "Không thể tải danh sách báo cáo",
      `Nguyên nhân: ${err.message}. Hãy kiểm tra máy chủ web_ui.py vẫn đang chạy và thử lại.`,
      [{ label: "Thử tải lại", primary: true, onClick: () => fetchReportList() }]
    );
  }
}

async function loadServerReport(filename, { pushHistory = true } = {}) {
  state.selectedFilename = filename;
  state.isLocalReport = false;
  state.activeParamIndex = 0;
  state.techFilter = "all";
  state.searchQuery = "";
  state.highlightedObsIdx = null;
  state.expandedObsIndices.clear();
  els.obsSearch.value = "";
  renderHistoryList();
  if (pushHistory) {
    syncUrl("report", filename);
  } else {
    syncUrl("report", filename, { replace: true });
  }

  showReportState("Đang nạp chi tiết báo cáo...", `Tệp: ${filename}`);

  try {
    const detail = await apiJson(`/api/reports/${encodeURIComponent(filename)}`);
    state.activeDetail = detail;
    renderActiveReport();
  } catch (err) {
    showReportState(
      `Không thể đọc tệp ${filename}`,
      `Nguyên nhân: ${err.message}`,
      [{ label: "Thử lại", primary: true, onClick: () => loadServerReport(filename, { pushHistory: false }) }]
    );
  }
}

// ==================== LOCAL JSON UPLOAD ====================

function handleLocalJsonFile(file) {
  if (!file) return;
  file
    .text()
    .then((text) => {
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch (exc) {
        throw new Error(`Tệp JSON không đúng cú pháp: ${exc.message}`);
      }
      if (!parsed || typeof parsed !== "object" || !parsed.baseline || !Array.isArray(parsed.summaries)) {
        throw new Error("Tệp JSON thiếu khối 'baseline' hoặc danh sách 'summaries' đúng chuẩn SQli_Scanner.");
      }

      let targetBase = null;
      for (const s of parsed.summaries) {
        for (const o of s.observations || []) {
          if (o?.response?.url) {
            try {
              const u = new URL(o.response.url);
              targetBase = `${u.origin}${u.pathname}`;
              break;
            } catch {
              // ignore malformed URL
            }
          }
        }
        if (targetBase) break;
      }

      const med = Number(parsed.baseline.median_time || 0);
      const mad = Number(parsed.baseline.mad_time || 0);
      const thresholdDefault = med + 5 * Math.max(mad, 0.001) + 0.75;

      state.isLocalReport = true;
      state.selectedFilename = file.name;
      state.activeParamIndex = 0;
      state.techFilter = "all";
      state.searchQuery = "";
      state.highlightedObsIdx = null;
      state.expandedObsIndices.clear();
      els.obsSearch.value = "";
      state.activeDetail = {
        filename: file.name,
        has_csv: false,
        target_base: targetBase,
        timing_threshold_default: thresholdDefault,
        report: parsed,
      };
      renderHistoryList();
      renderActiveReport();
    })
    .catch((err) => {
      showReportState(
        `Không thể nạp tệp cục bộ "${file.name}"`,
        err.message,
        [
          {
            label: "Chọn tệp JSON khác",
            primary: true,
            onClick: () => els.localJsonInput.click(),
          },
          ...(state.reports.length > 0
            ? [
                {
                  label: "Quay lại báo cáo trong results/",
                  primary: false,
                  onClick: () => loadServerReport(state.reports[0].filename),
                },
              ]
            : []),
        ]
      );
    });
}

// ==================== RENDER REPORT SHEET ====================

function renderActiveReport() {
  const detail = state.activeDetail;
  if (!detail || !detail.report) return;

  const report = detail.report;
  const summaries = report.summaries || [];
  const baseline = report.baseline || {};

  els.reportStateBox.hidden = true;
  els.reportSheet.hidden = false;

  els.reportTarget.textContent = detail.target_base || detail.filename;
  els.reportFileLabel.textContent = detail.filename;
  els.reportTimeLabel.textContent = fmtDateTime(report.generated_at);
  els.reportTimeLabel.dateTime = report.generated_at || "";
  els.reportSourceTag.hidden = !state.isLocalReport;

  // Download buttons
  if (state.isLocalReport) {
    els.btnDownloadJson.hidden = true;
    els.btnDownloadCsv.hidden = true;
  } else {
    els.btnDownloadJson.hidden = false;
    els.btnDownloadJson.href = `/api/reports/${encodeURIComponent(detail.filename)}/download?format=json`;
    els.btnDownloadJson.setAttribute("download", detail.filename);
    els.btnDownloadCsv.hidden = !detail.has_csv;
    if (detail.has_csv) {
      const csvName = detail.filename.replace(/\.json$/i, ".csv");
      els.btnDownloadCsv.href = `/api/reports/${encodeURIComponent(detail.filename)}/download?format=csv`;
      els.btnDownloadCsv.setAttribute("download", csvName);
    }
  }

  renderBaselineSection(baseline);

  // Parameter tabs
  els.paramTabs.replaceChildren();
  if (summaries.length > 1) {
    els.paramTabs.hidden = false;
    summaries.forEach((s, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "param-tab";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", idx === state.activeParamIndex ? "true" : "false");

      const name = document.createElement("span");
      name.textContent = s.parameter;
      const badge = document.createElement("span");
      fillStatusBadge(badge, s.status, { compact: true });
      btn.append(name, badge);
      btn.addEventListener("click", () => {
        state.activeParamIndex = idx;
        state.techFilter = "all";
        state.searchQuery = "";
        state.highlightedObsIdx = null;
        state.expandedObsIndices.clear();
        els.obsSearch.value = "";
        renderActiveReport();
      });
      els.paramTabs.appendChild(btn);
    });
  } else {
    els.paramTabs.hidden = true;
  }

  const activeSummary = summaries[state.activeParamIndex] || {
    parameter: "(không có tham số)",
    status: "not_tested",
    confidence_notes: [],
    evidence_summary: {},
    observations: [],
  };

  renderVerdictAndSignals(activeSummary, baseline, detail.timing_threshold_default);
  renderChartsForSummary(activeSummary, baseline, detail.timing_threshold_default);
  renderTechFilters(activeSummary.observations || []);
  renderObservationsTable(activeSummary, baseline, detail.timing_threshold_default);
}

function renderBaselineSection(baseline) {
  const isStable = Boolean(baseline.is_stable);
  fillStatusBadge(els.baselineStabilityBadge, isStable ? "not_detected" : "inconclusive", {
    customText: isStable ? "Baseline ổn định" : "Baseline biến động",
  });

  const statusCodes = Array.isArray(baseline.status_codes) && baseline.status_codes.length > 0
    ? baseline.status_codes.join(", ")
    : "Không rõ";

  const metrics = [
    ["Trung vị độ trễ", fmtLatency(baseline.median_time)],
    ["Nhiễu MAD", fmtLatency(baseline.mad_time)],
    ["Độ trễ lớn nhất", fmtLatency(baseline.max_time)],
    ["Độ dài trung vị", fmtBytes(baseline.median_response_length)],
    ["Mã trạng thái HTTP", statusCodes],
    ["Nội dung động", baseline.is_dynamic ? "Có (dynamic)" : "Không (tĩnh)"],
  ];

  els.baselineMetrics.replaceChildren();
  for (const [label, value] of metrics) {
    const cell = document.createElement("div");
    cell.className = "metric-cell";
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    cell.append(dt, dd);
    els.baselineMetrics.appendChild(cell);
  }

  // Pairwise similarity scores meter
  els.baselineSimilarityWrap.replaceChildren();
  const scores = Array.isArray(baseline.similarity_scores) ? baseline.similarity_scores : [];
  if (scores.length > 0) {
    const lbl = document.createElement("span");
    lbl.textContent = "Độ tương đồng giữa các mẫu nền (ngưỡng ổn định 95%):";
    els.baselineSimilarityWrap.appendChild(lbl);

    scores.forEach((sc, idx) => {
      const pct = Math.max(0, Math.min(100, Number(sc) * 100));
      const grp = document.createElement("div");
      grp.className = "sim-bar-group";

      const txt = document.createElement("span");
      txt.className = "mono";
      txt.textContent = `Cặp ${idx + 1}: ${pct.toFixed(1)}%`;

      const track = document.createElement("div");
      track.className = "sim-track";
      track.setAttribute("aria-hidden", "true");
      const fill = document.createElement("div");
      fill.className = `sim-fill${pct < 95 ? " sim-fill-warn" : ""}`;
      fill.style.width = `${pct}%`;
      track.appendChild(fill);

      grp.append(txt, track);
      els.baselineSimilarityWrap.appendChild(grp);
    });
  }
}

function renderVerdictAndSignals(summary, baseline, defaultThreshold) {
  const obs = summary.observations || [];
  const ev = summary.evidence_summary || {};

  els.activeParamName.textContent = summary.parameter || "(trống)";
  fillStatusBadge(els.activeStatusBadge, summary.status);
  els.verdictObsCount.textContent = `${obs.length} quan sát đã ghi nhận`;
  els.manualVerifyNotice.hidden = summary.status !== "likely";

  els.confidenceNotesList.replaceChildren();
  const notes = Array.isArray(summary.confidence_notes) ? summary.confidence_notes : [];
  for (const note of notes) {
    const li = document.createElement("li");
    li.textContent = note;
    els.confidenceNotesList.appendChild(li);
  }

  const countsByTech = { error: 0, boolean: 0, union: 0, timing: 0 };
  for (const o of obs) {
    if (Object.hasOwn(countsByTech, o.technique)) {
      countsByTech[o.technique] += 1;
    }
  }

  // Build 4-technique signal rows truthfully
  const rows = [];

  // 1. Error
  const newErrors = ev.new_errors || {};
  const errEntries = Object.entries(newErrors).filter(([, list]) => Array.isArray(list) && list.length > 0);
  if (countsByTech.error === 0) {
    rows.push(["Error (Lỗi cú pháp SQL)", "0", "signal-skip", "Chưa chạy", "Không thu thập được mẫu error (chạm ngân sách)."]);
  } else if (errEntries.length > 0) {
    const detailText = errEntries
      .map(([dbms, ids]) => `${dbms.toUpperCase()}: ${ids.length} ca (${ids.join(", ")})`)
      .join("; ");
    const totalCases = errEntries.reduce((acc, [, ids]) => acc + ids.length, 0);
    rows.push([
      "Error (Lỗi cú pháp SQL)",
      String(countsByTech.error),
      totalCases >= 2 ? "signal-hit" : "signal-warn",
      `Phát hiện lỗi mới (${totalCases} ca)`,
      detailText,
    ]);
  } else {
    rows.push(["Error (Lỗi cú pháp SQL)", String(countsByTech.error), "signal-clean", "Không phát hiện", "Không có mẫu lỗi DBMS mới so với baseline."]);
  }

  // 2. Boolean
  if (countsByTech.boolean === 0) {
    rows.push(["Boolean (Đúng / Sai)", "0", "signal-skip", "Chưa chạy", baseline.is_stable ? "Dừng sớm do hết ngân sách trước nhóm boolean." : "Bỏ qua do baseline không ổn định."]);
  } else if (ev.boolean && ev.boolean.consistent > 0) {
    const pct = Math.round(Number(ev.boolean.ratio || 0) * 100);
    const strong = ev.boolean.ratio >= 1.0 && ev.boolean.total_rounds >= 2;
    rows.push([
      "Boolean (Đúng / Sai)",
      String(countsByTech.boolean),
      strong ? "signal-hit" : "signal-warn",
      `${ev.boolean.consistent}/${ev.boolean.total_rounds} vòng (${pct}%)`,
      strong ? "Sai khác Đúng/Sai nhất quán 100% qua toàn bộ vòng lặp." : "Sai khác chỉ xuất hiện ở một phần cặp điều kiện.",
    ]);
  } else {
    rows.push(["Boolean (Đúng / Sai)", String(countsByTech.boolean), "signal-clean", "Không sai khác", "Nhánh Đúng và nhánh Sai không tạo khác biệt vượt ngưỡng."]);
  }

  // 3. Union
  if (countsByTech.union === 0) {
    rows.push(["Union (Ranh giới cột)", "0", "signal-skip", "Chưa chạy", baseline.is_stable ? "Dừng sớm do hết ngân sách trước nhóm union." : "Bỏ qua do baseline không ổn định."]);
  } else if (ev.union && ev.union.count > 0) {
    const cols = (ev.union.column_counts || []).join(", ");
    rows.push([
      "Union (Ranh giới cột)",
      String(countsByTech.union),
      ev.union.boundary_consistent ? "signal-hit" : "signal-warn",
      `Khớp cột [${cols}]`,
      `Canary xuất hiện tại ${(ev.union.hits || []).join(", ")} (ranh giới cột ${ev.union.boundary_consistent ? "gọn, nhất quán" : "chưa gọn"}).`,
    ]);
  } else {
    rows.push(["Union (Ranh giới cột)", String(countsByTech.union), "signal-clean", "Không khớp canary", "Canary tĩnh không xuất hiện ngoài vùng phản chiếu payload."]);
  }

  // 4. Timing
  if (countsByTech.timing === 0) {
    rows.push(["Timing (Giám sát độ trễ)", "0", "signal-skip", "Chưa chạy", baseline.is_stable ? "Dừng sớm do hết ngân sách trước nhóm timing." : "Bỏ qua do baseline không ổn định."]);
  } else if (ev.timing && ev.timing.per_case) {
    const unusualList = Object.entries(ev.timing.per_case)
      .filter(([, info]) => info.unusual)
      .map(([tid, info]) => `${tid}: +${fmtLatency(info.delta)}`);
    const th = ev.timing.threshold ?? defaultThreshold;
    rows.push([
      "Timing (Giám sát độ trễ)",
      String(countsByTech.timing),
      "signal-warn",
      `Vượt ngưỡng (${fmtLatency(th)})`,
      `${unusualList.join(", ")}. Chỉ giám sát độ trễ ở V1, không tự nâng lên likely.`,
    ]);
  } else {
    rows.push([
      "Timing (Giám sát độ trễ)",
      String(countsByTech.timing),
      "signal-clean",
      "Trong ngưỡng nền",
      `Trung vị các mẫu timing không vượt ngưỡng ${fmtLatency(defaultThreshold)}.`,
    ]);
  }

  els.signalMatrixBody.replaceChildren();
  for (const [techName, countStr, chipClass, chipText, detailText] of rows) {
    const tr = document.createElement("tr");
    const tdTech = document.createElement("td");
    tdTech.textContent = techName;

    const tdCount = document.createElement("td");
    tdCount.className = "mono";
    tdCount.textContent = countStr;

    const tdChip = document.createElement("td");
    const chip = document.createElement("span");
    chip.className = `signal-chip ${chipClass}`;
    chip.textContent = chipText;
    tdChip.appendChild(chip);

    const tdDesc = document.createElement("td");
    tdDesc.textContent = detailText;

    tr.append(tdTech, tdCount, tdChip, tdDesc);
    els.signalMatrixBody.appendChild(tr);
  }
}

function focusObservationInTable(idx, summary, baseline, defaultThreshold) {
  const obs = summary.observations || [];
  state.highlightedObsIdx = idx;
  state.expandedObsIndices.add(idx);
  const targetObs = obs[idx];
  if (targetObs && state.techFilter !== "all" && state.techFilter !== targetObs.technique) {
    state.techFilter = "all";
    renderTechFilters(obs);
  }
  renderObservationsTable(summary, baseline, defaultThreshold);
  const row = els.obsTableBody.querySelector(`tr[data-obs-index="${idx}"]`);
  if (row) {
    row.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

function renderChartsForSummary(summary, baseline, defaultThreshold) {
  const obs = summary.observations || [];
  const selectObs = (idx) => focusObservationInTable(idx, summary, baseline, defaultThreshold);

  renderLengthChart({
    container: els.lengthChartContainer,
    summaryEl: els.lengthChartSummary,
    readoutEl: els.lengthChartReadout,
    observations: obs,
    baseline,
    evidenceSummary: summary.evidence_summary,
    onSelectObservation: selectObs,
  });

  renderTimingChart({
    container: els.timingChartContainer,
    summaryEl: els.timingChartSummary,
    readoutEl: els.timingChartReadout,
    observations: obs,
    baseline,
    evidenceSummary: summary.evidence_summary,
    defaultThreshold,
    onSelectObservation: selectObs,
  });

  if (els.chartModal.open && state.activeModalChart) {
    renderExpandedChartInModal(state.activeModalChart);
  }
}

function renderExpandedChartInModal(kind) {
  const detail = state.activeDetail;
  if (!detail || !detail.report) return;
  const summaries = detail.report.summaries || [];
  const summary = summaries[state.activeParamIndex];
  if (!summary) return;
  const baseline = detail.report.baseline || {};
  const obs = summary.observations || [];
  const paramSuffix = summary.parameter ? ` (tham số ${summary.parameter})` : "";

  const onSelectFromModal = (idx) => {
    els.chartModal.close();
    focusObservationInTable(idx, summary, baseline, detail.timing_threshold_default);
  };

  if (kind === "length") {
    els.chartModalTitle.textContent = `Độ dài phản hồi so với mốc Baseline (Bytes)${paramSuffix}`;
    renderLengthChart({
      container: els.chartModalCanvas,
      summaryEl: els.chartModalSummary,
      readoutEl: els.chartModalReadout,
      observations: obs,
      baseline,
      evidenceSummary: summary.evidence_summary,
      onSelectObservation: onSelectFromModal,
      expanded: true,
    });
  } else {
    els.chartModalTitle.textContent = `Độ trễ phản hồi và Ngưỡng Timing${paramSuffix}`;
    renderTimingChart({
      container: els.chartModalCanvas,
      summaryEl: els.chartModalSummary,
      readoutEl: els.chartModalReadout,
      observations: obs,
      baseline,
      evidenceSummary: summary.evidence_summary,
      defaultThreshold: detail.timing_threshold_default,
      onSelectObservation: onSelectFromModal,
      expanded: true,
    });
  }
}

function openChartModal(kind) {
  if (!state.activeDetail) return;
  state.activeModalChart = kind;
  renderExpandedChartInModal(kind);
  if (!els.chartModal.open) {
    els.chartModal.showModal();
  }
}

function renderTechFilters(observations) {
  const counts = { all: observations.length, error: 0, boolean: 0, union: 0, timing: 0 };
  for (const o of observations) {
    if (Object.hasOwn(counts, o.technique)) counts[o.technique] += 1;
  }

  const options = [
    ["all", `Tất cả (${counts.all})`],
    ["error", `Error (${counts.error})`],
    ["boolean", `Boolean (${counts.boolean})`],
    ["union", `Union (${counts.union})`],
    ["timing", `Timing (${counts.timing})`],
  ];

  els.techFilterGroup.replaceChildren();
  for (const [key, label] of options) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "filter-btn";
    btn.textContent = label;
    btn.setAttribute("aria-pressed", state.techFilter === key ? "true" : "false");
    btn.addEventListener("click", () => {
      state.techFilter = key;
      renderTechFilters(observations);
      const detail = state.activeDetail;
      if (detail) {
        const s = detail.report.summaries[state.activeParamIndex];
        renderObservationsTable(s, detail.report.baseline, detail.timing_threshold_default);
      }
    });
    els.techFilterGroup.appendChild(btn);
  }
}

function renderObservationsTable(summary, baseline, defaultThreshold) {
  const obsList = summary.observations || [];
  const baseLen = Number(baseline?.median_response_length || 0);
  const threshold = Number(summary.evidence_summary?.timing?.threshold ?? defaultThreshold ?? 0.76);
  const q = state.searchQuery.trim().toLowerCase();

  els.obsTableBody.replaceChildren();
  let visibleCount = 0;

  obsList.forEach((obs, idx) => {
    if (state.techFilter !== "all" && obs.technique !== state.techFilter) {
      return;
    }
    const payload = String(obs.evidence?.payload || "");
    if (q) {
      const hay = `${obs.test_id} ${obs.technique} ${payload} ${obs.evidence?.name || ""}`.toLowerCase();
      if (!hay.includes(q)) return;
    }

    visibleCount += 1;
    const resp = obs.response || {};
    const len = Number(resp.response_length || 0);
    const delta = Math.round(len - baseLen);
    const rTime = Number(resp.response_time || 0);
    const isSlow = rTime > threshold;
    const isExpanded = state.expandedObsIndices.has(idx);

    const tr = document.createElement("tr");
    tr.dataset.obsIndex = String(idx);
    if (state.highlightedObsIdx === idx) tr.classList.add("obs-row-highlighted");
    if (isSlow || Math.abs(delta) > Math.max(250, baseLen * 0.25)) tr.classList.add("obs-row-anomaly");

    const tdTech = document.createElement("td");
    tdTech.dataset.label = "Kỹ thuật";
    const techTag = document.createElement("span");
    techTag.className = "tech-tag";
    techTag.textContent = obs.technique;
    tdTech.appendChild(techTag);

    const tdId = document.createElement("td");
    tdId.dataset.label = "Mã kiểm tra";
    tdId.className = "mono obs-id-cell";
    const idText = obs.iteration > 1 ? `${obs.test_id} #${obs.iteration}` : obs.test_id;
    tdId.textContent = idText;
    tdId.title = idText;

    const tdPayload = document.createElement("td");
    tdPayload.dataset.label = "Payload";
    tdPayload.className = "mono payload-cell";
    tdPayload.textContent = payload || "(không ghi nhận)";

    const tdStatus = document.createElement("td");
    tdStatus.dataset.label = "HTTP";
    tdStatus.className = "mono";
    tdStatus.textContent = resp.status_code !== null && resp.status_code !== undefined ? String(resp.status_code) : "ERR";

    const tdLen = document.createElement("td");
    tdLen.dataset.label = "Độ dài (Δ nền)";
    tdLen.className = "mono num";
    const deltaSign = delta > 0 ? "+" : "";
    const deltaSpan = document.createElement("span");
    if (delta < -200) deltaSpan.className = "delta-neg";
    else if (delta > 200) deltaSpan.className = "delta-pos";
    deltaSpan.textContent = ` (${deltaSign}${delta})`;
    tdLen.append(document.createTextNode(fmtBytes(len)), deltaSpan);

    const tdTime = document.createElement("td");
    tdTime.dataset.label = "Thời gian";
    tdTime.className = `mono num${isSlow ? " time-unusual" : ""}`;
    tdTime.textContent = fmtLatency(rTime);

    const tdAction = document.createElement("td");
    tdAction.dataset.label = "Chi tiết";
    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "btn btn-quiet btn-sm";
    toggleBtn.textContent = isExpanded ? "Ẩn" : "Xem";
    toggleBtn.setAttribute("aria-expanded", isExpanded ? "true" : "false");
    toggleBtn.addEventListener("click", () => {
      if (state.expandedObsIndices.has(idx)) {
        state.expandedObsIndices.delete(idx);
      } else {
        state.expandedObsIndices.add(idx);
      }
      renderObservationsTable(summary, baseline, defaultThreshold);
    });
    tdAction.appendChild(toggleBtn);

    tr.append(tdTech, tdId, tdPayload, tdStatus, tdLen, tdTime, tdAction);
    els.obsTableBody.appendChild(tr);

    if (isExpanded) {
      const dtr = document.createElement("tr");
      dtr.className = "detail-row";
      const dtd = document.createElement("td");
      dtd.colSpan = 7;

      const dl = document.createElement("dl");
      dl.className = "detail-grid";

      const detailItems = [
        ["URL đã gửi", resp.url || "(không có)"],
        ["Mốc baseline tham chiếu", obs.baseline_reference || "(không có)"],
        ["SHA-256 body_hash", resp.body_hash || "(không có)"],
        ["Thời điểm đo", fmtDateTime(obs.timestamp)],
      ];
      if (resp.error) detailItems.push(["Lỗi kết nối", resp.error]);
      if (resp.redirect_location) detailItems.push(["Redirect Location", resp.redirect_location]);

      for (const [k, v] of detailItems) {
        const wrap = document.createElement("div");
        wrap.className = "detail-item";
        const dt = document.createElement("dt");
        dt.textContent = k;
        const dd = document.createElement("dd");
        dd.className = "mono";
        dd.textContent = v;
        wrap.append(dt, dd);
        dl.appendChild(wrap);
      }

      dtd.appendChild(dl);

      const headers = resp.headers || {};
      const headerKeys = Object.keys(headers);
      if (headerKeys.length > 0) {
        const hbox = document.createElement("div");
        hbox.className = "headers-box";
        const hTitle = document.createElement("strong");
        hTitle.textContent = "HTTP Response Headers (đã che thông tin nhạy cảm)";
        const hTable = document.createElement("table");
        hTable.className = "headers-table mono";
        const hBody = document.createElement("tbody");
        for (const hk of headerKeys) {
          const htr = document.createElement("tr");
          const htdK = document.createElement("td");
          htdK.textContent = hk;
          const htdV = document.createElement("td");
          const valStr = String(headers[hk]);
          htdV.textContent = valStr;
          if (valStr === "***REDACTED***") {
            htdV.className = "redacted-val";
          }
          htr.append(htdK, htdV);
          hBody.appendChild(htr);
        }
        hTable.appendChild(hBody);
        hbox.append(hTitle, hTable);
        dtd.appendChild(hbox);
      }

      dtr.appendChild(dtd);
      els.obsTableBody.appendChild(dtr);
    }
  });

  els.obsEmptyFilter.hidden = visibleCount > 0;
}

// ==================== META & SCOPE POLICY ====================

async function fetchMeta() {
  try {
    const meta = await apiJson("/api/meta");
    state.meta = meta;

    const methods = (meta.allowed_methods || ["GET"]).join(", ");
    els.scopePill.textContent = `${methods} / ${meta.allow_loopback ? "RFC 1918 + Loopback" : "RFC 1918"}`;

    // Populate defaults
    if (meta.defaults) {
      els.scanMaxRequests.value = String(meta.defaults.max_requests ?? 100);
      els.scanDelay.value = String(meta.defaults.delay ?? 0.3);
      els.scanTimeout.value = String(meta.defaults.timeout ?? 10);
    }

    // Show quick project cookie.txt helper if present in project root
    const hasProjectCookie = (meta.cookie_files || []).includes("cookie.txt");
    els.btnUseProjectCookie.hidden = !hasProjectCookie;

    // Render read-only scope policy panel
    const rows = [
      ["Phương thức HTTP", (meta.allowed_methods || []).join(", ")],
      ["Giao thức", (meta.allowed_schemes || []).join(", ")],
      ["Cổng cho phép", (meta.allowed_ports || []).join(", ")],
      ["Dải IP (CIDR)", (meta.allowed_cidrs || []).join(", ")],
      ["Cho phép Loopback", meta.allow_loopback ? "Bật (127.0.0.1)" : "Tắt (chỉ mạng lab)"],
      ["Chính sách trùng tham số", meta.duplicate_param_policy || "reject"],
    ];
    els.scopePolicyList.replaceChildren();
    for (const [k, v] of rows) {
      const row = document.createElement("div");
      row.className = "policy-row";
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v;
      row.append(dt, dd);
      els.scopePolicyList.appendChild(row);
    }
  } catch {
    els.scopePill.textContent = "Mất kết nối API";
  }
}

// ==================== SCAN RUNNER ====================

function parseQueryParamsFromInput() {
  const raw = els.scanUrl.value.trim();
  els.detectedParamsBox.replaceChildren();

  if (!raw) {
    const s = document.createElement("span");
    s.className = "muted-note";
    s.textContent = "Nhập URL có query string để tự động tách tham số.";
    els.detectedParamsBox.appendChild(s);
    return;
  }

  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    const s = document.createElement("span");
    s.className = "muted-note";
    s.textContent = "URL chưa đúng định dạng (cần http:// hoặc https://).";
    els.detectedParamsBox.appendChild(s);
    return;
  }

  const keys = [];
  for (const [k] of parsed.searchParams.entries()) {
    if (!keys.includes(k)) keys.push(k);
  }

  if (keys.length === 0) {
    const s = document.createElement("span");
    s.className = "muted-note";
    s.textContent = "URL chưa có tham số query (ví dụ ?id=1&Submit=Submit).";
    els.detectedParamsBox.appendChild(s);
    return;
  }

  const existingManual = els.scanParamsManual.value
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

  keys.forEach((key, idx) => {
    const label = document.createElement("label");
    label.className = "param-check";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.name = "detected_param";
    cb.value = key;
    cb.checked = existingManual.length > 0 ? existingManual.includes(key) : idx === 0;
    cb.addEventListener("change", syncManualFromCheckboxes);
    const span = document.createElement("span");
    span.textContent = key;
    label.append(cb, span);
    els.detectedParamsBox.appendChild(label);
  });

  if (existingManual.length === 0) {
    syncManualFromCheckboxes();
  }
}

function syncManualFromCheckboxes() {
  const checked = Array.from(
    els.detectedParamsBox.querySelectorAll('input[name="detected_param"]:checked')
  ).map((el) => el.value);
  els.scanParamsManual.value = checked.join(", ");
}

function getSelectedMode() {
  const checked = els.scanForm.querySelector('input[name="mode"]:checked');
  return checked ? checked.value : "dry_run";
}

function updateSubmitLabel() {
  const mode = getSelectedMode();
  els.btnStartScan.textContent =
    mode === "full" ? "Chạy quét đầy đủ" : "Chạy kiểm tra Baseline";
}

function showScanError(msg) {
  if (!msg) {
    els.scanErrorBanner.hidden = true;
    els.scanErrorBanner.textContent = "";
    return;
  }
  els.scanErrorBanner.hidden = false;
  els.scanErrorBanner.textContent = msg;
}

function renderJobStatus(job) {
  const jobState = job.state || "idle";
  const stateMap = {
    idle: ["not_tested", "Sẵn sàng"],
    running: ["potential", "Đang chạy"],
    completed: ["not_detected", "Hoàn tất"],
    failed: ["likely", "Thất bại"],
    cancelled: ["inconclusive", "Đã dừng"],
  };
  const [badgeType, badgeLabel] = stateMap[jobState] || stateMap.idle;
  fillStatusBadge(els.jobStateBadge, badgeType, { customText: badgeLabel });

  const sent = Number(job.requests_sent || 0);
  const budget = Math.max(1, Number(job.request_budget || 100));
  const pct = Math.min(100, Math.round((sent / budget) * 100));
  els.jobBudgetLabel.textContent = `${sent} / ${budget} request`;
  els.jobProgressBar.setAttribute("aria-valuenow", String(pct));
  els.jobProgressFill.style.transform = `scaleX(${pct / 100})`;

  const isRunning = jobState === "running";
  els.btnStartScan.disabled = isRunning;
  els.btnCancelScan.hidden = !isRunning;

  // Phase stepper
  const curIdx = PHASE_ORDER.indexOf(job.phase);
  els.phaseSteps.querySelectorAll("li").forEach((li) => {
    const p = li.dataset.phase;
    const pIdx = PHASE_ORDER.indexOf(p);
    li.classList.remove("phase-active", "phase-done");
    if (job.phase === "done") {
      if (job.mode === "dry_run") {
        if (p === "baseline") li.classList.add("phase-done");
      } else {
        li.classList.add("phase-done");
      }
    } else if (curIdx >= 0) {
      if (pIdx < curIdx) li.classList.add("phase-done");
      else if (pIdx === curIdx && isRunning) li.classList.add("phase-active");
    }
  });

  // Dry-run result box
  if (jobState === "completed" && job.mode === "dry_run" && job.dry_run_result) {
    const b = job.dry_run_result;
    els.dryRunResultBox.hidden = false;
    els.dryRunResultBox.replaceChildren();

    const p1 = document.createElement("p");
    const strong = document.createElement("strong");
    strong.textContent = b.is_stable
      ? "Baseline ổn định, sẵn sàng quét đầy đủ."
      : "Baseline không ổn định (is_stable=False), so sánh boolean/union/timing sẽ bị bỏ qua.";
    p1.appendChild(strong);

    const p2 = document.createElement("p");
    p2.className = "mono";
    p2.textContent = `median=${fmtLatency(b.median_time)} | mad=${fmtLatency(b.mad_time)} | len=${fmtBytes(b.median_response_length)} | HTTP=${(b.status_codes || []).join(",")}`;

    const promoteBtn = document.createElement("button");
    promoteBtn.type = "button";
    promoteBtn.className = "btn btn-primary btn-sm";
    promoteBtn.textContent = "Chuyển sang quét đầy đủ";
    promoteBtn.addEventListener("click", () => {
      const fullRadio = els.scanForm.querySelector('input[name="mode"][value="full"]');
      if (fullRadio) fullRadio.checked = true;
      updateSubmitLabel();
      els.scanForm.requestSubmit();
    });

    els.dryRunResultBox.append(p1, p2, promoteBtn);
  } else {
    els.dryRunResultBox.hidden = true;
  }

  // Full scan result box
  if (jobState === "completed" && job.mode === "full" && job.report_filename) {
    els.fullScanResultBox.hidden = false;
    els.fullScanResultBox.replaceChildren();

    const p1 = document.createElement("p");
    const strong = document.createElement("strong");
    strong.textContent = `Đã tạo báo cáo ${job.report_filename}`;
    p1.appendChild(strong);

    const ul = document.createElement("ul");
    ul.className = "notes-list";
    for (const s of job.summaries_brief || []) {
      const li = document.createElement("li");
      li.textContent = `${s.parameter}: ${STATUS_LABELS[s.status] || s.status}`;
      ul.appendChild(li);
    }

    const openBtn = document.createElement("button");
    openBtn.type = "button";
    openBtn.className = "btn btn-primary btn-sm";
    openBtn.textContent = "Mở báo cáo trực quan";
    openBtn.addEventListener("click", () => {
      switchView("report");
      fetchReportList({ autoOpenFilename: job.report_filename });
    });

    els.fullScanResultBox.append(p1, ul, openBtn);
  } else {
    els.fullScanResultBox.hidden = true;
  }

  // Error banner for failed jobs
  if (jobState === "failed" && job.error) {
    showScanError(`Phiên chạy thất bại: ${job.error}`);
  }

  // Event log
  els.jobEventsList.replaceChildren();
  const events = job.events || [];
  if (events.length === 0) {
    const li = document.createElement("li");
    li.className = "muted-note";
    li.textContent = "Chưa có phiên chạy nào trong phiên làm việc này.";
    els.jobEventsList.appendChild(li);
  } else {
    for (const ev of [...events].reverse()) {
      const li = document.createElement("li");
      const timeShort = ev.time ? new Date(ev.time).toLocaleTimeString("vi-VN") : "";
      li.textContent = `[${timeShort}] ${ev.message}`;
      els.jobEventsList.appendChild(li);
    }
  }
}

function stopPolling() {
  if (state.pollTimer) {
    window.clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function startPolling() {
  stopPolling();
  state.pollTimer = window.setInterval(async () => {
    try {
      const job = await apiJson("/api/scan/status");
      renderJobStatus(job);
      if (job.state !== "running") {
        stopPolling();
        if (job.state === "completed" && job.mode === "full" && job.report_filename) {
          await fetchReportList({ autoOpenFilename: job.report_filename });
        }
      }
    } catch {
      stopPolling();
    }
  }, 700);
}

function updateCookieModeUI() {
  const useFile = els.scanCookieUseFile.checked;
  els.cookieFileControls.hidden = !useFile;
  els.scanCookieRaw.disabled = useFile;
  els.btnToggleCookieVis.disabled = useFile;
  const directBox = els.scanCookieRaw.closest(".cookie-direct-box");
  if (directBox) {
    directBox.classList.toggle("is-disabled", useFile);
  }

  const hasFileSelected = Boolean(state.pickedCookieText || state.useProjectCookieFile);
  els.btnClearCookieFile.hidden = !hasFileSelected;
  if (state.pickedCookieText && state.pickedCookieName) {
    const keyCount = state.pickedCookieText
      .replace(/^cookie:\s*/i, "")
      .split(/[;\r\n]+/)
      .filter((c) => c.includes("=")).length;
    els.cookieFileStatus.textContent = `Đã chọn: ${state.pickedCookieName} (${keyCount} khóa)`;
  } else if (state.useProjectCookieFile) {
    els.cookieFileStatus.textContent = `Đang dùng tệp dự án: ${state.useProjectCookieFile}`;
  } else {
    els.cookieFileStatus.textContent = "Chưa chọn tệp nào.";
  }
}

async function handleScanSubmit(ev) {
  ev.preventDefault();
  showScanError("");

  const url = els.scanUrl.value.trim();
  const manualList = els.scanParamsManual.value
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  const checkedList = Array.from(
    els.detectedParamsBox.querySelectorAll('input[name="detected_param"]:checked')
  ).map((el) => el.value);
  const params = manualList.length > 0 ? manualList : checkedList;

  if (!url) {
    showScanError("Vui lòng nhập URL mục tiêu trước khi chạy.");
    els.scanUrl.focus();
    return;
  }
  if (params.length === 0) {
    showScanError("Vui lòng chọn ít nhất một tham số trong allowlist.");
    return;
  }

  let cookieFile = null;
  let cookieString = null;
  let cookieSourceName = null;

  if (els.scanCookieUseFile.checked) {
    if (state.pickedCookieText) {
      cookieString = state.pickedCookieText;
      cookieSourceName = state.pickedCookieName;
    } else if (state.useProjectCookieFile) {
      cookieFile = state.useProjectCookieFile;
    } else {
      showScanError("Bạn đã bật tùy chọn tệp cookie trong máy nhưng chưa chọn tệp nào. Hãy chọn tệp hoặc bỏ tích để nhập trực tiếp.");
      els.btnPickCookieFile.focus();
      return;
    }
  } else {
    const rawTyped = els.scanCookieRaw.value.trim();
    if (rawTyped) {
      cookieString = rawTyped;
    }
  }

  const payload = {
    url,
    params,
    mode: getSelectedMode(),
    cookie_file: cookieFile,
    cookie_string: cookieString,
    cookie_source_name: cookieSourceName,
    max_requests: Number(els.scanMaxRequests.value || 100),
    delay: Number(els.scanDelay.value || 0.3),
    timeout: Number(els.scanTimeout.value || 10),
  };

  try {
    const job = await apiJson("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    renderJobStatus(job);
    startPolling();
  } catch (err) {
    showScanError(err.message);
  }
}

// ==================== INIT ====================

function bindEvents() {
  els.navReport.addEventListener("click", (ev) => {
    if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    switchView("report");
  });

  els.navScan.addEventListener("click", (ev) => {
    if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    switchView("scan");
  });

  els.btnRefreshReports.addEventListener("click", () => fetchReportList());
  els.historyDropdownBtn.addEventListener("click", () => {
    const isOpen = !els.historyDropdownPanel.hidden;
    setHistoryDropdownOpen(!isOpen);
  });
  els.historyDropdownWrap.addEventListener("keydown", (ev) => {
    const isOpen = !els.historyDropdownPanel.hidden;
    if (ev.key === "Escape" && isOpen) {
      ev.preventDefault();
      setHistoryDropdownOpen(false);
      els.historyDropdownBtn.focus();
      return;
    }
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      const items = Array.from(els.historyList.querySelectorAll("a.history-item"));
      if (items.length === 0) return;
      ev.preventDefault();
      if (!isOpen) {
        setHistoryDropdownOpen(true);
        items[0].focus();
        return;
      }
      const curIdx = items.indexOf(document.activeElement);
      const nextIdx =
        ev.key === "ArrowDown"
          ? (curIdx + 1) % items.length
          : (curIdx - 1 + items.length) % items.length;
      items[nextIdx].focus();
    }
  });
  document.addEventListener("click", (ev) => {
    if (!els.historyDropdownPanel.hidden && !els.historyDropdownWrap.contains(ev.target)) {
      setHistoryDropdownOpen(false);
    }
  });
  els.btnOpenLocal.addEventListener("click", () => {
    setHistoryDropdownOpen(false);
    els.localJsonInput.click();
  });
  els.localJsonInput.addEventListener("change", () => {
    const file = els.localJsonInput.files?.[0];
    if (file) handleLocalJsonFile(file);
    els.localJsonInput.value = "";
  });

  els.btnPrintReport.addEventListener("click", () => window.print());
  els.btnExpandLength.addEventListener("click", () => openChartModal("length"));
  els.btnExpandTiming.addEventListener("click", () => openChartModal("timing"));
  els.btnCloseChartModal.addEventListener("click", () => els.chartModal.close());
  els.chartModal.addEventListener("close", () => {
    state.activeModalChart = null;
  });
  els.chartModal.addEventListener("click", (ev) => {
    if (ev.target === els.chartModal) {
      els.chartModal.close();
    }
  });
  els.btnExportChartSvg.addEventListener("click", () => {
    const svgNode = els.chartModalCanvas.querySelector("svg");
    if (!svgNode) return;
    const baseName = (state.selectedFilename || "scan_report").replace(/\.json$/i, "");
    const suffix = state.activeModalChart === "timing" ? "timing" : "response_length";
    exportStandaloneSvg(svgNode, `${baseName}_${suffix}.svg`);
  });

  els.obsSearch.addEventListener("input", () => {
    state.searchQuery = els.obsSearch.value;
    if (state.activeDetail) {
      const s = state.activeDetail.report.summaries[state.activeParamIndex];
      renderObservationsTable(
        s,
        state.activeDetail.report.baseline,
        state.activeDetail.timing_threshold_default
      );
    }
  });

  els.scanUrl.addEventListener("input", parseQueryParamsFromInput);
  els.scanCookieUseFile.addEventListener("change", () => {
    showScanError("");
    updateCookieModeUI();
  });
  els.btnPickCookieFile.addEventListener("click", () => {
    els.scanCookieFileInput.click();
  });
  els.scanCookieFileInput.addEventListener("change", async () => {
    const file = els.scanCookieFileInput.files?.[0];
    if (!file) return;
    try {
      const text = (await file.text()).trim();
      if (!text || !text.includes("=")) {
        showScanError(`Tệp "${file.name}" không chứa chuỗi cookie hợp lệ dạng ten=gia_tri.`);
        return;
      }
      state.pickedCookieText = text;
      state.pickedCookieName = file.name;
      state.useProjectCookieFile = null;
      showScanError("");
      updateCookieModeUI();
    } catch (err) {
      showScanError(`Không thể đọc tệp cookie "${file.name}": ${err.message}`);
    } finally {
      els.scanCookieFileInput.value = "";
    }
  });
  els.btnUseProjectCookie.addEventListener("click", () => {
    state.pickedCookieText = null;
    state.pickedCookieName = null;
    state.useProjectCookieFile = "cookie.txt";
    showScanError("");
    updateCookieModeUI();
  });
  els.btnClearCookieFile.addEventListener("click", () => {
    state.pickedCookieText = null;
    state.pickedCookieName = null;
    state.useProjectCookieFile = null;
    updateCookieModeUI();
  });
  els.btnToggleCookieVis.addEventListener("click", () => {
    const showing = els.scanCookieRaw.type === "text";
    els.scanCookieRaw.type = showing ? "password" : "text";
    els.btnToggleCookieVis.textContent = showing ? "Hiện" : "Ẩn";
    els.btnToggleCookieVis.setAttribute("aria-pressed", showing ? "false" : "true");
  });
  els.scanForm.querySelectorAll('input[name="mode"]').forEach((r) => {
    r.addEventListener("change", updateSubmitLabel);
  });
  els.scanForm.addEventListener("submit", handleScanSubmit);

  els.btnCancelScan.addEventListener("click", async () => {
    try {
      const job = await apiJson("/api/scan/cancel", { method: "POST" });
      renderJobStatus(job);
    } catch (err) {
      showScanError(err.message);
    }
  });

  window.addEventListener("popstate", () => {
    const params = new URLSearchParams(window.location.search);
    const view = params.get("view") === "scan" ? "scan" : "report";
    const rep = params.get("report");
    switchView(view, { pushHistory: false });
    if (view === "report" && rep && rep !== state.selectedFilename) {
      loadServerReport(rep, { pushHistory: false });
    }
  });
}

async function bootstrap() {
  initTheme();
  bindEvents();
  updateSubmitLabel();
  updateCookieModeUI();

  const urlParams = new URLSearchParams(window.location.search);
  const initialView = urlParams.get("view") === "scan" ? "scan" : "report";
  const initialReport = urlParams.get("report");
  switchView(initialView, { pushHistory: false });

  await Promise.all([
    fetchMeta(),
    fetchReportList({ autoOpenFilename: initialReport }),
    apiJson("/api/scan/status")
      .then((job) => {
        renderJobStatus(job);
        if (job.state === "running") startPolling();
      })
      .catch(() => {}),
  ]);
}

bootstrap();
