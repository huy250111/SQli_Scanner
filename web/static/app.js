import {
  createStatusGlyph,
  exportStandaloneSvg,
  renderLengthChart,
  renderTimingChart,
} from "/static/charts.js";

import { RequestInputState, serializeInputPayload } from "/static/inputs.js";
import {
  buildDiffUrl,
  createSerializedPoller,
  filterReports,
  maskSensitiveHeaders,
  parseBatchTargetsInput,
  renderBatchStatus,
  renderDiffResult,
  validateLocalReportFile,
} from "/static/batch_diff.js";

const requestInput = new RequestInputState();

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

const PHASE_ORDER = ["baseline", "error", "probe", "custom", "boolean", "union", "timing", "report"];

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
  scanPoller: null,
  batchPoller: null,
  historyQuery: "",
  historyStatusFilter: "all",
  diffOpen: false,
  pickedCookieText: null,
  pickedCookieName: null,
  useProjectCookieFile: null,
  activeModalChart: null,
  jobRunning: false,
  scanSubmitting: false,
  batchRunning: false,
  batchSubmitting: false,
};

// ==================== DOM REFS ====================
const els = {
  navReport: document.getElementById("nav-report"),
  navScan: document.getElementById("nav-scan"),
  viewReport: document.getElementById("view-report"),
  viewScan: document.getElementById("view-scan"),
  scopePill: document.getElementById("scope-pill"),

  btnRefreshReports: document.getElementById("btn-refresh-reports"),
  btnOpenLocal: document.getElementById("btn-open-local"),
  btnToggleDiff: document.getElementById("btn-toggle-diff"),
  localJsonInput: document.getElementById("local-json-input"),
  railMeta: document.getElementById("rail-meta"),
  historyDropdownWrap: document.getElementById("history-dropdown-wrap"),
  historyDropdownBtn: document.getElementById("history-dropdown-btn"),
  historyTriggerContent: document.getElementById("history-trigger-content"),
  historyDropdownPanel: document.getElementById("history-dropdown-panel"),
  historySearch: document.getElementById("history-search"),
  historyStatusFilter: document.getElementById("history-status-filter"),
  historyList: document.getElementById("history-list"),

  diffPanel: document.getElementById("diff-panel"),
  btnCloseDiff: document.getElementById("btn-close-diff"),
  diffBaseSelect: document.getElementById("diff-base-select"),
  diffTargetSelect: document.getElementById("diff-target-select"),
  btnRunDiff: document.getElementById("btn-run-diff"),
  diffStatusMsg: document.getElementById("diff-status-msg"),
  diffResultBox: document.getElementById("diff-result-box"),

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
  paramPanel: document.getElementById("param-panel"),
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
  scanSource: document.getElementById("scan-source"),
  requestImportControls: document.getElementById("request-import-controls"),
  scanRequestFile: document.getElementById("scan-request-file"),
  btnPickRequestFile: document.getElementById("btn-pick-request-file"),
  btnClearRequestFile: document.getElementById("btn-clear-request-file"),
  requestFileStatus: document.getElementById("request-file-status"),
  scanRequestScheme: document.getElementById("scan-request-scheme"),
  scanRequestCredentials: document.getElementById("scan-request-credentials"),
  btnPreviewRequest: document.getElementById("btn-preview-request"),
  requestPreviewStatus: document.getElementById("request-preview-status"),
  requestPreview: document.getElementById("request-preview"),
  scanUrl: document.getElementById("scan-url"),
  detectedParamsBox: document.getElementById("detected-params-box"),
  scanParamsManual: document.getElementById("scan-params-manual"),
  scanMethod: document.getElementById("scan-method"),
  scanLocation: document.getElementById("scan-location"),
  scanContentType: document.getElementById("scan-content-type"),
  scanDbms: document.getElementById("scan-dbms"),
  scanContext: document.getElementById("scan-context"),
  scanCsrf: document.getElementById("scan-csrf"),
  scanCsrfRotate: document.getElementById("scan-csrf-rotate"),
  scanPostFields: document.getElementById("scan-post-fields"),
  scanData: document.getElementById("scan-data"),
  scanHeaders: document.getElementById("scan-headers"),
  scanPayloads: document.getElementById("scan-payloads"),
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

  batchPanel: document.getElementById("batch-panel"),
  batchForm: document.getElementById("batch-form"),
  batchTargetsInput: document.getElementById("batch-targets-input"),
  batchMaxTotal: document.getElementById("batch-max-total"),
  batchPerTargetBudget: document.getElementById("batch-per-target-budget"),
  batchDelay: document.getElementById("batch-delay"),
  batchErrorBanner: document.getElementById("batch-error-banner"),
  btnStartBatch: document.getElementById("btn-start-batch"),
  btnCancelBatch: document.getElementById("btn-cancel-batch"),
  batchStateBadge: document.getElementById("batch-state-badge"),
  batchProgressLabel: document.getElementById("batch-progress-label"),
  batchProgressBar: document.getElementById("batch-progress-bar"),
  batchTargetsList: document.getElementById("batch-targets-list"),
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

// ==================== REPORT HISTORY ====================

function isDesktopRailLayout() {
  return window.matchMedia("(min-width: 1025px)").matches;
}

function setHistoryDropdownOpen(open) {
  els.historyDropdownBtn.setAttribute("aria-expanded", open ? "true" : "false");
  els.historyDropdownPanel.hidden = !open;
}

function updateHistoryTrigger() {
  els.historyTriggerContent.replaceChildren();

  const activeItem = !state.isLocalReport
    ? state.reports.find((r) => r.filename === state.selectedFilename)
    : null;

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
  const totalCount = state.reports.length;
  const filtered = filterReports(state.reports, {
    query: state.historyQuery,
    status: state.historyStatusFilter,
  });
  const isFiltered = Boolean(state.historyQuery.trim()) || state.historyStatusFilter !== "all";
  els.railMeta.textContent =
    totalCount > 0
      ? isFiltered
        ? `Hiển thị ${filtered.length} / ${totalCount} phiên quét`
        : `${totalCount} phiên quét trong results/`
      : "Chưa có tệp báo cáo nào trong results/";

  updateHistoryTrigger();

  if (totalCount === 0) {
    const note = document.createElement("p");
    note.className = "muted-note";
    note.textContent = "Chạy phiên quét mới hoặc bấm Mở JSON để xem báo cáo cục bộ.";
    els.historyList.appendChild(note);
    return;
  }

  if (filtered.length === 0) {
    const note = document.createElement("p");
    note.className = "muted-note";
    note.textContent = "Không có phiên quét nào khớp với bộ lọc lịch sử.";
    els.historyList.appendChild(note);
    return;
  }

  for (const item of filtered) {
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
      if (!isDesktopRailLayout()) {
        setHistoryDropdownOpen(false);
      }
      loadServerReport(item.filename, { pushHistory: true });
    });
    els.historyList.appendChild(a);
  }
}

async function fetchReportList({ autoOpenFilename = null, skipAutoOpen = false } = {}) {
  els.railMeta.textContent = "Đang tải danh sách...";
  try {
    const data = await apiJson("/api/reports");
    state.reports = data.reports || [];
    renderHistoryList();
    populateDiffSelectors();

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

    if (skipAutoOpen) return;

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
  if (state.view === "report") {
    if (pushHistory) {
      syncUrl("report", filename);
    } else {
      syncUrl("report", filename, { replace: true });
    }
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

async function openServerReportFromScan(filename) {
  if (!filename) return;
  state.isLocalReport = false;
  switchView("report", { pushHistory: false });
  await loadServerReport(filename, { pushHistory: true });
  await fetchReportList({ autoOpenFilename: filename, skipAutoOpen: true });
}

// ==================== LOCAL JSON UPLOAD ====================

function handleLocalJsonFile(file) {
  if (!file) return;
  try {
    validateLocalReportFile(file);
  } catch (err) {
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
    return;
  }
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

  renderParamTabs(summaries);
  renderActiveParameter(detail);
}

function renderParamTabs(summaries) {
  const { paramTabs, paramPanel } = els;
  paramTabs.replaceChildren();
  paramTabs.hidden = summaries.length < 2;
  if (paramTabs.hidden) {
    paramPanel.removeAttribute("role");
    paramPanel.removeAttribute("tabindex");
    paramPanel.setAttribute("aria-labelledby", "verdict-heading");
    return;
  }

  paramPanel.setAttribute("role", "tabpanel");
  paramPanel.tabIndex = 0;
  summaries.forEach((summary, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = `param-tab-${idx}`;
    btn.className = "param-tab";
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-controls", paramPanel.id);
    const name = document.createElement("span");
    name.textContent = summary.parameter;
    const badge = document.createElement("span");
    fillStatusBadge(badge, summary.status, { compact: true });
    btn.append(name, badge);
    btn.addEventListener("click", () => selectParamTab(idx));
    btn.addEventListener("keydown", (event) => {
      if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      const count = summaries.length;
      let next;
      switch (event.key) {
        case "ArrowLeft": next = (idx + count - 1) % count; break;
        case "ArrowRight": next = (idx + 1) % count; break;
        case "Home": next = 0; break;
        case "End": next = count - 1; break;
        default: return;
      }
      event.preventDefault();
      selectParamTab(next);
    });
    paramTabs.appendChild(btn);
  });
  syncParamTabs();
}

function syncParamTabs() {
  for (const [idx, tab] of Array.from(els.paramTabs.children).entries()) {
    const selected = idx === state.activeParamIndex;
    tab.tabIndex = selected ? 0 : -1;
    tab.setAttribute("aria-selected", String(selected));
    if (selected) els.paramPanel.setAttribute("aria-labelledby", tab.id);
  }
}

function selectParamTab(idx) {
  if (idx !== state.activeParamIndex) {
    state.activeParamIndex = idx;
    state.techFilter = "all";
    state.searchQuery = "";
    state.highlightedObsIdx = null;
    state.expandedObsIndices.clear();
    els.obsSearch.value = "";
    syncParamTabs();
    renderActiveParameter(state.activeDetail);
  }
  els.paramTabs.children[idx].focus();
}

function renderActiveParameter(detail) {
  const summaries = detail.report.summaries || [];
  const baseline = detail.report.baseline || {};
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

      const meter = document.createElement("progress");
      meter.className = `sim-progress${pct < 95 ? " sim-progress-warn" : ""}`;
      meter.max = 100;
      meter.value = Number(pct.toFixed(1));
      meter.setAttribute("aria-hidden", "true");

      grp.append(txt, meter);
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

  const countsByTech = { error: 0, probe: 0, boolean: 0, union: 0, timing: 0, custom: 0 };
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

  // 2. Probe (Auth / Stacked)
  if (countsByTech.probe > 0 || ev.probe) {
    const probeCount = countsByTech.probe || Number(ev.probe?.count || 0);
    const probeErrors = Number(ev.probe?.errors || 0);
    const probeStatusDiffs = Number(ev.probe?.status_diffs || 0);
    if (probeErrors > 0) {
      rows.push([
        "Probe (Auth / Stacked)",
        String(probeCount),
        probeErrors >= 2 ? "signal-hit" : "signal-warn",
        `Lỗi SQL mới (${probeErrors} ca)`,
        `Nhóm probe ghi nhận ${probeErrors} ca lỗi SQL mới và ${probeStatusDiffs} ca khác biệt mã HTTP.`,
      ]);
    } else if (probeStatusDiffs > 0) {
      rows.push([
        "Probe (Auth / Stacked)",
        String(probeCount),
        "signal-warn",
        `Khác biệt HTTP (${probeStatusDiffs} ca)`,
        `Nhóm probe ghi nhận ${probeStatusDiffs} ca thay đổi mã trạng thái HTTP so với baseline.`,
      ]);
    } else {
      rows.push([
        "Probe (Auth / Stacked)",
        String(probeCount),
        "signal-clean",
        "Không phát hiện",
        "Nhóm probe (auth/stacked) không tạo lỗi SQL mới hay khác biệt trạng thái.",
      ]);
    }
  }

  // 3. Boolean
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

  // 5. Payload tùy chỉnh (chỉ hiện khi phiên có dùng)
  if (countsByTech.custom > 0) {
    const customIds = Object.values(ev.new_errors || {})
      .flat()
      .filter((id) => String(id).startsWith("custom_"));
    if (customIds.length > 0) {
      rows.push([
        "Tùy chỉnh (Payload tự nhập)",
        String(countsByTech.custom),
        customIds.length >= 2 ? "signal-hit" : "signal-warn",
        `Lỗi SQL mới (${customIds.length} payload)`,
        `${customIds.join(", ")}. Payload lỗi mới so với baseline.`,
      ]);
    } else {
      rows.push([
        "Tùy chỉnh (Payload tự nhập)",
        String(countsByTech.custom),
        "signal-clean",
        "Không phát hiện",
        "Payload tự nhập không tạo mẫu lỗi DBMS mới so với baseline.",
      ]);
    }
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
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    row.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "center" });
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
  const counts = { all: observations.length, error: 0, probe: 0, boolean: 0, union: 0, timing: 0, custom: 0 };
  for (const o of observations) {
    if (Object.hasOwn(counts, o.technique)) counts[o.technique] += 1;
  }

  const options = [
    ["all", `Tất cả (${counts.all})`],
    ["error", `Error (${counts.error})`],
    ["probe", `Probe (${counts.probe})`],
    ["boolean", `Boolean (${counts.boolean})`],
    ["union", `Union (${counts.union})`],
    ["timing", `Timing (${counts.timing})`],
  ];
  if (counts.custom > 0) {
    options.push(["custom", `Tùy chỉnh (${counts.custom})`]);
  }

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
      const s = detail?.report?.summaries?.[state.activeParamIndex];
      if (detail && s) {
        renderObservationsTable(s, detail.report.baseline, detail.timing_threshold_default);
      }
    });
    els.techFilterGroup.appendChild(btn);
  }
}

function getObservationMethod(obs) {
  const raw = obs.response?.method || obs.evidence?.method || state.meta?.allowed_methods?.[0] || "GET";
  return String(raw).toUpperCase();
}

const LOCATION_LABELS = {
  query: "tham số query",
  form: "trường form",
  json: "trường JSON",
  jsonptr: "JSON Pointer",
  multipart: "trường multipart",
  header: "header HTTP",
  cookie: "cookie HTTP",
  path: "phân đoạn đường dẫn (path)",
};

function getObservationLocation(obs) {
  const ev = obs.evidence || {};
  if (ev.location) return String(ev.location);
  if (typeof obs.parameter === "string" && obs.parameter.includes(":")) {
    const prefix = obs.parameter.split(":")[0];
    if (Object.hasOwn(LOCATION_LABELS, prefix)) return prefix;
  }
  if (obs.response?.method === "POST" && typeof obs.parameter === "string" && obs.parameter.includes(":")) {
    return obs.parameter.split(":")[0];
  }
  return "query";
}

function buildObservationEvidenceLog(obs, summary, baseline, threshold) {
  const resp = obs.response || {};
  const ev = obs.evidence || {};
  const evSum = summary.evidence_summary || {};
  const param = obs.parameter || summary.parameter || "(không rõ)";
  const method = getObservationMethod(obs);
  const location = getObservationLocation(obs);
  const context = String(ev.context || "auto");
  const locationLabel = LOCATION_LABELS[location] || "tham số query";
  const contextNote = context !== "auto" ? `; ngữ cảnh payload: ${context}` : "";
  const len = Number(resp.response_length || 0);
  const baseLen = Number(baseline?.median_response_length || 0);
  const deltaLen = Math.round(len - baseLen);
  const rTime = Number(resp.response_time || 0);
  const baseMed = Number(baseline?.median_time || 0);
  const payload = String(ev.payload || "");
  const excerpt = typeof ev.response_excerpt === "string" ? ev.response_excerpt.trim() : "";

  let flagged = false;
  let signalTag = "Không có dấu hiệu bất thường";
  const matchedDbms = [];

  if (obs.technique === "error" || obs.technique === "custom") {
    const newErrors = evSum.new_errors || {};
    for (const [dbms, tids] of Object.entries(newErrors)) {
      if (Array.isArray(tids) && tids.includes(obs.test_id)) {
        matchedDbms.push(dbms);
      }
    }
    if (matchedDbms.length > 0) {
      flagged = true;
      signalTag = `Khớp lỗi SQL mới (${matchedDbms.map((d) => d.toUpperCase()).join(", ")})`;
    }
  } else if (obs.technique === "probe") {
    const newErrors = evSum.new_errors || {};
    for (const [dbms, tids] of Object.entries(newErrors)) {
      if (Array.isArray(tids) && tids.includes(obs.test_id)) {
        matchedDbms.push(dbms);
      }
    }
    const baseCodes = Array.isArray(baseline?.status_codes) ? baseline.status_codes : [];
    const statusDiff =
      Boolean(ev.status_diff) ||
      (resp.status_code !== null &&
        resp.status_code !== undefined &&
        baseCodes.length > 0 &&
        !baseCodes.includes(resp.status_code));
    if (matchedDbms.length > 0) {
      flagged = true;
      signalTag = `Probe khớp lỗi SQL mới (${matchedDbms.map((d) => d.toUpperCase()).join(", ")})`;
    } else if (statusDiff) {
      flagged = true;
      signalTag = `Probe khác biệt mã HTTP (HTTP ${resp.status_code ?? "ERR"})`;
    } else {
      signalTag = "Probe không có dấu hiệu bất thường";
    }
  } else if (obs.technique === "boolean") {
    const bInfo = evSum.boolean;
    if (bInfo && bInfo.consistent > 0) {
      flagged = true;
      const pct = Math.round(Number(bInfo.ratio || 0) * 100);
      signalTag = `Sai khác Boolean (${bInfo.consistent}/${bInfo.total_rounds} vòng, ${pct}%)`;
    }
  } else if (obs.technique === "union") {
    const hits = Array.isArray(evSum.union?.hits) ? evSum.union.hits : [];
    if (hits.includes(obs.test_id)) {
      flagged = true;
      signalTag = `Canary UNION xuất hiện (cột ${ev.columns ?? "?"})`;
    }
  } else if (obs.technique === "timing") {
    const tCase = evSum.timing?.per_case?.[obs.test_id];
    if (rTime > threshold || Boolean(tCase?.unusual)) {
      flagged = true;
      signalTag = `Vượt ngưỡng độ trễ (${fmtLatency(threshold)})`;
    }
  }

  // Reconstruct raw HTTP Request & Response strings for the "Request / Response" disclosure
  let reqLines = [`${method} ${resp.url || "/"} HTTP/1.1`];
  if (resp.url) {
    try {
      const u = new URL(resp.url);
      reqLines = [
        `${method} ${u.pathname}${u.search} HTTP/1.1`,
        `Host: ${u.host}`,
        `User-Agent: sqli-scanner/1.0 (lab-only)`,
        `Accept: */*`,
      ];
    } catch {
      // keep raw URL fallback
    }
  }

  const statusLine =
    resp.status_code !== null && resp.status_code !== undefined
      ? `HTTP/1.1 ${resp.status_code}`
      : `HTTP ERROR: ${resp.error || "connection failed"}`;
  const respLines = [statusLine];
  const headers = maskSensitiveHeaders(resp.headers || {});
  for (const [hk, hv] of Object.entries(headers)) {
    respLines.push(`${hk}: ${hv}`);
  }
  respLines.push("");
  if (excerpt) {
    respLines.push(excerpt);
  } else if (resp.error) {
    respLines.push(`[Lỗi kết nối] ${resp.error}`);
  } else {
    respLines.push(
      `[Không lưu nguyên văn HTML thô | SHA-256 body_hash: ${resp.body_hash || "N/A"}, Content-Length: ${len} bytes]`
    );
  }

  return {
    flagged,
    signalTag,
    matchedDbms,
    param,
    method,
    location,
    locationLabel,
    context,
    payload,
    excerpt,
    len,
    baseLen,
    deltaLen,
    rTime,
    baseMed,
    rawRequest: reqLines.join("\n"),
    rawResponse: respLines.join("\n"),
  };
}

function renderEvidenceContent(container, obs, summary, evidenceLog, threshold) {
  const prose = document.createElement("p");
  prose.className = "evidence-prose";

  const payloadCode = document.createElement("code");
  payloadCode.className = `ev-payload-pill${evidenceLog.flagged ? "" : " ev-payload-clean"}`;
  payloadCode.textContent = evidenceLog.payload || "(rỗng)";

  const paramStrong = document.createElement("strong");
  paramStrong.textContent = evidenceLog.param;

  const ev = obs.evidence || {};
  const evSum = summary.evidence_summary || {};
  const resp = obs.response || {};

  if ((obs.technique === "error" || obs.technique === "custom") && evidenceLog.flagged) {
    const dbmsText = evidenceLog.matchedDbms.map((d) => d.toUpperCase()).join(", ");
    prose.append(
      document.createTextNode("Chèn giá trị "),
      payloadCode,
      document.createTextNode(` vào ${evidenceLog.locationLabel} `),
      paramStrong,
      document.createTextNode(` đã sinh ra lỗi ${dbmsText} trong HTTP response:`)
    );
    container.appendChild(prose);

    if (evidenceLog.excerpt) {
      const ex = document.createElement("code");
      ex.className = "ev-response-excerpt";
      ex.textContent = evidenceLog.excerpt;
      container.appendChild(ex);
    } else {
      const note = document.createElement("p");
      note.className = "ev-missing-note";
      note.textContent = `Báo cáo này được quét trước khi bật lưu trích đoạn HTTP response (phản hồi giảm từ ${Math.round(evidenceLog.baseLen)} B xuống ${evidenceLog.len} B, SHA-256: ${resp.body_hash || "N/A"}). Hãy chạy lại quét mới để hiển thị nguyên văn đoạn lỗi từ HTTP response.`;
      container.appendChild(note);
    }
  } else if (obs.technique === "probe" && evidenceLog.flagged) {
    if (evidenceLog.matchedDbms.length > 0) {
      const dbmsText = evidenceLog.matchedDbms.map((d) => d.toUpperCase()).join(", ");
      prose.append(
        document.createTextNode("Mẫu Probe (Auth / Stacked) "),
        payloadCode,
        document.createTextNode(` vào ${evidenceLog.locationLabel} `),
        paramStrong,
        document.createTextNode(` đã sinh ra lỗi SQL mới (${dbmsText}) trong HTTP response:`)
      );
    } else {
      prose.append(
        document.createTextNode("Mẫu Probe (Auth / Stacked) "),
        payloadCode,
        document.createTextNode(` vào ${evidenceLog.locationLabel} `),
        paramStrong,
        document.createTextNode(
          ` ghi nhận khác biệt mã trạng thái HTTP (${resp.status_code ?? "ERR"}, độ dài ${evidenceLog.len} B, chênh ${evidenceLog.deltaLen >= 0 ? "+" : ""}${evidenceLog.deltaLen} B).`
        )
      );
    }
    container.appendChild(prose);
    if (evidenceLog.excerpt) {
      const ex = document.createElement("code");
      ex.className = "ev-response-excerpt";
      ex.textContent = evidenceLog.excerpt;
      container.appendChild(ex);
    }
  } else if (obs.technique === "union" && evidenceLog.flagged) {
    const canaryCode = document.createElement("code");
    canaryCode.className = "ev-payload-pill ev-payload-clean";
    canaryCode.textContent = ev.canary || "canary";
    prose.append(
      document.createTextNode("Chèn giá trị "),
      payloadCode,
      document.createTextNode(` vào ${evidenceLog.locationLabel} `),
      paramStrong,
      document.createTextNode(` đã làm xuất hiện chuỗi canary `),
      canaryCode,
      document.createTextNode(` (cột ${ev.columns ?? "?"}) trong HTTP response:`)
    );
    container.appendChild(prose);

    if (evidenceLog.excerpt) {
      const ex = document.createElement("code");
      ex.className = "ev-response-excerpt ev-response-excerpt-union";
      ex.textContent = evidenceLog.excerpt;
      container.appendChild(ex);
    } else {
      const note = document.createElement("p");
      note.className = "ev-missing-note";
      note.textContent = `Báo cáo cũ chưa lưu trích đoạn HTTP response (độ dài ${evidenceLog.len} B, lệch ${evidenceLog.deltaLen >= 0 ? "+" : ""}${evidenceLog.deltaLen} B so với nền). Hãy chạy lại quét mới để hiển thị nguyên văn đoạn chứa canary.`;
      container.appendChild(note);
    }
  } else if (obs.technique === "boolean" && evidenceLog.flagged) {
    const bInfo = evSum.boolean;
    const simNote =
      typeof ev.sim_to_baseline === "number"
        ? `, độ tương đồng nền ${(ev.sim_to_baseline * 100).toFixed(1)}%`
        : "";
    prose.append(
      document.createTextNode("Chèn giá trị "),
      payloadCode,
      document.createTextNode(" (nhánh "),
      document.createTextNode(`${ev.branch || "?"} vòng ${ev.round ?? obs.iteration}`),
      document.createTextNode(`) vào ${evidenceLog.locationLabel} `),
      paramStrong,
      document.createTextNode(
        ` ghi nhận sai khác phản hồi có hệ thống (${bInfo.consistent}/${bInfo.total_rounds} vòng nhất quán; độ dài ${evidenceLog.len} B, chênh ${evidenceLog.deltaLen >= 0 ? "+" : ""}${evidenceLog.deltaLen} B${simNote}).`
      )
    );
    container.appendChild(prose);
  } else if (obs.technique === "timing" && evidenceLog.flagged) {
    const timePill = document.createElement("code");
    timePill.className = "ev-payload-pill";
    timePill.textContent = fmtLatency(evidenceLog.rTime);
    prose.append(
      document.createTextNode("Chèn giá trị "),
      payloadCode,
      document.createTextNode(` vào ${evidenceLog.locationLabel} `),
      paramStrong,
      document.createTextNode(" tạo ra độ trễ HTTP response "),
      timePill,
      document.createTextNode(
        ` (vượt ngưỡng cảnh báo ${fmtLatency(threshold)}, chênh +${fmtLatency(Math.max(0, evidenceLog.rTime - evidenceLog.baseMed))} so với nền ${fmtLatency(evidenceLog.baseMed)}).`
      )
    );
    container.appendChild(prose);
  } else {
    prose.append(
      document.createTextNode("Chèn giá trị "),
      payloadCode,
      document.createTextNode(` vào ${evidenceLog.locationLabel} `),
      paramStrong,
      document.createTextNode(
        ` không ghi nhận lỗi SQL hay dấu hiệu bất thường trong HTTP response (HTTP ${resp.status_code ?? "ERR"}, độ dài ${evidenceLog.len} B, thời gian ${fmtLatency(evidenceLog.rTime)}).`
      )
    );
    container.appendChild(prose);
  }

  // Bổ sung dòng ngữ cảnh kỹ thuật của điểm chèn (method/location/context)
  const metaLine = document.createElement("p");
  metaLine.className = "ev-missing-note";
  metaLine.textContent = `Điểm chèn: ${evidenceLog.locationLabel} (${evidenceLog.location}) · Phương thức: ${evidenceLog.method} · Ngữ cảnh payload: ${evidenceLog.context}`;
  container.appendChild(metaLine);

  // Collapsible "Request / Response" raw HTTP viewer (matching reference screenshot)
  const details = document.createElement("details");
  details.className = "req-resp-details";
  const summaryEl = document.createElement("summary");
  summaryEl.className = "req-resp-summary";
  summaryEl.textContent = "Request / Response";

  const grid = document.createElement("div");
  grid.className = "req-resp-grid";

  const reqPane = document.createElement("div");
  reqPane.className = "req-resp-pane";
  const reqLbl = document.createElement("span");
  reqLbl.className = "req-resp-label";
  reqLbl.textContent = "HTTP Request — Bản tái dựng từ metadata (không phải wire capture)";
  const reqPre = document.createElement("pre");
  reqPre.className = "req-resp-pre";
  reqPre.textContent = evidenceLog.rawRequest;
  reqPane.append(reqLbl, reqPre);

  const respPane = document.createElement("div");
  respPane.className = "req-resp-pane";
  const respLbl = document.createElement("span");
  respLbl.className = "req-resp-label";
  respLbl.textContent = "HTTP Response (header nhạy cảm đã che)";
  const respPre = document.createElement("pre");
  respPre.className = "req-resp-pre";
  respPre.textContent = evidenceLog.rawResponse;
  respPane.append(respLbl, respPre);

  grid.append(reqPane, respPane);
  details.append(summaryEl, grid);
  container.appendChild(details);
}

function buildVulnerabilityDescription(obs, summary, evidenceLog, threshold) {
  const status = summary.status;
  const hasPotential = status === "likely" || status === "potential" || evidenceLog.flagged;
  if (!hasPotential) return null;

  const param = obs.parameter || summary.parameter || "tham số đầu vào";
  const method = getObservationMethod(obs);
  const evSum = summary.evidence_summary || {};
  const isLikely = status === "likely";

  if (obs.technique === "error") {
    const dbmsList =
      evidenceLog.matchedDbms.length > 0
        ? evidenceLog.matchedDbms.map((d) => d.toUpperCase()).join(", ")
        : Object.keys(evSum.new_errors || {}).map((d) => d.toUpperCase()).join(", ") || "CSDL";
    return {
      isLikely,
      title: `Error-based SQL Injection (CWE-89) trên tham số "${param}" (${method})`,
      description: `Tham số query "${param}" được ghép trực tiếp vào câu truy vấn SQL mà chưa tách biệt dữ liệu và cú pháp. Khi gửi ký tự đặc biệt (${obs.evidence?.payload || "1'"}), ứng dụng trả về thông báo lỗi mới từ ${dbmsList} không xuất hiện ở mẫu nền.`,
      impact: `Kẻ tấn công có thể lợi dụng thông báo lỗi CSDL để dò cấu trúc bảng, tên cột, phiên bản hệ quản trị và tiến tới trích xuất hoặc sửa đổi dữ liệu trái phép.`,
      remediation: `Sử dụng truy vấn tham số hóa (Prepared Statements / PDO hoặc mysqli bind parameter), kiểm tra kiểu dữ liệu chặt ở phía máy chủ và tắt hiển thị thông báo lỗi SQL chi tiết ra phản hồi HTTP.`,
    };
  }

  if (obs.technique === "union") {
    const cols = evSum.union?.column_counts?.length
      ? `[${evSum.union.column_counts.join(", ")}]`
      : String(obs.evidence?.columns || "phát hiện được");
    return {
      isLikely,
      title: `UNION-based SQL Injection (CWE-89) trên tham số "${param}" (${method})`,
      description: `Tham số "${param}" cho phép chèn mệnh đề UNION SELECT tương thích với số cột ${cols} của truy vấn gốc, khiến chuỗi canary kiểm chứng xuất hiện trực tiếp trong nội dung trả về ngoài vùng phản chiếu payload.`,
      impact: `Khi xác nhận trên thực tế, kẻ tấn công có thể nối thêm truy vấn để đọc dữ liệu từ các bảng khác trong cơ sở dữ liệu ngay trên giao diện phản hồi.`,
      remediation: `Áp dụng Prepared Statements cho toàn bộ truy vấn nhận tham số từ người dùng, ép kiểu chặt (ví dụ số nguyên) nếu tham số là định danh và giới hạn đặc quyền tài khoản CSDL theo nguyên tắc tối thiểu (Least Privilege).`,
    };
  }

  if (obs.technique === "boolean") {
    const bInfo = evSum.boolean;
    const ratioText = bInfo
      ? `${bInfo.consistent}/${bInfo.total_rounds} vòng đối chứng`
      : "các cặp điều kiện Đúng/Sai";
    return {
      isLikely,
      title: `Boolean-based Blind SQL Injection (CWE-89) trên tham số "${param}" (${method})`,
      description: `Đối chứng cặp điều kiện logic Đúng/Sai trên tham số "${param}" ghi nhận sai khác cấu trúc phản hồi có hệ thống qua ${ratioText}, cho thấy biểu thức SQL trong giá trị tham số có khả năng đang được thực thi.`,
      impact: `Ngay cả khi ứng dụng không hiển thị lỗi SQL trực tiếp, kẻ tấn công vẫn có thể đặt các truy vấn đúng/sai lặp lại để suy luận từng ký tự dữ liệu nhạy cảm.`,
      remediation: `Chuyển sang Prepared Statements / ORM tham số hóa, đồng thời ràng buộc allowlist đối với các giá trị tham số đầu vào hợp lệ.`,
    };
  }

  if (obs.technique === "probe") {
    const dbmsList =
      evidenceLog.matchedDbms.length > 0
        ? evidenceLog.matchedDbms.map((d) => d.toUpperCase()).join(", ")
        : Object.keys(evSum.new_errors || {}).map((d) => d.toUpperCase()).join(", ");
    return {
      isLikely,
      title: `Tín hiệu Probe SQLi (Auth / Stacked, CWE-89) trên tham số "${param}" (${method})`,
      description: dbmsList
        ? `Mẫu Probe (${obs.evidence?.payload || "probe"}) trên tham số "${param}" kích hoạt thông báo lỗi SQL mới (${dbmsList}) không có trong baseline.`
        : `Mẫu Probe (${obs.evidence?.payload || "probe"}) trên tham số "${param}" làm thay đổi mã trạng thái hoặc cấu trúc phản hồi HTTP so với baseline.`,
      impact: `Nếu đầu vào can thiệp trực tiếp vào mệnh đề điều kiện hoặc cho phép ghép lệnh SQL, kẻ tấn công có thể vượt qua xác thực hoặc thực thi câu lệnh ngoài ý muốn.`,
      remediation: `Sử dụng Prepared Statements / truy vấn tham số hóa, vô hiệu hóa multi-statement nếu không cần thiết và kiểm tra chặt kiểu dữ liệu đầu vào.`,
    };
  }

  if (obs.technique === "custom") {
    return {
      isLikely,
      title: `Tín hiệu từ test-input tùy chỉnh (CWE-89) trên tham số "${param}" (${method})`,
      description: `Giá trị tùy chỉnh (${obs.evidence?.payload || "custom"}) gửi tới "${param}" làm phát sinh mẫu lỗi CSDL mới không xuất hiện ở baseline.`,
      impact: `Cho thấy đầu vào người dùng có thể tác động tới cú pháp truy vấn SQL ở phía máy chủ.`,
      remediation: `Áp dụng truy vấn tham số hóa (Prepared Statements), kiểm tra đầu vào theo allowlist và ẩn thông báo lỗi SQL chi tiết.`,
    };
  }

  if (obs.technique === "timing") {
    return {
      isLikely: false,
      title: `Cảnh báo trễ phản hồi bất thường (nghi ngờ Time-based SQLi, CWE-89) trên "${param}" (${method})`,
      description: `Mẫu thử chứa hàm trễ (${obs.evidence?.payload || "SLEEP"}) trên tham số "${param}" tạo ra độ trễ vượt ngưỡng thống kê ${fmtLatency(threshold)}. Phiên bản V1 chỉ ghi nhận ở mức giám sát độ trễ và chưa tự kết luận lỗ hổng tuyệt đối.`,
      impact: `Nếu nguyên nhân trễ xuất phát từ việc DBMS thực thi hàm trễ do người dùng chèn vào, kẻ tấn công có thể khai thác Time-based Blind SQL Injection để trích xuất dữ liệu theo thời gian phản hồi.`,
      remediation: `Kiểm chứng thủ công trong phòng lab để loại trừ nhiễu mạng/tải máy chủ, đồng thời sử dụng Prepared Statements và thiết lập giới hạn thời gian thực thi truy vấn.`,
    };
  }

  return null;
}

function handleObsSearchInput() {
  state.searchQuery = els.obsSearch.value;
  const summaries = state.activeDetail?.report?.summaries;
  if (!Array.isArray(summaries) || summaries.length === 0) return;
  const s = summaries[state.activeParamIndex];
  if (!s) return;
  renderObservationsTable(
    s,
    state.activeDetail.report.baseline,
    state.activeDetail.timing_threshold_default
  );
}

function renderObservationsTable(summary, baseline, defaultThreshold) {
  if (!summary) {
    els.obsTableBody.replaceChildren();
    els.obsEmptyFilter.hidden = false;
    return;
  }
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
    const paramName = obs.parameter || summary.parameter || "";
    const methodName = getObservationMethod(obs);
    if (q) {
      const hay = `${obs.test_id} ${obs.technique} ${methodName} ${paramName} ${payload} ${obs.evidence?.name || ""} ${getObservationLocation(obs)} ${obs.evidence?.context || ""}`.toLowerCase();
      if (!hay.includes(q)) return;
    }

    visibleCount += 1;
    const resp = obs.response || {};
    const len = Number(resp.response_length || 0);
    const delta = Math.round(len - baseLen);
    const rTime = Number(resp.response_time || 0);
    const isSlow = rTime > threshold;
    const isExpanded = state.expandedObsIndices.has(idx);
    const evidenceLog = buildObservationEvidenceLog(obs, summary, baseline, threshold);

    const tr = document.createElement("tr");
    tr.dataset.obsIndex = String(idx);
    if (state.highlightedObsIdx === idx) tr.classList.add("obs-row-highlighted");
    if (evidenceLog.flagged || isSlow || Math.abs(delta) > Math.max(250, baseLen * 0.25)) {
      tr.classList.add("obs-row-anomaly");
    }

    const tdTech = document.createElement("td");
    tdTech.dataset.label = "Kỹ thuật";
    const techTag = document.createElement("span");
    techTag.className = "tech-tag";
    techTag.textContent = obs.technique;
    tdTech.appendChild(techTag);

    const locationName = getObservationLocation(obs);
    const tdMethod = document.createElement("td");
    tdMethod.dataset.label = "Method";
    const methodTag = document.createElement("span");
    methodTag.className = "method-tag";
    methodTag.textContent = `${methodName} · ${locationName}`;
    methodTag.title = `Phương thức ${methodName} · điểm chèn ${locationName} · ngữ cảnh ${obs.evidence?.context || "auto"}`;
    tdMethod.appendChild(methodTag);

    const tdParam = document.createElement("td");
    tdParam.dataset.label = "Vulnerable Parameter";
    const paramTag = document.createElement("span");
    let paramClass = "vuln-param-tag";
    if (summary.status === "likely" && evidenceLog.flagged) {
      paramClass += " vuln-param-flagged";
    } else if (summary.status === "potential" || evidenceLog.flagged) {
      paramClass += " vuln-param-potential";
    }
    paramTag.className = paramClass;
    paramTag.textContent = paramName || "(trống)";
    paramTag.title = `Query parameter: ${paramName}`;
    tdParam.appendChild(paramTag);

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
    const lenValue = document.createElement("span");
    lenValue.className = "obs-len-value";
    const deltaSign = delta > 0 ? "+" : "";
    const deltaSpan = document.createElement("span");
    if (delta < -200) deltaSpan.className = "delta-neg";
    else if (delta > 200) deltaSpan.className = "delta-pos";
    deltaSpan.textContent = ` (${deltaSign}${delta})`;
    lenValue.append(document.createTextNode(fmtBytes(len)), deltaSpan);
    tdLen.appendChild(lenValue);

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

    tr.append(tdTech, tdMethod, tdParam, tdId, tdPayload, tdStatus, tdLen, tdTime, tdAction);
    els.obsTableBody.appendChild(tr);

    if (isExpanded) {
      const dtr = document.createElement("tr");
      dtr.className = "detail-row";
      const dtd = document.createElement("td");
      dtd.colSpan = 9;

      const dl = document.createElement("dl");
      dl.className = "detail-grid";

      const detailItems = [
        ["Method / Parameter", `${methodName} / ?${paramName}=...`],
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

      // Evidence (trích từ HTTP Response + Request/Response)
      const evBox = document.createElement("div");
      evBox.className = `evidence-box${evidenceLog.flagged ? " evidence-box-flagged" : ""}`;
      const evHead = document.createElement("div");
      evHead.className = "detail-subhead";
      const evTitle = document.createElement("strong");
      evTitle.textContent = "Evidence";
      const evChip = document.createElement("span");
      evChip.className = `signal-chip ${evidenceLog.flagged ? "signal-hit" : "signal-clean"}`;
      evChip.textContent = evidenceLog.signalTag;
      evHead.append(evTitle, evChip);
      evBox.appendChild(evHead);
      renderEvidenceContent(evBox, obs, summary, evidenceLog, threshold);
      dtd.appendChild(evBox);

      // Conditional Vulnerability Description when potential/likely
      const vulnDesc = buildVulnerabilityDescription(obs, summary, evidenceLog, threshold);
      if (vulnDesc) {
        const vBox = document.createElement("div");
        vBox.className = `vuln-desc-box${vulnDesc.isLikely ? "" : " vuln-desc-potential"}`;
        const vHead = document.createElement("div");
        vHead.className = "detail-subhead";
        const vTitle = document.createElement("strong");
        vTitle.textContent = `Mô tả lỗ hổng: ${vulnDesc.title}`;
        const vTag = document.createElement("span");
        vTag.className = `signal-chip ${vulnDesc.isLikely ? "signal-hit" : "signal-warn"}`;
        vTag.textContent = vulnDesc.isLikely ? "Mức khả năng cao (likely)" : "Mức tiềm năng (potential)";
        vHead.append(vTitle, vTag);

        const vBody = document.createElement("div");
        vBody.className = "vuln-desc-list";

        const pDesc = document.createElement("p");
        const bDesc = document.createElement("strong");
        bDesc.textContent = "Cơ chế ghi nhận: ";
        pDesc.append(bDesc, document.createTextNode(vulnDesc.description));

        const pImpact = document.createElement("p");
        const bImpact = document.createElement("strong");
        bImpact.textContent = "Ảnh hưởng tiềm ẩn: ";
        pImpact.append(bImpact, document.createTextNode(vulnDesc.impact));

        const pRem = document.createElement("p");
        const bRem = document.createElement("strong");
        bRem.textContent = "Hướng khắc phục: ";
        pRem.append(bRem, document.createTextNode(vulnDesc.remediation));

        vBody.append(pDesc, pImpact, pRem);
        vBox.append(vHead, vBody);
        dtd.appendChild(vBox);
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
      els.scanMaxRequests.value = String(meta.defaults.max_requests ?? 300);
      els.scanDelay.value = String(meta.defaults.delay ?? 0.3);
      els.scanTimeout.value = String(meta.defaults.timeout ?? 10);
      if (els.scanMethod) els.scanMethod.value = meta.defaults.method || "GET";
      if (els.scanLocation) els.scanLocation.value = meta.defaults.default_location || "query";
      if (els.scanContentType) els.scanContentType.value = meta.defaults.content_type || "form";
      if (els.scanDbms) els.scanDbms.value = meta.defaults.dbms || "auto";
      if (els.scanContext) els.scanContext.value = meta.defaults.context || "auto";
      if (els.scanCsrfRotate && typeof meta.defaults.csrf_rotate === "boolean") {
        els.scanCsrfRotate.checked = meta.defaults.csrf_rotate;
      }
      if (els.batchMaxTotal && typeof meta.max_batch_total_requests === "number") {
        els.batchMaxTotal.max = String(meta.max_batch_total_requests);
      }
      if (typeof syncScanMethodUI === "function") syncScanMethodUI();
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
      ["Vị trí chèn", (meta.injection_locations || ["query"]).join(", ")],
      ["Hồ sơ DBMS", (meta.payload_profiles || ["auto"]).join(", ")],
      ["Ngữ cảnh payload", (meta.payload_contexts || ["auto"]).join(", ")],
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

function getSelectedScanParams() {
  const checked = Array.from(
    els.detectedParamsBox.querySelectorAll('input[name="detected_param"]:checked')
  ).map(input => input.value);
  if (requestInput.source === "import") return checked;
  const manual = els.scanParamsManual.value.split(",").map(value => value.trim()).filter(Boolean);
  return manual.length ? [...new Set(manual)] : checked;
}

function resetRequestPreviewUI() {
  els.scanParamsManual.value = "";
  els.detectedParamsBox.replaceChildren();
  const note = document.createElement("span");
  note.className = "muted-note";
  note.textContent = requestInput.source === "import"
    ? "Xem trước request rồi tự chọn các điểm chèn được phép kiểm tra."
    : "Nhập URL để tách lại tham số hoặc nhập allowlist thủ công.";
  els.detectedParamsBox.appendChild(note);
  els.requestPreview.replaceChildren();
  els.requestPreview.hidden = true;
  els.requestPreviewStatus.textContent = "Chỉ phân tích bằng API cục bộ, không gửi request đến mục tiêu. Chưa xem trước.";
}

function updateRequestInputUI() {
  const imported = requestInput.source === "import";
  const busy = state.jobRunning || state.scanSubmitting;
  els.requestImportControls.hidden = !imported;
  for (const field of [els.scanUrl, els.scanMethod, els.scanData, els.scanHeaders,
    els.scanCookieUseFile, els.scanCookieFileInput, els.btnPickCookieFile,
    els.btnUseProjectCookie, els.btnClearCookieFile]) {
    field.disabled = imported;
  }
  els.scanContentType.disabled = imported || els.scanMethod.value !== "POST";
  els.scanCookieRaw.disabled = imported || els.scanCookieUseFile.checked;
  els.btnToggleCookieVis.disabled = imported || els.scanCookieUseFile.checked;
  els.scanParamsManual.disabled = imported;
  if (!requestInput.reading && !requestInput.requestBase64) {
    els.requestFileStatus.textContent = "Chưa chọn tệp request. Giới hạn 32 KiB.";
  }
  els.btnPickRequestFile.disabled = requestInput.previewing;
  els.btnClearRequestFile.hidden = !requestInput.requestBase64 && !requestInput.reading;
  els.btnPreviewRequest.disabled = !imported || !requestInput.requestBase64
    || requestInput.reading || requestInput.previewing;
  els.btnPreviewRequest.textContent = requestInput.previewing ? "Đang phân tích cấu trúc…" : "Xem trước cấu trúc";
  els.requestImportControls.setAttribute("aria-busy", String(requestInput.reading || requestInput.previewing));
  els.btnStartScan.disabled = busy || (imported && !requestInput.canStart(getSelectedScanParams()));
}

function changeRequestSource() {
  requestInput.setSource(els.scanSource.value);
  els.scanRequestScheme.value = "";
  els.scanRequestCredentials.checked = false;
  els.scanRequestFile.value = "";
  els.requestFileStatus.textContent = "Chưa chọn tệp request. Giới hạn 32 KiB.";
  resetRequestPreviewUI();
  showScanError("");
  syncScanMethodUI();
}

function changeRequestOptions() {
  requestInput.setOptions(els.scanRequestScheme.value, els.scanRequestCredentials.checked);
  resetRequestPreviewUI();
  showScanError("");
  updateRequestInputUI();
}

async function loadRequestFile() {
  const file = els.scanRequestFile.files?.[0];
  if (!file) return;
  resetRequestPreviewUI();
  showScanError("");
  const pending = requestInput.loadFile(file);
  els.scanRequestFile.value = "";
  els.requestFileStatus.textContent = requestInput.reading ? "Đang đọc bytes request…" : "Chưa chọn tệp request hợp lệ.";
  updateRequestInputUI();
  try {
    if (await pending) {
      els.requestFileStatus.textContent = `Đã đọc request (${file.size.toLocaleString("vi-VN")} B). Nội dung chỉ giữ trong bộ nhớ.`;
    }
  } catch (error) {
    showScanError(error.message);
  } finally {
    updateRequestInputUI();
  }
}

function renderRequestPreview() {
  const preview = requestInput.preview;
  if (!preview) return;
  const rows = [
    ["Phương thức", preview.method],
    ["Origin và đường dẫn đã lọc", preview.url],
    ["Kiểu body", preview.content_type || "Không có body"],
    ["Số part / tệp", `${preview.parts_count} / ${preview.files_count}`],
    ["Tổng bytes tệp", fmtBytes(preview.files_bytes)],
    ["Thông tin xác thực", preview.credentials_included ? "Có dùng theo xác nhận" : "Đã loại bỏ"],
  ];
  els.requestPreview.replaceChildren();
  for (const [name, value] of rows) {
    const row = document.createElement("div");
    row.className = "policy-row";
    const dt = document.createElement("dt");
    const dd = document.createElement("dd");
    dt.textContent = name;
    dd.textContent = value;
    row.append(dt, dd);
    els.requestPreview.appendChild(row);
  }
  els.requestPreview.hidden = false;
  els.detectedParamsBox.replaceChildren();
  for (const point of preview.points) {
    const label = document.createElement("label");
    label.className = "param-check";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.name = "detected_param";
    input.value = point;
    input.checked = false;
    input.addEventListener("change", syncManualFromCheckboxes);
    const text = document.createElement("span");
    text.textContent = point;
    label.append(input, text);
    els.detectedParamsBox.appendChild(label);
  }
  if (!preview.points.length) {
    const note = document.createElement("span");
    note.className = "muted-note";
    note.textContent = "Request không có điểm chèn được hỗ trợ. Hãy chọn request khác.";
    els.detectedParamsBox.appendChild(note);
  }
  els.requestPreviewStatus.textContent = `Đã phân tích cấu trúc, chưa gửi tới mục tiêu. Có ${preview.points.length} điểm chèn; hãy tự chọn allowlist trước khi chạy.`;
}

async function previewImportedRequest() {
  resetRequestPreviewUI();
  showScanError("");
  const pending = requestInput.requestPreview(payload => apiJson("/api/request/preview", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: serializeInputPayload(payload),
  }));
  els.requestPreviewStatus.textContent = "Đang phân tích cấu trúc bằng API cục bộ, không gửi tới mục tiêu…";
  updateRequestInputUI();
  try {
    if (await pending) renderRequestPreview();
  } catch (error) {
    els.requestPreviewStatus.textContent = "Chưa có bản xem trước hợp lệ. Sửa lỗi rồi xem trước lại.";
    showScanError(error.message);
  } finally {
    updateRequestInputUI();
  }
}

function parseQueryParamsFromInput() {
  if (requestInput.source === "import") return;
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
  updateRequestInputUI();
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

function syncScanMethodUI() {
  const method = (els.scanMethod?.value || "GET").toUpperCase();
  const isPost = method === "POST";
  if (els.scanPostFields) els.scanPostFields.hidden = !isPost;
  if (els.scanContentType) els.scanContentType.disabled = !isPost;
  if (requestInput.source === "manual" && !isPost && els.scanLocation && ["form", "json", "jsonptr", "multipart"].includes(els.scanLocation.value)) {
    els.scanLocation.value = "query";
  }
  if (els.scanData) {
    els.scanData.placeholder =
      els.scanContentType?.value === "json"
        ? '{"id":"1","Submit":"Submit"}'
        : "title=demo&note=";
  }
  updateRequestInputUI();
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
  const budget = Math.max(1, Number(job.request_budget || 300));
  const pct = Math.min(100, Math.round((sent / budget) * 100));
  els.jobBudgetLabel.textContent = `${sent} / ${budget} request`;
  els.jobProgressBar.setAttribute("aria-valuenow", String(pct));
  els.jobProgressFill.value = pct;

  const isRunning = jobState === "running";
  state.jobRunning = isRunning;
  updateRequestInputUI();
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
      openServerReportFromScan(job.report_filename);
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
  if (state.scanPoller) {
    state.scanPoller.stop();
  }
  if (state.pollTimer) {
    window.clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
}

function startPolling() {
  stopPolling();
  state.scanPoller = createSerializedPoller({
    fetchFn: () => apiJson("/api/scan/status"),
    intervalMs: 700,
    maxRetries: 3,
    onData: async (job) => {
      renderJobStatus(job);
      if (job.state !== "running" && job.state === "completed" && job.mode === "full" && job.report_filename) {
        await fetchReportList({
          autoOpenFilename: job.report_filename,
          skipAutoOpen: state.view !== "report",
        });
      }
    },
    onShouldContinue: (job) => job.state === "running",
    onRetryError: (_err, attempt, maxRetries) => {
      showScanError(`Tạm mất kết nối tới máy chủ quét (thử lại ${attempt}/${maxRetries})...`);
    },
    onGiveUp: (_err, maxRetries) => {
      state.jobRunning = false;
      updateRequestInputUI();
      els.btnCancelScan.hidden = true;
      fillStatusBadge(els.jobStateBadge, "inconclusive", { customText: "Mất kết nối" });
      showScanError(
        `Mất kết nối tới máy chủ quét sau ${maxRetries} lần thử lại. Hãy kiểm tra web_ui.py và bấm chạy lại.`
      );
    },
  });
  state.scanPoller.start();
}

function updateCookieModeUI() {
  const useFile = els.scanCookieUseFile.checked;
  els.cookieFileControls.hidden = !useFile;
  els.scanCookieRaw.disabled = useFile || requestInput.source === "import";
  els.btnToggleCookieVis.disabled = useFile || requestInput.source === "import";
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
  if (state.jobRunning || state.scanSubmitting) return;

  const imported = requestInput.source === "import";
  const params = getSelectedScanParams();
  if (!params.length) {
    showScanError("Vui lòng chọn ít nhất một tham số trong allowlist.");
    return;
  }
  const options = {
    params,
    mode: getSelectedMode(),
    location: els.scanLocation?.value || "query",
    dbms: els.scanDbms?.value || "auto",
    context: els.scanContext?.value || "auto",
    csrf_field: els.scanCsrf?.value.trim() || null,
    csrf_rotate: Boolean(els.scanCsrfRotate?.checked),
    custom_payloads: els.scanPayloads?.value.trim() || null,
    max_requests: Number(els.scanMaxRequests.value || 300),
    delay: Number(els.scanDelay.value || 0.3),
    timeout: Number(els.scanTimeout.value || 10),
  };

  try {
    let payload;
    if (imported) {
      payload = requestInput.scanPayload(options);
    } else {
      const url = els.scanUrl.value.trim();
      if (!url) {
        showScanError("Vui lòng nhập URL mục tiêu trước khi chạy.");
        els.scanUrl.focus();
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
        cookieString = els.scanCookieRaw.value.trim() || null;
      }
      const method = (els.scanMethod?.value || "GET").toUpperCase();
      payload = {
        ...options,
        url,
        method,
        content_type: els.scanContentType?.value || "form",
        data: method === "POST" ? els.scanData?.value.trim() || null : null,
        headers: els.scanHeaders?.value.trim() || null,
        cookie_file: cookieFile,
        cookie_string: cookieString,
        cookie_source_name: cookieSourceName,
      };
    }
    // UTF-8 bytes, not JS string length: the existing API envelope cap is 64 KiB.
    const body = serializeInputPayload(payload);
    state.scanSubmitting = true;
    updateRequestInputUI();
    const job = await apiJson("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    renderJobStatus(job);
    startPolling();
  } catch (error) {
    showScanError(error.message);
  } finally {
    state.scanSubmitting = false;
    updateRequestInputUI();
  }
}

// ==================== REPORT DIFF ====================

function populateDiffSelectors() {
  if (!els.diffBaseSelect || !els.diffTargetSelect) return;
  const prevBase = els.diffBaseSelect.value;
  const prevTarget = els.diffTargetSelect.value;
  const reports = state.reports || [];

  for (const sel of [els.diffBaseSelect, els.diffTargetSelect]) {
    sel.replaceChildren();
    if (reports.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "(Chưa có báo cáo)";
      sel.appendChild(opt);
      continue;
    }
    for (const r of reports) {
      const opt = document.createElement("option");
      opt.value = r.filename;
      opt.textContent = `${r.filename} (${r.overall_status})`;
      sel.appendChild(opt);
    }
  }

  if (reports.length > 0) {
    els.diffBaseSelect.value = reports.some((r) => r.filename === prevBase)
      ? prevBase
      : reports[Math.min(1, reports.length - 1)].filename;
    els.diffTargetSelect.value = reports.some((r) => r.filename === prevTarget)
      ? prevTarget
      : reports[0].filename;
  }
}

function setDiffPanelOpen(open) {
  state.diffOpen = Boolean(open);
  if (els.diffPanel) els.diffPanel.hidden = !state.diffOpen;
  if (els.btnToggleDiff) els.btnToggleDiff.setAttribute("aria-expanded", String(state.diffOpen));
  if (state.diffOpen) {
    populateDiffSelectors();
  }
}

async function runReportDiff() {
  if (!els.diffStatusMsg || !els.diffResultBox) return;
  els.diffStatusMsg.hidden = true;
  els.diffStatusMsg.textContent = "";
  try {
    const url = buildDiffUrl(els.diffBaseSelect?.value, els.diffTargetSelect?.value);
    els.btnRunDiff.disabled = true;
    const diffData = await apiJson(url);
    els.diffResultBox.hidden = false;
    renderDiffResult(els.diffResultBox, diffData, { fmtLatency, fillStatusBadge });
  } catch (err) {
    els.diffResultBox.hidden = true;
    els.diffStatusMsg.hidden = false;
    els.diffStatusMsg.textContent = err.message;
  } finally {
    if (els.btnRunDiff) els.btnRunDiff.disabled = false;
  }
}

// ==================== BATCH SCAN ====================

function showBatchError(msg) {
  if (!els.batchErrorBanner) return;
  if (!msg) {
    els.batchErrorBanner.hidden = true;
    els.batchErrorBanner.textContent = "";
    return;
  }
  els.batchErrorBanner.hidden = false;
  els.batchErrorBanner.textContent = msg;
}

function getBatchEls() {
  return {
    stateBadge: els.batchStateBadge,
    progressLabel: els.batchProgressLabel,
    progressBar: els.batchProgressBar,
    btnStart: els.btnStartBatch,
    btnCancel: els.btnCancelBatch,
    targetsList: els.batchTargetsList,
  };
}

function updateBatchStatusUI(batch) {
  state.batchRunning = batch?.state === "running";
  renderBatchStatus(getBatchEls(), batch, {
    fillStatusBadge,
    onOpenReport: (filename) => openServerReportFromScan(filename),
  });
  if (batch?.state === "failed" && batch?.error) {
    showBatchError(`Batch thất bại: ${batch.error}`);
  }
}

function stopBatchPolling() {
  if (state.batchPoller) {
    state.batchPoller.stop();
  }
}

function startBatchPolling() {
  stopBatchPolling();
  state.batchPoller = createSerializedPoller({
    fetchFn: () => apiJson("/api/batch/status"),
    intervalMs: 800,
    maxRetries: 3,
    onData: async (batch) => {
      updateBatchStatusUI(batch);
      if (batch.state !== "running") {
        await fetchReportList({ skipAutoOpen: state.view !== "report" });
      }
    },
    onShouldContinue: (batch) => batch.state === "running",
    onRetryError: (_err, attempt, maxRetries) => {
      showBatchError(`Tạm mất kết nối tới Batch API (thử lại ${attempt}/${maxRetries})...`);
    },
    onGiveUp: (_err, maxRetries) => {
      state.batchRunning = false;
      if (els.btnStartBatch) els.btnStartBatch.disabled = false;
      if (els.btnCancelBatch) els.btnCancelBatch.hidden = true;
      if (els.batchStateBadge) {
        fillStatusBadge(els.batchStateBadge, "inconclusive", { customText: "Mất kết nối" });
      }
      showBatchError(
        `Mất kết nối tới máy chủ Batch sau ${maxRetries} lần thử lại. Hãy kiểm tra web_ui.py và thử lại.`
      );
    },
  });
  state.batchPoller.start();
}

async function handleBatchSubmit(ev) {
  ev.preventDefault();
  showBatchError("");
  if (state.batchRunning || state.batchSubmitting) return;

  try {
    const maxTargets = Number(state.meta?.max_batch_targets || 20);
    const defaultMaxRequests = Number(els.batchPerTargetBudget?.value || 150);
    const defaultDelay = Number(els.batchDelay?.value || 0.3);
    const maxTotal = Number(els.batchMaxTotal?.value || 600);
    const targets = parseBatchTargetsInput(els.batchTargetsInput?.value, {
      defaultMaxRequests,
      defaultDelay,
      maxTargets,
    });

    state.batchSubmitting = true;
    if (els.btnStartBatch) els.btnStartBatch.disabled = true;
    const batch = await apiJson("/api/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        targets,
        max_total_requests: maxTotal,
      }),
    });
    updateBatchStatusUI(batch);
    startBatchPolling();
  } catch (err) {
    showBatchError(err.message);
  } finally {
    state.batchSubmitting = false;
    if (els.btnStartBatch && !state.batchRunning) {
      els.btnStartBatch.disabled = false;
    }
  }
}

async function handleBatchCancel() {
  try {
    const batch = await apiJson("/api/batch/cancel", { method: "POST" });
    updateBatchStatusUI(batch);
  } catch (err) {
    showBatchError(err.message);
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
    if (
      !isDesktopRailLayout() &&
      !els.historyDropdownPanel.hidden &&
      !els.historyDropdownWrap.contains(ev.target)
    ) {
      setHistoryDropdownOpen(false);
    }
  });
  els.btnOpenLocal.addEventListener("click", () => {
    if (!isDesktopRailLayout()) {
      setHistoryDropdownOpen(false);
    }
    els.localJsonInput.click();
  });

  const desktopMql = window.matchMedia("(min-width: 1025px)");
  desktopMql.addEventListener("change", (ev) => {
    setHistoryDropdownOpen(ev.matches);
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

  els.obsSearch.addEventListener("input", handleObsSearchInput);

  if (els.historySearch) {
    els.historySearch.addEventListener("input", () => {
      state.historyQuery = els.historySearch.value;
      renderHistoryList();
    });
  }
  if (els.historyStatusFilter) {
    els.historyStatusFilter.addEventListener("change", () => {
      state.historyStatusFilter = els.historyStatusFilter.value;
      renderHistoryList();
    });
  }
  if (els.btnToggleDiff) {
    els.btnToggleDiff.addEventListener("click", () => {
      setDiffPanelOpen(!state.diffOpen);
    });
  }
  if (els.btnCloseDiff) {
    els.btnCloseDiff.addEventListener("click", () => {
      setDiffPanelOpen(false);
    });
  }
  if (els.btnRunDiff) {
    els.btnRunDiff.addEventListener("click", runReportDiff);
  }
  if (els.batchForm) {
    els.batchForm.addEventListener("submit", handleBatchSubmit);
  }
  if (els.btnCancelBatch) {
    els.btnCancelBatch.addEventListener("click", handleBatchCancel);
  }

  els.scanSource.addEventListener("change", changeRequestSource);
  els.btnPickRequestFile.addEventListener("click", () => els.scanRequestFile.click());
  els.scanRequestFile.addEventListener("change", loadRequestFile);
  els.btnClearRequestFile.addEventListener("click", () => {
    requestInput.invalidate({ clearFile: true });
    els.scanRequestFile.value = "";
    els.requestFileStatus.textContent = "Chưa chọn tệp request. Giới hạn 32 KiB.";
    resetRequestPreviewUI();
    showScanError("");
    updateRequestInputUI();
  });
  els.scanRequestScheme.addEventListener("change", changeRequestOptions);
  els.scanRequestCredentials.addEventListener("change", changeRequestOptions);
  els.btnPreviewRequest.addEventListener("click", previewImportedRequest);
  els.scanParamsManual.addEventListener("input", updateRequestInputUI);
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
  if (els.scanMethod) {
    els.scanMethod.addEventListener("change", syncScanMethodUI);
  }
  if (els.scanContentType) {
    els.scanContentType.addEventListener("change", syncScanMethodUI);
  }
  if (els.scanLocation) {
    els.scanLocation.addEventListener("change", () => {
      const loc = els.scanLocation.value;
      if (requestInput.source === "manual" && ["form", "json", "jsonptr", "multipart"].includes(loc)) {
        if (els.scanMethod) els.scanMethod.value = "POST";
        if (els.scanContentType) els.scanContentType.value = loc === "jsonptr" ? "json" : loc;
      }
      syncScanMethodUI();
    });
  }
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
  bindEvents();
  updateSubmitLabel();
  syncScanMethodUI();
  updateCookieModeUI();
  setHistoryDropdownOpen(isDesktopRailLayout());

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
    apiJson("/api/batch/status")
      .then((batch) => {
        updateBatchStatusUI(batch);
        if (batch.state === "running") startBatchPolling();
      })
      .catch(() => {}),
  ]);
}

bootstrap();
