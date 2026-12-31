// Pure helpers and Batch/Diff UI controllers for SQli_Scanner (offline, zero external deps).

export const MAX_LOCAL_REPORT_BYTES = 5 * 1024 * 1024; // 5 MiB

export const SENSITIVE_HEADER_NAMES = new Set([
  "cookie",
  "set-cookie",
  "authorization",
  "x-api-key",
]);

export const DIFF_CHANGE_META = {
  regressed: { label: "Xấu đi (regressed)", chipClass: "signal-hit" },
  resolved: { label: "Đã khắc phục (resolved)", chipClass: "signal-clean" },
  unchanged: { label: "Không đổi (unchanged)", chipClass: "signal-skip" },
  added: { label: "Mới thêm (added)", chipClass: "signal-warn" },
  removed: { label: "Đã bỏ (removed)", chipClass: "signal-skip" },
};

/**
 * Mask sensitive HTTP headers case-insensitively before displaying in UI.
 */
export function maskSensitiveHeaders(headers) {
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
    return {};
  }
  const out = {};
  for (const [key, value] of Object.entries(headers)) {
    const normalized = String(key).trim().toLowerCase();
    out[key] = SENSITIVE_HEADER_NAMES.has(normalized) ? "***REDACTED***" : value;
  }
  return out;
}

/**
 * Validate local JSON report file size (<= 5 MiB) before reading its content.
 */
export function validateLocalReportFile(file) {
  if (!file || typeof file !== "object") {
    throw new Error("Không tìm thấy tệp JSON hợp lệ để nạp.");
  }
  if (typeof file.size === "number" && file.size > MAX_LOCAL_REPORT_BYTES) {
    const mb = (file.size / (1024 * 1024)).toFixed(2);
    throw new Error(
      `Tệp JSON cục bộ (${mb} MiB) vượt quá giới hạn an toàn 5 MiB ở trình duyệt.`
    );
  }
  return true;
}

/**
 * Filter saved reports in the history sidebar by text query and overall status.
 */
export function filterReports(reports, { query = "", status = "all" } = {}) {
  if (!Array.isArray(reports)) return [];
  const q = String(query || "").trim().toLowerCase();
  const st = String(status || "all").trim();

  return reports.filter((item) => {
    if (!item || typeof item !== "object") return false;
    if (st && st !== "all" && item.overall_status !== st) {
      return false;
    }
    if (!q) return true;
    const hay = [
      item.filename,
      item.target_base,
      item.generated_at,
      item.overall_status,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });
}

/**
 * Build GET /api/reports/diff URL with validated query parameters.
 */
export function buildDiffUrl(baseFilename, targetFilename) {
  const base = String(baseFilename || "").trim();
  const target = String(targetFilename || "").trim();
  if (!base || !target) {
    throw new Error("Vui lòng chọn đầy đủ cả báo cáo gốc (Base) và báo cáo sau (Target).");
  }
  const params = new URLSearchParams({ base, target });
  return `/api/reports/diff?${params.toString()}`;
}

/**
 * Normalize diff API response so rendering stays safe with partial/older schemas.
 */
export function normalizeDiffResult(raw) {
  const data = raw && typeof raw === "object" ? raw : {};
  const counts = data.summary_counts && typeof data.summary_counts === "object"
    ? data.summary_counts
    : {};
  const baselineDelta = data.baseline_delta && typeof data.baseline_delta === "object"
    ? data.baseline_delta
    : {};
  const parameters = Array.isArray(data.parameters) ? data.parameters : [];

  return {
    base_generated_at: data.base_generated_at || null,
    target_generated_at: data.target_generated_at || null,
    summary_counts: {
      regressed: Number(counts.regressed || 0),
      resolved: Number(counts.resolved || 0),
      unchanged: Number(counts.unchanged || 0),
      added: Number(counts.added || 0),
      removed: Number(counts.removed || 0),
    },
    baseline_delta: {
      median_time_delta: Number(baselineDelta.median_time_delta || 0),
      base_stable: Boolean(baselineDelta.base_stable),
      target_stable: Boolean(baselineDelta.target_stable),
    },
    parameters: parameters.map((p) => ({
      parameter: String(p?.parameter || "(không rõ)"),
      change: String(p?.change || "unchanged"),
      base_status: p?.base_status || null,
      target_status: p?.target_status || null,
      base_signals: p?.base_signals && typeof p.base_signals === "object" ? p.base_signals : {},
      target_signals: p?.target_signals && typeof p.target_signals === "object" ? p.target_signals : {},
    })),
  };
}

/**
 * Format compact signal summary object for Diff table cells.
 */
export function formatSignalSummary(signals) {
  if (!signals || typeof signals !== "object") return "—";
  const entries = Object.entries(signals).filter(([, v]) => {
    if (typeof v === "number") return v > 0;
    if (typeof v === "boolean") return v;
    if (Array.isArray(v)) return v.length > 0;
    return Boolean(v);
  });
  if (entries.length === 0) return "Không có";
  return entries
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.length : String(v)}`)
    .join(", ");
}

/**
 * Render Diff result into a DOM container without innerHTML.
 */
export function renderDiffResult(container, rawDiff, { fmtLatency, fillStatusBadge, doc = document } = {}) {
  const diff = normalizeDiffResult(rawDiff);
  container.replaceChildren();

  // Summary counts strip
  const summaryStrip = doc.createElement("div");
  summaryStrip.className = "diff-summary-strip";
  for (const key of ["regressed", "resolved", "added", "removed", "unchanged"]) {
    const meta = DIFF_CHANGE_META[key];
    const chip = doc.createElement("span");
    chip.className = `signal-chip ${meta.chipClass}`;
    chip.textContent = `${meta.label}: ${diff.summary_counts[key]}`;
    summaryStrip.appendChild(chip);
  }
  container.appendChild(summaryStrip);

  // Baseline delta line
  const deltaBox = doc.createElement("div");
  deltaBox.className = "diff-baseline-bar";
  const dt = diff.baseline_delta.median_time_delta;
  const sign = dt > 0 ? "+" : dt < 0 ? "-" : "";
  const formattedDelta = fmtLatency ? fmtLatency(Math.abs(dt)) : `${Math.abs(dt).toFixed(3)}s`;
  const stabText = `Ổn định: ${diff.baseline_delta.base_stable ? "Có" : "Không"} → ${diff.baseline_delta.target_stable ? "Có" : "Không"}`;
  deltaBox.textContent = `Chênh lệch trung vị Baseline: ${sign}${formattedDelta} · ${stabText}`;
  container.appendChild(deltaBox);

  // Parameters table
  if (diff.parameters.length === 0) {
    const empty = doc.createElement("p");
    empty.className = "muted-note";
    empty.textContent = "Hai báo cáo không có tham số nào để so sánh.";
    container.appendChild(empty);
    return;
  }

  const wrap = doc.createElement("div");
  wrap.className = "table-wrap";
  const table = doc.createElement("table");
  table.className = "signal-table diff-table";

  const thead = doc.createElement("thead");
  const headRow = doc.createElement("tr");
  for (const title of ["Tham số", "Chuyển trạng thái", "Bản gốc", "Bản sau", "Tín hiệu gốc", "Tín hiệu sau"]) {
    const th = doc.createElement("th");
    th.scope = "col";
    th.textContent = title;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);

  const tbody = doc.createElement("tbody");
  for (const item of diff.parameters) {
    const tr = doc.createElement("tr");

    const tdParam = doc.createElement("td");
    tdParam.className = "mono";
    tdParam.textContent = item.parameter;

    const tdChange = doc.createElement("td");
    const changeMeta = DIFF_CHANGE_META[item.change] || DIFF_CHANGE_META.unchanged;
    const changeChip = doc.createElement("span");
    changeChip.className = `signal-chip ${changeMeta.chipClass}`;
    changeChip.textContent = changeMeta.label;
    tdChange.appendChild(changeChip);

    const tdBase = doc.createElement("td");
    if (item.base_status && fillStatusBadge) {
      const b = doc.createElement("span");
      fillStatusBadge(b, item.base_status, { compact: true });
      tdBase.appendChild(b);
    } else {
      tdBase.textContent = item.base_status || "—";
    }

    const tdTarget = doc.createElement("td");
    if (item.target_status && fillStatusBadge) {
      const b = doc.createElement("span");
      fillStatusBadge(b, item.target_status, { compact: true });
      tdTarget.appendChild(b);
    } else {
      tdTarget.textContent = item.target_status || "—";
    }

    const tdBaseSig = doc.createElement("td");
    tdBaseSig.className = "mono";
    tdBaseSig.textContent = formatSignalSummary(item.base_signals);

    const tdTargetSig = doc.createElement("td");
    tdTargetSig.className = "mono";
    tdTargetSig.textContent = formatSignalSummary(item.target_signals);

    tr.append(tdParam, tdChange, tdBase, tdTarget, tdBaseSig, tdTargetSig);
    tbody.appendChild(tr);
  }

  table.append(thead, tbody);
  wrap.appendChild(table);
  container.appendChild(wrap);
}

/**
 * Parse Batch targets input (JSON array, {"targets": [...]}, or line-based "URL | param1,param2").
 */
export function parseBatchTargetsInput(
  rawText,
  {
    defaultMaxRequests = 150,
    defaultDelay = 0.3,
    defaultTimeout = 10,
    maxTargets = 20,
  } = {}
) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) {
    throw new Error("Vui lòng nhập ít nhất một mục tiêu cho phiên Batch.");
  }

  let targets = [];
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      throw new Error(`Danh sách Batch JSON không hợp lệ: ${err.message}`);
    }
    const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.targets) ? parsed.targets : null;
    if (!list) {
      throw new Error("Batch JSON phải là mảng mục tiêu hoặc object có trường 'targets'.");
    }
    targets = list.map((item, idx) => {
      if (!item || typeof item !== "object") {
        throw new Error(`Mục tiêu thứ ${idx + 1} trong JSON phải là object.`);
      }
      return {
        max_requests: defaultMaxRequests,
        delay: defaultDelay,
        timeout: defaultTimeout,
        ...item,
      };
    });
  } else {
    const lines = trimmed
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line && !line.startsWith("#"));

    for (const line of lines) {
      const parts = line.split("|").map((s) => s.trim());
      const url = parts[0];
      let params = [];
      if (parts[1]) {
        params = parts[1]
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean);
      } else {
        try {
          const parsedUrl = new URL(url);
          for (const [k] of parsedUrl.searchParams.entries()) {
            if (!params.includes(k)) params.push(k);
          }
        } catch {
          // let backend scope/validation report malformed URL cleanly
        }
      }
      targets.push({
        url,
        params,
        max_requests: defaultMaxRequests,
        delay: defaultDelay,
        timeout: defaultTimeout,
      });
    }
  }

  if (targets.length === 0) {
    throw new Error("Không có mục tiêu hợp lệ nào trong danh sách Batch.");
  }
  if (targets.length > maxTargets) {
    throw new Error(`Số mục tiêu Batch (${targets.length}) vượt quá giới hạn tối đa ${maxTargets}.`);
  }
  return targets;
}

/**
 * Serialized setTimeout poller with cancellation token and bounded transient-error retries.
 * Avoids overlapping async setInterval callbacks and notifies caller when giving up.
 */
export function createSerializedPoller({
  fetchFn,
  intervalMs = 700,
  maxRetries = 3,
  setTimer = (fn, ms) => window.setTimeout(fn, ms),
  clearTimer = (id) => window.clearTimeout(id),
  onData = () => {},
  onShouldContinue = () => false,
  onRetryError = () => {},
  onGiveUp = () => {},
}) {
  let timerId = null;
  let token = 0;
  let consecutiveErrors = 0;

  function stop() {
    token += 1;
    if (timerId !== null) {
      clearTimer(timerId);
      timerId = null;
    }
    consecutiveErrors = 0;
  }

  async function tick(activeToken) {
    if (activeToken !== token) return;
    timerId = null;
    try {
      const data = await fetchFn();
      if (activeToken !== token) return;
      consecutiveErrors = 0;
      await onData(data);
      if (activeToken !== token) return;
      if (onShouldContinue(data)) {
        timerId = setTimer(() => {
          tick(activeToken);
        }, intervalMs);
      } else {
        stop();
      }
    } catch (err) {
      if (activeToken !== token) return;
      consecutiveErrors += 1;
      if (consecutiveErrors < maxRetries) {
        onRetryError(err, consecutiveErrors, maxRetries);
        timerId = setTimer(() => {
          tick(activeToken);
        }, intervalMs * consecutiveErrors);
      } else {
        stop();
        onGiveUp(err, maxRetries);
      }
    }
  }

  function start({ immediate = false } = {}) {
    stop();
    const activeToken = token;
    if (immediate) {
      tick(activeToken);
    } else {
      timerId = setTimer(() => {
        tick(activeToken);
      }, intervalMs);
    }
  }

  return {
    start,
    stop,
    isActive: () => timerId !== null,
  };
}

/**
 * Render Batch scan status & per-target progress rows.
 */
export function renderBatchStatus(
  batchEls,
  batch,
  { fillStatusBadge, onOpenReport, doc = document } = {}
) {
  const state = batch?.state || "idle";
  const stateMap = {
    idle: ["not_tested", "Sẵn sàng"],
    running: ["potential", "Đang chạy Batch"],
    completed: ["not_detected", "Hoàn tất"],
    failed: ["likely", "Thất bại"],
    cancelled: ["inconclusive", "Đã dừng"],
  };
  const [badgeType, badgeText] = stateMap[state] || stateMap.idle;
  if (batchEls.stateBadge && fillStatusBadge) {
    fillStatusBadge(batchEls.stateBadge, badgeType, { customText: badgeText });
  }

  const results = Array.isArray(batch?.targets)
    ? batch.targets
    : Array.isArray(batch?.results)
      ? batch.results
      : [];
  const totalTargets = Number(batch?.total_targets ?? results.length ?? 0);
  const completedTargets = Number(
    batch?.completed_targets ??
      results.filter((r) => ["completed", "rejected", "failed", "cancelled"].includes(r.state || r.status)).length
  );
  const sent = Number(batch?.total_requests_sent ?? batch?.requests_sent ?? 0);
  const budget = Math.max(1, Number(batch?.max_total_requests ?? 2000));
  const pct = totalTargets > 0
    ? Math.min(100, Math.round((completedTargets / totalTargets) * 100))
    : 0;

  if (batchEls.progressLabel) {
    batchEls.progressLabel.textContent = `${completedTargets} / ${totalTargets} mục tiêu · ${sent} / ${budget} request`;
  }
  if (batchEls.progressBar) {
    batchEls.progressBar.value = pct;
    batchEls.progressBar.setAttribute("aria-valuenow", String(pct));
  }

  const isRunning = state === "running";
  if (batchEls.btnStart) batchEls.btnStart.disabled = isRunning;
  if (batchEls.btnCancel) batchEls.btnCancel.hidden = !isRunning;

  if (!batchEls.targetsList) return;
  batchEls.targetsList.replaceChildren();

  if (results.length === 0) {
    const li = doc.createElement("li");
    li.className = "muted-note";
    li.textContent = "Chưa có mục tiêu Batch nào được chạy.";
    batchEls.targetsList.appendChild(li);
    return;
  }

  for (const item of results) {
    const li = doc.createElement("li");
    li.className = "batch-target-row";

    const main = doc.createElement("div");
    main.className = "batch-target-main";

    const urlSpan = doc.createElement("span");
    urlSpan.className = "mono batch-target-url";
    urlSpan.textContent = item.target_url || item.url || item.label || "(mục tiêu)";

    const metaSpan = doc.createElement("span");
    metaSpan.className = "muted-note";
    const itemState = item.state || item.status || "pending";
    const reqInfo = typeof item.requests_sent === "number" ? ` · ${item.requests_sent} req` : "";
    const errInfo = item.error ? ` · ${item.error}` : "";
    metaSpan.textContent = `Trạng thái: ${itemState}${reqInfo}${errInfo}`;

    main.append(urlSpan, metaSpan);

    const actions = doc.createElement("div");
    actions.className = "batch-target-actions";

    if (item.overall_status && fillStatusBadge) {
      const badge = doc.createElement("span");
      fillStatusBadge(badge, item.overall_status, { compact: true });
      actions.appendChild(badge);
    }

    const reportFile = item.report_filename || (item.report_json ? String(item.report_json).split(/[\\/]/).pop() : null);
    if (reportFile && onOpenReport) {
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-secondary btn-sm";
      btn.textContent = "Mở báo cáo";
      btn.addEventListener("click", () => onOpenReport(reportFile));
      actions.appendChild(btn);
    }

    li.append(main, actions);
    batchEls.targetsList.appendChild(li);
  }
}
