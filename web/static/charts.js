/**
 * Pure SVG visual report charts for SQli_Scanner.
 * Offline-first, crisp at 200% zoom and print, collision-free labels, keyboard-inspectable.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}, text = null) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== null && v !== undefined) {
      el.setAttribute(k, String(v));
    }
  }
  if (text !== null) {
    el.textContent = text;
  }
  return el;
}

function fmtBytes(n) {
  return `${Math.round(n).toLocaleString("vi-VN")} B`;
}

function fmtMsOrSec(seconds) {
  if (seconds >= 1.0) {
    return `${seconds.toFixed(2)}s`;
  }
  return `${(seconds * 1000).toFixed(1)} ms`;
}

function shortTestId(testId, iteration, technique) {
  const map = {
    err_quote_single: "err'",
    err_quote_double: 'err"',
    err_paren: "err')",
    err_paren2: "err'))",
    err_backslash: "err\\",
    bool_quoted_true: `bQ-T${iteration}`,
    bool_quoted_false: `bQ-F${iteration}`,
    bool_numeric_true: `bN-T${iteration}`,
    bool_numeric_false: `bN-F${iteration}`,
    timing_sleep_1: `s1#${iteration}`,
    timing_sleep_3: `s3#${iteration}`,
  };
  if (map[testId]) return map[testId];
  if (testId.startsWith("union_")) return `U${testId.slice(6)}`;
  return technique === "timing" ? `${testId}#${iteration}` : testId;
}

function buildEvidenceSets(evidenceSummary) {
  const errIds = new Set();
  const newErrors = evidenceSummary?.new_errors || {};
  for (const tids of Object.values(newErrors)) {
    if (Array.isArray(tids)) {
      for (const tid of tids) errIds.add(tid);
    }
  }
  const unionHits = new Set(evidenceSummary?.union?.hits || []);
  return { errIds, unionHits };
}

function drawTechniqueBrackets(svg, techSpans, padL, step, plotBottom, height, fontSize = 10) {
  const bracketY = height - (fontSize + 10);
  for (const span of techSpans) {
    const x1 = padL + span.start * step + 3;
    const x2 = padL + (span.end + 1) * step - 3;
    const midX = (x1 + x2) / 2;
    svg.appendChild(
      svgEl("line", {
        x1,
        y1: bracketY,
        x2,
        y2: bracketY,
        stroke: "var(--border-strong)",
        "stroke-width": 1,
      })
    );
    svg.appendChild(
      svgEl(
        "text",
        {
          x: midX,
          y: height - 6,
          "text-anchor": "middle",
          fill: "var(--ink-muted)",
          "font-size": fontSize,
          "font-weight": 600,
        },
        span.tech
      )
    );
  }
}

/**
 * Chart 1: Response Length (Bytes) across observations vs Baseline Median Band.
 */
export function renderLengthChart({
  container,
  summaryEl,
  readoutEl,
  observations,
  baseline,
  evidenceSummary,
  onSelectObservation,
  expanded = false,
}) {
  container.replaceChildren();
  if (!observations || observations.length === 0) {
    summaryEl.textContent = "0 mẫu";
    const empty = document.createElement("div");
    empty.className = "chart-empty";
    empty.textContent = "Chưa có quan sát nào được thu thập cho tham số này.";
    container.appendChild(empty);
    readoutEl.textContent = "Không có dữ liệu độ dài phản hồi.";
    return;
  }

  const baseLen = Number(baseline?.median_response_length || 0);
  const { errIds, unionHits } = buildEvidenceSets(evidenceSummary);

  const lengths = observations.map((o) => Number(o.response?.response_length || 0));
  const maxVal = Math.max(baseLen * (expanded ? 1.18 : 1.14), ...lengths, 100);
  const yMax = Math.ceil(maxVal / 100) * 100;

  const minBarSpace = expanded ? 38 : 24;
  const padL = expanded ? 68 : 56;
  const padR = expanded ? 24 : 16;
  const padT = expanded ? 40 : 32;
  const padB = expanded ? 96 : 74;
  const innerW = Math.max(expanded ? 980 : 520, observations.length * minBarSpace);
  const width = padL + innerW + padR;
  const height = expanded ? 450 : 278;
  const plotH = height - padT - padB;
  const tickFont = expanded ? 11.5 : 10;
  const xFont = expanded ? 11 : 9;
  const gridSteps = expanded ? 5 : 4;

  const yScale = (val) => padT + plotH - (Math.max(0, val) / yMax) * plotH;

  const svg = svgEl("svg", {
    class: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": `Biểu đồ độ dài phản hồi của ${observations.length} mẫu thử so với trung vị baseline ${fmtBytes(baseLen)}`,
  });
  svg.appendChild(
    svgEl("title", {}, `Độ dài phản hồi so với mốc baseline (${fmtBytes(baseLen)})`)
  );

  // Top header annotation (strictly above plot area so it never collides with bars)
  if (baseLen > 0) {
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: expanded ? 16 : 13,
        x2: padL + 24,
        y2: expanded ? 16 : 13,
        stroke: "var(--chart-baseline)",
        "stroke-width": 1.75,
        "stroke-dasharray": "5 3",
      })
    );
    svg.appendChild(
      svgEl(
        "text",
        {
          x: padL + 30,
          y: expanded ? 20 : 17,
          "text-anchor": "start",
          fill: "var(--chart-baseline)",
          "font-size": expanded ? 12 : 10.5,
          "font-weight": 600,
          "font-family": "var(--font-sans)",
        },
        `Đường chuẩn Baseline: ${fmtBytes(baseLen)} (±3% dải ổn định)`
      )
    );
  }

  // Horizontal grid lines
  for (let i = 0; i <= gridSteps; i++) {
    const val = (yMax / gridSteps) * i;
    const y = yScale(val);
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: y,
        x2: width - padR,
        y2: y,
        stroke: "var(--chart-grid)",
        "stroke-width": 1,
      })
    );
    svg.appendChild(
      svgEl(
        "text",
        {
          x: padL - 8,
          y: y + 4,
          "text-anchor": "end",
          fill: "var(--ink-muted)",
          "font-size": tickFont,
          "font-family": "var(--font-mono)",
        },
        val >= 1000 ? `${(val / 1000).toFixed(1)}k` : String(Math.round(val))
      )
    );
  }

  // Signature Baseline Reference Band (±3% around median)
  if (baseLen > 0) {
    const bandTop = yScale(Math.min(yMax, baseLen * 1.03));
    const bandBot = yScale(Math.max(0, baseLen * 0.97));
    svg.appendChild(
      svgEl("rect", {
        x: padL,
        y: bandTop,
        width: innerW,
        height: Math.max(4, bandBot - bandTop),
        fill: "var(--chart-baseline-band)",
      })
    );
  }

  const step = innerW / observations.length;
  const barW = Math.max(8, Math.min(expanded ? 28 : 18, step * 0.62));
  let prevTech = null;
  const techSpans = [];

  observations.forEach((obs, idx) => {
    const tech = obs.technique || "other";
    if (tech !== prevTech) {
      techSpans.push({ tech, start: idx, end: idx });
      if (idx > 0) {
        const sepX = padL + idx * step;
        svg.appendChild(
          svgEl("line", {
            x1: sepX,
            y1: padT,
            x2: sepX,
            y2: padT + plotH,
            stroke: "var(--border)",
            "stroke-width": 1,
            "stroke-dasharray": "2 3",
          })
        );
      }
      prevTech = tech;
    } else {
      techSpans[techSpans.length - 1].end = idx;
    }
  });

  // Bars & angled collision-free X tick labels
  let anomalousCount = 0;
  const expandedDropGroups = [];
  observations.forEach((obs, idx) => {
    const len = Number(obs.response?.response_length || 0);
    const delta = len - baseLen;
    const isErrHit = obs.technique === "error" && errIds.has(obs.test_id);
    const isUnionHit = obs.technique === "union" && unionHits.has(obs.test_id);
    const isLargeDrop = baseLen > 0 && Math.abs(delta) > Math.max(250, baseLen * 0.25);

    let fill = "var(--chart-neutral)";
    if (isUnionHit) {
      fill = "var(--chart-union)";
      anomalousCount += 1;
    } else if (isErrHit || isLargeDrop) {
      fill = "var(--chart-error)";
      anomalousCount += 1;
    }

    const cx = padL + idx * step + step / 2;
    const x = cx - barW / 2;
    const y = yScale(len);
    const h = Math.max(2, padT + plotH - y);

    if (expanded) {
      if (isUnionHit) {
        svg.appendChild(
          svgEl(
            "text",
            {
              x: cx,
              y: Math.max(padT + 12, y - 7),
              "text-anchor": "middle",
              fill: "var(--chart-union)",
              "font-size": 11,
              "font-weight": 600,
              "font-family": "var(--font-mono)",
            },
            fmtBytes(len)
          )
        );
      } else if (isErrHit || isLargeDrop) {
        const last = expandedDropGroups[expandedDropGroups.length - 1];
        if (last && last.end === idx - 1 && Math.abs(last.len - len) <= 30) {
          last.end = idx;
          last.count += 1;
          last.maxLen = Math.max(last.maxLen, len);
        } else {
          expandedDropGroups.push({ start: idx, end: idx, len, maxLen: len, count: 1 });
        }
      }
    }

    const g = svgEl("g", {
      class: "chart-bar-hit",
      tabindex: "0",
      role: "button",
      "aria-label": `${obs.test_id} (${obs.technique}): ${fmtBytes(len)}, lệch ${delta >= 0 ? "+" : ""}${Math.round(delta)} B so với nền`,
    });

    g.appendChild(
      svgEl("rect", {
        x: padL + idx * step,
        y: padT,
        width: step,
        height: plotH,
        fill: "transparent",
      })
    );

    g.appendChild(
      svgEl("rect", {
        class: "chart-bar",
        x,
        y,
        width: barW,
        height: h,
        rx: 2,
        fill,
      })
    );

    const showDetails = () => {
      const sign = delta >= 0 ? "+" : "";
      const payload = obs.evidence?.payload ? ` | payload: ${obs.evidence.payload}` : "";
      readoutEl.textContent = `${obs.test_id} (${obs.technique} #${obs.iteration}) | ${fmtBytes(len)} (${sign}${Math.round(delta)} B so với nền) | HTTP ${obs.response?.status_code ?? "err"}${payload}`;
    };

    g.addEventListener("mouseenter", showDetails);
    g.addEventListener("focus", showDetails);
    g.addEventListener("click", () => {
      showDetails();
      onSelectObservation?.(idx);
    });
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        showDetails();
        onSelectObservation?.(idx);
      }
    });

    svg.appendChild(g);

    // Rotated labels prevent horizontal text overlap
    const labelEvery = expanded ? 1 : observations.length > 36 ? 2 : 1;
    if (idx % labelEvery === 0 || isUnionHit || isErrHit) {
      const lx = cx + 2;
      const ly = padT + plotH + (expanded ? 15 : 12);
      svg.appendChild(
        svgEl(
          "text",
          {
            x: lx,
            y: ly,
            "text-anchor": "end",
            transform: `rotate(-38 ${lx} ${ly})`,
            fill: isUnionHit || isErrHit ? "var(--ink)" : "var(--ink-muted)",
            "font-size": xFont,
            "font-weight": isUnionHit || isErrHit ? 600 : 400,
            "font-family": "var(--font-mono)",
          },
          shortTestId(obs.test_id, obs.iteration, obs.technique)
        )
      );
    }
  });

  // In expanded mode, place grouped numeric labels over error/drop clusters cleanly
  if (expanded) {
    for (const grp of expandedDropGroups) {
      const midX = padL + ((grp.start + grp.end + 1) / 2) * step;
      const y = Math.max(padT + 14, yScale(grp.maxLen) - 8);
      const suffix = grp.count > 1 ? ` (×${grp.count})` : "";
      svg.appendChild(
        svgEl(
          "text",
          {
            x: Math.min(width - padR - 28, Math.max(padL + 28, midX)),
            y,
            "text-anchor": "middle",
            fill: "var(--chart-error)",
            "font-size": 10.5,
            "font-weight": 600,
            "font-family": "var(--font-mono)",
          },
          `${fmtBytes(grp.len)}${suffix}`
        )
      );
    }
  }

  // Baseline dashed reference line
  if (baseLen > 0) {
    const baseY = yScale(baseLen);
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: baseY,
        x2: width - padR,
        y2: baseY,
        stroke: "var(--chart-baseline)",
        "stroke-width": expanded ? 1.75 : 1.5,
        "stroke-dasharray": "5 3",
      })
    );
  }

  drawTechniqueBrackets(svg, techSpans, padL, step, padT + plotH, height, expanded ? 12 : 10);

  container.appendChild(svg);
  summaryEl.textContent = `Nền ${fmtBytes(baseLen)} / ${anomalousCount} mẫu dị biệt`;
  readoutEl.textContent =
    anomalousCount > 0
      ? `Ghi nhận ${anomalousCount}/${observations.length} mẫu lệch mạnh hoặc khớp bằng chứng. Chọn cột để định vị trong bảng.`
      : `Tất cả ${observations.length} mẫu nằm gần mốc nền ${fmtBytes(baseLen)}. Chọn cột để xem chi tiết.`;
}

/**
 * Chart 2: Response Latency vs Baseline Median and Timing Threshold.
 */
export function renderTimingChart({
  container,
  summaryEl,
  readoutEl,
  observations,
  baseline,
  evidenceSummary,
  defaultThreshold,
  onSelectObservation,
  expanded = false,
}) {
  container.replaceChildren();
  if (!observations || observations.length === 0) {
    summaryEl.textContent = "0 mẫu";
    const empty = document.createElement("div");
    empty.className = "chart-empty";
    empty.textContent = "Chưa có dữ liệu độ trễ cho tham số này.";
    container.appendChild(empty);
    readoutEl.textContent = "Không có dữ liệu độ trễ phản hồi.";
    return;
  }

  const baseMed = Number(baseline?.median_time || 0);
  const threshold = Number(
    evidenceSummary?.timing?.threshold ?? defaultThreshold ?? (baseMed + 0.755)
  );
  const times = observations.map((o) => Number(o.response?.response_time || 0));
  const maxObserved = Math.max(...times, baseMed, 0.005);
  const exceededCount = times.filter((t) => t > threshold).length;

  const showThresholdInAxis = maxObserved >= threshold * 0.35;
  const yMax = showThresholdInAxis
    ? Math.max(maxObserved, threshold) * 1.22
    : Math.max(maxObserved * 1.35, 0.02);

  const minBarSpace = expanded ? 38 : 24;
  const padL = expanded ? 68 : 56;
  const padR = expanded ? 24 : 16;
  const padT = expanded ? 40 : 32;
  const padB = expanded ? 96 : 74;
  const innerW = Math.max(expanded ? 980 : 520, observations.length * minBarSpace);
  const width = padL + innerW + padR;
  const height = expanded ? 450 : 278;
  const plotH = height - padT - padB;
  const tickFont = expanded ? 11.5 : 10;
  const xFont = expanded ? 11 : 9;
  const gridSteps = expanded ? 5 : 4;

  const yScale = (val) => padT + plotH - (Math.min(yMax, Math.max(0, val)) / yMax) * plotH;

  const svg = svgEl("svg", {
    class: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": `Biểu đồ độ trễ phản hồi của ${observations.length} mẫu thử, ngưỡng cảnh báo ${fmtMsOrSec(threshold)}`,
  });
  svg.appendChild(
    svgEl("title", {}, `Độ trễ phản hồi so với ngưỡng timing (${fmtMsOrSec(threshold)})`)
  );

  // Top header annotation (strictly clear of all bars)
  svg.appendChild(
    svgEl("line", {
      x1: padL,
      y1: expanded ? 16 : 13,
      x2: padL + 24,
      y2: expanded ? 16 : 13,
      stroke: "var(--chart-timing)",
      "stroke-width": 1.75,
      "stroke-dasharray": "6 3",
    })
  );
  svg.appendChild(
    svgEl(
      "text",
      {
        x: padL + 30,
        y: expanded ? 20 : 17,
        "text-anchor": "start",
        fill: showThresholdInAxis ? "var(--chart-timing)" : "var(--ink-muted)",
        "font-size": expanded ? 12 : 10.5,
        "font-weight": 600,
        "font-family": "var(--font-sans)",
      },
      showThresholdInAxis
        ? `Ngưỡng timing: ${fmtMsOrSec(threshold)} (nền: ${fmtMsOrSec(baseMed)})`
        : `Ngưỡng cảnh báo: ${fmtMsOrSec(threshold)} (tất cả mẫu đều thấp hơn)`
    )
  );

  // Horizontal grid lines
  for (let i = 0; i <= gridSteps; i++) {
    const val = (yMax / gridSteps) * i;
    const y = yScale(val);
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: y,
        x2: width - padR,
        y2: y,
        stroke: "var(--chart-grid)",
        "stroke-width": 1,
      })
    );
    svg.appendChild(
      svgEl(
        "text",
        {
          x: padL - 8,
          y: y + 4,
          "text-anchor": "end",
          fill: "var(--ink-muted)",
          "font-size": tickFont,
          "font-family": "var(--font-mono)",
        },
        yMax >= 0.5 ? `${val.toFixed(2)}s` : `${(val * 1000).toFixed(0)}ms`
      )
    );
  }

  const step = innerW / observations.length;
  const barW = Math.max(8, Math.min(expanded ? 28 : 18, step * 0.62));
  let prevTech = null;
  const techSpans = [];

  observations.forEach((obs, idx) => {
    const tech = obs.technique || "other";
    if (tech !== prevTech) {
      techSpans.push({ tech, start: idx, end: idx });
      if (idx > 0) {
        svg.appendChild(
          svgEl("line", {
            x1: padL + idx * step,
            y1: padT,
            x2: padL + idx * step,
            y2: padT + plotH,
            stroke: "var(--border)",
            "stroke-width": 1,
            "stroke-dasharray": "2 3",
          })
        );
      }
      prevTech = tech;
    } else {
      techSpans[techSpans.length - 1].end = idx;
    }
  });

  // Group consecutive unusual bars by test_id so we render ONE clean group peak label
  const peakGroups = [];
  observations.forEach((obs, idx) => {
    const t = Number(obs.response?.response_time || 0);
    const delta = t - baseMed;
    const isUnusual = t > threshold;
    const isTimingTech = obs.technique === "timing";

    if (isUnusual) {
      const last = peakGroups[peakGroups.length - 1];
      if (last && last.testId === obs.test_id && last.end === idx - 1) {
        last.end = idx;
        last.values.push(t);
      } else {
        peakGroups.push({ testId: obs.test_id, start: idx, end: idx, values: [t] });
      }
    }

    let fill = "var(--chart-neutral)";
    if (isUnusual) {
      fill = "var(--chart-timing)";
    } else if (isTimingTech) {
      fill = "var(--chart-union)";
    }

    const cx = padL + idx * step + step / 2;
    const x = cx - barW / 2;
    const y = yScale(t);
    const h = Math.max(2, padT + plotH - y);

    const g = svgEl("g", {
      class: "chart-bar-hit",
      tabindex: "0",
      role: "button",
      "aria-label": `${obs.test_id} vòng ${obs.iteration}: ${fmtMsOrSec(t)}, lệch ${delta >= 0 ? "+" : ""}${fmtMsOrSec(Math.abs(delta))}`,
    });

    g.appendChild(
      svgEl("rect", {
        x: padL + idx * step,
        y: padT,
        width: step,
        height: plotH,
        fill: "transparent",
      })
    );

    g.appendChild(
      svgEl("rect", {
        class: "chart-bar",
        x,
        y,
        width: barW,
        height: h,
        rx: 2,
        fill,
      })
    );

    const showDetails = () => {
      const sign = delta >= 0 ? "+" : "-";
      const statusText = isUnusual ? " [VƯỢT NGƯỠNG]" : "";
      readoutEl.textContent = `${obs.test_id} (${obs.technique} #${obs.iteration}) | ${fmtMsOrSec(t)} (${sign}${fmtMsOrSec(Math.abs(delta))} so với nền ${fmtMsOrSec(baseMed)})${statusText}`;
    };

    g.addEventListener("mouseenter", showDetails);
    g.addEventListener("focus", showDetails);
    g.addEventListener("click", () => {
      showDetails();
      onSelectObservation?.(idx);
    });
    g.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        showDetails();
        onSelectObservation?.(idx);
      }
    });

    svg.appendChild(g);

    const labelEvery = expanded ? 1 : observations.length > 36 ? 2 : 1;
    if (idx % labelEvery === 0 || isUnusual) {
      const lx = cx + 2;
      const ly = padT + plotH + (expanded ? 15 : 12);
      svg.appendChild(
        svgEl(
          "text",
          {
            x: lx,
            y: ly,
            "text-anchor": "end",
            transform: `rotate(-38 ${lx} ${ly})`,
            fill: isUnusual ? "var(--ink)" : "var(--ink-muted)",
            "font-size": xFont,
            "font-weight": isUnusual ? 600 : 400,
            "font-family": "var(--font-mono)",
          },
          shortTestId(obs.test_id, obs.iteration, obs.technique)
        )
      );
    }
  });

  // One collision-free peak label per contiguous unusual test_id group
  for (const grp of peakGroups) {
    const midX = padL + ((grp.start + grp.end + 1) / 2) * step;
    const peakMax = Math.max(...grp.values);
    const sorted = [...grp.values].sort((a, b) => a - b);
    const med = sorted[Math.floor(sorted.length / 2)];
    const y = Math.max(padT + 12, yScale(peakMax) - 7);
    const suffix = grp.values.length > 1 ? ` (×${grp.values.length})` : "";
    const clampedX = Math.min(width - padR - 32, Math.max(padL + 32, midX));
    svg.appendChild(
      svgEl(
        "text",
        {
          x: clampedX,
          y,
          "text-anchor": "middle",
          fill: "var(--chart-timing)",
          "font-size": expanded ? 11.5 : 9.5,
          "font-weight": 600,
          "font-family": "var(--font-mono)",
        },
        `${fmtMsOrSec(med)}${suffix}`
      )
    );
  }

  // Baseline median line
  const baseY = yScale(baseMed);
  svg.appendChild(
    svgEl("line", {
      x1: padL,
      y1: baseY,
      x2: width - padR,
      y2: baseY,
      stroke: "var(--chart-baseline)",
      "stroke-width": expanded ? 1.5 : 1.25,
      "stroke-dasharray": "4 3",
    })
  );

  // Timing threshold dashed line
  if (showThresholdInAxis) {
    const thY = yScale(threshold);
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: thY,
        x2: width - padR,
        y2: thY,
        stroke: "var(--chart-timing)",
        "stroke-width": expanded ? 1.75 : 1.5,
        "stroke-dasharray": "6 3",
      })
    );
  }

  drawTechniqueBrackets(svg, techSpans, padL, step, padT + plotH, height, expanded ? 12 : 10);

  container.appendChild(svg);
  summaryEl.textContent = `Nền ${fmtMsOrSec(baseMed)} / Ngưỡng ${fmtMsOrSec(threshold)}`;
  readoutEl.textContent =
    exceededCount > 0
      ? `Có ${exceededCount} mẫu vượt ngưỡng ${fmtMsOrSec(threshold)} (chỉ giám sát độ trễ ở V1, không tự kết luận time-based SQLi).`
      : `Không có mẫu nào vượt ngưỡng độ trễ ${fmtMsOrSec(threshold)}. Đỉnh đo được: ${fmtMsOrSec(maxObserved)}.`;
}

/**
 * Export an SVG chart with resolved theme tokens so it opens crisply standalone in Word/PowerPoint/browsers.
 */
export function exportStandaloneSvg(svgNode, filename) {
  if (!svgNode) return;
  const computed = getComputedStyle(document.documentElement);
  const resolveVar = (val) =>
    val.replace(/var\((--[a-zA-Z0-9-]+)\)/g, (_, name) => computed.getPropertyValue(name).trim() || "#666666");

  const clone = svgNode.cloneNode(true);
  clone.setAttribute("xmlns", SVG_NS);
  const bg = computed.getPropertyValue("--surface").trim() || "#ffffff";
  const vb = (clone.getAttribute("viewBox") || "0 0 1000 450").split(/\s+/);
  const bgRect = svgEl("rect", {
    x: vb[0] || 0,
    y: vb[1] || 0,
    width: vb[2] || 1000,
    height: vb[3] || 450,
    fill: bg,
  });
  clone.insertBefore(bgRect, clone.firstChild);

  const attrsToResolve = ["fill", "stroke", "font-family"];
  for (const el of [clone, ...clone.querySelectorAll("*")]) {
    for (const attr of attrsToResolve) {
      const raw = el.getAttribute(attr);
      if (raw && raw.includes("var(")) {
        el.setAttribute(attr, resolveVar(raw));
      }
    }
  }

  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n${new XMLSerializer().serializeToString(clone)}`;
  const blob = new Blob([xml], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/**
 * Geometric status icon (so color is never the sole indicator).
 */
export function createStatusGlyph(status) {
  const svg = svgEl("svg", {
    width: 14,
    height: 14,
    viewBox: "0 0 16 16",
    "aria-hidden": "true",
  });
  if (status === "likely") {
    svg.appendChild(
      svgEl("path", {
        d: "M8 2 L14.5 13.5 H1.5 Z",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": 1.6,
        "stroke-linejoin": "round",
      })
    );
    svg.appendChild(
      svgEl("line", { x1: 8, y1: 6.2, x2: 8, y2: 9.8, stroke: "currentColor", "stroke-width": 1.6 })
    );
    svg.appendChild(svgEl("circle", { cx: 8, cy: 11.7, r: 0.9, fill: "currentColor" }));
  } else if (status === "potential") {
    svg.appendChild(
      svgEl("polygon", {
        points: "8,1.8 14.2,8 8,14.2 1.8,8",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": 1.6,
      })
    );
    svg.appendChild(svgEl("circle", { cx: 8, cy: 8, r: 1.5, fill: "currentColor" }));
  } else if (status === "not_detected") {
    svg.appendChild(
      svgEl("circle", { cx: 8, cy: 8, r: 6.2, fill: "none", stroke: "currentColor", "stroke-width": 1.6 })
    );
    svg.appendChild(
      svgEl("polyline", {
        points: "5.2,8.2 7.2,10.2 11,6",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": 1.6,
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
      })
    );
  } else if (status === "inconclusive") {
    svg.appendChild(
      svgEl("circle", { cx: 8, cy: 8, r: 6.2, fill: "none", stroke: "currentColor", "stroke-width": 1.6 })
    );
    svg.appendChild(
      svgEl("line", { x1: 4.5, y1: 11.5, x2: 11.5, y2: 4.5, stroke: "currentColor", "stroke-width": 1.6 })
    );
  } else {
    svg.appendChild(
      svgEl("circle", {
        cx: 8,
        cy: 8,
        r: 6,
        fill: "none",
        stroke: "currentColor",
        "stroke-width": 1.6,
        "stroke-dasharray": "3 2",
      })
    );
  }
  return svg;
}
