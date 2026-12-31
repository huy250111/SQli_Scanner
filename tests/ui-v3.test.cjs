// Offline Node tests for V3 UI bug fixes (all 7 audit bugs) + Batch/Diff helpers.
// Run with: node --test tests/ui-v3.test.cjs
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { Script } = require('node:vm');
const { pathToFileURL } = require('node:url');

const staticDir = join(__dirname, '..', 'web', 'static');
const html = readFileSync(join(staticDir, 'index.html'), 'utf8');
const appSource = readFileSync(join(staticDir, 'app.js'), 'utf8');
const batchDiffSource = readFileSync(join(staticDir, 'batch_diff.js'), 'utf8');
const batchDiffModule = import(pathToFileURL(join(staticDir, 'batch_diff.js')).href);

const appFunctions = new Map(Array.from(
  appSource.matchAll(/^(?:async )?function (\w+)\([\s\S]*?^\}/gm),
  m => [m[1], m[0]]
));

class FakeElement extends EventTarget {
  constructor(tag = 'div') {
    super();
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.attributes = new Map();
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.hidden = false;
    this.disabled = false;
    this.dataset = {};
    this.classList = {
      add: () => {},
      remove: () => {},
      toggle: () => {},
    };
  }
  append(...nodes) { this.children.push(...nodes); }
  appendChild(node) { this.append(node); }
  replaceChildren(...nodes) { this.children = nodes; }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  getAttribute(name) { return this.attributes.get(name) ?? null; }
  click() { this.dispatchEvent(new Event('click')); }
}

function collectText(node) {
  if (!node) return '';
  if (typeof node === 'string') return node;
  if (node.nodeType === 3) return node.textContent || '';
  const own = node.textContent || '';
  const kids = Array.isArray(node.children) ? node.children.map(collectText).join(' ') : '';
  return `${own} ${kids}`.trim();
}

function createFakeDoc() {
  return {
    createElement: tag => new FakeElement(tag),
    createTextNode: text => ({ nodeType: 3, textContent: String(text) }),
  };
}

// ==================== BUG 1: "Mở báo cáo" after local JSON ====================

test('Bug 1: openServerReportFromScan resets isLocalReport=false and loads server report', async () => {
  const loaded = [];
  const fetched = [];
  const switched = [];
  const context = {
    state: { isLocalReport: true, view: 'scan', selectedFilename: 'local.json' },
    switchView: (view, opts) => { switched.push({ view, opts }); context.state.view = view; },
    loadServerReport: async (name, opts) => {
      context.state.isLocalReport = false;
      context.state.selectedFilename = name;
      loaded.push({ name, opts });
    },
    fetchReportList: async opts => { fetched.push(opts); },
  };
  new Script(appFunctions.get('openServerReportFromScan')).runInNewContext(context);
  await context.openServerReportFromScan('scan_20260101.json');

  assert.equal(context.state.isLocalReport, false);
  assert.equal(context.state.selectedFilename, 'scan_20260101.json');
  assert.equal(switched.length, 1);
  assert.equal(switched[0].view, 'report');
  assert.equal(switched[0].opts.pushHistory, false);
  assert.equal(loaded.length, 1);
  assert.equal(loaded[0].name, 'scan_20260101.json');
  assert.equal(loaded[0].opts.pushHistory, true);
  assert.equal(fetched.length, 1);
  assert.equal(fetched[0].autoOpenFilename, 'scan_20260101.json');
  assert.equal(fetched[0].skipAutoOpen, true);
});

// ==================== BUG 2: Empty summaries search guard ====================

test('Bug 2: handleObsSearchInput guards empty summaries without throwing TypeError', () => {
  let renderedCount = 0;
  const context = {
    state: {
      searchQuery: '',
      activeParamIndex: 0,
      activeDetail: { report: { summaries: [], baseline: {} }, timing_threshold_default: 0.75 },
    },
    els: { obsSearch: { value: 'probe' } },
    renderObservationsTable: () => { renderedCount += 1; },
  };
  new Script(appFunctions.get('handleObsSearchInput')).runInNewContext(context);
  assert.doesNotThrow(() => context.handleObsSearchInput());
  assert.equal(context.state.searchQuery, 'probe');
  assert.equal(renderedCount, 0);
});

// ==================== BUG 3: syncUrl only when in report view ====================

test('Bug 3: loadServerReport does not call syncUrl when currently in scan view', async () => {
  const syncCalls = [];
  const context = {
    state: {
      view: 'scan',
      selectedFilename: null,
      isLocalReport: false,
      activeParamIndex: 0,
      techFilter: 'all',
      searchQuery: '',
      highlightedObsIdx: null,
      expandedObsIndices: new Set(),
      activeDetail: null,
    },
    els: { obsSearch: { value: '' } },
    renderHistoryList: () => {},
    syncUrl: (...args) => syncCalls.push(args),
    showReportState: () => {},
    apiJson: async () => ({ filename: 'scan_1.json', report: { summaries: [], baseline: {} } }),
    renderActiveReport: () => {},
    encodeURIComponent,
  };
  new Script(appFunctions.get('loadServerReport')).runInNewContext(context);

  await context.loadServerReport('scan_1.json', { pushHistory: false });
  assert.equal(syncCalls.length, 0);

  context.state.view = 'report';
  await context.loadServerReport('scan_2.json', { pushHistory: true });
  assert.deepEqual(syncCalls, [['report', 'scan_2.json']]);
});

// ==================== BUG 4: Probe support & HTTP Request label ====================

test('Bug 4: probe appears in tech filters, evidence flags, descriptions (never Time-based) and HTTP Request metadata label', async () => {
  const { maskSensitiveHeaders } = await batchDiffModule;
  const doc = createFakeDoc();
  const techFilterGroup = new FakeElement('div');
  const evidenceContainer = new FakeElement('div');

  const probeObs = {
    technique: 'probe',
    test_id: 'probe_auth_1',
    parameter: 'id',
    evidence: { payload: "' OR 1=1--", location: 'query', method: 'GET', context: 'single_quote' },
    response: {
      url: 'http://127.0.0.1:8080/lab/query?id=1',
      method: 'GET',
      status_code: 500,
      response_length: 420,
      response_time: 0.012,
      headers: { 'Content-Type': 'text/html', 'Set-Cookie': 'sid=secret123' },
    },
  };
  const summary = {
    parameter: 'id',
    status: 'likely',
    evidence_summary: {
      new_errors: { sqlite: ['probe_auth_1'] },
      probe: { count: 1, errors: 1, status_diffs: 1 },
    },
    observations: [probeObs],
  };
  const baseline = { status_codes: [200], median_response_length: 500, median_time: 0.01 };

  const context = {
    document: doc,
    URL,
    state: { techFilter: 'all', meta: { allowed_methods: ['GET'] }, activeDetail: null, activeParamIndex: 0 },
    els: { techFilterGroup },
    LOCATION_LABELS: { query: 'tham số query', cookie: 'cookie HTTP', path: 'phân đoạn đường dẫn (path)' },
    maskSensitiveHeaders,
    fmtLatency: s => `${(Number(s) * 1000).toFixed(1)} ms`,
    renderObservationsTable: () => {},
  };
  const snippet = [
    'renderTechFilters',
    'getObservationMethod',
    'getObservationLocation',
    'buildObservationEvidenceLog',
    'renderEvidenceContent',
    'buildVulnerabilityDescription',
  ].map(name => appFunctions.get(name)).join('\n');
  new Script(snippet).runInNewContext(context);

  context.renderTechFilters([probeObs]);
  const filterLabels = techFilterGroup.children.map(btn => btn.textContent);
  assert.ok(filterLabels.includes('Probe (1)'), `Expected Probe (1) in ${JSON.stringify(filterLabels)}`);

  const log = context.buildObservationEvidenceLog(probeObs, summary, baseline, 0.8);
  assert.equal(log.flagged, true);
  assert.match(log.signalTag, /Probe/i);
  assert.match(log.rawResponse, /Set-Cookie: \*\*\*REDACTED\*\*\*/);
  assert.doesNotMatch(log.rawResponse, /secret123/);

  const desc = context.buildVulnerabilityDescription(probeObs, summary, log, 0.8);
  assert.ok(desc);
  assert.match(desc.title, /Probe/i);
  assert.doesNotMatch(desc.title, /Time-based/i);

  context.renderEvidenceContent(evidenceContainer, probeObs, summary, log, 0.8);
  const fullText = collectText(evidenceContainer);
  assert.match(fullText, /Bản tái dựng từ metadata \(không phải wire capture\)/);
});

// ==================== BUG 5: Serialized setTimeout poller with 3 retries ====================

test('Bug 5: createSerializedPoller serializes ticks, retries up to 3 times, then calls onGiveUp', async () => {
  const { createSerializedPoller } = await batchDiffModule;
  const scheduled = [];
  let inFlight = 0;
  let maxConcurrent = 0;
  let attempts = 0;
  const retryLogs = [];
  let gaveUp = false;

  const poller = createSerializedPoller({
    fetchFn: async () => {
      inFlight += 1;
      maxConcurrent = Math.max(maxConcurrent, inFlight);
      attempts += 1;
      await Promise.resolve();
      inFlight -= 1;
      throw new Error(`network down #${attempts}`);
    },
    intervalMs: 100,
    maxRetries: 3,
    setTimer: (fn, ms) => {
      const id = scheduled.length + 1;
      scheduled.push({ id, fn, ms, cleared: false });
      return id;
    },
    clearTimer: id => {
      const item = scheduled.find(t => t.id === id);
      if (item) item.cleared = true;
    },
    onRetryError: (_err, attempt, max) => retryLogs.push([attempt, max]),
    onGiveUp: () => { gaveUp = true; },
  });

  poller.start({ immediate: true });
  await new Promise(r => setImmediate(r));
  assert.equal(attempts, 1);
  assert.deepEqual(retryLogs, [[1, 3]]);
  assert.equal(gaveUp, false);
  assert.equal(scheduled.length, 1);

  scheduled[0].fn();
  await new Promise(r => setImmediate(r));
  assert.equal(attempts, 2);
  assert.deepEqual(retryLogs, [[1, 3], [2, 3]]);
  assert.equal(gaveUp, false);
  assert.equal(scheduled.length, 2);

  scheduled[1].fn();
  await new Promise(r => setImmediate(r));
  assert.equal(attempts, 3);
  assert.equal(gaveUp, true);
  assert.equal(maxConcurrent, 1);
  assert.equal(poller.isActive(), false);
});

// ==================== BUG 6: Mask sensitive headers & 5 MiB cap ====================

test('Bug 6: maskSensitiveHeaders masks case-insensitively and validateLocalReportFile caps at 5 MiB', async () => {
  const { maskSensitiveHeaders, validateLocalReportFile, MAX_LOCAL_REPORT_BYTES } = await batchDiffModule;

  const masked = maskSensitiveHeaders({
    cookie: 'PHPSESSID=abc',
    'SET-COOKIE': 'token=xyz',
    Authorization: 'Bearer secret',
    'x-api-key': 'k_12345',
    'Content-Type': 'application/json',
  });
  assert.equal(masked.cookie, '***REDACTED***');
  assert.equal(masked['SET-COOKIE'], '***REDACTED***');
  assert.equal(masked.Authorization, '***REDACTED***');
  assert.equal(masked['x-api-key'], '***REDACTED***');
  assert.equal(masked['Content-Type'], 'application/json');

  assert.equal(MAX_LOCAL_REPORT_BYTES, 5 * 1024 * 1024);
  assert.equal(validateLocalReportFile({ size: MAX_LOCAL_REPORT_BYTES }), true);
  assert.throws(
    () => validateLocalReportFile({ size: MAX_LOCAL_REPORT_BYTES + 1 }),
    /5 MiB/
  );
});

// ==================== BUG 7: Zero inline style / CSP clean ====================

test('Bug 7: no inline style attributes in index.html and no .style mutations in app.js or batch_diff.js', () => {
  assert.doesNotMatch(html, /\sstyle=/i);
  assert.doesNotMatch(appSource, /\.style\./);
  assert.doesNotMatch(batchDiffSource, /\.style\./);
  assert.doesNotMatch(appSource, /setInterval\s*\(/);
});

// ==================== NEW FEATURES: Markup, History Filter, Diff, Batch ====================

test('New controls exist in index.html: csrf_rotate, cookie/path, history filters, diff panel, batch panel', () => {
  assert.match(html, /id="scan-csrf-rotate"/);
  assert.match(html, /<option value="cookie">/);
  assert.match(html, /<option value="path">/);
  assert.match(html, /id="history-search"/);
  assert.match(html, /id="history-status-filter"/);
  assert.match(html, /id="diff-panel"/);
  assert.match(html, /id="batch-panel"/);
});

test('filterReports filters by search query and overall_status', async () => {
  const { filterReports } = await batchDiffModule;
  const reports = [
    { filename: 'scan_1.json', target_base: 'http://127.0.0.1:8080/lab/query', overall_status: 'likely' },
    { filename: 'scan_2.json', target_base: 'http://127.0.0.1:8080/lab/safe', overall_status: 'not_detected' },
    { filename: 'scan_3.json', target_base: 'http://127.0.0.1:8080/lab/timing', overall_status: 'potential' },
  ];
  assert.equal(filterReports(reports, { status: 'likely' }).length, 1);
  assert.equal(filterReports(reports, { query: 'safe' })[0].filename, 'scan_2.json');
  assert.equal(filterReports(reports, { query: 'timing', status: 'likely' }).length, 0);
});

test('Diff helpers build URL, normalize schema, and render transitions + baseline delta', async () => {
  const { buildDiffUrl, normalizeDiffResult, renderDiffResult } = await batchDiffModule;
  assert.equal(
    buildDiffUrl('scan_a.json', 'scan_b.json'),
    '/api/reports/diff?base=scan_a.json&target=scan_b.json'
  );
  assert.throws(() => buildDiffUrl('', 'scan_b.json'));

  const normalized = normalizeDiffResult({
    summary_counts: { regressed: 1, resolved: 1, unchanged: 0, added: 0, removed: 0 },
    baseline_delta: { median_time_delta: 0.025, base_stable: true, target_stable: true },
    parameters: [
      { parameter: 'id', change: 'regressed', base_status: 'not_detected', target_status: 'likely', base_signals: {}, target_signals: { error: 2 } },
      { parameter: 'name', change: 'resolved', base_status: 'potential', target_status: 'not_detected', base_signals: { timing: 1 }, target_signals: {} },
    ],
  });
  assert.equal(normalized.summary_counts.regressed, 1);
  assert.equal(normalized.parameters.length, 2);

  const doc = createFakeDoc();
  const box = new FakeElement('div');
  renderDiffResult(box, normalized, {
    doc,
    fmtLatency: s => `${(s * 1000).toFixed(1)} ms`,
    fillStatusBadge: (el, st) => { el.textContent = st; },
  });
  const text = collectText(box);
  assert.match(text, /regressed/);
  assert.match(text, /resolved/);
  assert.match(text, /25\.0 ms/);
});

test('Batch helpers parse line & JSON inputs, enforce maxTargets, and render clickable child report links', async () => {
  const { parseBatchTargetsInput, renderBatchStatus } = await batchDiffModule;

  const fromLines = parseBatchTargetsInput(
    'http://127.0.0.1:8080/lab/query?id=1 | id\n# comment\nhttp://127.0.0.1:8080/lab/safe?a=1&b=2'
  );
  assert.equal(fromLines.length, 2);
  assert.deepEqual(fromLines[0].params, ['id']);
  assert.deepEqual(fromLines[1].params, ['a', 'b']);

  const fromJson = parseBatchTargetsInput(JSON.stringify({
    targets: [{ url: 'http://127.0.0.1:8080/lab/query?id=1', params: ['id'] }],
  }));
  assert.equal(fromJson.length, 1);

  const tooMany = Array.from({ length: 21 }, (_, i) => `http://127.0.0.1:8080/lab/query?id=${i} | id`).join('\n');
  assert.throws(() => parseBatchTargetsInput(tooMany, { maxTargets: 20 }), /20/);

  const doc = createFakeDoc();
  const opened = [];
  const batchEls = {
    stateBadge: new FakeElement('span'),
    progressLabel: new FakeElement('span'),
    progressBar: new FakeElement('progress'),
    btnStart: new FakeElement('button'),
    btnCancel: new FakeElement('button'),
    targetsList: new FakeElement('ul'),
  };
  renderBatchStatus(
    batchEls,
    {
      state: 'completed',
      total_targets: 2,
      completed_targets: 2,
      total_requests_sent: 40,
      max_total_requests: 600,
      targets: [
        { url: 'http://127.0.0.1:8080/lab/query?id=1', state: 'completed', overall_status: 'likely', requests_sent: 25, report_filename: 'scan_child_1.json' },
        { url: 'http://127.0.0.1:8080/lab/safe?id=1', state: 'completed', overall_status: 'not_detected', requests_sent: 15, report_filename: 'scan_child_2.json' },
      ],
    },
    {
      doc,
      fillStatusBadge: (el, st, opts) => { el.textContent = opts?.customText || st; },
      onOpenReport: name => opened.push(name),
    }
  );
  assert.equal(batchEls.progressBar.value, 100);
  assert.equal(batchEls.targetsList.children.length, 2);
  // Click child report button on first row
  const firstRowActions = batchEls.targetsList.children[0].children[1];
  const openBtn = firstRowActions.children.find(el => el.tagName === 'BUTTON');
  assert.ok(openBtn, 'Expected clickable Mở báo cáo button');
  openBtn.click();
  assert.deepEqual(opened, ['scan_child_1.json']);
});
