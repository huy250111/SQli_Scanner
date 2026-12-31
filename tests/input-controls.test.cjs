// Offline only: synthetic bytes, fake DOM, stubbed API. No HTTP or app startup.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { Script } = require('node:vm');
const { pathToFileURL } = require('node:url');

const dir = join(__dirname, '..', 'web', 'static');
const app = readFileSync(join(dir, 'app.js'), 'utf8');
const html = readFileSync(join(dir, 'index.html'), 'utf8');
const inputModule = import(pathToFileURL(join(dir, 'inputs.js')).href);
const functions = new Map(Array.from(
  app.matchAll(/^(?:async )?function (\w+)\([\s\S]*?^\}/gm), match => [match[1], match[0]]
));
const preview = (points = ['query:id']) => ({ preview: {
  method: 'POST', url: 'http://127.0.0.1/submit', content_type: 'multipart',
  points, parts_count: 2, files_count: 1, files_bytes: 3, credentials_included: false,
} });
const file = bytes => ({ size: bytes.byteLength, arrayBuffer: async () => bytes.slice().buffer });
const deferred = () => {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
};
async function imported() {
  const { RequestInputState } = await inputModule;
  const input = new RequestInputState();
  input.setSource('import');
  await input.loadFile(file(new Uint8Array([0, 255, 13, 10, 128])));
  return input;
}

async function setup() {
  const { RequestInputState, serializeInputPayload } = await inputModule;
  class Element extends EventTarget {
    constructor() {
      super(); this.children = []; this.value = ''; this.checked = false;
      this.hidden = false; this.disabled = false; this.textContent = ''; this.attributes = new Map();
    }
    append(...nodes) { this.children.push(...nodes); }
    appendChild(node) { this.append(node); }
    replaceChildren(...nodes) { this.children = nodes; }
    setAttribute(name, value) { this.attributes.set(name, value); }
    querySelectorAll() {
      return this.children.flatMap(node => node.children || []).filter(node => node.checked);
    }
    focus() { this.focused = true; }
  }
  const els = {};
  for (const [, key, id] of app.matchAll(/(\w+):\s*document\.getElementById\(["']([\w-]+)["']\)/g)) {
    if (html.includes(`id="${id}"`)) els[key] = new Element();
  }
  Object.assign(els.scanMethod, { value: 'GET' });
  Object.assign(els.scanContentType, { value: 'form' });
  Object.assign(els.scanLocation, { value: 'query' });
  const errors = [], requests = [];
  const context = {
    els, requestInput: new RequestInputState(), state: { jobRunning: false, scanSubmitting: false },
    document: { createElement: () => new Element() },
    apiJson: async (url, options) => { requests.push({ url, options }); return preview(); },
    serializeInputPayload, fmtBytes: count => `${count} B`,
    showScanError: text => errors.push(text), getSelectedMode: () => 'dry_run',
    renderJobStatus() {}, startPolling() {},
  };
  const selected = [
    'getSelectedScanParams', 'resetRequestPreviewUI', 'updateRequestInputUI',
    'changeRequestSource', 'changeRequestOptions', 'loadRequestFile',
    'renderRequestPreview', 'previewImportedRequest', 'syncManualFromCheckboxes',
    'syncScanMethodUI', 'handleScanSubmit',
  ];
  new Script(selected.map(name => functions.get(name)).join('\n')).runInNewContext(context);
  return { ...context, errors, requests };
}

test('Request picker có tên truy cập, dùng nút HTML và scheme/credential mặc định an toàn', () => {
  const field = html.match(/<input\b[^>]*\bid="scan-request-file"[^>]*>/)?.[0] || '';
  assert.match(field, /\bhidden\b/);
  assert.match(field, /aria-label="[^"\s][^"]*"/);
  assert.match(html, /<button\b[^>]*id="btn-pick-request-file"[^>]*type="button"/);
  assert.match(html, /id="scan-request-scheme"[\s\S]*?<option value="" selected>/);
  assert.doesNotMatch(html.match(/<input\b[^>]*id="scan-request-credentials"[^>]*>/)[0], /\bchecked\b/);
  assert.match(html, /value="jsonptr"/);
  assert.match(html, /value="multipart"/);
  assert.match(html, /jsonptr:\/0\/id/);
});

test('Đọc ArrayBuffer và giữ nguyên bytes nhị phân qua base64, không gọi text()', async () => {
  const input = await imported();
  assert.deepEqual(Buffer.from(input.requestBase64, 'base64'), Buffer.from([0, 255, 13, 10, 128]));
  assert.equal(input.reading, false);
});

test('Chặn tệp rỗng/vượt 32 KiB trước khi đọc, chấp nhận đúng trần', async () => {
  const { RequestInputState, MAX_HTTP_REQUEST_BYTES } = await inputModule;
  const input = new RequestInputState(); input.setSource('import');
  let reads = 0;
  for (const size of [0, MAX_HTTP_REQUEST_BYTES + 1]) {
    await assert.rejects(input.loadFile({ size, arrayBuffer: async () => { reads++; } }), /32 KiB/);
  }
  assert.equal(reads, 0);
  await input.loadFile(file(new Uint8Array(MAX_HTTP_REQUEST_BYTES)));
  assert.equal(Buffer.from(input.requestBase64, 'base64').length, MAX_HTTP_REQUEST_BYTES);
});

test('Kiểm lại giới hạn bytes sau khi đọc, lỗi không chứa tên hay nội dung tệp', async () => {
  const input = await imported();
  await assert.rejects(input.loadFile({
    size: 1, name: 'secret-name', arrayBuffer: async () => new Uint8Array(32769).buffer,
  }), error => /32 KiB/.test(error.message) && !error.message.includes('secret-name'));
  assert.equal(input.requestBase64, '');
});

test('64 KiB tính theo UTF-8 của toàn envelope, đúng biên và không theo string.length', async () => {
  const { serializeInputPayload } = await inputModule;
  assert.equal(Buffer.byteLength(serializeInputPayload({ x: 'a'.repeat(65528) })), 65536);
  assert.throws(() => serializeInputPayload({ x: 'a'.repeat(65529) }), /64 KiB/);
  const unicode = { x: 'ế'.repeat(22000) };
  assert.ok(JSON.stringify(unicode).length < 65536);
  assert.throws(() => serializeInputPayload(unicode), /64 KiB/);
});

test('Credential opt-in tắt mặc định, scheme trống không được tự suy đoán', async () => {
  const input = await imported();
  assert.equal(input.sourcePayload().include_request_credentials, false);
  assert.equal(Object.hasOwn(input.sourcePayload(), 'request_scheme'), false);
  input.setOptions('https', true);
  assert.equal(input.sourcePayload().request_scheme, 'https');
  assert.equal(input.sourcePayload().include_request_credentials, true);
  input.setSource('manual'); input.setSource('import');
  assert.equal(input.includeCredentials, false);
  assert.equal(input.scheme, '');
});

test('Đổi nguồn/scheme/opt-in loại preview và không thể scan bằng allowlist cũ', async () => {
  const input = await imported();
  await input.requestPreview(async () => preview());
  assert.equal(input.canStart(['query:id']), true);
  input.setOptions('http', true);
  assert.equal(input.preview, null);
  assert.equal(input.canStart(['query:id']), false);
  await input.requestPreview(async () => preview());
  input.setSource('manual');
  assert.equal(input.preview, null);
  assert.equal(input.requestBase64, '');
});

test('Scan import yêu cầu preview và allowlist hợp lệ, không gửi khóa manual/cookie', async () => {
  const input = await imported();
  assert.throws(() => input.scanPayload({ params: ['query:id'] }), /xem trước/);
  await input.requestPreview(async () => preview());
  assert.equal(input.canStart([]), false);
  assert.equal(input.canStart(['query:other']), false);
  const payload = input.scanPayload({
    params: ['query:id'], location: 'query', mode: 'dry_run', max_requests: 5,
    csrf_field: 'token', custom_payloads: 'sample', url: 'secret', method: 'POST',
    content_type: 'json', data: 'secret', json_data: {}, headers: 'secret',
    cookie_file: 'secret', cookie_string: 'secret', cookie_source_name: 'secret',
  });
  for (const key of ['url', 'method', 'content_type', 'data', 'json_data', 'headers', 'cookie_file', 'cookie_string', 'cookie_source_name']) {
    assert.equal(Object.hasOwn(payload, key), false, key);
  }
  assert.equal(payload.csrf_field, 'token');
  assert.equal(payload.custom_payloads, 'sample');
  assert.equal(payload.include_request_credentials, false);
});

test('Chặn envelope vượt trần vì scan options trước bất kỳ API nào', async () => {
  const input = await imported();
  await input.requestPreview(async () => preview());
  assert.throws(() => input.scanPayload({ params: ['query:id'], custom_payloads: 'a'.repeat(65536) }), /64 KiB/);
});

test('Kết quả đọc tệp cũ không ghi đè nguồn/tệp mới', async () => {
  const input = await imported(), first = deferred();
  const old = input.loadFile({ size: 1, arrayBuffer: () => first.promise });
  await input.loadFile(file(new Uint8Array([42])));
  first.resolve(new Uint8Array([9]).buffer);
  assert.equal(await old, false);
  assert.deepEqual(Buffer.from(input.requestBase64, 'base64'), Buffer.from([42]));
  const later = deferred();
  const pending = input.loadFile({ size: 1, arrayBuffer: () => later.promise });
  input.setSource('manual');
  later.resolve(new Uint8Array([6]).buffer);
  assert.equal(await pending, false);
  assert.equal(input.requestBase64, '');
});

test('Kết quả/lỗi preview cũ bị bỏ sau khi thay scheme, không mở khóa scan', async () => {
  const input = await imported(), first = deferred();
  const old = input.requestPreview(() => first.promise);
  input.setOptions('https', false);
  first.resolve(preview());
  assert.equal(await old, false);
  assert.equal(input.preview, null);
  const later = deferred();
  const pending = input.requestPreview(() => later.promise);
  input.setSource('manual');
  later.reject(new Error('stale error'));
  assert.equal(await pending, false);
});

test('Preview chỉ giữ schema cấu trúc, bỏ query/userinfo/header/body/file bytes', async () => {
  const { safeRequestPreview } = await inputModule;
  const result = safeRequestPreview({
    ...preview().preview, url: 'https://user:pass@example.invalid/path?secret=123#private',
    body: 'raw-secret', headers: { Cookie: 'session' }, file_bytes: 'private',
  });
  assert.equal(result.url, 'https://example.invalid/path');
  assert.equal(Object.hasOwn(result, 'body'), false);
  assert.equal(Object.hasOwn(result, 'headers'), false);
  assert.equal(Object.hasOwn(result, 'file_bytes'), false);
  assert.throws(() => safeRequestPreview({ ...preview().preview, points: [{}] }), /hợp lệ/);
});

test('Đổi nguồn reset allowlist/preview/opt-in và khóa field manual', async () => {
  const ui = await setup();
  ui.els.scanSource.value = 'import';
  ui.els.scanParamsManual.value = 'query:old';
  ui.els.scanRequestCredentials.checked = true;
  ui.els.scanRequestScheme.value = 'https';
  ui.changeRequestSource();
  assert.equal(ui.els.scanParamsManual.value, '');
  assert.equal(ui.els.scanRequestCredentials.checked, false);
  assert.equal(ui.els.scanRequestScheme.value, '');
  assert.equal(ui.els.scanUrl.disabled, true);
  assert.equal(ui.els.scanMethod.disabled, true);
  assert.equal(ui.els.scanHeaders.disabled, true);
  assert.equal(ui.els.scanCookieRaw.disabled, true);
  assert.equal(ui.els.btnStartScan.disabled, true);
  assert.equal(ui.els.requestPreview.hidden, true);
  ui.els.scanSource.value = 'manual'; ui.changeRequestSource();
  assert.equal(ui.els.scanUrl.disabled, false);
  assert.equal(ui.els.scanParamsManual.value, '');
});

test('Preview UI chỉ gọi local preview API, không tự chọn, nhãn có dấu phẩy giữ nguyên', async () => {
  const ui = await setup();
  ui.requestInput.setSource('import');
  await ui.requestInput.loadFile(file(new Uint8Array([1])));
  ui.apiJson = async (url, options) => { ui.requests.push({ url, options }); return preview(['jsonptr:/last,first']); };
  // Functions close over their VM context, so replace the function there via a fresh bound sender.
  await ui.requestInput.requestPreview(async () => preview(['jsonptr:/last,first']));
  ui.renderRequestPreview(); ui.updateRequestInputUI();
  const check = ui.els.detectedParamsBox.children[0].children[0];
  assert.equal(check.checked, false);
  assert.equal(ui.els.btnStartScan.disabled, true);
  check.checked = true;
  check.dispatchEvent(new Event('change'));
  assert.deepEqual(Array.from(ui.getSelectedScanParams()), ['jsonptr:/last,first']);
  assert.equal(ui.els.btnStartScan.disabled, false);
  ui.state.jobRunning = true; ui.updateRequestInputUI();
  assert.equal(ui.els.btnStartScan.disabled, true);
  ui.state.jobRunning = false;
  await ui.previewImportedRequest();
  assert.equal(ui.requests.length, 1);
  assert.equal(ui.requests[0].url, '/api/request/preview');
  assert.deepEqual(Object.keys(JSON.parse(ui.requests[0].options.body)).sort(), ['include_request_credentials', 'request_base64']);
  assert.equal(ui.els.btnStartScan.disabled, true);
});

test('Submit import không đính kèm field manual và submit manual giữ JSON mảng/multipart', async () => {
  const ui = await setup();
  ui.requestInput.setSource('import');
  await ui.requestInput.loadFile(file(new Uint8Array([1])));
  await ui.requestInput.requestPreview(async () => preview());
  ui.renderRequestPreview();
  ui.els.detectedParamsBox.children[0].children[0].checked = true;
  ui.els.scanUrl.value = 'http://secret.invalid/';
  ui.els.scanData.value = 'raw-secret';
  ui.els.scanHeaders.value = 'Authorization: secret';
  ui.els.scanCookieRaw.value = 'sid=secret';
  await ui.handleScanSubmit({ preventDefault() {} });
  let payload = JSON.parse(ui.requests[0].options.body);
  assert.equal(ui.requests[0].url, '/api/scan');
  for (const key of ['url', 'method', 'content_type', 'data', 'headers', 'cookie_file', 'cookie_string']) {
    assert.equal(Object.hasOwn(payload, key), false, key);
  }
  ui.requestInput.setSource('manual');
  ui.els.scanParamsManual.value = 'jsonptr:/0/id';
  ui.els.scanMethod.value = 'POST';
  ui.els.scanContentType.value = 'json';
  ui.els.scanData.value = '[{"id":1}]';
  await ui.handleScanSubmit({ preventDefault() {} });
  payload = JSON.parse(ui.requests[1].options.body);
  assert.equal(payload.data, '[{"id":1}]');
  assert.equal(payload.content_type, 'json');
  ui.els.scanContentType.value = 'multipart';
  ui.els.scanData.value = 'title=demo&note=';
  ui.els.scanParamsManual.value = 'multipart:title';
  await ui.handleScanSubmit({ preventDefault() {} });
  payload = JSON.parse(ui.requests[2].options.body);
  assert.equal(payload.content_type, 'multipart');
  assert.equal(payload.data, 'title=demo&note=');
});
