// Run with: node --test tests/ui-accessibility.test.cjs
// Only the presentation functions run. No app startup, HTTP, or real input files.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { Script } = require('node:vm');

const staticDir = join(__dirname, '..', 'web', 'static');
const html = readFileSync(join(staticDir, 'index.html'), 'utf8');
const source = readFileSync(join(staticDir, 'app.js'), 'utf8');

// The browser module starts the UI at import time. Load just its top-level UI
// functions, whose closing braces are at column zero, not the module entry point.
const functions = new Map(Array.from(
  source.matchAll(/^function (\w+)\([\s\S]*?^\}/gm), m => [m[1], m[0]]
));
const uiScript = new Script([
  'renderActiveReport', 'renderParamTabs', 'syncParamTabs', 'selectParamTab',
  'renderActiveParameter', 'focusObservationInTable',
].map(name => functions.get(name)).filter(Boolean).join('\n'), { filename: 'ui-functions.js' });

function setup(count = 3) {
  const document = { activeElement: null, createElement: tag => new Element(tag) };
  class Element extends EventTarget {
    constructor(tag) {
      super();
      this.children = [];
      this.attributes = new Map();
      this.tabIndex = tag === 'button' ? 0 : -1;
    }
    append(...nodes) { this.children.push(...nodes); }
    appendChild(node) { this.append(node); }
    replaceChildren(...nodes) {
      if (this.children.includes(document.activeElement)) document.activeElement = null;
      this.children = nodes;
    }
    setAttribute(name, value) { this.attributes.set(name, String(value)); }
    getAttribute(name) { return this.attributes.get(name) ?? null; }
    removeAttribute(name) {
      this.attributes.delete(name);
      if (name === 'tabindex') this.tabIndex = -1;
    }
    focus() { document.activeElement = this; }
    click() { this.dispatchEvent(new Event('click')); }
  }

  const els = {};
  for (const [, key, id] of source.matchAll(/(\w+):\s*document\.getElementById\(["']([\w-]+)["']\)/g)) {
    if (html.includes(`id="${id}"`)) els[key] = Object.assign(new Element(), { id });
  }
  const summaries = Array.from({ length: count }, (_, i) => ({ parameter: `item-${i}` }));
  const state = {
    activeDetail: { report: { summaries } }, isLocalReport: true,
    activeParamIndex: 0, expandedObsIndices: new Set(), techFilter: 'all',
  };
  const rendered = [];
  const noop = () => {};
  const context = {
    state, document, els, window: {}, fmtDateTime: noop, fillStatusBadge: noop,
    renderVerdictAndSignals: item => rendered.push(item.parameter),
    renderBaselineSection: noop, renderChartsForSummary: noop,
    renderTechFilters: noop, renderObservationsTable: noop,
  };
  uiScript.runInNewContext(context);
  context.renderActiveReport();
  return {
    state, els, document, rendered, summaries, refresh: context.renderActiveReport,
    get tabs() { return els.paramTabs.children; },
    press(key, modifiers = {}) {
      const event = Object.assign(new Event('keydown', { cancelable: true }), { key, ...modifiers });
      document.activeElement.dispatchEvent(event);
      return event.defaultPrevented;
    },
    scroll(reduce, rowExists = true) {
      const calls = [];
      context.window.matchMedia = query => ({ matches: reduce && query === '(prefers-reduced-motion: reduce)' });
      const row = { scrollIntoView: options => calls.push(options.behavior) };
      els.obsTableBody.querySelector = () => rowExists ? row : null;
      context.focusObservationInTable(0, { observations: [{}] }, {}, 0);
      return calls;
    },
  };
}

for (const [fieldId, buttonId] of [
  ['local-json-input', 'btn-open-local'],
  ['scan-cookie-file-input', 'btn-pick-cookie-file'],
]) {
  test(`${fieldId}: tên truy cập hợp lệ, không có điểm dừng Tab vô hình`, () => {
    const field = html.match(new RegExp(`<input\\b[^>]*\\bid="${fieldId}"[^>]*>`))?.[0];
    const button = html.match(new RegExp(`<button\\b[^>]*\\bid="${buttonId}"[^>]*>([^<]+)</button>`));
    assert.ok(button?.[1].trim(), 'Nút chọn tệp thiếu tên');
    assert.doesNotMatch(button[0], /\s(?:hidden|disabled)\b/);
    assert.match(field, /\btype="file"/);
    assert.match(field, /\shidden\b|\stabindex="-1"/);
    assert.ok(field.includes(`aria-labelledby="${buttonId}"`) || /aria-label="[^"\s][^"]*"/.test(field));
  });
}

test('Mở lần đầu không lấy focus, chỉ một tab có thể nhận phím Tab', () => {
  const ui = setup();
  assert.equal(ui.document.activeElement, null);
  assert.deepEqual(ui.tabs.map(tab => tab.tabIndex), [0, -1, -1]);
  assert.equal(ui.els.paramTabs.hidden, false);
});

test('Nhấp chuột giữ focus trên đúng nút, không tạo lại nút', () => {
  const ui = setup();
  const target = ui.tabs[1];
  target.focus();
  target.click();
  assert.equal(ui.document.activeElement, target);
  assert.equal(ui.tabs[1], target);
  assert.equal(ui.rendered.at(-1), 'item-1');
});

test('Phím mũi tên quay vòng, Home/End chọn đầu/cuối', () => {
  const ui = setup();
  ui.tabs[0].focus();
  for (const [key, index] of [['ArrowLeft', 2], ['ArrowRight', 0], ['ArrowRight', 1], ['End', 2], ['Home', 0]]) {
    assert.ok(ui.press(key), key);
    assert.equal(ui.document.activeElement, ui.tabs[index]);
    assert.equal(ui.rendered.at(-1), `item-${index}`);
    ui.tabs.forEach((tab, i) => {
      assert.equal(tab.tabIndex, i === index ? 0 : -1);
      assert.equal(tab.getAttribute('aria-selected'), String(i === index));
    });
  }
});

test('Không chặn Tab, phím dọc hoặc tổ hợp phím hệ thống', () => {
  const ui = setup();
  ui.tabs[0].focus();
  for (const key of ['Tab', 'ArrowUp', 'ArrowDown', 'Escape']) assert.equal(ui.press(key), false);
  for (const modifier of ['shiftKey', 'altKey', 'ctrlKey', 'metaKey']) {
    assert.equal(ui.press('ArrowRight', { [modifier]: true }), false);
  }
  assert.equal(ui.document.activeElement, ui.tabs[0]);
  assert.deepEqual(ui.rendered, ['item-0']);
});

test('Vùng nội dung luôn nhận tên từ tab đang chọn, kể cả khi tên trùng', () => {
  const ui = setup(2);
  ui.summaries[1].parameter = ui.summaries[0].parameter;
  ui.refresh();
  const panel = ui.els.paramPanel;
  assert.ok(panel?.id);
  assert.equal(panel.getAttribute('role'), 'tabpanel');
  assert.equal(panel.tabIndex, 0);
  assert.equal(new Set(ui.tabs.map(tab => tab.id)).size, 2);
  for (const tab of ui.tabs) {
    assert.ok(tab.id);
    assert.equal(tab.getAttribute('role'), 'tab');
    assert.equal(tab.getAttribute('aria-controls'), panel.id);
    tab.click();
    assert.equal(panel.getAttribute('aria-labelledby'), tab.id);
  }
});

test('Chuyển từ nhiều mục về một mục không để lại liên kết tab cũ', () => {
  const ui = setup();
  ui.tabs[2].click();
  ui.summaries.length = 1;
  ui.state.activeParamIndex = 0;
  ui.refresh();
  assert.equal(ui.els.paramTabs.hidden, true);
  assert.equal(ui.tabs.length, 0);
  assert.ok(ui.els.paramPanel, 'Thiếu vùng nội dung liên kết với tab');
  assert.equal(ui.els.paramPanel.getAttribute('role'), null);
  assert.equal(ui.els.paramPanel.getAttribute('aria-labelledby'), 'verdict-heading');
  assert.equal(ui.els.paramPanel.tabIndex, -1);
});

test('Danh sách trống không tạo tab', () => {
  const ui = setup(0);
  assert.equal(ui.els.paramTabs.hidden, true);
  assert.equal(ui.tabs.length, 0);
});

test('Từ một mục sang nhiều mục khôi phục điều hướng bàn phím', () => {
  const ui = setup(1);
  ui.summaries.push({ parameter: 'mục mới' });
  ui.refresh();
  assert.equal(ui.els.paramTabs.hidden, false);
  ui.tabs[0].focus();
  assert.ok(ui.press('ArrowRight'));
  assert.equal(ui.rendered.at(-1), 'mục mới');
});

test('Chọn lại tab hiện tại giữ nội dung tìm kiếm và hàng đã mở', () => {
  const ui = setup();
  ui.els.obsSearch.value = 'ví dụ';
  ui.state.expandedObsIndices.add(1);
  ui.tabs[0].click();
  assert.equal(ui.els.obsSearch.value, 'ví dụ');
  assert.ok(ui.state.expandedObsIndices.has(1));
  assert.equal(ui.rendered.length, 1);
});

test('Đổi tab không mang tìm kiếm và lựa chọn hàng cũ sang mục khác', () => {
  const ui = setup();
  ui.state.searchQuery = ui.els.obsSearch.value = 'ví dụ';
  ui.state.highlightedObsIdx = 1;
  ui.state.expandedObsIndices.add(1);
  ui.tabs[1].click();
  assert.equal(ui.els.obsSearch.value, '');
  assert.equal(ui.state.searchQuery, '');
  assert.equal(ui.state.highlightedObsIdx, null);
  assert.equal(ui.state.expandedObsIndices.size, 0);
});

test('Đọc lại tùy chọn giảm chuyển động mỗi lần cuộn', () => {
  const ui = setup();
  assert.deepEqual(ui.scroll(false), ['smooth']);
  const reduced = ui.scroll(true);
  assert.equal(reduced.length, 1);
  assert.ok(['auto', 'instant'].includes(reduced[0]));
  assert.deepEqual(ui.scroll(false), ['smooth']);
});

test('Không cuộn hoặc báo lỗi khi hàng không còn hiển thị', () => {
  const ui = setup();
  assert.deepEqual(ui.scroll(false, false), []);
  assert.deepEqual(ui.scroll(true, false), []);
});
