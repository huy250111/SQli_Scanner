---

description: "Ordered implementation tasks for SQli_Scanner Visual Report & Scanner UI"
---

# Tasks: Giao diện trực quan & Báo cáo trực quan cho SQli_Scanner

**Input**: Design documents from `/specs/001-visual-report-ui/`
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/api.md`, `quickstart.md`

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Khởi tạo cấu trúc gói `web/` và điểm vào khởi chạy máy chủ cục bộ

- [X] T001 Create package scaffolding in `web/__init__.py` and `web/static/` directory
- [X] T002 [P] Create CLI launcher `web_ui.py` supporting `--host` (default `127.0.0.1`), `--port` (default `8765`), `--output-dir`, and `--no-open`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Lớp đọc báo cáo an toàn, điều phối phiên quét không sửa lõi và khung máy chủ HTTP bảo mật

- [X] T003 Implement `ReportStore` in `web/service.py` with strict filename validation (`^[A-Za-z0-9_.-]+\.(json|csv)$`), `resolve()` containment check against `output_dir`, schema validation (`baseline`, `summaries`), `ScanReportSummary` aggregation, and `ScopePolicySnapshot` builder (listing candidate cookie filenames only, never reading contents)
- [X] T004 Implement `_CancellableRequester` and `ScanRunner` in `web/service.py` reusing `core.scope`, `core.parser`, `core.requester`, `core.baseline`, `checks/*`, `analyzer.detector`, and `reports.report` with single-active-job lock, stage progress tracking, budget counter, and cooperative cancellation
- [X] T005 Implement `ThreadingHTTPServer` handler in `web/server.py` exposing `GET /api/meta`, `GET /api/reports`, `GET /api/reports/<filename>`, `GET /api/reports/<filename>/download?format=json|csv`, `POST /api/scan`, `GET /api/scan/status`, `POST /api/scan/cancel`, static asset serving, and strict CSP/security headers

---

## Phase 3: User Story 1 - Xem và phân tích báo cáo quét trực quan (Priority: P1) 🎯 MVP

**Goal**: Hiển thị tức thì báo cáo trực quan từ `results/` hoặc tệp JSON cục bộ với kết luận 5 trạng thái, thông số baseline, 2 biểu đồ SVG dữ liệu thực và bảng đối chứng chi tiết có bộ lọc.

**Independent Test**: Mở `http://127.0.0.1:8765` khi có sẵn báo cáo trong `results/`, chuyển đổi giữa các phiên `likely`, `not_detected` và dừng sớm; nạp thử một tệp JSON cục bộ; kiểm tra biểu đồ SVG, ma trận 4 kỹ thuật và bảng đối chứng hoạt động đầy đủ ngoại tuyến.

- [X] T006 [P] [US1] Author semantic workbench markup in `web/static/index.html` with landmarks (`header`, `nav`, `aside`, `main`), real `<button>`/`<a href>` controls, report viewer region, local JSON file input, and scan runner region
- [X] T007 [P] [US1] Author design token system and responsive layout in `web/static/styles.css` with warm-paper light mode, charcoal-slate dark mode, 4.5:1+ contrast, visible `:focus-visible`, tabular numeric alignment, `@media (prefers-reduced-motion: reduce)`, and zero horizontal overflow (375px–1920px)
- [X] T008 [P] [US1] Implement pure SVG charts module in `web/static/charts.js` rendering (a) Response Length vs Baseline Median bar/deviation chart with Baseline Reference Band, (b) Response Latency vs Baseline & Timing Threshold chart with anomaly markers, and (c) Baseline Similarity meter, with keyboard-accessible inspection readout
- [X] T009 [US1] Implement report list, report detail rendering (5-state badges with geometric glyphs, 4-technique signal matrix, baseline strip, chart binding, technique filters, search, expandable observation details with `body_hash` and redacted headers), and local JSON upload validator in `web/static/app.js`

---

## Phase 4: User Story 2 - Khởi chạy phiên quét hoặc kiểm tra baseline từ giao diện (Priority: P2)

**Goal**: Cho phép cấu hình URL, tự động tách tham số allowlist từ query string, chọn tệp cookie cục bộ, chạy `dry-run` hoặc quét đầy đủ, theo dõi tiến trình và hủy giữa chừng.

**Independent Test**: Mở chế độ Chạy quét mới, nhập URL có query string để xác nhận allowlist tự tách, kiểm tra URL ngoài phạm vi lab bị từ chối rõ nguyên nhân mà không mất dữ liệu nhập, và xác minh tiến trình + mở báo cáo tự động sau khi chạy xong.

- [X] T010 [US2] Implement URL query-string auto-parser, allowlist checkbox group, cookie file selector, advanced budget `<details>`, form validation, and scope-policy panel in `web/static/app.js`
- [X] T011 [US2] Implement live scan job submission (`POST /api/scan`), status polling (`GET /api/scan/status`), stage tracker, budget bar, cancellation (`POST /api/scan/cancel`), inline `dry-run` baseline summary with one-click promote to full scan, and auto-navigation to newly created report in `web/static/app.js`

---

## Phase 5: User Story 3 - Xuất dữ liệu, in báo cáo và sử dụng thuận tiện (Priority: P3)

**Goal**: Hỗ trợ tải JSON/CSV, in báo cáo trực quan gọn sạch, chuyển đổi Sáng/Tối bền vững và đồng bộ trạng thái URL.

**Independent Test**: Tải JSON/CSV từ báo cáo đang xem, kiểm tra bố cục `@media print`, chuyển đổi Sáng/Tối, thử nút Back/Forward trình duyệt khi đổi báo cáo hoặc chuyển view.

- [X] T012 [P] [US3] Add clean `@media print` stylesheet rules in `web/static/styles.css` hiding chrome/navigation/history rail and preserving crisp charts, baseline band, and summary tables for PDF export
- [X] T013 [US3] Wire URL query state synchronization (`?view=report&report=...`), `popstate` handling, Light/Dark theme persistence, and JSON/CSV download actions in `web/static/app.js`

---

## Phase 6: Polish, Testing & Verification

**Purpose**: Kiểm thử tự động ngoại tuyến, rà soát chất lượng UI bằng `unslop-anything` và kiểm chứng trực quan trên trình duyệt.

- [X] T014 [P] Add offline unit & API tests in `tests/test_web.py` covering `ReportStore` listing/loading/malformed JSON/path-traversal blocking, cookie content non-disclosure, `ScopeError` rejection, mocked `dry-run` and full `ScanRunner` execution, cancellation, and HTTP endpoints
- [X] T015 Update `README.md` with concise Web UI launch instructions (`python3 web_ui.py`)
- [X] T016 Run full unittest suite (`python3 -m unittest discover -s tests -v`), run `unslop-anything` detector (`detect.js web/static --platform web --json`), fix any real tells, and verify live rendered UI in browser across light/dark modes and viewport widths

## Dependencies & Execution Order

- **Phase 1 → Phase 2**: Backend foundation (`web/service.py`, `web/server.py`) unlocks live APIs.
- **Phase 3 (US1)** delivers the full visual report workbench MVP independently.
- **Phase 4 (US2)** adds live scanning on top of `web/service.py` and `web/static/app.js`.
- **Phase 5 (US3)** completes print layout, downloads, theme toggle, and URL history sync.
- **Phase 6** verifies backend tests, UI code quality, and live browser rendering.
