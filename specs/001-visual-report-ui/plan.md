# Implementation Plan: Giao diện trực quan & Báo cáo trực quan cho SQli_Scanner

**Branch**: `001-visual-report-ui` | **Date**: 2026-12-18 | **Spec**: [spec.md](./spec.md)
**Input**: Feature specification from `specs/001-visual-report-ui/spec.md`

## Summary

Xây dựng giao diện web cục bộ gọn nhẹ, không phát sinh phụ thuộc Python ngoài `requests`, hoạt động hoàn toàn ngoại tuyến để:
1. Hiển thị báo cáo trực quan từ các tệp JSON trong `results/` (hoặc nạp tệp JSON cục bộ), gồm tổng quan 5 trạng thái, dải thông số baseline, 2 biểu đồ SVG từ dữ liệu thực (Độ dài phản hồi so với mốc baseline & Độ trễ phản hồi so với ngưỡng timing), ma trận tín hiệu 4 kỹ thuật và bảng đối chứng chi tiết có bộ lọc.
2. Cho phép khởi chạy phiên `--dry-run` hoặc quét đầy đủ trực tiếp từ giao diện thông qua pipeline gốc của `SQli_Scanner` với tiến trình theo giai đoạn, hỗ trợ hủy giữa chừng và bảo toàn tuyệt đối các rào chắn an toàn (`core/scope.py`, redaction, bảo mật `cookie.txt`).

## Technical Context

**Language/Version**: Python 3.10+ (đã kiểm chứng trên Python 3.14.4), HTML5, CSS3, Vanilla ES Modules (JavaScript)
**Primary Dependencies**: Chỉ dùng Python Standard Library (`http.server.ThreadingHTTPServer`, `json`, `threading`, `pathlib`, `urllib.parse`, `re`, `uuid`) cùng các module hiện có của `SQli_Scanner` (`requests>=2.31.0`). Không thêm dependency Python hay npm/CDN ngoài.
**Storage**: Hệ thống tệp hiện có (`results/scan_*.json`, `results/scan_*.csv`, `logs/scanner.log`)
**Testing**: Python `unittest` ngoại tuyến (`tests/test_web.py` + 35 unit test hiện có) và kiểm tra chất lượng UI tự động (`unslop-anything` detector) + kiểm thử trực quan trên trình duyệt.
**Target Platform**: Trình duyệt web hiện đại trên Linux / Windows / macOS chạy cục bộ ở `http://127.0.0.1:8765`, hoạt động 100% ngoại tuyến trong phòng lab cô lập (Kali Linux / DVWA).
**Project Type**: Local Web Workbench mở rộng cho ứng dụng Python CLI hiện có.
**Performance Goals**: Hiển thị báo cáo JSON (~40KB, 26–200 quan sát) và vẽ biểu đồ SVG trong < 100ms phía trình duyệt; thời gian phản hồi API đọc báo cáo < 50ms.
**Constraints**:
- Không thay đổi logic phát hiện cốt lõi trong `core/`, `checks/`, `analyzer/`, `reports/`.
- Mặc định chỉ lắng nghe `127.0.0.1`.
- Không đọc/phơi bày nội dung tệp cookie hoặc header nhạy cảm ra API hay giao diện.
- Đáp ứng đầy đủ tiêu chuẩn khả năng truy cập & thiết kế web (`unslop-anything` floor: semantic HTML, `:focus-visible`, tương phản 4.5:1 sáng & tối, hỗ trợ `prefers-reduced-motion`, không tràn ngang 375–1920px, in báo cáo gọn sạch).
**Scale/Scope**: Một người dùng cục bộ; tối đa 1 phiên quét chạy đồng thời; duyệt và lọc hàng chục đến hàng trăm tệp báo cáo trong `results/`.

## UI Design Direction (Unslop-Anything Integrated)

- **Product**: Bàn làm việc sàng lọc SQL Injection và xem báo cáo đối chứng baseline cục bộ cho sinh viên/người kiểm thử an toàn thông tin trong môi trường lab.
- **Use**: Dùng trên màn hình máy tính khi thực hành lab DVWA/Metasploitable 2 và chụp/in biểu đồ đưa vào báo cáo; cần mật độ thông tin hợp lý, số liệu thẳng cột (`tabular-nums`), có cả chế độ Sáng (giấy báo cáo) và Tối (môi trường terminal Kali).
- **Character**: Chính xác, kỹ thuật, tiết chế như phiếu đo thiết bị phòng lab (forensic instrument sheet).
- **The bright spot**: Khu vực kết luận 5 trạng thái và 2 biểu đồ SVG đối chứng (nơi màu trạng thái mang ngữ nghĩa rõ ràng: đỏ gạch cho `likely`, hổ phách cho `potential`, xanh rêu cho `not_detected`, xám đá cho `inconclusive`/`not_tested`) đặt trên nền trung tính ấm tĩnh lặng.
- **Signature**: Dải/đường chuẩn **Baseline Reference Band** xuất hiện nhất quán trên cả biểu đồ độ dài phản hồi lẫn biểu đồ độ trễ, giúp mọi mẫu thử luôn được đọc tương đối so với mốc nền.

## Project Structure

### Documentation (this feature)

```text
specs/001-visual-report-ui/
├── plan.md              # Kế hoạch kỹ thuật
├── research.md          # Các quyết định kiến trúc và phương án thay thế
├── data-model.md        # Cấu trúc dữ liệu API và trạng thái giao diện
├── quickstart.md        # Hướng dẫn khởi chạy và kiểm chứng nhanh
├── contracts/
│   └── api.md           # Hợp đồng REST API cục bộ
└── tasks.md             # Danh sách tác vụ triển khai
```

### Source Code (repository root: `SQli_Scanner/`)

```text
SQli_Scanner/
├── web_ui.py                 # CLI launcher: python3 web_ui.py [--host 127.0.0.1] [--port 8765] [--no-open]
├── web/
│   ├── __init__.py
│   ├── service.py            # ReportStore (liệt kê/đọc/xác thực JSON an toàn) & ScanRunner (chạy nền, tiến độ, hủy)
│   ├── server.py             # ThreadingHTTPServer, định tuyến API, phục vụ static & security headers
│   └── static/
│       ├── index.html        # Khung giao diện ngữ nghĩa (header, nav, report view, scan view)
│       ├── styles.css        # Hệ thống token sáng/tối, layout responsive, print stylesheet, reduced-motion
│       ├── charts.js         # Biểu đồ SVG thuần: độ dài phản hồi vs baseline, độ trễ vs ngưỡng timing, thanh tương đồng
│       └── app.js            # Quản lý trạng thái URL, nạp báo cáo, nạp JSON cục bộ, lọc bảng, điều khiển quét
└── tests/
    └── test_web.py           # Kiểm thử đơn vị ngoại tuyến cho ReportStore, ScanRunner và HTTP API
```

**Structure Decision**: Tách hoàn toàn gói `web/` và điểm vào `web_ui.py` song song với `main.py`, giúp người dùng giữ nguyên quy trình CLI cũ đồng thời có thể khởi chạy giao diện web chỉ bằng `python3 web_ui.py` mà không làm phức tạp các module lõi.

## Complexity Tracking

Không có ngoại lệ hay độ phức tạp thừa cần giải trình; toàn bộ giải pháp dùng stdlib Python + SVG/CSS/JS thuần, không thêm thư viện bên ngoài.
