# Local HTTP API Contract (`web/server.py`)

Máy chủ chỉ lắng nghe cục bộ (`127.0.0.1:8765` mặc định). Mọi phản hồi JSON dùng `Content-Type: application/json; charset=utf-8` và trả về cấu trúc lỗi thống nhất `{"error": "...", "code": "..."}`.

## Endpoints

### `GET /api/meta`
Trả về thông tin cấu hình phạm vi an toàn đang hiệu lực (chỉ đọc) và danh sách tên tệp cookie ứng viên trong thư mục dự án.
- **200 OK**: `ScopePolicySnapshot`

### `GET /api/reports`
Liệt kê tất cả tệp `*.json` hợp lệ trong `OUTPUT_DIR`, sắp xếp mới nhất trước.
- **200 OK**: `{"reports": ScanReportSummary[], "output_dir": string}`

### `GET /api/reports/<filename>`
Đọc chi tiết một báo cáo JSON trong `OUTPUT_DIR`.
- **200 OK**: `ScanReportDetail`
- **400 Bad Request**: Tên tệp không hợp lệ hoặc chứa đường dẫn ngoài thư mục.
- **404 Not Found**: Không tìm thấy tệp.
- **422 Unprocessable Entity**: Tệp JSON hỏng hoặc thiếu trường `baseline`/`summaries`.

### `GET /api/reports/<filename>/download?format=json|csv`
Tải xuống tệp gốc `.json` hoặc `.csv` tương ứng với `Content-Disposition: attachment`.
- **200 OK**: Luồng bytes gốc của tệp.
- **400 / 404**: Tên tệp hoặc định dạng không hợp lệ / không tồn tại.

### `POST /api/scan`
Khởi chạy một phiên `dry_run` hoặc `full` trên luồng nền (tối đa 1 phiên đang chạy tại một thời điểm).
- **Request Body**:
  ```json
  {
    "url": "http://192.168.2.129/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit",
    "params": ["id"],
    "mode": "dry_run",
    "cookie_file": "cookie.txt",
    "max_requests": 100,
    "delay": 0.3,
    "timeout": 10.0
  }
  ```
- **Validation**:
  - `url` bắt buộc, vượt qua `scope.validate_url(url)`.
  - `params` là mảng chuỗi không rỗng, vượt qua `parser.validate_allowlist(...)`.
  - `mode` thuộc `{"dry_run", "full"}`.
  - `max_requests` nguyên dương (`1..500`), `delay` (`0..10`), `timeout` (`1..60`).
  - `cookie_file` nếu cung cấp phải là tệp tồn tại trên hệ thống cục bộ (hỗ trợ đường dẫn tương đối theo `PROJECT_ROOT` hoặc tuyệt đối; tuyệt đối không trả nội dung tệp ra phản hồi).
- **202 Accepted**: `ScanJob`
- **400 Bad Request**: Thiếu tham số, `ScopeError`, `ParserError`, hoặc giá trị ngân sách không hợp lệ.
- **409 Conflict**: Đang có một phiên quét khác chạy.

### `GET /api/scan/status`
Lấy trạng thái hiện tại của phiên quét gần nhất (hoặc `state: "idle"` nếu chưa chạy).
- **200 OK**: `ScanJob`

### `POST /api/scan/cancel`
Gửi tín hiệu dừng sớm phiên quét đang chạy.
- **200 OK**: `ScanJob` (hoặc trạng thái đã đánh dấu hủy).
- **409 Conflict**: Không có phiên quét nào đang chạy.
