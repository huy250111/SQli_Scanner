# Data Model: Giao diện trực quan & Báo cáo trực quan

## 1. ScanReportSummary
Dùng cho danh sách lịch sử trong `GET /api/reports`.

| Field | Type | Validation / Notes |
|---|---|---|
| `filename` | `string` | Bắt buộc, khớp `^[A-Za-z0-9_.-]+\.json$`, nằm trực tiếp trong `OUTPUT_DIR` |
| `generated_at` | `string` | Chuỗi ISO-8601 từ báo cáo (fallback thời gian sửa tệp nếu thiếu) |
| `target_base` | `string \| null` | URL gốc bỏ query string trích từ quan sát đầu tiên (nếu có) |
| `baseline_stable` | `boolean` | Giá trị `baseline.is_stable` |
| `baseline_median_time` | `number` | Giá trị `baseline.median_time` (giây) |
| `baseline_median_length` | `number` | Giá trị `baseline.median_response_length` (bytes) |
| `parameters` | `array<{parameter: string, status: string, observations_count: number}>` | Danh sách tham số và trạng thái (`likely`, `potential`, `not_detected`, `inconclusive`, `not_tested`) |
| `overall_status` | `string` | Mức ưu tiên cao nhất trong các tham số: `likely > potential > inconclusive > not_detected > not_tested` |
| `total_observations` | `integer` | Tổng số quan sát trong báo cáo |
| `has_csv` | `boolean` | `true` nếu tệp cùng tên đổi đuôi `.csv` tồn tại trong `OUTPUT_DIR` |
| `size_bytes` | `integer` | Dung lượng tệp JSON |

## 2. ScanReportDetail
Trả về từ `GET /api/reports/<filename>` — giữ nguyên hợp đồng từ `reports/report.py` kèm trường siêu dữ liệu bọc ngoài:

| Field | Type | Validation / Notes |
|---|---|---|
| `filename` | `string` | Tên tệp báo cáo |
| `has_csv` | `boolean` | Có tệp CSV đi kèm hay không |
| `target_base` | `string \| null` | URL đích (không kèm query) |
| `timing_threshold_default` | `number` | Ngưỡng timing tính theo công thức detector: `median + 5 * max(MAD, 0.001) + 0.75` |
| `report` | `object` | Nguyên vẹn JSON báo cáo (`generated_at`, `baseline`, `summaries[]`) |

## 3. ScanJob
Trạng thái một phiên chạy từ giao diện (`GET /api/scan/status`).

| Field | Type | Validation / Notes |
|---|---|---|
| `job_id` | `string` | UUID ngắn |
| `state` | `enum` | `idle` \| `running` \| `completed` \| `failed` \| `cancelled` |
| `mode` | `enum` | `dry_run` \| `full` |
| `url` | `string` | URL mục tiêu đã nhập (chưa gắn payload) |
| `params` | `string[]` | Allowlist tham số |
| `phase` | `string` | `idle`, `validating`, `baseline`, `error`, `boolean`, `union`, `timing`, `report`, `done` |
| `requests_sent` | `integer` | Số request đã gửi |
| `request_budget` | `integer` | Ngân sách tối đa cho phiên |
| `budget_hit` | `boolean` | Đánh dấu nếu chạm trần ngân sách |
| `started_at` | `string \| null` | ISO-8601 UTC |
| `finished_at` | `string \| null` | ISO-8601 UTC |
| `error` | `string \| null` | Thông báo lỗi cụ thể nếu thất bại |
| `dry_run_result` | `object \| null` | `{is_stable, is_dynamic, median_time, mad_time, max_time, median_response_length, status_codes, similarity_scores}` |
| `report_filename` | `string \| null` | Tên tệp JSON vừa tạo khi quét đầy đủ thành công |
| `summaries_brief` | `array<{parameter, status, confidence_notes}>` | Tóm tắt nhanh sau khi hoàn tất |
| `events` | `array<{time: string, message: string}>` | Tối đa 50 dòng sự kiện gần nhất |

## 4. ScopePolicySnapshot
Trả về từ `GET /api/meta`.

| Field | Type | Notes |
|---|---|---|
| `allowed_methods` | `string[]` | Từ `config.ALLOWED_METHODS` |
| `allowed_schemes` | `string[]` | Từ `config.ALLOWED_SCHEMES` |
| `allowed_ports` | `integer[]` | Từ `config.ALLOWED_PORTS` |
| `allowed_hosts` | `string[]` | Từ `config.ALLOWED_HOSTS` |
| `allowed_cidrs` | `string[]` | Từ `config.ALLOWED_CIDRS` |
| `allow_loopback` | `boolean` | Từ `config.ALLOW_LOOPBACK` |
| `defaults` | `object` | `{max_requests, delay, timeout, timing_delta_threshold, timing_mad_mult, similarity_high, similarity_low}` |
| `cookie_files` | `string[]` | Chỉ tên tệp ứng viên trong thư mục dự án (không bao gồm nội dung) |
