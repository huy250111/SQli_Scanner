# SQli_Scanner

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Interface](https://img.shields.io/badge/Interface-CLI%20%2B%20Web%20UI-0EA5E9)
![Method](https://img.shields.io/badge/HTTP-GET%20Only-blue)
![Scope](https://img.shields.io/badge/Scope-RFC%201918%20Lab-success)
![Tests](https://img.shields.io/badge/Tests-45%20unittest-brightgreen)

Công cụ kiểm thử dòng lệnh (**CLI**) kết hợp **Giao diện Web trực quan cục bộ (Web UI)** viết bằng Python, hỗ trợ quan sát, đối chứng baseline, trực quan hóa phản hồi bằng biểu đồ SVG và sàng lọc dấu hiệu **SQL Injection** trên ứng dụng web trong môi trường lab cô lập (ví dụ: Kali Linux – Metasploitable 2 / DVWA).

> [!CAUTION]
> **Chỉ sử dụng cho mục đích học tập và kiểm thử trên hệ thống lab được cấp phép.**
> Công cụ chỉ gửi HTTP `GET` tuần tự trong ngân sách request cố định, **không** khai thác dữ liệu CSDL, **không** đọc metadata hệ thống và **không** tự động vượt xác thực. Giao diện Web mặc định chỉ lắng nghe cục bộ tại `127.0.0.1` và tái sử dụng nguyên vẹn toàn bộ rào chắn phạm vi lab của lõi quét.

## Mục lục

- [Tổng quan](#tổng-quan)
- [Kiến trúc xử lý](#kiến-trúc-xử-lý)
- [Tính năng chính](#tính-năng-chính)
- [Cài đặt](#cài-đặt)
- [Cấu hình](#cấu-hình)
- [Giao diện Web trực quan](#giao-diện-web-trực-quan)
- [Hướng dẫn sử dụng CLI](#hướng-dẫn-sử-dụng-cli)
- [Cơ chế kiểm tra và phân loại](#cơ-chế-kiểm-tra-và-phân-loại)
- [Định dạng báo cáo và bảo mật dữ liệu](#định-dạng-báo-cáo-và-bảo-mật-dữ-liệu)
- [Cấu trúc thư mục](#cấu-trúc-thư-mục)
- [Kiểm thử](#kiểm-thử)
- [Giới hạn hiện tại](#giới-hạn-hiện-tại)
- [Tuyên bố miễn trừ trách nhiệm](#tuyên-bố-miễn-trừ-trách-nhiệm)

## Tổng quan

`SQli_Scanner` được thiết kế theo kiến trúc phân lớp rõ ràng, tách biệt giữa **kiểm soát phạm vi**, **gửi request có ngân sách**, **chuẩn hóa phản hồi**, **phân tích tín hiệu**, **xuất báo cáo an toàn** và **lớp giao diện Web cục bộ hoạt động ngoại tuyến**. Mọi kết luận đều được đối chiếu với tập mẫu nền (*baseline*) đa mẫu nhằm giảm nhiễu từ nội dung động và luôn yêu cầu kiểm chứng thủ công.

Ở phiên bản mới, ngoài vận hành qua dòng lệnh (`main.py`), công cụ bổ sung **Giao diện Web trực quan (`web_ui.py`)** không cần cài thêm bất kỳ thư viện Python nào ngoài `requests` và không phụ thuộc CDN/Internet — cho phép xem lịch sử báo cáo trong `results/`, phân tích biểu đồ SVG tương tác (phóng to toàn màn hình & tải SVG), kiểm tra bảng quan sát chi tiết, cũng như khởi chạy phiên `dry-run` hoặc quét đầy đủ trực tiếp từ trình duyệt.

## Kiến trúc xử lý

```mermaid
flowchart TD
    CLI["CLI (main.py)"] --> Scope["Scope Guard (core/scope.py)"]
    WebUI["Web UI (web_ui.py / web/server.py)"] -->|"POST /api/scan (web/service.py)"| Scope
    Config["Cấu hình (config.py)"] -.-> Scope
    Config -.-> WebUI
    Scope --> Parser["URL & Allowlist Parser (core/parser.py)"]
    Parser --> Requester["HTTP Requester Tuần Tự (core/requester.py)"]
    Requester --> Baseline["Baseline Đa Mẫu (core/baseline.py)"]
    Baseline -->|"Chế độ --dry-run"| DryOut["Trả thông số baseline & dừng"]
    Baseline -->|"Quét đầy đủ"| Checks["4 Nhóm Kiểm Tra Tuần Tự (checks/)"]
    Checks --> Normalizer["Chuẩn Hóa Phản Hồi (analyzer/normalizer.py)"]
    Normalizer --> Detector["Phân Tích 5 Trạng Thái (analyzer/detector.py)"]
    Detector --> Report["Xuất Báo Cáo JSON/CSV (reports/report.py)"]
    Report --> Store["Thư mục results/ (ReportStore)"]
    Store -->|"GET /api/reports & Biểu đồ SVG"| WebUI
```

## Tính năng chính

### Lõi quét và phân tích (`core/`, `checks/`, `analyzer/`, `reports/`)

- **Bảo vệ phạm vi nghiêm ngặt (`core/scope.py`):** Kiểm tra `scheme`, `port`, `ALLOWED_HOSTS`, phân giải toàn bộ địa chỉ DNS (IPv4/IPv6) để đối chiếu với `ALLOWED_CIDRS` (RFC 1918), chặn redirect ra ngoài phạm vi và tắt proxy môi trường (`trust_env=False`).
- **Quản lý tham số theo allowlist (`core/parser.py`):** Phân tích query string bằng `parse_qsl` (giữ nguyên thứ tự và giá trị rỗng), chỉ cho phép sửa đổi các tham số khai báo trong allowlist và áp dụng chính sách chống trùng tham số (`DUPLICATE_PARAM_POLICY`).
- **Thu thập baseline đa mẫu (`core/baseline.py` & `analyzer/normalizer.py`):** Lấy nhiều mẫu nền, tự động chuẩn hóa (loại bỏ giá trị phản chiếu ở dạng thô và HTML-encoded, token CSRF/nonce, timestamp ISO, chuỗi hex dài) rồi tính `median_time`, `mad_time`, độ tương đồng nội dung (`SequenceMatcher`) để đánh giá `is_stable` / `is_dynamic`. Tự động dừng nếu phát hiện mất phiên (login redirect).
- **4 nhóm kiểm tra tuần tự trong ngân sách cố định (`checks/` & `core/requester.py`):** Chạy lần lượt `error` → `boolean` → `union` → `timing` trong giới hạn `MAX_REQUESTS_PER_SCAN` và `REQUEST_DELAY`.
- **Phân loại 5 trạng thái có đối chứng (`analyzer/detector.py`):** Xếp loại từng tham số vào `not_tested`, `inconclusive`, `not_detected`, `potential`, hoặc `likely` kèm danh sách bằng chứng và ghi chú độ tin cậy.
- **Xuất báo cáo an toàn (`reports/report.py`):** Ghi song song JSON và CSV theo dấu thời gian UTC, che giấu header nhạy cảm (`***REDACTED***`), lưu mã băm SHA-256 `body_hash` thay vì lưu HTML thô và vô hiệu hóa CSV Formula Injection.

### Giao diện Web trực quan cục bộ (`web_ui.py` & `web/`)

- **Hoạt động hoàn toàn ngoại tuyến, không thêm phụ thuộc:** Máy chủ dùng thư viện chuẩn Python (`ThreadingHTTPServer`), giao diện dùng HTML/CSS/JS thuần và biểu đồ SVG nguyên bản — không gọi tài nguyên bên ngoài và không cần cài thêm gói Python ngoài `requests`.
- **Không gian Báo cáo trực quan (`?view=report`):**
  - Danh sách lịch sử toàn bộ phiên quét hợp lệ trong `results/` (sắp xếp mới nhất trước) kèm tùy chọn **Mở JSON** để nạp trực tiếp tệp báo cáo cục bộ từ trình duyệt.
  - Hiển thị kết luận 5 trạng thái kèm ký hiệu hình học độc lập màu sắc, cảnh báo kiểm chứng thủ công, ma trận tín hiệu 4 nhóm kiểm tra và bảng thông số Baseline.
  - **Hai biểu đồ SVG tương tác (`web/static/charts.js`):** (1) *Độ dài phản hồi so với mốc Baseline* kèm dải ổn định ±3% và (2) *Độ trễ phản hồi và Ngưỡng Timing*. Hỗ trợ di chuột/bàn phím để đọc chỉ số, bấm cột để nhảy tới đúng dòng quan sát, **phóng to toàn màn hình (modal)** và **Tải SVG** độc lập (đã nhúng màu theme để chèn trực tiếp vào báo cáo Word/PowerPoint).
  - Bảng quan sát chi tiết có lọc theo kỹ thuật, tìm kiếm theo mã kiểm tra/payload, mở rộng dòng xem URL đã gửi, `baseline_reference`, `body_hash` SHA-256 và HTTP headers đã che.
  - Tải xuống trực tiếp tệp `.json` / `.csv`, chế độ **In báo cáo** (ẩn thanh điều hướng & lịch sử khi in/xuất PDF) và chuyển đổi **Giao diện Sáng / Tối**.
- **Không gian Chạy quét mới (`?view=scan`):**
  - Tự động tách tham số từ query string của URL thành hộp chọn allowlist; cho phép chọn chế độ **Kiểm tra Baseline (`dry-run`)** hoặc **Quét đầy đủ 4 nhóm kỹ thuật**.
  - Hỗ trợ 3 cách cung cấp Cookie phiên (tùy chọn): chọn tệp cục bộ từ máy, dùng nhanh `cookie.txt` sẵn có trong dự án, hoặc nhập chuỗi cookie trực tiếp (ẩn kiểu mật khẩu, chỉ giữ trên bộ nhớ cục bộ, không ghi log).
  - Theo dõi tiến độ trực tiếp theo 6 giai đoạn (`baseline` → `error` → `boolean` → `union` → `timing` → `report`), thanh ngân sách request, nhật ký thực thi thời gian thực và nút **Dừng phiên quét** an toàn giữa các request.
  - Hiển thị bảng **Rào chắn phạm vi đang hiệu lực** (chỉ đọc từ `config.py`).

## Cài đặt

### Yêu cầu hệ thống

- Python `3.10+`
- Phụ thuộc duy nhất trong [`requirements.txt`](requirements.txt): `requests>=2.31.0` *(giao diện Web sử dụng hoàn toàn thư viện chuẩn Python)*

### Các bước cài đặt

```bash
git clone https://github.com/huy250111/SQli_Scanner.git
cd SQli_Scanner

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Cấu hình

### 1. Tham số cấu hình trong `config.py`

Mở [`config.py`](config.py) để điều chỉnh phạm vi lab, ngân sách và ngưỡng phát hiện phù hợp với môi trường của bạn (áp dụng đồng nhất cho cả CLI và Web UI):

| Nhóm | Tham số | Mặc định | Mô tả |
| --- | --- | --- | --- |
| **Phạm vi lab** | `ALLOWED_CIDRS` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Dải IP nội bộ được phép quét (RFC 1918) |
| | `ALLOWED_PORTS` | `(80, 443, 8080)` | Các cổng HTTP/HTTPS được phép |
| | `ALLOWED_HOSTS` | `()` | Danh sách hostname cho phép (để rỗng nếu chỉ lọc theo CIDR) |
| | `ALLOW_LOOPBACK` | `False` | Chỉ đặt `True` khi target chạy trên `127.0.0.1` / `localhost` |
| **Tham số URL** | `DUPLICATE_PARAM_POLICY` | `"reject"` | Chính sách khi tham số lặp lại trong query (`"reject"` hoặc `"all"`) |
| **Runtime & Ngân sách** | `TIMEOUT` / `REQUEST_DELAY` | `10.0`s / `0.3`s | Timeout mỗi request và độ trễ giữa các request |
| | `MAX_REQUESTS_PER_SCAN` | `100` | Tổng số request tối đa cho một lần quét |
| | `MAX_RETRIES` | `1` | Số lần thử lại khi lỗi kết nối/timeout (tắt cho nhóm `timing`) |
| **Lấy mẫu & Ngưỡng** | `BASELINE_SAMPLES` | `3` | Số mẫu nền thu thập để đánh giá độ ổn định |
| | `BOOLEAN_ROUNDS` | `2` | Số vòng lặp đối chứng cặp Đúng/Sai |
| | `MAX_UNION_COLUMNS` | `8` | Số cột tối đa khi dò ranh giới `UNION` |
| | `TIMING_SAMPLES` | `3` | Số lần đo lặp cho mỗi probe độ trễ |
| | `SIMILARITY_HIGH_THRESHOLD` / `LOW` | `0.95` / `0.85` | Ngưỡng tương đồng nội dung để đánh giá ổn định và chênh lệch Boolean |
| | `TIMING_DELTA_THRESHOLD` / `MAD_MULT` | `0.75`s / `5.0` | Ngưỡng phát hiện độ trễ bất thường so với baseline |

### 2. Cấu hình Cookie phiên (khi target yêu cầu đăng nhập)

Với các ứng dụng lab cần đăng nhập như DVWA, lưu chuỗi cookie vào tệp riêng với quyền chỉ chủ sở hữu được đọc (không truyền trực tiếp qua tham số dòng lệnh để tránh lộ trong shell history):

```bash
printf 'PHPSESSID=<session_id>; security=low' > cookie.txt
chmod 600 cookie.txt
```

> [!TIP]
> Khi chạy qua **Web UI**, bạn có thể chọn nút **Dùng `cookie.txt` sẵn có**, tải tệp cookie từ máy tính, hoặc dán trực tiếp chuỗi cookie (ví dụ `PHPSESSID=...; security=low` hoặc có tiền tố `Cookie:`) vào ô nhập ẩn. Nội dung cookie chỉ được gửi tới máy chủ cục bộ `127.0.0.1`, không ghi vào log và không trả về trong bất kỳ phản hồi API nào.

## Giao diện Web trực quan

### 1. Khởi chạy máy chủ Web UI

```bash
python3 web_ui.py
```

Hoặc chỉ định cổng, thư mục báo cáo và tắt tự động mở trình duyệt:

```bash
python3 web_ui.py --port 8765 --output-dir ./results --no-open
```

Sau đó truy cập `http://127.0.0.1:8765` trên trình duyệt.

#### Tham số dòng lệnh của `web_ui.py`

| Tùy chọn | Mặc định | Mô tả |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Địa chỉ lắng nghe (mặc định chỉ loopback cục bộ) |
| `--port` | `8765` | Cổng HTTP của máy chủ giao diện |
| `--output-dir` | `results/` | Thư mục đọc và lưu các tệp báo cáo JSON/CSV |
| `--no-open` | `False` | Không tự động mở trình duyệt khi khởi chạy |
| `--verbose` | `False` | Ghi log mức `DEBUG` ra `stderr` (luôn ghi song song vào `logs/scanner.log`) |

### 2. Luồng thao tác trên giao diện

1. **Xem và phân tích báo cáo (`Báo cáo trực quan`):**
   - Chọn bất kỳ phiên quét nào ở cột lịch sử bên trái (tự động nạp phiên mới nhất) hoặc bấm **Mở JSON** để xem tệp báo cáo cục bộ.
   - Chuyển đổi giữa các tham số đã quét (nếu có nhiều tham số), xem trạng thái sàng lọc, ghi chú độ tin cậy và ma trận 4 nhóm kỹ thuật.
   - Quan sát 2 biểu đồ SVG (*Độ dài phản hồi* và *Độ trễ phản hồi*): bấm vào một cột để mở chi tiết dòng tương ứng trong bảng quan sát, bấm **Phóng to** để xem toàn màn hình và bấm **Tải SVG** để xuất hình vẽ độc lập.
   - Dùng bộ lọc kỹ thuật (`all`, `error`, `boolean`, `union`, `timing`) hoặc ô tìm kiếm payload để đối chiếu từng mẫu thử, tải tệp `.json`/`.csv` gốc hoặc bấm **In báo cáo**.
2. **Khởi chạy phiên quét mới (`Chạy quét mới`):**
   - Dán URL lab có query string → chọn các tham số allowlist được tự động tách ra.
   - Chọn **Kiểm tra Baseline (`dry-run`)** để kiểm tra kết nối/cookie/độ ổn định nền trước, sau đó chọn **Quét đầy đủ 4 nhóm kỹ thuật**.
   - Tùy chọn cung cấp cookie phiên và điều chỉnh ngân sách (`1..500` request), độ trễ (`0..10`s), timeout (`1..60`s).
   - Theo dõi tiến độ từng giai đoạn và nhật ký sự kiện ở cột bên phải; bấm **Dừng phiên quét** nếu cần hủy sớm. Khi hoàn tất quét đầy đủ, báo cáo mới sẽ xuất hiện trong danh sách và mở trực tiếp.

### 3. API cục bộ của Web UI (`web/server.py`)

Máy chủ cục bộ cung cấp các endpoint JSON nội bộ cho giao diện (mọi lỗi đều trả về dạng `{"error": "...", "code": "..."}`):

| Phương thức | Endpoint | Mô tả |
| --- | --- | --- |
| `GET` | `/api/meta` | Trả về cấu hình phạm vi an toàn đang hiệu lực (chỉ đọc) và danh sách tên tệp cookie ứng viên (không đọc nội dung) |
| `GET` | `/api/reports` | Liệt kê tất cả báo cáo `.json` hợp lệ trong `output_dir`, sắp xếp mới nhất trước |
| `GET` | `/api/reports/<filename>` | Trả về chi tiết báo cáo JSON kèm ngưỡng timing mặc định (chặn Path Traversal, trả `422` nếu JSON hỏng) |
| `GET` | `/api/reports/<filename>/download?format=json\|csv` | Tải xuống tệp `.json` hoặc `.csv` gốc với `Content-Disposition: attachment` |
| `POST` | `/api/scan` | Khởi chạy phiên `dry_run` hoặc `full` trên luồng nền (tối đa 1 phiên tại một thời điểm; trả `202`, `400` nếu sai phạm vi/đầu vào, `409` nếu đang bận) |
| `GET` | `/api/scan/status` | Lấy trạng thái tiến trình, giai đoạn hiện tại, ngân sách đã dùng và nhật ký sự kiện của phiên gần nhất |
| `POST` | `/api/scan/cancel` | Gửi tín hiệu dừng sớm phiên quét đang chạy giữa các request |

## Hướng dẫn sử dụng CLI

### 1. Chạy thử baseline (`--dry-run`)

Khuyến nghị chạy `--dry-run` trước để kiểm tra phạm vi, phiên cookie và độ ổn định của trang đích:

```bash
python3 main.py \
  --url "http://<lab-ip>/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id \
  --cookie-file ./cookie.txt \
  --dry-run \
  --verbose
```

Ví dụ kết quả:

```text
dry-run: stable=True median_time=0.011s mad_time=0.001s requests=3/100
```

### 2. Quét đầy đủ trên tham số được chỉ định

```bash
python3 main.py \
  --url "http://<lab-ip>/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id \
  --cookie-file ./cookie.txt \
  --verbose
```

Ví dụ kết quả in ra terminal:

```text
id: likely
  - new mysql error across 3 test case(s)
  - union canary surfaced for column(s) [2]
  - manual verification required
```

### 3. Quét nhiều tham số và tùy chỉnh ngân sách

```bash
python3 main.py \
  --url "http://<lab-ip>/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id,Submit \
  --cookie-file ./cookie.txt \
  --delay 0.5 \
  --timeout 8 \
  --max-requests 80 \
  --output-dir ./results
```

### Tham số dòng lệnh (`main.py`)

| Tùy chọn | Bắt buộc | Mặc định | Mô tả |
| --- | :---: | --- | --- |
| `--url` | Có | — | URL mục tiêu kèm query string |
| `--params` | Có | — | Danh sách tham số được phép kiểm tra, cách nhau bằng dấu phẩy (ví dụ: `id,Submit`) |
| `--cookie-file` | Không | — | Đường dẫn tới tệp chứa chuỗi cookie phiên (khuyến nghị `chmod 600`) |
| `--delay` | Không | `0.3` | Thời gian nghỉ giữa các request (giây); không áp dụng cho nhóm `timing` |
| `--timeout` | Không | `10.0` | Timeout cho mỗi HTTP request (giây) |
| `--max-requests` | Không | `100` | Ngân sách request tối đa cho toàn bộ phiên quét |
| `--output-dir` | Không | `results/` | Thư mục lưu báo cáo JSON và CSV |
| `--dry-run` | Không | `False` | Chỉ thu thập, đánh giá baseline rồi dừng |
| `--verbose` | Không | `False` | In log mức `DEBUG` ra `stderr` (log luôn được ghi vào `logs/scanner.log`) |

### Mã thoát (Exit Codes)

| Mã thoát | Ý nghĩa |
| :---: | --- |
| `0` | Hoàn tất quét hoặc hoàn tất `--dry-run` (kể cả trường hợp chạm trần ngân sách và xuất báo cáo phần đã thu thập) |
| `2` | Lỗi đầu vào: danh sách `--params` rỗng, tham số không tồn tại/trùng lặp, hoặc URL nằm ngoài phạm vi lab (`ScopeError` / `ParserError`) |
| `3` | Thu thập baseline thất bại: lỗi kết nối, hết ngân sách, hoặc phát hiện mất phiên (login redirect) |

## Cơ chế kiểm tra và phân loại

### 4 nhóm kiểm tra tuần tự

| Thứ tự | Nhóm (`checks/`) | Điều kiện chạy | Số request mặc định / tham số | Mô tả cơ chế |
| :---: | --- | --- | :---: | --- |
| 1 | `error` (`error_check.py`) | Luôn chạy | `4` | Gửi ký tự phá vỡ cú pháp (`1'`, `1"`, `1')`, `1\`) và đối chiếu mẫu lỗi mới của 5 DBMS (`mysql`, `postgresql`, `mssql`, `sqlite`, `oracle`), loại trừ lỗi đã xuất hiện sẵn ở baseline |
| 2 | `boolean` (`boolean_check.py`) | `is_stable=True` | `8` (`2` cặp × `2` vòng × `2` nhánh) | Đối chứng cặp điều kiện Đúng/Sai dạng chuỗi và số, so sánh độ tương đồng với baseline sau khi chuẩn hóa |
| 3 | `union` (`union_check.py`) | `is_stable=True` | `8` (`1..MAX_UNION_COLUMNS`) | Dò ranh giới số cột bằng canary tĩnh (`ztrongz_canary_9f2a`), tự loại bỏ payload phản chiếu trước khi kiểm tra; không đọc metadata hay dữ liệu bảng |
| 4 | `timing` (`timing_check.py`) | `is_stable=True` | `6` (`2` probe × `3` mẫu) | Đo độ trễ với `retry=False`, `delay=0.0`, so sánh trung vị với ngưỡng `median + 5 × max(MAD, 0.001) + 0.75s` |

### Hệ phân loại 5 trạng thái

| Trạng thái | Điều kiện phân loại |
| --- | --- |
| `not_tested` | Không thu thập được quan sát nào cho tham số (ví dụ: hết ngân sách trước khi kiểm tra) |
| `inconclusive` | Baseline không ổn định (`is_stable=False`) và không phát hiện mẫu lỗi SQL mới |
| `not_detected` | Baseline ổn định và không ghi nhận tín hiệu bất thường nào từ các nhóm kiểm tra |
| `potential` | Có tín hiệu đơn lẻ hoặc chưa đủ nhất quán: 1 mẫu lỗi SQL mới, lỗi SQL mới trên nền không ổn định, sai khác Boolean ở một phần vòng, canary `UNION` khớp nhưng ranh giới cột không gọn (`> 3` mức cột), hoặc phát hiện độ trễ bất thường ở nhóm `timing` |
| `likely` | Baseline ổn định và đạt ít nhất một tín hiệu mạnh: lỗi SQL mới cùng DBMS trên `≥ 2` test case; **hoặc** sai khác Boolean nhất quán `100%` qua `≥ 2` vòng; **hoặc** canary `UNION` xuất hiện với ranh giới cột nhất quán (`≤ 3` mức cột). Luôn kèm cảnh báo `manual verification required` |

> [!IMPORTANT]
> Nhóm `timing` chỉ hoạt động ở chế độ **giám sát độ trễ (latency monitoring)** và không tự nâng trạng thái lên `likely`.

## Định dạng báo cáo và bảo mật dữ liệu

Sau mỗi lần quét đầy đủ (từ CLI hoặc Web UI), công cụ tự động xuất hai tệp trong thư mục `results/` (hoặc `--output-dir`) theo dấu thời gian UTC:

- `scan_YYYYMMDD_HHMMSS.json`: Báo cáo chi tiết gồm thông số baseline, tổng hợp theo từng tham số, bằng chứng và toàn bộ danh sách quan sát.
- `scan_YYYYMMDD_HHMMSS.csv`: Bảng phẳng phục vụ lọc nhanh trên Excel/LibreOffice (`timestamp`, `parameter`, `status`, `test_id`, `technique`, `iteration`, `status_code`, `response_length`, `response_time`, `notes`).
- `logs/scanner.log`: Nhật ký thực thi chi tiết.

### Cơ chế bảo mật dữ liệu và máy chủ cục bộ

- **Che header nhạy cảm:** Các header `Cookie`, `Set-Cookie`, `Authorization`, `X-Api-Key` luôn được thay bằng `***REDACTED***`.
- **Không lưu HTML thô:** Chỉ lưu mã băm SHA-256 (`body_hash`) để đối chiếu mà không làm rò rỉ dữ liệu nhạy cảm từ trang đích.
- **Chống CSV Formula Injection:** Tự động thêm tiền tố `'` cho các ô văn bản bắt đầu bằng `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`.
- **Bảo vệ máy chủ Web UI (`web/server.py`):**
  - Mặc định chỉ lắng nghe trên `127.0.0.1` và giới hạn kích thước body `POST` tối đa `64 KB`.
  - Gắn security headers cho mọi phản hồi: `Content-Security-Policy` (`default-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, và `Cache-Control: no-store` cho API.
  - Chặn Path Traversal và chỉ cho phép đọc/tải tệp `.json`/`.csv` hợp lệ nằm trực tiếp trong thư mục đầu ra.
  - Tuyệt đối không lộ nội dung tệp cookie hoặc chuỗi cookie người dùng nhập ra phản hồi API, trạng thái phiên quét hay nhật ký.

<details>
<summary>Xem ví dụ cấu trúc báo cáo JSON (<code>results/scan_YYYYMMDD_HHMMSS.json</code>)</summary>

```json
{
  "generated_at": "2026-12-08T16:04:00.262649+00:00",
  "baseline": {
    "median_time": 0.011,
    "mad_time": 0.001,
    "max_time": 0.017,
    "median_response_length": 4231.0,
    "status_codes": [200],
    "similarity_scores": [1.0, 1.0],
    "is_dynamic": false,
    "is_stable": true
  },
  "summaries": [
    {
      "parameter": "id",
      "status": "likely",
      "confidence_notes": [
        "new mysql error across 3 test case(s)",
        "union canary surfaced for column(s) [2]",
        "manual verification required"
      ],
      "evidence_summary": {
        "new_errors": {
          "mysql": ["err_quote_single", "err_paren", "err_backslash"]
        },
        "boolean": {
          "total_rounds": 4,
          "consistent": 2,
          "ratio": 0.5
        },
        "union": {
          "hits": ["union_2"],
          "column_counts": [2],
          "count": 1,
          "boundary_consistent": true
        },
        "timing": null
      },
      "observations": [
        {
          "test_id": "err_quote_single",
          "parameter": "id",
          "technique": "error",
          "iteration": 1,
          "response": {
            "status_code": 200,
            "response_length": 161,
            "response_time": 0.01,
            "headers": {
              "Set-Cookie": "***REDACTED***"
            },
            "body_hash": "<sha256>"
          }
        }
      ]
    }
  ]
}
```

</details>

## Cấu trúc thư mục

```text
SQli_Scanner/
├── main.py                     # Điểm vào CLI và điều phối pipeline quét
├── web_ui.py                   # Điểm vào khởi chạy máy chủ Giao diện Web cục bộ
├── config.py                   # Cấu hình phạm vi lab, ngân sách, ngưỡng phát hiện, regex DBMS
├── requirements.txt            # Phụ thuộc Python duy nhất (requests)
├── core/
│   ├── scope.py                # Bảo vệ phạm vi (scheme, port, host, DNS IPv4/IPv6, CIDR, redirect)
│   ├── parser.py               # Phân tích query string và kiểm soát allowlist tham số
│   ├── requester.py            # HTTP GET tuần tự, quản lý ngân sách, delay, retry, cookie
│   ├── baseline.py             # Thu thập đa mẫu và đánh giá độ ổn định baseline
│   └── models.py               # Hợp đồng dữ liệu (HttpResponse, BaselineResult, CheckObservation, DetectionSummary)
├── checks/
│   ├── cases.py                # Kho test case tĩnh (không chứa logic thực thi)
│   ├── error_check.py          # Kiểm tra phản ứng lỗi cú pháp SQL
│   ├── boolean_check.py        # Kiểm tra cặp điều kiện Boolean Đúng/Sai lặp vòng
│   ├── union_check.py          # Dò ranh giới số cột UNION bằng canary tĩnh
│   └── timing_check.py         # Giám sát biến động độ trễ phản hồi
├── analyzer/
│   ├── normalizer.py           # Chuẩn hóa nội dung phản hồi (token động, timestamp, reflection)
│   └── detector.py             # Đối chiếu đa tín hiệu và phân loại 5 trạng thái
├── reports/
│   └── report.py               # Xuất JSON/CSV an toàn, redaction và chống formula injection
├── web/
│   ├── server.py               # Máy chủ HTTP cục bộ, REST API và security headers
│   ├── service.py              # ReportStore (đọc báo cáo an toàn) & ScanRunner (chạy nền + hủy sớm)
│   └── static/
│       ├── index.html          # Giao diện Báo cáo trực quan, Chạy quét mới và modal phóng to biểu đồ
│       ├── app.js              # Điều phối trạng thái UI, bảng quan sát, form quét & theme Sáng/Tối
│       ├── charts.js           # Biểu đồ SVG thuần (độ dài, độ trễ), ký hiệu trạng thái & xuất SVG độc lập
│       └── styles.css          # Thiết kế đáp ứng, chế độ Sáng/Tối và kiểu in ấn (@media print)
├── tests/                      # Bộ 45 kiểm thử đơn vị (unittest, chạy offline hoàn toàn)
├── specs/                      # Tài liệu đặc tả thiết kế tính năng giao diện trực quan
├── results/                    # Thư mục lưu báo cáo JSON/CSV sau mỗi lần quét
└── logs/                       # Nhật ký thực thi (scanner.log)
```

## Kiểm thử

Chạy toàn bộ bộ kiểm thử đơn vị (**45 test case**, chạy hoàn toàn ngoại tuyến, không yêu cầu kết nối mạng hay target lab):

```bash
python3 -m unittest discover -s tests -v
```

| Tệp kiểm thử | Số test | Phạm vi kiểm chứng |
| --- | :---: | --- |
| `tests/test_web.py` | 10 | `ReportStore` (liệt kê, bỏ qua tệp hỏng, chặn Path Traversal, lỗi `422`), `ScanRunner` (chặn ngoài phạm vi, cookie trực tiếp không rò rỉ, `dry-run` & quét đầy đủ giả lập), `WebServerAPI` (security headers, `/api/meta`, tải CSV, chặn `POST /api/scan` ngoài phạm vi) |
| `tests/test_scope.py` | 9 | Scheme, port, IP/CIDR, loopback, phân giải DNS và chặn redirect ngoài phạm vi |
| `tests/test_parser.py` | 7 | Allowlist, giữ thứ tự tham số, giá trị rỗng và chính sách trùng lặp |
| `tests/test_detector.py` | 6 | 5 trạng thái phân loại, baseline không ổn định, lỗi SQL mới và đối chứng Boolean |
| `tests/test_normalizer.py` | 5 | Loại bỏ CSRF token, timestamp, reflection thô/HTML-encoded và khoảng trắng |
| `tests/test_requester.py` | 4 | Giới hạn ngân sách, tắt retry, chặn ngoài phạm vi và phát hiện login redirect |
| `tests/test_report.py` | 4 | Tạo tệp JSON/CSV, che header nhạy cảm, chỉ lưu `body_hash` và chống CSV injection |

## Giới hạn hiện tại

- Chỉ hỗ trợ HTTP `GET` trên query string; chưa hỗ trợ `POST`, JSON body, HTTP header injection hay tự động đăng nhập / xoay vòng CSRF token.
- Nhóm `union` dừng ở mức thăm dò số cột với canary tĩnh; không truy vấn `information_schema` hay trích xuất dữ liệu.
- Nhóm `timing` chỉ giám sát độ trễ và không kết luận time-based SQLi tự động.
- Giao diện Web chỉ thực thi tối đa **1 phiên quét tại một thời điểm** (tuần tự để kiểm soát tải trên lab) và chỉ thiết kế cho sử dụng cục bộ (`127.0.0.1`), không dùng làm dịch vụ công khai.
- Kết quả của công cụ chỉ mang tính sàng lọc hỗ trợ phân tích và **luôn cần kiểm chứng thủ công**.

## Tuyên bố miễn trừ trách nhiệm

Công cụ này được xây dựng phục vụ mục đích **nghiên cứu và học tập an toàn thông tin trong môi trường lab cô lập** (như DVWA, Metasploitable 2 hoặc hệ thống do chính bạn quản trị và được cấp phép rõ ràng). Người sử dụng hoàn toàn chịu trách nhiệm tuân thủ pháp luật và chính sách bảo mật khi vận hành công cụ. Tác giả không chịu trách nhiệm đối với bất kỳ hành vi sử dụng trái phép hoặc thiệt hại nào phát sinh.
