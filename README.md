# SQli_Scanner

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![HTTP GET Only](https://img.shields.io/badge/HTTP-GET%20only-2563EB)
![Lab Scope RFC 1918](https://img.shields.io/badge/Scope-RFC%201918-16A34A)
![Tests 45 passed](https://img.shields.io/badge/Tests-45%20unittest-22C55E)

Công cụ viết bằng Python dùng để đo baseline, sàng lọc dấu hiệu SQL Injection và xem báo cáo trực quan trên các ứng dụng web trong môi trường lab (DVWA, Metasploitable 2). Hỗ trợ cả dòng lệnh (`main.py`) lẫn giao diện web cục bộ chạy hoàn toàn ngoại tuyến (`web_ui.py`).

> [!CAUTION]
> Chỉ dùng cho mục đích học tập và kiểm thử trên hệ thống lab bạn có quyền truy cập. Công cụ chỉ gửi HTTP `GET` tuần tự trong ngân sách request cố định, không trích xuất dữ liệu CSDL và không tự vượt xác thực.

![Giao diện báo cáo trực quan của SQli_Scanner](assets/report-overview.png)

## Cài đặt

Yêu cầu Python 3.10 trở lên. Dự án chỉ dùng một thư viện ngoài là `requests` (phần Web UI chạy bằng `http.server` có sẵn của Python và HTML/CSS/JS/SVG thuần, không cần Internet hay CDN).

```bash
git clone https://github.com/huy250111/SQli_Scanner.git
cd SQli_Scanner

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Nếu ứng dụng lab yêu cầu đăng nhập (như DVWA), tạo tệp `cookie.txt` để tránh lưu cookie vào lịch sử shell:

```bash
printf 'PHPSESSID=<session_id>; security=low' > cookie.txt
chmod 600 cookie.txt
```

## Sử dụng nhanh

### Giao diện Web (`web_ui.py`)

```bash
python3 web_ui.py
```

Mặc định máy chủ mở tại `http://127.0.0.1:8765` và đọc/lưu báo cáo trong `results/`. Có thể đổi cổng hoặc tắt tự mở trình duyệt:

```bash
python3 web_ui.py --port 8765 --output-dir ./results --no-open
```

Các tùy chọn khác của `web_ui.py`: `--host` (mặc định `127.0.0.1`), `--verbose` (in log debug ra `stderr`).

### Dòng lệnh (`main.py`)

Nên chạy `--dry-run` trước để kiểm tra kết nối, phạm vi IP, cookie phiên và độ ổn định trang đích:

```bash
python3 main.py \
  --url "http://192.168.2.129/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id \
  --cookie-file ./cookie.txt \
  --dry-run --verbose
```

```text
dry-run: stable=True median_time=0.011s mad_time=0.001s requests=3/100
```

Khi baseline ổn định, bỏ `--dry-run` để quét đầy đủ:

```bash
python3 main.py \
  --url "http://192.168.2.129/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id \
  --cookie-file ./cookie.txt \
  --verbose
```

```text
id: likely
  - new mysql error across 3 test case(s)
  - union canary surfaced for column(s) [2]
  - manual verification required
```

<details>
<summary>Danh sách tham số dòng lệnh và mã thoát của <code>main.py</code></summary>

| Tùy chọn | Mặc định | Ghi chú |
| --- | --- | --- |
| `--url` | *(bắt buộc)* | URL mục tiêu kèm query string |
| `--params` | *(bắt buộc)* | Danh sách tham số allowlist, cách nhau bằng dấu phẩy (vd: `id,Submit`) |
| `--cookie-file` | — | Tệp chứa chuỗi cookie phiên (khuyến nghị `chmod 600`) |
| `--delay` | `0.3` | Độ trễ giữa các request (giây); không áp dụng cho nhóm `timing` |
| `--timeout` | `10.0` | Timeout mỗi request (giây) |
| `--max-requests` | `100` | Ngân sách request tối đa cho một phiên quét |
| `--output-dir` | `results/` | Thư mục xuất báo cáo JSON và CSV |
| `--dry-run` | `False` | Chỉ đo baseline rồi dừng |
| `--verbose` | `False` | In log `DEBUG` ra `stderr` (luôn ghi song song vào `logs/scanner.log`) |

Mã thoát: `0` khi hoàn tất (kể cả khi chạm trần ngân sách và xuất phần đã thu được), `2` khi sai tham số hoặc URL ngoài phạm vi lab, `3` khi đo baseline thất bại (lỗi mạng, hết ngân sách hoặc bị chuyển hướng về trang đăng nhập).

</details>

## Giao diện Web trực quan

Web UI chia làm hai màn hình chính, đồng bộ trực tiếp với URL trình duyệt:

### Báo cáo trực quan (`?view=report`)

- Tự động nạp phiên quét mới nhất từ `results/` cùng danh sách lịch sử ở cạnh trái (tự thu gọn thành dropdown trên màn hình nhỏ). Hỗ trợ mở thêm tệp `.json` bất kỳ từ máy tính bằng nút **Mở JSON**.
- Hiển thị kết luận sàng lọc theo 5 trạng thái (có biểu tượng riêng để không phụ thuộc màu sắc), bảng tổng hợp tín hiệu của 4 nhóm kỹ thuật và thông số baseline (`median_time`, `mad_time`, `max_time`, độ dài trung vị, mã HTTP, tỷ lệ tương đồng giữa các mẫu nền).
- Hai biểu đồ SVG vẽ trực tiếp từ dữ liệu báo cáo: độ dài phản hồi so với dải ổn định ±3% của baseline, và độ trễ phản hồi kèm ngưỡng cảnh báo timing. Bấm vào từng cột để nhảy thẳng tới mẫu thử tương ứng trong bảng, bấm **Phóng to** để xem toàn màn hình hoặc **Tải SVG** để chèn vào báo cáo/slide.
- Cho phép tải tệp gốc `.json`/`.csv` và in báo cáo (**In báo cáo** sẽ ẩn thanh điều hướng và cột lịch sử).

Ở bảng **Bảng quan sát chi tiết**, có thể lọc theo kỹ thuật (`error`, `boolean`, `union`, `timing`) hoặc tìm nhanh theo mã kiểm tra/payload. Khi mở rộng một dòng, giao diện hiển thị đoạn bằng chứng trích trực tiếp từ HTTP response (`response_excerpt`), khung đối chiếu **Request / Response** đã che header nhạy cảm và phần **Mô tả lỗ hổng (CWE-89)** kèm ảnh hưởng và hướng khắc phục (Prepared Statements, ép kiểu, ẩn lỗi SQL) đối với các ca có tín hiệu:

![Bảng quan sát chi tiết, bằng chứng trích từ HTTP response và mô tả lỗ hổng](assets/evidence-inspector.png)

### Chạy quét mới (`?view=scan`)

Dán URL lab vào ô nhập, giao diện tự tách các tham số query thành hộp chọn allowlist. Có thể chạy thử baseline (`dry-run`) hoặc quét đầy đủ 4 nhóm kiểm tra, chọn tệp cookie từ máy, dùng nhanh `cookie.txt` sẵn có hoặc dán trực tiếp chuỗi cookie vào ô ẩn. Trong lúc quét, cột bên phải cập nhật từng giai đoạn (`baseline` -> `error` -> `boolean` -> `union` -> `timing` -> `report`), số request đã dùng và cho phép dừng sớm giữa chừng; rào chắn phạm vi đang áp dụng từ `config.py` cũng hiển thị ngay bên dưới.

![Giao diện khởi chạy phiên quét mới và rào chắn phạm vi](assets/scan-runner.png)

## Cách hoạt động

```mermaid
flowchart LR
    Entry["CLI (main.py) / Web UI (web_ui.py)"] --> Scope["Scope Guard & Parser"]
    Scope --> Req["Sequential GET Requester"]
    Req --> Base["Multi-sample Baseline"]
    Base -->|dry-run| Stop["Trả kết quả baseline"]
    Base -->|full| Checks["error -> boolean -> union -> timing"]
    Checks --> Detect["Normalizer & 5-State Detector"]
    Detect --> Out["JSON / CSV (results/)"]
    Out -.-> Entry
```

### 4 nhóm kiểm tra tuần tự

Mỗi tham số trong allowlist được chạy lần lượt qua 4 nhóm kiểm tra trong ngân sách `MAX_REQUESTS_PER_SCAN` (mặc định 100 request):

| Nhóm | Điều kiện chạy | Số request / tham số | Cách kiểm tra |
| --- | --- | :---: | --- |
| `error` | Luôn chạy | 4 | Gửi `1'`, `1"`, `1')`, `1\` và so mẫu lỗi của 5 DBMS (`mysql`, `postgresql`, `mssql`, `sqlite`, `oracle`), bỏ qua lỗi đã có sẵn ở baseline |
| `boolean` | `is_stable=True` | 8 | Chạy 2 cặp Đúng/Sai dạng chuỗi và số qua 2 vòng, chuẩn hóa nội dung động rồi so độ tương đồng với baseline |
| `union` | `is_stable=True` | 8 | Dò số cột từ `1..MAX_UNION_COLUMNS` bằng canary tĩnh `ztrongz_canary_9f2a`, loại bỏ payload phản chiếu trước khi kiểm tra |
| `timing` | `is_stable=True` | 6 | Đo 2 probe (`SLEEP(1)`, `SLEEP(3)`), mỗi probe 3 lần (`retry=False`, `delay=0`), so trung vị với ngưỡng `median + 5 * max(MAD, 0.001) + 0.75s` |

### Phân loại 5 trạng thái

| Trạng thái | Khi nào được gán |
| --- | --- |
| `not_tested` | Chưa thu được quan sát nào (thường do hết ngân sách trước khi chạy tới tham số) |
| `inconclusive` | Baseline không ổn định (`is_stable=False`) và không thấy lỗi SQL mới |
| `not_detected` | Baseline ổn định và không có tín hiệu bất thường ở các nhóm kiểm tra |
| `potential` | Có tín hiệu đơn lẻ hoặc chưa đủ nhất quán (1 ca lỗi SQL mới, lỗi mới trên nền không ổn định, sai khác Boolean không đủ 100% vòng, canary `UNION` khớp trên > 3 mức cột, hoặc độ trễ vượt ngưỡng ở nhóm `timing`) |
| `likely` | Baseline ổn định và có ít nhất một tín hiệu mạnh: lỗi SQL mới cùng DBMS trên >= 2 ca, hoặc Boolean nhất quán 100% qua >= 2 vòng, hoặc canary `UNION` khớp gọn trong <= 3 mức cột. Luôn đi kèm ghi chú `manual verification required` |

Nhóm `timing` chỉ dừng ở mức giám sát độ trễ và không tự nâng kết luận lên `likely`.

## Cấu hình và cơ chế an toàn

Toàn bộ giới hạn phạm vi và ngưỡng phát hiện nằm trong [`config.py`](config.py) và áp dụng chung cho cả CLI lẫn Web UI. Các thông số hay cần chỉnh theo môi trường lab:

- `ALLOWED_CIDRS` (mặc định dải RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), `ALLOWED_PORTS` (`80, 443, 8080`), `ALLOWED_HOSTS` và `ALLOW_LOOPBACK` (`False`, bật `True` nếu target chạy ở `127.0.0.1`).
- `MAX_REQUESTS_PER_SCAN` (`100`), `REQUEST_DELAY` (`0.3`s), `TIMEOUT` (`10.0`s), `DUPLICATE_PARAM_POLICY` (`"reject"` hoặc `"all"`).

Một số rào chắn mặc định trong code:

- `core/scope.py` phân giải DNS (IPv4/IPv6) để đối chiếu CIDR, tắt proxy môi trường (`trust_env=False`) và chặn redirect ra khỏi phạm vi lab.
- Báo cáo xuất từ `reports/report.py` (kèm bằng chứng trích bởi `analyzer/detector.py`) che các header nhạy cảm (`Cookie`, `Set-Cookie`, `Authorization`, `X-Api-Key`) thành `***REDACTED***`, không lưu toàn bộ HTML gốc mà chỉ lưu `body_hash` (SHA-256) cùng trích đoạn ngắn `response_excerpt` (tối đa 380 ký tự quanh vị trí khớp lỗi/canary), đồng thời vô hiệu hóa CSV Formula Injection.
- `web/server.py` mặc định chỉ bind `127.0.0.1`, giới hạn `POST` tối đa 64 KB, chặn Path Traversal ngoài `results/`, gắn các header `Content-Security-Policy` (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, và không bao giờ trả nội dung cookie ra API hay log.

## Cấu trúc dự án

```text
SQli_Scanner/
├── main.py              # CLI entrypoint
├── web_ui.py            # Web UI server entrypoint
├── config.py            # Cấu hình phạm vi lab, ngân sách, ngưỡng phát hiện, regex DBMS
├── core/                # scope.py, parser.py, requester.py, baseline.py, models.py
├── checks/              # cases.py và 4 module kiểm tra (error, boolean, union, timing)
├── analyzer/            # normalizer.py (lọc nhiễu động) và detector.py (phân loại + trích evidence)
├── reports/             # report.py (xuất JSON/CSV, redaction, chống CSV injection)
├── web/                 # server.py, service.py và frontend thuần trong web/static/
├── tests/               # 45 unit test chạy offline hoàn toàn
├── results/             # Báo cáo JSON/CSV xuất theo dấu thời gian UTC
└── logs/                # Nhật ký thực thi (scanner.log)
```

## Kiểm thử

Chạy toàn bộ 45 unit test (không cần mạng hay máy lab):

```bash
python3 -m unittest discover -s tests -v
```

Bộ test bao phủ `test_web.py` (10), `test_scope.py` (9), `test_parser.py` (7), `test_detector.py` (6), `test_normalizer.py` (5), `test_requester.py` (4) và `test_report.py` (4).

## Giới hạn hiện tại

- Chỉ kiểm tra tham số query string qua HTTP `GET`; chưa hỗ trợ `POST`, JSON body, HTTP header hay tự đăng nhập / xoay vòng CSRF token.
- Nhóm `union` chỉ dò số cột bằng canary tĩnh, không truy vấn `information_schema` hay đọc dữ liệu bảng; nhóm `timing` không tự kết luận time-based SQLi.
- Web UI chạy tuần tự tối đa 1 phiên quét tại một thời điểm và chỉ phục vụ cục bộ trên `127.0.0.1`.
- Kết quả chỉ mang tính sàng lọc hỗ trợ phân tích, luôn cần kiểm chứng thủ công trước khi kết luận.
