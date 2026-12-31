# SQli_Scanner

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![HTTP GET/POST](https://img.shields.io/badge/HTTP-GET%20%2F%20POST-2563EB)
![Lab Scope RFC 1918](https://img.shields.io/badge/Scope-RFC%201918-16A34A)
![Offline regression](https://img.shields.io/badge/Tests-mock%20%2B%20loopback-22C55E)

Công cụ viết bằng Python dùng để đo baseline, sàng lọc dấu hiệu SQL Injection và xem báo cáo trực quan trên các ứng dụng web trong môi trường lab (DVWA, Metasploitable 2). Hỗ trợ cả dòng lệnh (`main.py`) lẫn giao diện web cục bộ chạy hoàn toàn ngoại tuyến (`web_ui.py`).

> [!CAUTION]
> Chỉ dùng cho mục đích học tập và kiểm thử trên hệ thống lab bạn có quyền truy cập. Công cụ chỉ gửi HTTP `GET`/`POST` tuần tự trong ngân sách request cố định, không trích xuất dữ liệu CSDL và không tự vượt xác thực.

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
dry-run: stable=True median_time=0.011s mad_time=0.001s requests=3/300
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

Ví dụ quét form POST có CSRF token (DVWA SQLi Blind / chế độ POST):

```bash
python3 main.py \
  --url "http://192.168.2.129/dvwa/login.php" \
  --params form:id \
  --method POST \
  --content-type form \
  --data "id=1&Submit=Submit" \
  --csrf-field user_token \
  --location form \
  --dbms mysql \
  --context single_quote \
  --cookie-file ./cookie.txt \
  --max-requests 300
```

Điểm chèn được chọn theo cú pháp `<vị trí>:<tên>`: `query:id`, `form:id`, `json:id`, `jsonptr:/users/0/id`, `multipart:id`, `header:X-Forwarded-For`, `cookie:pref_id`, `path:2` (chỉ số phân đoạn URL bắt đầu từ `0`). Tên tham số trần (`id`) dùng vị trí mặc định ở `--location` (mặc định `query`). Với `--json-data '{"id":"1","name":"alice"}'` scanner tự đặt `--content-type json`. Token CSRF đọc từ `<input type="hidden" name="...">` của trang GET trước khi chạy baseline và được gửi lại trong mọi request POST (hỗ trợ cả form và JSON); bật thêm `--csrf-rotate` nếu máy chủ cấp mới và hủy token CSRF sau mỗi lần POST.

Xem thêm `--dbms {auto,mysql,postgresql,mssql,sqlite,oracle}` và `--context {auto,single_quote,double_quote,numeric,paren,paren2,like,order_by,in_clause}` để chọn bộ payload phù hợp DBMS/ngữ cảnh thay vì dò tự động. Ngữ cảnh `paren2` dành cho biểu thức lồng hai dấu ngoặc kiểu Juice Shop (`q=1')) ...`); `like` cho ô tìm kiếm `LIKE '%...%'`, `order_by` cho mệnh đề `ORDER BY`, `in_clause` cho biểu thức `IN (...)`.

Có thể nạp payload tự viết từ tệp JSON (mảng chuỗi hoặc `{"payloads": [...]}`):

```bash
python3 main.py --url "http://<IP_LAB>/dvwa/vulnerabilities/sqli/?id=1" \
  --params id --payload-file ./payloads.json
```

Mỗi payload tối đa 200 ký tự, tối đa 50 payload cho một phiên. Payload tùy chỉnh đi qua cùng ngân sách request và chỉ được chấm qua lỗi SQL mới so với baseline.

### JSON lồng nhau, mảng và multipart

Giữ `json:id` cho khóa literal cấp một. Dùng **JSON Pointer** qua vị trí `jsonptr` để chọn một giá trị lồng nhau hoặc phần tử mảng. Khóa chứa dấu `/` viết `~1`, chứa `~` viết `~0`; dấu chấm không mang ý nghĩa đường dẫn.

```bash
python3 main.py --url "http://<IP_LAB>:8080/api/search" \
  --method POST --json-data '{"users":[{"id":1}],"enabled":true}' \
  --params 'jsonptr:/users/0/id' --dry-run

# JSON root là mảng
python3 main.py --url "http://<IP_LAB>:8080/api/search" \
  --method POST --json-data '[{"id":1}]' \
  --params 'jsonptr:/0/id' --dry-run

# Multipart trường văn bản; tệp pass-through được nhập bằng request HTTP bên dưới
python3 main.py --url "http://<IP_LAB>:8080/form" \
  --method POST --content-type multipart --data 'id=1&note=demo' \
  --params multipart:id --dry-run
```

Đường dẫn JSON phải tồn tại và chọn scalar (string/number/boolean/null), không chọn cả object/array. Payload thay riêng giá trị được chọn bằng chuỗi; kiểu và cấu trúc các phần khác giữ nguyên. Chỉ `json:key` cũ có thể thêm khóa cấp một còn thiếu; `jsonptr` không tự tạo đường dẫn. Không dùng đồng thời hai nhãn trỏ cùng leaf hoặc chọn leaf CSRF. JSON root array không hỗ trợ `--csrf-field` cấp một.

### Nhập request HTTP từ tệp

Tệp chứa đúng một request HTTP/1.0 hoặc HTTP/1.1, được phân tích ngoại tuyến thành request template; không phát lại socket thô. Với request-target dạng `/path`, bắt buộc chỉ định scheme. Ví dụ chỉ xem trước cấu trúc, **không gửi mạng**:

```bash
python3 main.py --request-file ./request.http --request-scheme http --preview-request
```

Sau khi kiểm tra tên điểm chèn, chọn allowlist và chạy baseline (bước này **có gửi request** tới lab được cấp phép):

```bash
python3 main.py --request-file ./request.http --request-scheme http \
  --params 'jsonptr:/users/0/id' --dry-run
```

- Web UI: chọn nguồn **Nhập request HTTP**, chọn tệp, chọn scheme nếu cần, bấm xem trước rồi tự chọn điểm chèn. Đổi nguồn/tệp/scheme/xác nhận credential sẽ xóa preview và lựa chọn cũ.
- Chỉ hỗ trợ GET/POST, form URL-encoded/JSON/multipart. JSON giữ nguyên kiểu; multipart giữ thứ tự part và byte tệp, chỉ sửa text field tên duy nhất. Tệp và text cùng tên vẫn chỉ chọn text; nhiều text cùng tên bị từ chối khi chọn.
- Không dùng cùng nguồn import với URL/method/body/header/cookie thủ công. CSRF field và payload tùy chỉnh vẫn là tùy chọn kiểm thử, không ghi đè nguồn request.
- Cookie/Authorization/API-key trong header mặc định bị loại. Chỉ giữ khi bật `--include-request-credentials` hoặc checkbox xác nhận; Proxy-Authorization luôn bị loại. Đây không phải bộ phát hiện mọi bí mật: hãy dùng request lab tổng hợp, không chia sẻ tệp credential thật. Thông tin xác thực trong body không tự bị xóa vì có thể làm đổi ngữ nghĩa request.
- Host/framing/hop-by-hop headers không là điểm chèn. Content-Type/Content-Length/boundary được dựng lại, không cam kết giữ nguyên wire bytes toàn request. File bytes không đổi, không được đọc/chạy hoặc diễn giải filename thành đường dẫn cục bộ. Tên part/filename chứa dấu nháy kép hoặc backslash và Content-Type part không phải ASCII bị từ chối rõ ràng vì encoder không bảo toàn metadata đó; tên Unicode thông thường và filename rỗng vẫn được hỗ trợ.
- Form URL-encoded trùng tên bị từ chối thay vì âm thầm mất dữ liệu; multipart giữ part lặp không được chọn. Multipart rỗng không được hỗ trợ.
- Từ chối message nối tiếp, Host mâu thuẫn, chunked/Transfer-Encoding, Content-Encoding, folding/control headers, Content-Length sai/trùng; POST có body phải có Content-Length đúng. CRLF hoặc LF nhất quán cho request-line/headers; multipart MIME dùng CRLF; JSON/text được chọn dùng UTF-8.
- Trần: request nhập **32 KiB**, tổng file multipart **16 KiB**, **32 parts**, JSON depth **32**, **64 headers**, một dòng header **8 KiB**. Web API giữ trần **64 KiB cho toàn JSON envelope UTF-8**, nên nhiều tùy chọn kèm theo có thể làm request nhỏ hơn 32 KiB vẫn vượt trần. Base64 giới hạn 43.692 ký tự, decode strict.
- Xem trước không lưu raw request/body/file vào report và không kiểm kết nối. Bắt đầu scan mới áp dụng scope, allowlist, ngân sách và hủy phiên như trước. Request nhập không tự tạo quyền kiểm thử mục tiêu.

### Quét hàng loạt (Batch Scan) và So sánh báo cáo (Diff)

Chạy tuần tự nhiều mục tiêu (URL hoặc tệp `.http`) trong cùng một phiên với trần ngân sách riêng từng mục tiêu và trần tổng phiên (`MAX_BATCH_TARGETS = 20`, `MAX_BATCH_TOTAL_REQUESTS = 2000`):

```bash
python3 main.py --batch-file ./lab/requests/batch_demo.json --batch-max-requests 600
```

Mỗi mục tiêu vẫn được kiểm tra `scope.validate_url` độc lập (mục tiêu vi phạm phạm vi bị đánh dấu `rejected` mà không dừng các mục tiêu còn lại), xuất báo cáo JSON/CSV riêng cùng tệp tổng hợp `batch_<timestamp>.json`.

Để so sánh hai báo cáo JSON hoàn toàn ngoại tuyến (hỗ trợ cả báo cáo cũ chưa có khối `meta`):

```bash
python3 main.py --diff results/scan_before.json results/scan_after.json
```

Lệnh in bảng chuyển trạng thái từng tham số (`regressed`, `resolved`, `unchanged`, `added`, `removed`) và chênh lệch `baseline.median_time`.

### Phòng lab cục bộ (`lab/lab_server.py`)

Dự án đi kèm máy chủ lab SQLite trong bộ nhớ chạy trên `127.0.0.1:8080` phục vụ kiểm thử E2E không cần máy ảo hay Internet (`python3 -m lab.lab_server`). Máy chủ cung cấp 12 endpoint (liệt kê tại `GET /`):

- `GET /lab/query?id=1`, `GET /lab/safe?id=1` (đối chứng an toàn), `GET /lab/juiceshop?q=apple` (ngữ cảnh `paren2`)
- `GET /lab/header`, `GET/POST /lab/form`, `POST /lab/json/nested`, `POST /lab/json/array`, `POST /lab/multipart`
- `GET/POST /lab/csrf-rotate` (xoay vòng token `user_token` dùng một lần cho `--csrf-rotate`)
- `GET /lab/cookie` (đọc cặp `pref_id` trong header `Cookie`, giữ nguyên cookie khác)
- `GET /lab/users/<id>/profile` (chèn theo phân đoạn đường dẫn `path:2`)
- `GET /lab/timing?id=1` (mù thời gian dùng hàm `SLEEP` SQLite có chặn trần 1,2 giây cho nhóm `timing`, kết luận tối đa `potential`)

### Kiểm thử OWASP Juice Shop

Juice Shop chạy Node.js/SQLite và mặc định lắng nghe cổng `3000`; nếu chạy Docker trên máy lab, ánh xạ sang cổng `8080` để thuộc `ALLOWED_PORTS` hiện tại (hoặc thêm `3000` và bật `ALLOW_LOOPBACK = True` nếu quét qua `127.0.0.1`):

```bash
docker run -d -p 8080:3000 bkimminich/juice-shop
python3 main.py \
  --url "http://<IP_LAB>:8080/rest/products/search?q=apple" \
  --params q \
  --dbms sqlite \
  --context paren2 \
  --max-requests 300
```

Endpoint `/rest/products/search?q=` trả JSON; scanner kiểm tra trực tiếp nội dung JSON trả về cho canary `UNION`, lỗi SQLite và chênh lệch Boolean. Bộ test offline `tests/test_juiceshop_sim.py` mô phỏng đúng dạng truy vấn SQLite của Juice Shop để xác minh payload `paren2` mà không cần mạng.

<details>
<summary>Danh sách tham số dòng lệnh và mã thoát của <code>main.py</code></summary>

| Tùy chọn | Mặc định | Ghi chú |
| --- | --- | --- |
| `--url` | *(bắt buộc nếu không có `--request-file`)* | URL mục tiêu kèm query string nếu chèn ở `query` |
| `--params` | *(bắt buộc khi scan, không bắt buộc khi preview)* | Danh sách điểm chèn allowlist, cách nhau bằng dấu phẩy (vd: `id,Submit`, `form:id`, `header:X-Forwarded-For`) |
| `--method` | `GET` | Phương thức HTTP (`GET` hoặc `POST`) |
| `--location` | `query` | Vị trí chèn mặc định cho tên tham số trần (`query`, `form`, `json`, `jsonptr`, `multipart`, `header`, `cookie`, `path`) |
| `--content-type` | `form` (hoặc `json` khi dùng `--json-data`) | Kiểu body POST (`form`, `json`, `multipart`) |
| `--data` | — | Body POST dạng form (`id=1&Submit=Submit`) hoặc JSON object |
| `--json-data` | — | Body POST JSON object (vd: `{"id":"1"}`) |
| `--header` | — | Header bổ sung dạng `Tên: giá trị`; lặp lại được nhiều lần |
| `--csrf-field` | — | Tên hidden input chứa CSRF token cần tự đọc trước khi quét |
| `--csrf-rotate` | `False` | Tự lấy lại CSRF token mới trước mỗi request POST (cho token dùng một lần) |
| `--batch-file` | — | Tệp JSON manifest hoặc danh sách dòng `URL\|params` cho quét hàng loạt |
| `--batch-max-requests` | `2000` | Trần tổng ngân sách request cho toàn bộ phiên batch |
| `--diff` | — | So sánh ngoại tuyến hai tệp báo cáo JSON (`--diff BASE TARGET`) |
| `--payload-file` | — | Tệp JSON chứa payload tùy chỉnh (mảng chuỗi hoặc object khóa `payloads`) |
| `--dbms` | `auto` | Hồ sơ payload DBMS (`auto`, `mysql`, `postgresql`, `mssql`, `sqlite`, `oracle`) |
| `--context` | `auto` | Ngữ cảnh payload (`auto`, `single_quote`, `double_quote`, `numeric`, `paren`, `paren2`, `like`, `order_by`, `in_clause`) |
| `--cookie-file` | — | Tệp chứa chuỗi cookie phiên (khuyến nghị `chmod 600`), hoặc `-` để đọc từ stdin |
| `--request-file` | — | Nhập một request HTTP/1.x từ tệp, tối đa 32 KiB |
| `--request-scheme` | — | Scheme `http`/`https` bắt buộc khi request dùng origin-form |
| `--include-request-credentials` | `False` | Xác nhận dùng lại Cookie/Authorization/API-key nhập vào; Proxy-Authorization vẫn bị loại |
| `--preview-request` | `False` | Xem trước cấu trúc, không gửi mạng và không cần `--params` |
| `--delay` | `0.3` | Độ trễ giữa các request (giây); không áp dụng cho nhóm `timing` |
| `--timeout` | `10.0` | Timeout mỗi request (giây) |
| `--max-requests` | `300` | Ngân sách request tối đa cho một phiên quét |
| `--output-dir` | `results/` | Thư mục xuất báo cáo JSON và CSV |
| `--dry-run` | `False` | Chỉ đo baseline rồi dừng |
| `--verbose` | `False` | In log `DEBUG` ra `stderr` (luôn ghi song song vào `logs/scanner.log`) |

Mã thoát: `0` khi hoàn tất (kể cả khi chạm trần ngân sách và xuất phần đã thu được), `2` khi sai tham số hoặc URL ngoài phạm vi lab, `3` khi đo baseline thất bại (lỗi mạng, hết ngân sách hoặc bị chuyển hướng về trang đăng nhập).

</details>

## Giao diện Web trực quan

Web UI chia làm hai màn hình chính, đồng bộ trực tiếp với URL trình duyệt:

### Báo cáo trực quan (`?view=report`)

- Tự động nạp phiên quét mới nhất từ `results/` cùng danh sách lịch sử ở cạnh trái (hỗ trợ tìm kiếm/lọc theo trạng thái và tự thu gọn thành dropdown trên màn hình nhỏ). Hỗ trợ mở thêm tệp `.json` bất kỳ từ máy tính bằng nút **Mở JSON** (tối đa 5 MiB, tự che header nhạy cảm khi hiển thị) và mở bảng **So sánh 2 báo cáo (Diff)** trực tiếp giữa hai phiên trong `results/`.
- Hiển thị kết luận sàng lọc theo 5 trạng thái (có biểu tượng riêng để không phụ thuộc màu sắc), bảng tổng hợp tín hiệu của các nhóm kỹ thuật (nhóm `custom` chỉ hiện khi phiên có payload tự nhập) và thông số baseline (`median_time`, `mad_time`, `max_time`, độ dài trung vị, mã HTTP, tỷ lệ tương đồng giữa các mẫu nền).
- Hai biểu đồ SVG vẽ trực tiếp từ dữ liệu báo cáo: độ dài phản hồi so với dải ổn định ±3% của baseline, và độ trễ phản hồi kèm ngưỡng cảnh báo timing. Bấm vào từng cột để nhảy thẳng tới mẫu thử tương ứng trong bảng, bấm **Phóng to** để xem toàn màn hình hoặc **Tải SVG** để chèn vào báo cáo/slide.
- Cho phép tải tệp gốc `.json`/`.csv` và in báo cáo (**In báo cáo** sẽ ẩn thanh điều hướng và cột lịch sử).

Ở bảng **Bảng quan sát chi tiết**, có thể lọc theo kỹ thuật (`error`, `boolean`, `union`, `timing`) hoặc tìm nhanh theo mã kiểm tra/payload. Khi mở rộng một dòng, giao diện hiển thị đoạn bằng chứng trích trực tiếp từ HTTP response (`response_excerpt`), khung đối chiếu **Request / Response** đã che header nhạy cảm và phần **Mô tả lỗ hổng (CWE-89)** kèm ảnh hưởng và hướng khắc phục (Prepared Statements, ép kiểu, ẩn lỗi SQL) đối với các ca có tín hiệu:

![Bảng quan sát chi tiết, bằng chứng trích từ HTTP response và mô tả lỗ hổng](assets/evidence-inspector.png)

### Chạy quét mới (`?view=scan`)

Dán URL lab vào ô nhập, giao diện tự tách các tham số query thành hộp chọn allowlist. Có thể chọn phương thức `GET`/`POST`, vị trí chèn (`query`, `form`, `json`, `jsonptr`, `multipart`, `header`, `cookie`, `path`), kiểu body (`form`/`json`), hồ sơ DBMS, ngữ cảnh payload, nhập body POST/header bổ sung, tên trường CSRF và tùy chọn **Xoay vòng CSRF cho mỗi POST**. Ngoài phiên quét đơn, màn hình này còn có khối **Quét hàng loạt (Batch)** để nhập danh sách mục tiêu, theo dõi tiến độ từng mục tiêu, hủy giữa chừng và mở từng báo cáo con. Có thể chạy thử baseline (`dry-run`) hoặc quét đầy đủ 6 nhóm kiểm tra (kể cả payload tùy chỉnh), chọn tệp cookie từ máy, dùng nhanh `cookie.txt` sẵn có hoặc dán trực tiếp chuỗi cookie vào ô ẩn. Trong lúc quét, cột bên phải cập nhật từng giai đoạn (`baseline` -> `error` -> `probe` -> `custom` -> `boolean` -> `union` -> `timing` -> `report`), số request đã dùng và cho phép dừng sớm giữa chừng; rào chắn phạm vi đang áp dụng từ `config.py` cũng hiển thị ngay bên dưới.

Bảng quan sát hiển thị thêm phương thức HTTP, vị trí chèn và ngữ cảnh payload của từng quan sát; báo cáo JSON/CSV có các cột `method`, `location`, `context`.

![Giao diện khởi chạy phiên quét mới và rào chắn phạm vi](assets/scan-runner.png)

## Cách hoạt động

```mermaid
flowchart LR
    Entry["CLI (main.py) / Web UI (web_ui.py)"] --> Scope["Scope Guard & Parser"]
    Scope --> Tpl["RequestTemplate (GET/POST, form/json/header, CSRF)"]
    Tpl --> Req["Sequential Requester (budgeted)"]
    Req --> Base["Multi-sample Baseline"]
    Base -->|dry-run| Stop["Trả kết quả baseline"]
    Base -->|full| Checks["error -> boolean -> union -> timing"]
    Checks --> Detect["Normalizer & 5-State Detector"]
    Detect --> Out["JSON / CSV (results/)"]
    Out -.-> Entry
```

### 6 nhóm kiểm tra tuần tự

Mỗi điểm chèn trong allowlist (`query:id`, `form:id`, `json:id`, `header:X-Name`) được chạy lần lượt qua 6 nhóm kiểm tra trong ngân sách `MAX_REQUESTS_PER_SCAN` (mặc định 300 request):

| Nhóm | Điều kiện chạy | Số request / điểm chèn | Cách kiểm tra |
| --- | --- | :---: | --- |
| `error` | Luôn chạy | 7 (auto) hoặc 1–2 theo `context` | Gửi các payload lỗi cú pháp theo ngữ cảnh (`'`, `"`, `')`, `'))`, `\`, `")`, `)`) và so mẫu lỗi của 5 DBMS (`mysql`, `postgresql`, `mssql`, `sqlite`, `oracle`), bỏ qua lỗi đã có sẵn ở baseline |
| `probe` | Luôn chạy | 4 (auto) hoặc lọc theo `context` | Gửi probe vượt xác thực (`' OR 1=1-- -`, `admin'-- -`) và nhiều câu lệnh (`1'; SELECT 1-- -`), chỉ ghi nhận khi có lỗi SQL mới hoặc khác baseline |
| `custom` | Khi có payload tùy chỉnh | n payload (tối đa 50) | Gửi đúng payload người dùng nhập, chuẩn hóa phản hồi, chấm qua lỗi SQL mới; kết quả có `technique="custom"` |
| `boolean` | `is_stable=True` | 32 (auto) hoặc 4 theo `context` | Chạy cặp Đúng/Sai cho 8 ngữ cảnh (chuỗi/số/ngoặc/nested-paren/kép/like/order_by/in_clause) qua 2 vòng, chuẩn hóa nội dung động, so độ tương đồng, mã HTTP và độ dài văn bản hiển thị (`text_content`) với baseline; chấm tỷ lệ nhất quán riêng từng ca |
| `union` | `is_stable=True` | 24 (auto) hoặc 8 theo `context` | Dò số cột từ `1..MAX_UNION_COLUMNS` bằng canary tĩnh `ztrongz_canary_9f2a` cho ngữ cảnh `'`, số và nested-paren `'))` (Juice Shop), thêm `FROM dual` khi hồ sơ `oracle`, loại bỏ payload phản chiếu trước khi kiểm tra |
| `timing` | `is_stable=True` | 6 | Đo 2 probe (`SLEEP(1)`, `SLEEP(3)`) theo engine (`SLEEP`, `pg_sleep`, `WAITFOR DELAY`, `DBMS_PIPE.RECEIVE_MESSAGE`), mỗi probe 3 lần (`retry=False`, `delay=0`), so trung vị với ngưỡng `median + 5 * max(MAD, 0.001) + 0.75s`; kiểm tra thêm độ chênh giữa hai mức ngủ |

Nhóm phân tích còn gắn cảnh báo `waf` vào `evidence_summary` khi thấy mã chặn (`403`, `406`, `429`, `503`) hoặc trang chặn quen thuộc; cảnh báo này nói rằng tín hiệu có thể đã bị che.

### Phân loại 5 trạng thái

| Trạng thái | Khi nào được gán |
| --- | --- |
| `not_tested` | Chưa thu được quan sát nào (thường do hết ngân sách trước khi chạy tới tham số) |
| `inconclusive` | Baseline không ổn định (`is_stable=False`) và không thấy lỗi SQL mới |
| `not_detected` | Baseline ổn định và không có tín hiệu bất thường ở các nhóm kiểm tra |
| `potential` | Có tín hiệu đơn lẻ hoặc chưa đủ nhất quán (1 ca lỗi SQL mới, lỗi mới trên nền không ổn định, sai khác Boolean không đủ 100% vòng hoặc ca tốt nhất mới đạt dưới 2 vòng, canary `UNION` khớp trên > 3 mức cột, hoặc độ trễ vượt ngưỡng ở nhóm `timing`) |
| `likely` | Baseline ổn định và có ít nhất một tín hiệu mạnh: lỗi SQL mới cùng DBMS trên >= 2 ca, hoặc một ca Boolean đạt nhất quán 100% qua >= 2 vòng (tính riêng từng ca, không gộp chéo ngữ cảnh), hoặc canary `UNION` khớp gọn trong <= 3 mức cột. Luôn đi kèm ghi chú `manual verification required` |

Nhóm `timing` còn tính thêm tín hiệu vi sai giữa `SLEEP(1)` và `SLEEP(3)` (`differential_detected`) và ghi vào `evidence_summary`, nhưng vẫn chỉ dừng ở mức giám sát `potential` và không tự nâng kết luận lên `likely`.

## Cấu hình và cơ chế an toàn

Toàn bộ giới hạn phạm vi và ngưỡng phát hiện nằm trong [`config.py`](config.py) và áp dụng chung cho cả CLI lẫn Web UI. Các thông số hay cần chỉnh theo môi trường lab:

- `ALLOWED_CIDRS` (mặc định dải RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), `ALLOWED_PORTS` (`80, 443, 8080`), `ALLOWED_HOSTS` (chỉ enforce khi danh sách khác rỗng) và `ALLOW_LOOPBACK` (`False`, bật `True` nếu target chạy ở `127.0.0.1`).
- `ALLOWED_METHODS` (`GET`, `POST`), `INJECTION_LOCATIONS` (`query`, `form`, `json`, `jsonptr`, `multipart`, `header`, `cookie`, `path`), `POST_CONTENT_TYPES` (`form`, `json`), `PAYLOAD_PROFILES`, `PAYLOAD_CONTEXTS` (gồm `paren2` cho Juice Shop, `like`, `order_by`, `in_clause`), `MAX_BATCH_TARGETS` (`20`), `MAX_BATCH_TOTAL_REQUESTS` (`2000`).
- `MAX_CUSTOM_PAYLOADS` (`50`), `MAX_CUSTOM_PAYLOAD_LEN` (`200`), `WAF_BLOCK_STATUS_CODES`, `WAF_BLOCK_PATTERNS`.
- `MAX_REQUESTS_PER_SCAN` (`300`), `REQUEST_DELAY` (`0.3`s), `TIMEOUT` (`10.0`s), `DUPLICATE_PARAM_POLICY` (`"reject"` hoặc `"all"`).

Một số rào chắn mặc định trong code:

- `core/scope.py` phân giải DNS (IPv4/IPv6) để đối chiếu CIDR, tắt proxy môi trường (`trust_env=False`) và chặn redirect ra khỏi phạm vi lab; `Location` tương đối được ghép với URL hiện tại trước khi kiểm tra.
- `core/target.py` dựng request từ `RequestTemplate` (query/form/JSON/header), chặn trùng tên điểm chèn và không cho `--csrf-field` trùng điểm chèn; `core/requester.py` hỗ trợ `GET`/`POST` trong cùng ngân sách, không retry với POST, cảnh báo cookie file quyền group/world và giới hạn kích thước cookie khi đọc từ stdin.
- Báo cáo xuất từ `reports/report.py` (kèm bằng chứng trích bởi `analyzer/detector.py`) che các header nhạy cảm (`Cookie`, `Set-Cookie`, `Authorization`, `X-Api-Key`) thành `***REDACTED***`, không lưu toàn bộ HTML gốc mà chỉ lưu `body_hash` (SHA-256) cùng trích đoạn ngắn `response_excerpt` (tối đa 380 ký tự quanh vị trí khớp lỗi/canary), đồng thời vô hiệu hóa CSV Formula Injection. Tên báo cáo dùng timestamp mili-giây kèm hậu tố chống trùng.
- `web/service.py` giới hạn `cookie_file` trong thư mục dự án; `web/server.py` mặc định chỉ bind `127.0.0.1`, giới hạn `POST` tối đa 64 KB, chặn Path Traversal ngoài `results/`, gắn các header `Content-Security-Policy` (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, và không bao giờ trả nội dung cookie ra API hay log.

## Cấu trúc dự án

```text
SQli_Scanner/
├── main.py              # CLI entrypoint
├── web_ui.py            # Web UI server entrypoint
├── config.py            # Cấu hình phạm vi lab, ngân sách, ngưỡng phát hiện, regex DBMS
├── core/                # scope.py, parser.py, target.py (điểm chèn/template), requester.py, baseline.py, batch.py, models.py
├── checks/              # cases.py và 6 module kiểm tra theo DBMS/ngữ cảnh (error, probe, custom, boolean, union, timing)
├── analyzer/            # normalizer.py (lọc nhiễu động) và detector.py (phân loại + trích evidence)
├── reports/             # report.py (xuất JSON/CSV/batch, redaction, chống CSV injection), diff.py (so sánh báo cáo)
├── lab/                 # Máy chủ lab SQLite cục bộ 12 endpoint (lab_server.py, db.py, handlers.py, requests/)
├── web/                 # server.py, service.py và frontend thuần trong web/static/
├── tests/               # Regression mock và HTTP loopback tự tạo; có runner chặn mạng ngoài
├── results/             # Báo cáo JSON/CSV xuất theo dấu thời gian UTC
└── logs/                # Nhật ký thực thi (scanner.log)
```

## Kiểm thử

Chạy bộ Python bằng runner chặn kết nối ngoài loopback và DNS ngoài localhost:

```bash
python3 -B -m tests.run_offline
node --test tests/*.test.cjs
```

`python3 -m unittest discover -s tests -v` vẫn dùng được nhưng không tự bật guard. Một số test scope cũ gọi tên miền để thử từ chối nên runner được khuyến nghị khi cần bảo đảm không phân giải DNS ra ngoài.

Bộ test có mock và HTTP loopback do test tự tạo (SQLite memory, Web API, JSON và multipart). “Ngoại tuyến” ở đây nghĩa là không cần Internet/máy lab thật, **không phải không dùng socket**. Test multipart gửi qua transport thật tới fixture loopback, xác minh thứ tự part và SHA-256 byte file qua baseline và nhóm kiểm tra. Test nhập HTTP không gửi mạng khi parse/preview; test JavaScript chạy helper/state/DOM giả lập, không thay thế kiểm thử trình duyệt.

Lần kiểm chứng nâng cấp ngày 31/12/2026: **216/216 test Python** trên Python 3.14.4 và **29/29 test JavaScript** trên Node 22.22.1 đạt; cú pháp Python được kiểm theo grammar 3.10 nhưng chưa chạy bằng runtime 3.10.

Các kết quả từng lần chạy và số test được ghi trong bàn giao. Những số liệu trong báo cáo/slide cũ thuộc lần thực nghiệm gốc, không phải kết quả nâng cấp này. Test trên môi trường hiện tại không chứng minh đã chạy DVWA/Juice Shop thật, mọi DBMS hay Python 3.10 runtime.

## Giới hạn hiện tại

- Hỗ trợ `GET`/`POST` cho query, form, JSON/JSON Pointer, multipart text, header, cookie và path, kèm xoay vòng CSRF token (`--csrf-rotate`); chưa hỗ trợ tự động gửi form xác thực phiên.
- Nhóm `union` chỉ dò số cột bằng canary tĩnh, không truy vấn `information_schema` hay đọc dữ liệu bảng; nhóm `timing` chỉ giám sát độ trễ và không tự kết luận `likely`.
- Policy trùng tên tham số vẫn mặc định `"reject"` với biểu mẫu query trong Web UI/CLI.
- Payload tùy chỉnh chưa có chế độ dò số cột hay đọc `information_schema`; chúng chỉ được chấm qua lỗi SQL mới.
- Web UI chạy tuần tự tối đa 1 phiên quét tại một thời điểm và chỉ phục vụ cục bộ trên `127.0.0.1`.
- Kết quả chỉ mang tính sàng lọc hỗ trợ phân tích, luôn cần kiểm chứng thủ công trước khi kết luận.
