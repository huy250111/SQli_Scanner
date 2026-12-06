# SQli_Scanner

Công cụ CLI viết bằng Python hỗ trợ quan sát và sàng lọc dấu hiệu SQL Injection trên ứng dụng web trong môi trường lab cô lập (Kali Linux – Metasploitable 2 / DVWA).

> **Lưu ý phạm vi:** Chỉ sử dụng trên hệ thống lab được cấp phép. Phiên bản V1 chỉ gửi HTTP `GET` tuần tự trong ngân sách request cố định, không khai thác dữ liệu và không tự động vượt xác thực.

## Tính năng chính

- **Scope Guard (`core/scope.py`):** Kiểm tra `scheme`, `port`, `ALLOWED_HOSTS`, phân giải DNS (IPv4/IPv6) đối chiếu `ALLOWED_CIDRS`, chặn redirect ngoài phạm vi và tắt proxy môi trường (`trust_env=False`).
- **Baseline đa mẫu (`core/baseline.py`):** Thu thập nhiều mẫu nền để đánh giá `is_stable` / `is_dynamic` qua độ tương đồng nội dung (`SequenceMatcher`), trung vị thời gian và MAD.
- **4 nhóm kiểm tra tuần tự (`checks/`):**
  - `error`: Phát hiện mẫu lỗi SQL mới (MySQL, PostgreSQL, MSSQL, SQLite, Oracle) có đối chiếu loại trừ lỗi sẵn có ở baseline.
  - `boolean`: Đối chứng cặp payload Đúng/Sai lặp lại nhiều vòng (chỉ chạy khi `is_stable=True`).
  - `union`: Dò ranh giới số cột (`1..MAX_UNION_COLUMNS`) bằng canary tĩnh, không truy vấn metadata hay dữ liệu.
  - `timing`: Giám sát biến động độ trễ (tắt retry và delay); không tự gán nhãn `likely`.
- **Phân loại 5 trạng thái (`analyzer/detector.py`):** `not_tested`, `inconclusive`, `not_detected`, `potential`, `likely` (luôn cần xác minh thủ công).
- **Báo cáo an toàn (`reports/report.py`):** Xuất `results/scan_YYYYMMDD_HHMMSS.json` và `.csv` (UTC), che header nhạy cảm (`***REDACTED***`), lưu SHA-256 `body_hash` thay vì HTML thô và chống CSV Formula Injection.

## Cài đặt

Yêu cầu Python 3.10+ và phụ thuộc trong `requirements.txt` (`requests>=2.31.0`):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Cấu hình

1. Điều chỉnh phạm vi đích trong `config.py`:
   - `ALLOWED_CIDRS`: Dải IP lab hợp lệ (ví dụ `("192.168.56.0/24",)`).
   - `ALLOWED_PORTS`: Cổng web cho phép (mặc định `(80, 443, 8080)`).
   - `ALLOW_LOOPBACK`: Đặt `True` chỉ khi target chạy trên `127.0.0.1` / `localhost`.
   - `ALLOWED_HOSTS`: Danh sách hostname cho phép (để `()` nếu chỉ lọc theo CIDR).
2. Nếu endpoint yêu cầu phiên đăng nhập (như DVWA), tạo file cookie với quyền đọc chặt:

```bash
printf 'PHPSESSID=<session_id>; security=low' > cookie.txt
chmod 600 cookie.txt
```

## Sử dụng

Quét tham số `id` trên target lab:

```bash
python3 main.py \
  --url "http://<lab-ip>/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id \
  --cookie-file ./cookie.txt \
  --verbose
```

Chỉ chạy đo baseline (`--dry-run`):

```bash
python3 main.py \
  --url "http://<lab-ip>/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
  --params id \
  --cookie-file ./cookie.txt \
  --dry-run
```

### Tùy chọn CLI

| Tùy chọn | Mô tả | Mặc định |
| --- | --- | --- |
| `--url` | URL mục tiêu kèm query string *(bắt buộc)* | — |
| `--params` | Danh sách tham số được phép thay đổi, cách nhau bằng dấu phẩy *(bắt buộc)* | — |
| `--cookie-file` | Đường dẫn file chứa chuỗi cookie phiên | Không |
| `--delay` | Thời gian nghỉ giữa các request (giây) | `0.3` |
| `--timeout` | Timeout cho mỗi request (giây) | `10.0` |
| `--max-requests` | Ngân sách request tối đa mỗi lần quét | `100` |
| `--output-dir` | Thư mục xuất báo cáo JSON/CSV | `results/` |
| `--dry-run` | Chỉ thu thập và đánh giá baseline rồi dừng | `False` |
| `--verbose` | In log chi tiết ra `stderr` (luôn ghi tại `logs/scanner.log`) | `False` |

Mã thoát: `0` (hoàn tất / dry-run), `2` (lỗi tham số, allowlist hoặc ngoài phạm vi), `3` (baseline thất bại).

## Cấu trúc thư mục

```text
SQli_Scanner/
├── main.py             # Điểm vào CLI và điều phối pipeline
├── config.py           # Cấu hình phạm vi, ngưỡng phát hiện, ngân sách
├── requirements.txt    # Phụ thuộc Python
├── core/               # Bảo vệ phạm vi, phân tích URL, HTTP requester, baseline, models
├── checks/             # Bộ test cases và 4 module kiểm tra (error, boolean, union, timing)
├── analyzer/           # Chuẩn hóa phản hồi và phân loại 5 trạng thái
├── reports/            # Xuất báo cáo JSON/CSV an toàn
├── tests/              # Bộ kiểm thử đơn vị (unittest)
├── results/            # Báo cáo sau mỗi lần quét
└── logs/               # Nhật ký chạy (scanner.log)
```

## Kiểm thử đơn vị

```bash
python3 -m unittest discover -s tests -v
```

## Giới hạn V1

- Chỉ hỗ trợ HTTP `GET` qua query string; chưa hỗ trợ `POST`/JSON và tự động đăng nhập.
- `union` dừng ở thăm dò số cột với canary tĩnh; `timing` chỉ giám sát độ trễ.
- Kết quả chỉ mang tính sàng lọc hỗ trợ phân tích, cần kiểm chứng thủ công.
