# SQLi_Scanner

Công cụ Python dạng module hỗ trợ quan sát phản ứng của ứng dụng web trong môi trường lab cô lập (Kali Linux – Metasploitable 2 / DVWA), tuân thủ thiết kế tại `SQLi.md` và `Phan_Tich_Thiet_Ke.md`.

## Cấu trúc thư mục

```text
SQLi_Scanner/
├── main.py
├── config.py
├── requirements.txt
├── README.md
├── .gitignore
├── core/
│   ├── __init__.py
│   ├── models.py
│   ├── scope.py
│   ├── parser.py
│   ├── requester.py
│   └── baseline.py
├── checks/
│   ├── __init__.py
│   ├── cases.py
│   ├── error_check.py
│   ├── boolean_check.py
│   ├── union_check.py
│   └── timing_check.py
├── analyzer/
│   ├── __init__.py
│   ├── normalizer.py
│   └── detector.py
├── reports/
│   ├── __init__.py
│   └── report.py
├── tests/
│   ├── __init__.py
│   ├── test_scope.py
│   ├── test_parser.py
│   ├── test_requester.py
│   ├── test_normalizer.py
│   ├── test_detector.py
│   └── test_report.py
├── results/
└── logs/
```
# SQLi-Scanner (lab-scoped, V1)

Scanner SQLi chạy trong lab cô lập (Kali + Metasploitable 2 / DVWA).
Chỉ hỗ trợ HTTP GET tuần tự trong ngân sách request cố định; không trích xuất dữ liệu CSDL;
không vượt xác thực; kết quả là nhãn hỗ trợ phân tích, cần xác minh thủ công.

## Cài đặt
    pip install -r requirements.txt

## Chuẩn bị
1. Sửa `config.py`:
   - `ALLOWED_CIDRS`: đặt dải lab chứa IP máy Metasploitable.
   - `ALLOWED_PORTS`: port web của DVWA (mặc định 80/443/8080).
   - `ALLOW_LOOPBACK = True` chỉ khi DVWA chạy cùng máy với công cụ.
2. Đăng nhập DVWA bằng trình duyệt, copy cookie phiên (`PHPSESSID`, `security=low`):
       echo 'PHPSESSID=...; security=low' > cookie.txt
       chmod 600 cookie.txt

## Chạy
    python main.py \
      --url "http://<lab-ip>/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit" \
      --params id \
      --cookie-file ./cookie.txt \
      --verbose

    # Chỉ baseline, không chạy checks:
    python main.py --url ... --params id --cookie-file ./cookie.txt --dry-run

## Kiểm thử đơn vị
    python -m unittest discover -s tests -v

## Kết quả
`results/scan_<ts>.json` và `results/scan_<ts>.csv`. Header nhạy cảm bị che (`***REDACTED***`),
CSV được vô hiệu hóa formula injection, body HTML không lưu thô (chỉ SHA-256).

## Giới hạn V1
- GET + query string; không POST/JSON, không tự đăng nhập.
- Union dừng ở dò ranh giới cột + canary tĩnh; không đọc metadata/dữ liệu.
- Timing chỉ ở mức Latency Monitoring; không gán `likely` từ biến động thời gian.