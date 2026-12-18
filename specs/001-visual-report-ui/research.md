# Research & Architectural Decisions

## 1. Máy chủ Web cục bộ: Python Stdlib `ThreadingHTTPServer`
- **Decision**: Sử dụng `http.server.ThreadingHTTPServer` trong thư viện chuẩn Python kết hợp một lớp dịch vụ riêng (`web/service.py`).
- **Rationale**: Môi trường hiện tại chỉ cài `requests>=2.31.0` (không có Flask/FastAPI/Streamlit). Việc dùng stdlib giúp công cụ chạy ngay trên mọi máy lab cô lập mà không cần `pip install` hay kết nối Internet.
- **Alternatives considered**:
  - `tkinter`: Khó hiển thị biểu đồ tương tác đẹp, khó in/xuất PDF, trải nghiệm lọc bảng kém hơn trình duyệt.
  - `Flask`/`FastAPI`: Cần thêm dependency vào `requirements.txt` và tải gói qua mạng.

## 2. Biểu đồ trực quan: SVG thuần sinh từ dữ liệu JSON
- **Decision**: Viết module `web/static/charts.js` dựng biểu đồ SVG chuẩn (có `role="img"`, `<title>`, thanh đọc chi tiết bằng chuột và bàn phím, cùng đường mốc Baseline/Ngưỡng Timing).
- **Rationale**: Hoạt động 100% ngoại tuyến, sắc nét ở mọi mức thu phóng đến 200% và khi in PDF, không lệ thuộc thư viện JS bên ngoài, và kiểm soát hoàn toàn ngôn ngữ thiết kế (tránh hiệu ứng bóng sáng hay dải màu cầu vồng).
- **Alternatives considered**:
  - Chart.js / ECharts qua CDN: Lỗi khi chạy trong phòng lab Kali không có Internet.
  - Nhúng bản minified lớn: Tăng dung lượng mã nguồn không cần thiết cho 2 biểu đồ cốt lõi.

## 3. Hủy phiên quét và theo dõi tiến độ không sửa đổi lõi
- **Decision**: Tạo lớp con `_CancellableRequester(Requester)` trong `web/service.py` để kiểm tra cờ hủy và cập nhật bộ đếm request đã gửi trước/sau mỗi request mà không sửa `core/requester.py`.
- **Rationale**: Bảo toàn 100% tính ổn định của 35 unit test hiện có và quy tắc không sửa đổi logic nghiệp vụ cốt lõi.
- **Alternatives considered**:
  - Chạy `subprocess` gọi `main.py`: Khó báo tiến độ chính xác theo từng request/giai đoạn và khó nhận diện nhanh tệp JSON vừa xuất nếu có nhiều phiên gần nhau.

## 4. An toàn giao diện & phòng chống XSS / Path Traversal
- **Decision**:
  - Mọi tên tệp báo cáo chỉ chấp nhận mẫu `^[A-Za-z0-9_.-]+\.(json|csv)$` và kiểm tra `resolve().parent == output_dir.resolve()`.
  - Thiết lập CSP chặt không dùng inline script/style (`script-src 'self'; style-src 'self'`).
  - Frontend dựng DOM bằng `document.createElement` và `textContent`, tuyệt đối không ghép chuỗi HTML từ nội dung báo cáo (`url`, `payload`, `headers`, `notes`).
- **Rationale**: Tệp JSON báo cáo có thể chứa payload SQLi/HTML hoặc được nạp từ bên ngoài; dựng DOM an toàn loại bỏ nguy cơ XSS khi kiểm thử ứng dụng web.
