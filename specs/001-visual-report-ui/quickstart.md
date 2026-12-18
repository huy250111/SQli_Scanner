# Quickstart Validation Guide: Giao diện trực quan SQli_Scanner

## 1. Khởi chạy máy chủ giao diện cục bộ

Từ thư mục `SQli_Scanner/`:

```bash
python3 web_ui.py --port 8765 --no-open
```

Mở trình duyệt tại `http://127.0.0.1:8765`.

## 2. Kịch bản kiểm chứng

1. **Xem báo cáo trực quan ngay lập tức (Offline):**
   - Mở `http://127.0.0.1:8765` → báo cáo mới nhất trong `results/` được tải tự động.
   - Chuyển sang `scan_20261208_160400.json` (`likely`, DVWA `sqli`) → kiểm tra hiển thị 4 nhóm bằng chứng (`mysql` 3/4, `boolean` 2/4, `union` cột `[2]`, `timing` vượt ngưỡng `0.77s`), biểu đồ độ dài phản hồi thấy rõ sụt giảm tại `err_quote_single` / `union_1,3..8`, biểu đồ độ trễ thấy rõ `timing_sleep_1` (~1.02s) và `timing_sleep_3` (~3.02s) vượt đường ngưỡng.
   - Chuyển sang `scan_20261208_160442.json` (`not_detected`) → kiểm tra trạng thái không phát hiện, các điểm nằm sát mốc baseline.
   - Chuyển sang `scan_20261208_160340.json` (dừng sớm 4 quan sát) → xác nhận biểu đồ hiển thị đúng 4 quan sát `error`, không dựng dữ liệu giả.
2. **Lọc bảng, tải xuống và in:**
   - Lọc bảng quan sát theo từng kỹ thuật và mở rộng 1 dòng xem `body_hash` và header đã che `***REDACTED***`.
   - Kiểm tra nút tải JSON/CSV hoạt động và chế độ sáng/tối đổi mượt mà.
3. **Biểu mẫu chạy quét và kiểm tra phạm vi:**
   - Chuyển sang tab **Chạy quét mới**, nhập `http://192.168.2.129/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit` → xác nhận tham số `id` và `Submit` tự động xuất hiện dạng hộp chọn.
   - Nhập URL ngoài phạm vi (`https://example.com/?id=1`) → xác nhận bị từ chối rõ nguyên nhân từ `ScopeError` và dữ liệu biểu mẫu không bị xóa.
4. **Kiểm thử tự động & kiểm tra chất lượng UI:**
   ```bash
   python3 -m unittest discover -s tests -v
   node /home/dohuy/.gemini/config/plugins/unslop-anything/skills/unslop-anything/scripts/detect.js web/static --platform web --json
   ```
