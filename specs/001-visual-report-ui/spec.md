# Feature Specification: Giao diện trực quan & Báo cáo trực quan cho SQli_Scanner

**Feature Branch**: `001-visual-report-ui`

**Created**: 2026-12-18

**Status**: Approved

**Input**: User description: "xây dựng cho t một giao diện trực quan tính năng vừa đủ hiển thị được báo cáo trực quan"

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Xem và phân tích báo cáo quét trực quan (Priority: P1)

Người dùng mở giao diện để xem ngay các kết quả quét đã lưu sẵn trong thư mục báo cáo (`results/`), quan sát đánh giá tổng quan theo hệ 5 trạng thái (`likely`, `potential`, `not_detected`, `inconclusive`, `not_tested`), so sánh các chỉ số baseline và đọc các biểu đồ trực quan phản ánh bằng chứng của 4 nhóm kiểm tra (`error`, `boolean`, `union`, `timing`).

**Why this priority**: Đây là mục tiêu cốt lõi theo yêu cầu người dùng ("hiển thị được báo cáo trực quan") và mang lại giá trị ngay lập tức trên bộ dữ liệu báo cáo thật đã có sẵn mà không cần có máy đích đang bật.

**Independent Test**: Mở giao diện khi thư mục `results/` đã chứa các tệp báo cáo quét hợp lệ; người dùng có thể chọn bất kỳ phiên quét nào, xem thông số baseline, xem biểu đồ độ dài phản hồi và biểu đồ độ trễ kèm đường mốc baseline/ngưỡng cảnh báo, lọc danh sách quan sát theo kỹ thuật và xuất/in báo cáo mà không cần chạy quét mới.

**Acceptance Scenarios**:

1. **Given** thư mục `results/` chứa các báo cáo quét JSON hợp lệ, **When** người dùng mở giao diện, **Then** phiên quét mới nhất được tải tự động kèm danh sách lịch sử các phiên quét khác để chuyển đổi chỉ với một thao tác chọn.
2. **Given** một báo cáo có trạng thái `likely` (như kiểm thử DVWA `sqli`), **When** người dùng xem chi tiết tham số, **Then** giao diện hiển thị rõ trạng thái kèm ký hiệu trực quan không chỉ dựa vào màu sắc, ghi chú độ tin cậy, cảnh báo yêu cầu kiểm chứng thủ công và ma trận tín hiệu của 4 kỹ thuật (`error`, `boolean`, `union`, `timing`).
3. **Given** một báo cáo có các quan sát phản hồi, **When** người dùng xem khu vực biểu đồ trực quan, **Then** giao diện hiển thị biểu đồ độ dài phản hồi so với mốc trung vị baseline và biểu đồ độ trễ phản hồi so với đường trung vị baseline và ngưỡng bất thường timing, giúp nhận diện ngay các ca dị biệt.
4. **Given** người dùng muốn kiểm tra chi tiết từng mẫu thử, **When** người dùng lọc theo kỹ thuật (`error`, `boolean`, `union`, `timing`) hoặc tìm theo mã ca kiểm tra/payload và mở rộng một dòng, **Then** bảng hiển thị đúng payload, mã HTTP, chênh lệch độ dài, độ trễ, mã băm SHA-256 (`body_hash`) và header đã được che giấu (`***REDACTED***`).
5. **Given** người dùng có tệp báo cáo JSON cục bộ nằm ngoài thư mục `results/`, **When** người dùng nạp tệp đó vào giao diện, **Then** giao diện kiểm tra cấu trúc và hiển thị đầy đủ báo cáo trực quan tương tự báo cáo đã lưu, hoặc báo lỗi rõ nguyên nhân nếu tệp không hợp lệ.

---

### User Story 2 - Khởi chạy phiên quét hoặc kiểm tra baseline trực tiếp từ giao diện (Priority: P2)

Người dùng muốn thực hiện một phiên `--dry-run` (đo baseline) hoặc một phiên quét đầy đủ 4 nhóm kiểm tra trực tiếp trên giao diện mà không cần gõ lại lệnh dòng lệnh, đồng thời vẫn giữ nguyên toàn bộ cơ chế kiểm soát phạm vi lab, ngân sách request và bảo vệ cookie phiên.

**Why this priority**: Hoàn thiện vòng đời "tính năng vừa đủ" — cho phép người dùng vừa chạy thử nghiệm trên lab DVWA/Metasploitable 2 vừa xem ngay báo cáo trực quan sau khi quét xong.

**Independent Test**: Nhập URL hợp lệ kèm query string, chọn tham số allowlist được tự động tách từ URL, chọn chế độ `dry-run` hoặc quét đầy đủ, theo dõi tiến độ theo từng giai đoạn và ngân sách request; khi xong, báo cáo mới xuất hiện và mở trực tiếp. Khi nhập URL ngoài phạm vi lab, hệ thống từ chối kèm thông báo nguyên nhân rõ ràng.

**Acceptance Scenarios**:

1. **Given** người dùng mở khu vực chạy quét mới và dán URL có query string (ví dụ `?id=1&Submit=Submit`), **When** URL thay đổi, **Then** giao diện tự động liệt kê các tham số query dưới dạng hộp chọn để người dùng đánh dấu allowlist thay vì phải gõ thủ công.
2. **Given** người dùng chọn chế độ kiểm tra baseline (`dry-run`) cho một URL hợp lệ, **When** người dùng bấm chạy, **Then** giao diện hiển thị kết quả ổn định nền (`is_stable`, `median_time`, `mad_time`, số request đã dùng) mà không ghi đè hoặc tạo báo cáo quét đầy đủ giả.
3. **Given** người dùng chạy quét đầy đủ, **When** tiến trình đang chạy, **Then** giao diện hiển thị giai đoạn hiện tại (`baseline`, `error`, `boolean`, `union`, `timing`), thanh ngân sách request đã sử dụng và cho phép dừng sớm nếu cần; khi hoàn tất, báo cáo mới được mở tự động.
4. **Given** người dùng nhập URL ngoài phạm vi lab hoặc không có trong allowlist, **When** bấm chạy, **Then** hệ thống giữ nguyên dữ liệu đã nhập trên biểu mẫu và hiển thị thông báo lỗi cụ thể (nguyên nhân và gợi ý khắc phục).

---

### User Story 3 - Xuất dữ liệu, in báo cáo và sử dụng thuận tiện trên nhiều ngữ cảnh (Priority: P3)

Người dùng cần tải xuống tệp báo cáo JSON/CSV gốc, in hoặc lưu PDF báo cáo trực quan phục vụ nộp bài/báo cáo lab, chuyển đổi giao diện sáng/tối phù hợp môi trường làm việc, và thao tác tốt bằng bàn phím hoặc màn hình nhỏ hơn.

**Why this priority**: Nâng cao tính thực dụng trong bối cảnh thực hành phòng lab và viết báo cáo môn học/đồ án mà không làm phình tính năng.

**Independent Test**: Từ màn hình báo cáo, người dùng có thể tải tệp JSON/CSV tương ứng, gọi lệnh in với bố cục in gọn sạch, chuyển đổi chế độ sáng/tối và di chuyển qua các điều khiển bằng phím Tab mà vẫn thấy rõ viền focus.

**Acceptance Scenarios**:

1. **Given** người dùng đang xem một báo cáo đã lưu, **When** bấm tải JSON hoặc tải CSV, **Then** trình duyệt tải đúng tệp báo cáo tương ứng (đã che header và vô hiệu hóa CSV Formula Injection).
2. **Given** người dùng bấm nút in báo cáo, **When** mở bản xem trước in, **Then** thanh điều hướng và khung chọn lịch sử được ẩn gọn để tập trung vào phần tổng hợp baseline, kết luận tham số và biểu đồ trực quan.
3. **Given** người dùng chuyển đổi giữa giao diện sáng và tối hoặc thu phóng trình duyệt đến 200%, **When** quan sát toàn bộ màn hình, **Then** văn bản, trạng thái và biểu đồ vẫn rõ ràng, không tràn ngang và không mất nội dung.

---

### Edge Cases

- **Thư mục `results/` trống hoặc chưa có báo cáo nào:** Hiển thị trạng thái trống rõ ràng giải thích rằng chưa có phiên quét nào trong `results/`, kèm hai lối hành động trực tiếp là "Chạy phiên quét đầu tiên" và "Mở tệp JSON cục bộ".
- **Báo cáo bị dừng sớm do chạm trần ngân sách (`MAX_REQUESTS_PER_SCAN`):** Ví dụ báo cáo chỉ có 4 quan sát `error` và không có `boolean`/`union`/`timing` (như `scan_20261208_160340.json`), các biểu đồ vẫn hiển thị trung thực số quan sát thực có và ghi chú rõ kỹ thuật nào chưa chạy thay vì vẽ số 0 giả.
- **Tham số có trạng thái `not_detected` hoặc `inconclusive` hoặc `not_tested`:** `evidence_summary` có thể rỗng `{}` hoặc thiếu nhánh `timing`/`union`/`boolean`; giao diện phải hiển thị nhất quán từng trạng thái mà không phát sinh lỗi hiển thị.
- **Tệp JSON bị hỏng hoặc không đúng cấu trúc báo cáo:** Trả về lỗi cụ thể cho người dùng, giữ nguyên màn hình hiện tại và không làm treo giao diện.
- **Bảo mật cookie phiên:** Giao diện chỉ cho phép chọn hoặc nhập đường dẫn tệp cookie trên máy cục bộ, tuyệt đối không hiển thị nội dung cookie hoặc trả nội dung cookie ra API/nhật ký.
- **Đường dẫn tệp báo cáo độc hại (Path Traversal):** Khi truy vấn báo cáo theo tên tệp, hệ thống chỉ cho phép đọc tệp `.json`/`.csv` hợp lệ nằm trực tiếp trong thư mục `results/`.
- **Mất kết nối tới máy chủ cục bộ hoặc lỗi nạp API:** Hiển thị trạng thái lỗi rõ ràng kèm nút thử lại, không ngụy trang lỗi mạng thành trạng thái "chưa có dữ liệu".

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: Hệ thống MUST cung cấp danh sách toàn bộ báo cáo quét JSON hiện có trong thư mục đầu ra (`results/`), sắp xếp mới nhất lên đầu, kèm thông tin tóm tắt: thời gian quét, đường dẫn đích (nếu có trong quan sát), các tham số kèm trạng thái phân loại và tổng số quan sát.
- **FR-002**: Hệ thống MUST hiển thị báo cáo chi tiết cho phiên quét đang chọn gồm: thông số baseline (`is_stable`, `is_dynamic`, `median_time`, `mad_time`, `max_time`, `median_response_length`, `status_codes`, `similarity_scores`), kết luận phân loại 5 trạng thái cho từng tham số, danh sách `confidence_notes` và bảng tóm tắt bằng chứng 4 kỹ thuật (`new_errors`, `boolean`, `union`, `timing`).
- **FR-003**: Hệ thống MUST hiển thị ít nhất hai biểu đồ trực quan sinh từ dữ liệu thực của báo cáo: (a) biểu đồ so sánh độ dài phản hồi (`response_length`) của từng quan sát với đường chuẩn `baseline.median_response_length`, và (b) biểu đồ độ trễ phản hồi (`response_time`) của từng quan sát so với đường `baseline.median_time` và ngưỡng bất thường timing (`threshold`).
- **FR-004**: Hệ thống MUST cung cấp bảng đối chứng chi tiết toàn bộ quan sát với bộ lọc theo kỹ thuật (`all`, `error`, `boolean`, `union`, `timing`), tìm kiếm nhanh theo `test_id`/payload và khả năng mở rộng từng dòng để xem `url`, `baseline_reference`, `body_hash`, `evidence` và `headers` đã che giấu.
- **FR-005**: Hệ thống MUST cho phép người dùng nạp một tệp báo cáo JSON cục bộ từ trình duyệt để xem báo cáo trực quan ngay lập tức mà không cần sao chép thủ công vào `results/`.
- **FR-006**: Hệ thống MUST cho phép người dùng chạy chế độ `dry-run` (chỉ kiểm tra baseline) hoặc quét đầy đủ ngay trên giao diện bằng cách tái sử dụng nguyên vẹn pipeline cốt lõi của `SQli_Scanner` (`scope`, `parser`, `requester`, `baseline`, `checks`, `detector`, `report`) mà không nới lỏng quy tắc phạm vi lab.
- **FR-007**: Hệ thống MUST tự động phân tích query string của URL nhập vào để đề xuất danh sách tham số allowlist, cho phép chọn/nhập đường dẫn tệp cookie cục bộ (không hiển thị nội dung cookie), và tùy chỉnh ngân sách cơ bản (`max_requests`, `delay`, `timeout`).
- **FR-008**: Trong lúc phiên quét đang chạy, hệ thống MUST cập nhật trạng thái tiến trình (giai đoạn hiện tại, số request đã gửi trên tổng ngân sách, thông báo trạng thái) và cho phép người dùng gửi yêu cầu hủy phiên quét đang chạy.
- **FR-009**: Hệ thống MUST cho phép tải xuống trực tiếp tệp JSON và tệp CSV tương ứng của báo cáo đã lưu, đồng thời hỗ trợ in báo cáo trực quan gọn gàng.
- **FR-010**: Hệ thống MUST đồng bộ báo cáo đang xem và chế độ màn hình với URL của trình duyệt để nút Back/Forward và mở liên kết hoạt động đúng, hỗ trợ chế độ Sáng/Tối và đạt chuẩn khả năng truy cập cơ bản (điều khiển ngữ nghĩa, focus rõ ràng, không chỉ dùng màu sắc để biểu đạt trạng thái, hoạt động hoàn toàn ngoại tuyến).
- **FR-011**: Hệ thống MUST chỉ lắng nghe cục bộ (`127.0.0.1` mặc định), chặn truy cập tệp ngoài thư mục `results/` và bảo vệ tuyệt đối thông tin nhạy cảm (`cookie.txt`, header nhạy cảm).

### Key Entities

- **ScanReportSummary**: Thông tin tóm tắt của một tệp báo cáo trong `results/` (tên tệp, dấu thời gian tạo, đích quét trích từ quan sát, trạng thái ổn định baseline, danh sách cặp tham số–trạng thái, tổng số quan sát, cờ có tệp CSV đi kèm).
- **ScanReportDetail**: Nội dung đầy đủ của một báo cáo quét JSON theo đúng hợp đồng hiện có (`generated_at`, `baseline`, `summaries[]` với `evidence_summary` và `observations[]`).
- **ScanJob**: Đại diện cho một phiên chạy `dry-run` hoặc quét đầy đủ được khởi tạo từ giao diện (mã phiên, chế độ, URL đích, allowlist, tiến trình giai đoạn, số request đã dùng/ngân sách, nhật ký ngắn, trạng thái `running`/`completed`/`failed`/`cancelled`, kết quả baseline hoặc tên tệp báo cáo vừa xuất).
- **ScopePolicySnapshot**: Thông tin chỉ đọc về cấu hình phạm vi an toàn đang hiệu lực (`ALLOWED_SCHEMES`, `ALLOWED_PORTS`, `ALLOWED_CIDRS`, `ALLOW_LOOPBACK`, `MAX_REQUESTS_PER_SCAN`, `REQUEST_DELAY`, `TIMEOUT`) để hiển thị trung thực cho người dùng.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Người dùng mở giao diện và thấy ngay báo cáo trực quan đầy đủ (kết luận tham số, thông số baseline và 2 biểu đồ) từ dữ liệu sẵn có trong dưới 2 giây mà không cần kết nối Internet.
- **SC-002**: Người dùng có thể phân biệt trực quan sự khác biệt giữa phiên quét `likely` và `not_detected` (qua trạng thái, biểu đồ độ dài phản hồi và biểu đồ độ trễ) trong vòng 10 giây quan sát.
- **SC-003**: 100% kiểm thử đơn vị hiện có (35 test) và các kiểm thử mới cho lớp máy chủ/báo cáo đều vượt qua hoàn toàn ngoại tuyến.
- **SC-004**: Giao diện đạt 0 lỗi cấu trúc/khả năng truy cập nghiêm trọng trên công cụ kiểm tra tự động (`unslop-anything` detector), hoạt động không tràn ngang ở độ rộng 375px đến 1920px và rõ ràng ở cả chế độ Sáng lẫn Tối.
- **SC-005**: Không có dữ liệu nhạy cảm nào (nội dung tệp cookie hoặc header nhạy cảm chưa che) bị lộ qua giao diện hay API; mọi yêu cầu quét ngoài phạm vi lab đều bị chặn 100% bởi `core/scope.py`.

## Assumptions

- Giao diện phục vụ người dùng chạy cục bộ trên máy thực hành lab (Kali Linux / Ubuntu / máy cá nhân) cùng môi trường Python 3.10+ đã cài sẵn của `SQli_Scanner`.
- Không yêu cầu cài thêm thư viện Python ngoài `requests` đã có sẵn để đảm bảo triển khai tức thì trong môi trường lab cô lập không có Internet.
- Chỉ hỗ trợ tối đa một phiên quét đang chạy tại một thời điểm (phù hợp triết lý gửi tuần tự, kiểm soát tải trên máy lab của V1).
- Giao diện ưu tiên tiếng Việt tự nhiên kết hợp giữ nguyên các thuật ngữ kỹ thuật chuyên ngành (`baseline`, `MAD`, `likely`, `potential`, `not_detected`, `inconclusive`, `not_tested`, `payload`, `body_hash`, `dry-run`) đồng bộ với `README.md` và báo cáo dự án.
