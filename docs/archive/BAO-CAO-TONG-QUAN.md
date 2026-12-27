# WebProof: báo cáo tổng quan để hiểu dự án

> Viết ngày 21/12/2026, dựa trên code hiện tại và kết quả lần quét hoàn chỉnh gần nhất (`output/results_20261220_102620.json`).
> Tài liệu này giải thích ý tưởng và luồng xử lý, không chứa payload.

## 1. Dự án làm gì?

WebProof kiểm thử bảo mật tự động cho website **được phép quét**. Bạn đưa vào một địa chỉ web, tool trả ra báo cáo các lỗ hổng.

Điểm khác biệt của đề tài là **tầng xác minh**. Scanner thông thường thấy dấu hiệu lạ là báo lỗi, nên hay báo nhầm (false positive). WebProof tách làm hai bước:

1. **Detector (nghi ngờ):** tìm dấu hiệu bất thường.
2. **Verifier (xác minh):** thử lại bằng một phép kiểm tra độc lập, có bằng chứng thì mới ghi `verified`.

Phép kiểm tra độc lập đó gọi là **oracle**. Ví dụ với XSS: Detector chỉ thấy dữ liệu nhập bị in lại trên trang, còn Verifier mở trình duyệt thật để xem mã có chạy hay không.

## 2. Sơ đồ hệ thống

```
  Người dùng (trình duyệt)
        |  http://localhost:5001
        v
+--------------------------------- Docker: webproof-net ---------+
|                                                                |
|  +------------------+   điều khiển   +----------------------+  |
|  | webproof         |--------------->| zap                  |  |
|  | Dashboard+Engine |                | tìm trang (crawler)  |  |
|  +------------------+                +----------------------+  |
|     |            |                              |              |
|     | hỏi/đáp    | gửi request kiểm tra         | duyệt trang  |
|     v            v                              v              |
|  +--------+   +-------------------------------------------+    |
|  | ollama |   | dvwa: website mục tiêu, cố ý có lỗ hổng   |    |
|  | (LLM)  |   +-------------------------------------------+    |
|  +--------+                                                    |
+----------------------------------------------------------------+
        |
        v
   thư mục output/: JSON + HTML
```

| Container | Vai trò |
|---|---|
| `webproof` | Bộ não: giao diện web và toàn bộ logic quét |
| `zap` | OWASP ZAP, dùng để tìm trang và lấy cảnh báo bề mặt |
| `ollama` | Chạy mô hình `qwen2.5:3b` ngay trên máy, dữ liệu không ra ngoài |
| `dvwa` | Website tập luyện, là mục tiêu quét |

## 3. Luồng đi từ đầu đến kết quả

```
[1] Bấm quét -> [2] Trinh sát -> [3] Đăng nhập -> [4] Tìm trang
                                                       |
[8] Báo cáo <- [7] LLM viết <- [6] Verifier <- [5] Detector
```

| Bước | Việc xảy ra | Kết quả đưa sang bước sau | File |
|---|---|---|---|
| 1. Bắt đầu | Dashboard nhận target, scope, chế độ quét | `ScanConfig` | `dashboard/app.py` |
| 2. Trinh sát | Xem IP, cổng, công nghệ, cookie của mục tiêu | Thông tin nền cho báo cáo | `recon.py` |
| 3. Đăng nhập | Gửi form login, giữ cookie, đặt mức bảo mật DVWA | `Session` | `auth.py` |
| 4. Tìm trang | ZAP đăng nhập bằng Firefox rồi đi theo các link; tool đọc form trên từng trang | Danh sách `InjectionPoint` | `zap_client.py` |
| 5. Phát hiện | Kiểm tra từng điểm với 22 mục đang bật | `Finding` trạng thái `suspected` | `scanner.py` |
| 6. Xác minh | Chạy oracle riêng cho từng nghi ngờ | `verified` hoặc `unconfirmed` | `verifier.py` |
| 7. LLM | Viết mô tả, cách sửa, tóm tắt | Văn bản cho báo cáo | `llm_interface.py` |
| 8. Xuất | Chấm CVSS và ghi file | JSON và HTML | `reporter.py` |

`engine.py` nối bước 2 đến 6. Dashboard gọi bước 7 và 8 sau khi engine xong.

**Injection point là gì?** Là một ô nhập liệu cụ thể trên một trang. Trang có 2 ô thì tính là 2 điểm.

**Scope guard** (`http_client.py`): request kiểm tra của Detector và Verifier đi qua đây. Nó chặn địa chỉ ngoài phạm vi cho phép và giới hạn tốc độ. ZAP và trình duyệt là luồng riêng, được giới hạn bằng cấu hình scope riêng.

## 4. Ví dụ theo chân một điểm

Trang XSS của DVWA có ô `name`:

1. ZAP tìm ra trang; tool đọc form và ghi nhận điểm `name`.
2. Detector gửi một chuỗi đánh dấu vô hại và thấy nó được in lại, nên ghi `suspected`.
3. Verifier mở trình duyệt và kiểm tra mã có thực thi không.
4. Có thì ghi `verified`, không thì ghi `unconfirmed`.
5. Nếu `verified`: chấm CVSS, LLM viết tác hại và cách sửa.

## 5. Ý nghĩa các trạng thái

| Trạng thái | Nghĩa | Có điểm CVSS? |
|---|---|---|
| `verified` | Oracle đã xác nhận | Có |
| `observed` | Quan sát trực tiếp được, ví dụ thiếu header | Có, nếu loại lỗi có mẫu CVSS |
| `suspected` | Có dấu hiệu nhưng chưa có oracle, ví dụ CSRF | Không |
| `unconfirmed` | Đã thử xác minh nhưng không có bằng chứng | Không |
| `refuted` | Đã chứng minh là báo nhầm | Không |

**CVSS** là thang điểm nghiêm trọng 0 đến 10. Tool lấy vector mẫu theo loại lỗi rồi tính bằng thư viện, **LLM không chấm điểm này**.

## 6. LLM làm gì, prompt và đầu ra là gì?

Nguyên tắc: **LLM không quyết định lỗi có thật hay không.** Việc đó thuộc về Verifier.

Mọi lần gọi đều kèm một *system prompt* chung, đại ý: "Bạn là chuyên gia kiểm thử cấp cao viết báo cáo chuyên nghiệp; chính xác, có thể hành động; không bịa ra finding; viết tiếng Anh". Nhiệt độ là 0,3 để câu trả lời ít ngẫu nhiên.

| # | Tác vụ | Prompt đưa vào | Yêu cầu đầu ra | Dạng |
|---|---|---|---|---|
| 1 | Tác hại | Một finding `verified`: loại, URL, tham số, bằng chứng, CVSS, CWE | 3-4 câu: kẻ tấn công làm được gì, dữ liệu nào bị ảnh hưởng, leo thang, thiệt hại | Văn bản |
| 2 | Cách sửa | Loại lỗi, CWE, WSTG, bằng chứng | 4-6 gạch đầu dòng, ưu tiên cách hiệu quả nhất | Văn bản |
| 3 | Tóm tắt điều hành | Số liệu tổng và 10 finding đầu | 2-3 đoạn cho quản lý: mức rủi ro, lỗi chính, sửa gì trước | Văn bản |
| 4 | Phân tích mẫu chung | Tối đa 20 finding rút gọn | `clusters`, `hotspots`, `missing_defenses` | JSON |
| 5 | Chuỗi rủi ro | Tối đa 15 finding rút gọn | `chains`: tên, các bước, tác động, khả năng | JSON |
| 6 | Tương quan mức độ | Tối đa 15 finding kèm điểm | `adjustments`: mức cũ, mức đề xuất, lý do | JSON |
| 7 | Gợi ý dữ liệu kiểm tra | Bối cảnh một điểm | Danh sách, được lọc an toàn trước khi dùng | Danh sách |

- Tác vụ 1 và 2 chạy một lần cho **mỗi** finding `verified`. Tác vụ 3 đến 6 chạy một lần cho cả báo cáo.
- Tác vụ 7 chỉ chạy khi một điểm không có finding nào từ cách kiểm tra thường.
- Ollama không chạy được thì tool dùng câu mẫu viết sẵn, báo cáo vẫn được tạo.

**Đầu ra thật**, trích tóm tắt của lần quét 20/12:

> This penetration test revealed a **medium risk** security posture for the target application hosted at http://dvwa:80...

**Chất lượng thực tế, cần đọc lại trước khi nộp:**

- Tóm tắt ghi "medium risk" và không nhắc 3 finding mức Critical trong cùng báo cáo. Một nguyên nhân khả dĩ là prompt chỉ đưa 10 finding đầu, không sắp theo mức nghiêm trọng.
- Phần cách sửa lỗi Host Header gợi ý một header không liên quan (`X-Frame-Options`).

## 7. File kết quả

| File | Nội dung |
|---|---|
| `output/results.json` | Kết quả mới nhất, đầy đủ nhất |
| `output/results.html` | Báo cáo để đọc |
| `output/results_<thời gian>.json` | Bản lưu lịch sử |
| `output/checkpoint.json` | Chỉ có số điểm đã xong, không chứa finding |

Kết quả tác vụ 4, 5, 6 hiện **chỉ nằm trong JSON**, báo cáo HTML chưa hiển thị.

## 8. Tình trạng hiện tại

Lần quét hoàn chỉnh gần nhất có 103 finding: 12 `verified`, 6 `suspected`, 13 `unconfirmed`, 72 `observed`.

**Không nên dùng số 12 này làm kết quả đồ án.** 9 trong 12 là báo nhầm trên các trang XSS (command injection, open redirect, IDOR, mỗi loại 3). Verifier đã được sửa cho cả ba loại, nhưng **chưa có lần quét hoàn chỉnh nào sau khi sửa**.

| Hạn chế | Ảnh hưởng |
|---|---|
| Chưa có số liệu sau khi sửa | Chưa kết luận được tầng xác minh giảm báo nhầm bao nhiêu |
| Verifier chưa bao giờ trả về `refuted` | Ô "False Positives Filtered" luôn bằng 0; báo nhầm bị loại nằm ở `unconfirmed` |
| Finding chỉ được ghi khi quét xong | Đứt giữa chừng là mất hết, như lần quét tối 20/12 |
| Nút dừng chỉ đổi trạng thái | Luồng quét nền vẫn chạy tiếp |
| Còn danh sách trang DVWA viết sẵn trong bước tìm trang | Cần gỡ để chứng minh tool dùng được cho website khác |

## 9. Tóm tắt để thuyết trình

> WebProof tự tìm các trang và ô nhập liệu của website, kiểm tra 22 nhóm lỗ hổng, rồi xác minh lại từng nghi ngờ bằng bằng chứng trước khi báo cáo. LLM chạy nội bộ chỉ giúp diễn giải kết quả, không quyết định đúng sai.

## 10. Thứ tự đọc code

`models.py` (các kiểu dữ liệu) → `engine.py` (luồng chính) → `zap_client.py` → `scanner.py` → `verifier.py` → `reporter.py` → `llm_interface.py`
