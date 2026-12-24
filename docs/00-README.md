# WebProof — Tài liệu kiến trúc

**WebProof** = Hệ thống kiểm thử xâm nhập web tự động, có **tầng xác minh** để giảm false positive. Mục tiêu dài hạn: **tool pentest dùng được trong engagement thật** (được cho phép), không chỉ nghiên cứu — xem `12-tu-lab-ra-thuc-te.md`. Phát hiện lỗ hổng → gửi PoC chứng minh → chỉ báo cáo lỗi đã verified. Kèm tầng LLM (đề xuất payload + viết báo cáo) bị oracle kiểm soát.

> Bộ tài liệu này để **hai người trong đội đọc và cùng code**. Chưa viết code bản thật; prototype ở `/mnt/project-files/webproof/` chỉ để tham khảo và lấy ảnh nộp sơ tuyển.

---

## Đọc theo thứ tự

| File | Nội dung | Dành cho |
|---|---|---|
| **00-README** (file này) | Tổng quan, nhật ký quyết định, thuật ngữ | đọc đầu tiên |
| **01-kien-thuc-nen** | Nền tảng: SQLi/XSS, phát hiện vs xác minh, oracle, FP, crawler, LLM, so sánh tool | hiểu bài toán |
| **02-kien-truc-he-thong** | Kiến trúc 4 tầng xử lý + 5 lớp hạ tầng, chức năng từng khối, oracle, ranh giới an toàn (có 2 sơ đồ) | hiểu tổng thể |
| **03-vi-sao-kaya-chia-script-zap** | Phân tích cách Kaya chia script/ZAP và chỗ sai | đối chiếu bài gốc |
| **04-danh-muc-kiem-thu** | 20 mục kiểm thử, mục con từng mục, đối chiếu OWASP Top 10:2025 | biết test cái gì |
| **05-so-sanh-crawler-zap-katana** | So ZAP vs Katana, chốt dùng ZAP | quyết định crawler |
| **06-ke-hoach-danh-gia** | Cách đo (benchmark, chỉ số, cấu hình C0–C3), số test case mỗi mục | làm phần số liệu |
| **07-verifier-20-muc** | Thuật toán phát hiện + oracle xác minh từng mục | code Verifier |
| **08-so-payload-moi-muc** | Số payload mỗi mục, nguồn payload, cách nạp | code Payload |
| **09-dac-ta-module-va-interface** | Module, interface, data model, config, cấu trúc thư mục, tech stack | **bản thiết kế để code** |
| **10-lo-trinh** | Mốc thời gian, chia việc 2 người, ưu tiên | lập kế hoạch |
| **11-auth** | Đăng nhập, quản lý phiên, 2 phiên cho IDOR, ca DVWA/Juice Shop | code Auth |
| **12-tu-lab-ra-thuc-te** | Yêu cầu để dùng trong engagement thật: scope, non-destructive, auth nâng cao, báo cáo, deploy | hướng dài hạn |
| **13-reporter-va-cvss** | Reporter: chấm CVSS v3.1 chuẩn (thay công thức tự chế Kaya), chỉ chấm verified, LLM viết impact + cách sửa, định dạng xuất, schema results.json | code Reporter |
| **15-co-so-du-lieu** | SQLite: vì sao cần, ranh giới cái gì vào DB cái gì ở file, sơ đồ quan hệ 5 bảng, script nhập báo cáo cũ, dashboard dùng tới đâu | code DB |
| **16-thiet-lap-may-pc-o-nha** | Dựng WebProof trên máy PC ở nhà: cần tải gì, chia RAM/CPU cho WSL2, GPU 6 GB và chọn model LLM, remote desktop qua Tailscale, luồng laptop→PC | khi đổi máy chạy |
| **so-do-kien-truc.png** | Sơ đồ 4 tầng xử lý — luồng một lần quét (nguồn: `.src.html`) | nhìn luồng |
| **so-do-ha-tang.png** | Sơ đồ hạ tầng — 5 lớp phần mềm + 4 container Docker (nguồn: `.src.html`) | nhìn triển khai |

**Người mới vào đọc:** 00 → 02 → 09 là đủ để bắt đầu. Cần chi tiết mục nào thì mở 04/07/08.

---

## Điểm mới (novelty) — nói đúng, đừng nói quá
"Xác minh tự động để giảm FP" **không mới tuyệt đối** (Invicti thương mại đã làm, sqlmap làm cho SQLi). Novelty của WebProof là:
1. Mã nguồn mở, **kiến trúc tách lớp Detector → Verifier**, oracle cắm được cho nhiều lớp lỗi, có trạng thái `refuted` minh bạch + bằng chứng đi kèm từng finding.
2. **LLM đề xuất, oracle phán quyết** — khác add-on LLM của ZAP để LLM tự chấm.
3. **Đo bằng precision/recall trên benchmark có nhãn** — thứ Kaya không làm.

---

## Nhật ký quyết định (cập nhật khi chốt thêm)

| Ngày | Quyết định |
|---|---|
| 16/12 | Phạm vi làm sâu bán kết: **chỉ SQLi + XSS** |
| 16/12 | Danh mục **20 mục** (16 Kaya − 3 loại + 7 thêm theo OWASP 2025) |
| 16/12 | Chia việc: **WebProof làm sâu 11 mục, ZAP quét bề mặt 8 mục**; không chồng lấn bằng cách tắt rule ZAP trùng |
| 16/12 | Loại khỏi phạm vi: Privilege Escalation, MitM, DoS |
| 16/12 | Crawler: **chỉ dùng ZAP** (Spider + Client Spider), không Katana, không nguồn phụ |
| 17/12 | Đánh giá 2 tầng: A đo sâu (precision/recall cho SQLi/XSS trên Benchmark), B đo độ phủ (cả 20 mục) |
| 17/12 | Payload: **nạp từ bộ ngoài** (SecLists, PayloadsAllTheThings, FuzzDB, sqlmap, tplmap), không viết tay |
| 17/12 | Thư mục dự án trên máy (Windows): `D:\HUTECH\thaybao\WebProof` |
| 17/12 | Headless browser: **Selenium**; LLM: **Ollama** (local, chọn model sau, bán kết tạm tắt); HTTP client: **httpx** (HTTP/2) |
| 17/12 | Ngôn ngữ chính: **Python** (đã chốt; Rust không hợp vì tool nghẽn I/O không nghẽn CPU) |

**Còn mở:** OOB listener (tự viết/interactsh, pha sau).

---

## Thuật ngữ

| Từ | Nghĩa |
|---|---|
| Detector (phát hiện) | Bắn probe rẻ để sinh *ứng viên* lỗ hổng, chấp nhận báo nhầm |
| Verifier (xác minh) | Gửi PoC để *chứng minh* lỗ hổng là thật, giảm false positive |
| Oracle | Quy tắc phán định đúng/sai cho một lần thử, phải xác định và không trùng hợp được |
| PoC (proof-of-concept) | Payload có kết quả đoán trước được, dùng để chứng minh |
| False positive (FP) | Báo lỗi nhưng không có lỗi. Precision đo cái này |
| False negative (FN) | Có lỗi mà không báo. Recall đo cái này |
| Precision | TP/(TP+FP): báo ra có bao nhiêu đúng |
| Recall (TPR) | TP/(TP+FN): lỗi thật bắt được bao nhiêu |
| Injection point (điểm chèn) | Một tham số của một request, chỗ để thử payload |
| Marker / nonce | Chuỗi ngẫu nhiên duy nhất, để oracle không bị trùng hợp |
| OOB (out-of-band) | Lỗ hổng tự gọi ra server ngoài; cần listener nghe callback |
| ZAP | OWASP ZAP, DAST mã nguồn mở; mình dùng làm crawler + quét bề mặt |
| Client Spider | Crawler SPA của ZAP (≥ 2.16): mở trình duyệt thật, theo dõi DOM |
| DAST | Quét bảo mật động (chạy app thật và gửi request) |
| WSTG | OWASP Web Security Testing Guide — quy trình kiểm thử chuẩn |
