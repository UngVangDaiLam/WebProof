# WebProof — Bộ tài liệu

**WebProof** = hệ thống kiểm thử xâm nhập web tự động, có **tầng xác minh** để giảm báo
động giả. Phát hiện lỗ hổng → gửi PoC chứng minh → chỉ báo cáo lỗi đã `verified`. Tầng LLM
(đề xuất payload + viết báo cáo) bị oracle kiểm soát, không bao giờ tự kết luận lỗi.
Mục tiêu dài hạn: **dùng được trong engagement thật** (có văn bản cho phép), không chỉ
nghiên cứu — xem [`12-tu-lab-ra-thuc-te.md`](12-tu-lab-ra-thuc-te.md).

> **Trạng thái 27/12/2026:** kiến trúc đã **chốt**, code đã chạy thật trên 3 lab
> (DVWA, bWAPP, Juice Shop). Giai đoạn hiện tại là **sửa lỗi** phát hiện từ log quét thật.

---

## Đọc cái nào trước

**Chỉ cần hiểu hệ thống, hoặc cần tài liệu đem đi báo cáo:** đọc
[`02-kien-truc-he-thong.md`](02-kien-truc-he-thong.md). File đó đứng một mình, có sơ đồ
tổng thể, sơ đồ chi tiết từng tầng, ERD và bảng tra nhanh.

**Sắp sửa code:** đọc `02` → [`14-nhat-ky-loi-va-sua.md`](14-nhat-ky-loi-va-sua.md)
(mỗi mục có "Lưu ý tránh đè" — đọc trước khi đụng vào `verifier.py`/`http_client.py`).

---

## Tài liệu đang dùng

### Lõi — đọc theo thứ tự này

| File | Nội dung | Khi nào mở |
|---|---|---|
| **[02-kien-truc-he-thong](02-kien-truc-he-thong.md)** ★ | **Tài liệu kiến trúc chính thức.** 4 tầng xử lý, 5 lớp mã nguồn, sơ đồ từng tầng, ERD, vòng đời một phát hiện, ranh giới an toàn, bảng tra nhanh | Đọc đầu tiên. Đem đi báo cáo |
| **[14-nhat-ky-loi-va-sua](14-nhat-ky-loi-va-sua.md)** ★ | 49 lỗi đã gặp khi quét thật: nguyên nhân gốc → cách sửa → test bảo vệ → **"Lưu ý tránh đè"** | Trước mọi lần sửa bug |
| [01-kien-thuc-nen](01-kien-thuc-nen.md) | Nền tảng: SQLi/XSS, phát hiện vs xác minh, oracle, FP/FN, precision/recall | Người mới vào đề tài |

### Tham chiếu từng phần

| File | Nội dung |
|---|---|
| [04-danh-muc-kiem-thu](04-danh-muc-kiem-thu.md) | 22 mục kiểm thử, mục con từng mục, đối chiếu OWASP Top 10:2025 |
| [07-verifier-20-muc](07-verifier-20-muc.md) | Thuật toán phát hiện + oracle xác minh **từng mục** |
| [11-auth](11-auth.md) | Đăng nhập, quản lý phiên, 2 phiên cho IDOR, ca DVWA/Juice Shop |
| [13-reporter-va-cvss](13-reporter-va-cvss.md) | Chấm CVSS v3.1 chuẩn, LLM viết impact/cách sửa, schema `results.json` |
| [15-co-so-du-lieu](15-co-so-du-lieu.md) | SQLite: ranh giới cái gì vào DB, cách dùng, dashboard đọc tới đâu (ERD ở `02`) |
| [17-mo-rong-be-mat-tan-cong-than](17-mo-rong-be-mat-tan-cong-than.md) | Điểm chèn thân XML/JSON (XXE, NoSQL) |
| [WEBPROOF-FULL-GUIDE](WEBPROOF-FULL-GUIDE.md) | Sổ tay tra cứu chi tiết từng module: tham số, kỹ thuật dò, công thức, lệnh |

### Vận hành

| File | Nội dung |
|---|---|
| [12-tu-lab-ra-thuc-te](12-tu-lab-ra-thuc-te.md) | Yêu cầu để dùng trong engagement thật: scope, non-destructive, báo cáo |
| [16-thiet-lap-may-pc-o-nha](16-thiet-lap-may-pc-o-nha.md) | Dựng hệ thống trên máy mới: RAM/CPU cho WSL2, GPU 6 GB, chọn model LLM, remote qua Tailscale |
| [18-ban-giao-cho-cong-su](18-ban-giao-cho-cong-su.md) | Bàn giao việc cho người khác làm cùng |

### Lưu trữ

[`archive/`](archive/) — tài liệu giai đoạn thiết kế (16–21/12): phản biện bài báo Kaya, so
sánh crawler, kế hoạch đánh giá, đặc tả module, lộ trình, quy trình điều phối cũ.
**Không xoá** — khoá luận và buổi bảo vệ cần chứng minh *vì sao* chọn phương án này. Xem
[`archive/README.md`](archive/README.md).

---

## Điểm mới — nói đúng mức

"Xác minh tự động để giảm FP" **không mới tuyệt đối** (Invicti thương mại đã làm, `sqlmap`
làm cho riêng SQLi). Đóng góp của WebProof:

1. Mã nguồn mở, **kiến trúc tách lớp Detector → Verifier**, oracle cắm thêm được cho nhiều
   lớp lỗi, có trạng thái `refuted` minh bạch kèm bằng chứng đi theo từng phát hiện.
2. **LLM đề xuất, oracle phán quyết** — khác hẳn add-on LLM để chính mô hình tự chấm.
3. **Đo bằng precision/recall trên benchmark có nhãn** — thứ bài báo gốc không làm.

---

## Nhật ký quyết định

| Ngày | Quyết định |
|---|---|
| 16/12 | Danh mục kiểm thử: **22 mục** (16 của Kaya − 3 loại + 7 thêm theo OWASP 2025) |
| 16/12 | Loại khỏi phạm vi: Privilege Escalation, MitM, DoS |
| 16/12 | **WebProof làm sâu, ZAP quét bề mặt**; không chồng lấn bằng cách tắt rule active-scan của ZAP |
| 16/12 | Crawler: **chỉ dùng ZAP** (Spider + Client Spider), không Katana |
| 17/12 | Payload **nạp từ bộ ngoài** (SecLists, PayloadsAllTheThings, FuzzDB, sqlmap, tplmap), không viết tay |
| 17/12 | Headless browser **Selenium**; LLM **Ollama** cục bộ; HTTP client **httpx** (HTTP/2) |
| 17/12 | Ngôn ngữ **Python** (tool nghẽn I/O, không nghẽn CPU) |
| 17/12 | Bỏ quy trình Codex → **Claude viết code**, Hiệp/thầy review phần nhạy cảm |
| 23/12 | Thêm **SQLite** cho lịch sử quét; phần nặng (request/response, ảnh) vẫn ở file |
| 24/12 | LLM đổi `gemma2:9b` → **`qwen2.5:3b`** (vừa 6 GB VRAM, không phải offload sang CPU) |
| 27/12 | **Chốt kiến trúc.** Chuyển sang giai đoạn sửa lỗi; gộp + lưu trữ bộ tài liệu |

---

## Thuật ngữ

| Từ | Nghĩa |
|---|---|
| Detector (phát hiện) | Bắn probe rẻ để sinh *ứng viên* lỗ hổng, chấp nhận báo nhầm |
| Verifier (xác minh) | Gửi PoC để *chứng minh* lỗ hổng là thật, giảm báo động giả |
| Oracle | Quy tắc phán định đúng/sai cho một lần thử; phải xác định và không trùng hợp được |
| PoC | Payload có kết quả đoán trước được, dùng để chứng minh |
| False positive (FP) | Báo lỗi nhưng không có lỗi. **Precision** đo cái này |
| False negative (FN) | Có lỗi mà không báo. **Recall** đo cái này |
| Precision | TP/(TP+FP): báo ra có bao nhiêu phần đúng |
| Recall (TPR) | TP/(TP+FN): lỗi thật bắt được bao nhiêu phần |
| Injection point (điểm chèn) | Một tham số của một request — chỗ để thử payload |
| Marker / nonce | Chuỗi ngẫu nhiên duy nhất, để oracle không bị trùng hợp |
| OOB (out-of-band) | Lỗ hổng khiến target tự gọi ra server ngoài; cần listener nghe callback |
| ZAP | OWASP ZAP — dùng làm crawler + quét bề mặt, **không** cho tấn công chủ động |
| Client Spider | Crawler SPA của ZAP (≥ 2.16): mở trình duyệt thật, theo dõi DOM |
| DAST | Quét bảo mật động (chạy app thật và gửi request) |
| WSTG | OWASP Web Security Testing Guide |
