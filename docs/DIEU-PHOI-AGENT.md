# WebProof — Bản điều phối cho agent (đọc đầu mỗi phiên)

> File này để phiên **Claude Code trong VS Code** đọc và làm **nhạc trưởng**: giao việc cho Codex (GPT), review code Codex làm ra, chạy test. Toàn bộ kiến trúc nằm ở `docs/00` → `docs/13`.
> Đặt file này làm `CLAUDE.md` ở gốc repo (hoặc trỏ tới nó từ `CLAUDE.md`) để tự nạp mỗi phiên.

---

## 0. Vai trò — ai làm gì
- **Codex (GPT), trong VS Code** = người **viết code**.
- **Bạn (Claude Code, nhạc trưởng)** = **điều phối + review**. KHÔNG tự viết cả tool. Giao từng module cho Codex, review theo checklist mục 6, sửa chỗ sai, rồi mới qua module kế. Con viết và con review là 2 model khác nhau → review chéo thật sự.
- **Người dùng (Hiệp)** quyết định; chạy lệnh có rủi ro (quét target thật) do Hiệp bật.

> **Cập nhật 17/12/2026 — đổi quy trình (Hiệp duyệt):** Codex (GPT, cả panel VS Code lẫn `codex exec` CLI) **từ chối** làm dự án này. Nó từ chối cả khi được giải thích đầy đủ ngữ cảnh lab/được phép, và cả khi chỉ được giao review phần phòng vệ (scope guard). Nó chỉ đưa checklist thiết kế chung, không đọc code. Vì vậy:
> - **Claude Code viết code** từng module, tự review theo checklist mục 6, chạy test.
> - **Codex** chỉ dùng để xin checklist thiết kế chung khi cần (`codex exec --sandbox read-only`), không giao viết code. Đưa ngữ cảnh trung thực, **không** đổi lời để che bản chất dự án.
> - **Review chéo các phần nhạy cảm** (scope guard, Safety Filter payload, oracle Verifier) do **Hiệp hoặc thầy** đọc lại, vì Claude tự review code của chính mình không phải review chéo thật.

## 1. Dự án là gì
WebProof = tool pentest web tự động có **tầng xác minh** (Detector → Verifier) để giảm false positive. Phát hiện → gửi PoC chứng minh → chỉ báo cáo lỗi đã `verified`. Mục tiêu: dùng được trong engagement thật (được phép), không chỉ nghiên cứu. Chi tiết: `docs/00-README.md` (có index + nhật ký quyết định + thuật ngữ).

## 2. Quyết định ĐÃ CHỐT — không bàn lại (trừ khi Hiệp đổi)
- **Bán kết làm sâu CHỈ SQLi + XSS.** Tổng danh mục 20 mục: WebProof làm sâu 11 (SQLi, XSS + CmdI, Traversal, LFI, RFI, SSTI, XXE, IDOR, Broken Auth, Session Fixation — 9 cái sau bán kết), ZAP quét bề mặt 8, Recon 1 (port), loại 3 (PrivEsc/MitM/DoS). Xem `docs/02` mục 2b, `docs/04`.
- **Crawler = OWASP ZAP** (Spider + Client Spider, dùng Selenium). KHÔNG Katana, không nguồn URL phụ. Xem `docs/05`.
- **Tech stack:** Python 3.11+, `httpx` (HTTP/2), Selenium headless, Ollama (LLM local, **bán kết TẮT LLM**), ZAP qua `zapv2`, Docker. Xem `docs/09` mục 1.
- **CVSS v3.1 chuẩn** tính từ vector (thư viện `cvss`), KHÔNG dùng nội suy theo occurrence count của Kaya. Xem `docs/13`.
- **Đánh giá** đo precision/recall trên OWASP Benchmark v1.2. Xem `docs/06`.

## 3. Ràng buộc AN TOÀN — BẮT BUỘC, không được vi phạm (xem `docs/12`)
- **Scope guard bắt buộc:** chỉ quét host/URL nằm trong scope file. Ngoài scope → chặn, không gửi request.
- **Non-destructive:** payload **chỉ đọc**. Cấm sinh payload có `DROP/DELETE/UPDATE/INSERT`, stacked query, hay bất kỳ lệnh ghi/xoá/DoS. Có chế độ passive/safe/full.
- **Không** tự vượt CAPTCHA/MFA, **không** tự tạo account, **không** đổi mật khẩu.
- Mật khẩu/token/API key đọc từ **biến môi trường**, không ghi file, không commit.
- Chỉ test trên lab được phép (DVWA/Juice Shop/Benchmark) hoặc target có văn bản cho phép.

## 4. Thứ tự làm cho bán kết (còn ~8 ngày tính từ 17/12) — mỗi module: đọc doc nào / nghiệm thu
1. **Nền chung:** `ScanConfig`/`AuthConfig`/`InjectionPoint`/`Finding`/`ScanResult`/`Session` + config loader + **scope guard**. Đọc `docs/09` (data model, config), `docs/12` (scope). *Nghiệm thu:* load `config.yaml`, scope guard chặn host ngoài phạm vi, data model đúng field doc 09.
2. **ZAP crawl + session/auth:** tích hợp ZAP Spider + Client Spider; đăng nhập, giữ phiên, tự login lại. Đọc `docs/05`, `docs/11`. *Nghiệm thu:* crawl DVWA sau đăng nhập ra danh sách injection point.
3. **Detector SQLi + XSS:** bắn probe rẻ, lọc ứng viên. Đọc `docs/07` (mục SQLi, XSS), `docs/08`. *Nghiệm thu:* ra ứng viên `suspected`, chưa kết luận.
4. **Verifier:** SQLi (union marker duy nhất / boolean vi sai / time-based) + XSS (**thực thi bằng Selenium headless**). Đọc `docs/07`. *Nghiệm thu:* XSS chỉ `verified` khi **script THỰC THI trong trình duyệt**, KHÔNG chấp nhận "payload xuất hiện raw trong response". Boolean oracle KHÔNG dùng ngưỡng độ dài cứng.
5. **Reporter + CVSS:** chấm CVSS từ vector, chỉ chấm `verified`/`observed`, xuất `results.json` + HTML. Đọc `docs/13`. *Nghiệm thu:* điểm khớp vector; `false_positives_filtered` in ra đầu báo cáo.
6. **Đánh giá:** chạy OWASP Benchmark, đo precision/recall/F1 cho SQLi + XSS. Đọc `docs/06`. *Nghiệm thu:* ra bảng số thật, không bịa.

## 5. Cách giao việc cho Codex (không còn áp dụng từ 17/12/2026 — xem cập nhật ở mục 0)
- Giao **từng module nhỏ** ở mục 4, không bảo "viết cả tool".
- Mỗi lần mở sẵn / trỏ đúng file doc: ví dụ "đọc `docs/07.md` mục SQLi và `docs/09.md` phần data model rồi viết Verifier SQLi theo interface đó".
- Dặn Codex **tuân mục 3 (an toàn)** trong mọi code sinh payload.
- Codex xong 1 module → bạn review (mục 6) → sửa → commit → module kế.

## 6. Checklist review (bạn tự soi code Codex trước khi nhận)
- [ ] Interface + field khớp data model `docs/09` (không tự chế tên khác)?
- [ ] Oracle đúng bản chất: XSS **exec thật** bằng headless; SQLi union dùng **marker ngẫu nhiên duy nhất**; boolean **không** ngưỡng cứng; có hướng time-based?
- [ ] **Scope guard** có chặn target ngoài phạm vi trước khi gửi request?
- [ ] **Non-destructive**: không có payload ghi/xoá; có kiểm tra chế độ passive/safe/full?
- [ ] Secret đọc từ env, không hard-code, không commit?
- [ ] Có test tối thiểu và chạy được? Trạng thái finding đúng (`suspected`/`verified`/`observed`/`refuted`/`unconfirmed`)?

## 7. Khi bí hoặc lệch kiến trúc
- Trỏ ngược về `docs/`. Nếu doc **thiếu** thông tin, **ghi lại câu hỏi** ở cuối file này mục "Câu hỏi mở", **đừng tự chế** rồi đi tiếp.
- Hai thứ còn để mở, pha sau, đừng làm bán kết: model Ollama cụ thể; OOB listener (blind SQLi/XXE/SSRF).

## Câu hỏi mở (ghi vào đây khi gặp)
- **Dừng khẩn cấp vs OWASP Benchmark (17/12):** ScopeGuard dừng hẳn khi ≥50% của tối đa 20 request gần nhất bị 5xx/lỗi kết nối (tối thiểu 10 mẫu). Payload SQLi có thể làm Benchmark trả 500 một cách bình thường → có thể dừng nhầm. Kiểm tra ở Module 6; ngưỡng chỉnh được qua `stop_ratio`, `stop_min_samples`, `stop_window`.
- **Trạng thái Module 1 (17/12):** xong data model, config loader, ScopeGuard (kiểm tra scope từng bước redirect, chuẩn hoá host/port, chặn userinfo, rate limit, Retry-After, dừng khẩn cấp, log JSONL có che token), xác nhận "yes" trước khi quét. 42 unit test, chạy mạng giả lập. **Chưa có người thứ hai review** `webproof/http_client.py`.
