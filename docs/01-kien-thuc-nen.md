# WebProof — Kiến thức nền cần nắm

> Mục đích: đủ để mày **code tiếp** và **đứng bảo vệ** trước giám khảo. Mỗi mục: ý chính trước, chi tiết sau. Phần 7 và 8 là chỗ dễ bị hỏi vặn nhất, đọc kỹ.

---

## 1. Hai lớp lỗ hổng WebProof đang xử lý

### 1.1 SQL Injection (SQLi — chèn câu lệnh SQL)
**Bản chất:** input người dùng bị **nối chuỗi** vào câu SQL, nên dữ liệu biến thành code. Cách sửa chuẩn: prepared statement (truy vấn tham số hóa).

| Kiểu | Dấu hiệu nhận ra | Độ mạnh làm bằng chứng |
|---|---|---|
| Error-based | Trang lộ thông báo lỗi DB khi chèn `'` | Yếu: chỉ là *tín hiệu*. Lỗi có thể do code validate, WAF, hoặc chuỗi tình cờ trong trang |
| Union-based | `UNION SELECT` kéo dữ liệu tự chọn ra trang | **Mạnh nhất**: marker do DB tính ra mà xuất hiện thì chắc chắn truy vấn của mình đã chạy |
| Boolean-blind | `AND 1=1` và `AND 1=2` cho 2 trang khác nhau, ổn định | Trung bình–mạnh, nếu kiểm soát được nhiễu (trang động) |
| Time-based blind | `SLEEP(5)` / `pg_sleep(5)` làm phản hồi chậm đúng 5s | Mạnh nếu đo nhiều lần + thống kê; yếu nếu mạng chập chờn |
| Out-of-band (OOB/OAST) | DB tự gửi DNS/HTTP ra server của mình | Rất mạnh, nhưng cần hạ tầng nghe (kiểu Burp Collaborator / interactsh) |
| Second-order | Payload lưu vào DB, nổ ở request khác | Khó, tool tự động thường bỏ sót |

**Phải biết thêm:** cú pháp khác nhau giữa DB (MySQL dùng `CONCAT`, `||` là OR; SQLite/PG/Oracle dùng `||`), comment (`-- `, `#`), đoán số cột cho UNION.

### 1.2 Cross-Site Scripting (XSS — chèn script phía trình duyệt)
**Bản chất:** input được trả ra HTML mà **không escape đúng ngữ cảnh**, nên trình duyệt chạy nó như code.

- **Reflected** (phản chiếu ngay trong response), **Stored** (lưu rồi hiện ở trang khác), **DOM-based** (JS phía client tự ghi input vào DOM, server không thấy).
- **Ngữ cảnh quyết định tất cả.** Cùng một input, nằm trong HTML body, trong thuộc tính `value="..."`, trong `<script>`, trong URL `href`, hay trong `<textarea>`/comment HTML thì payload cần khác nhau, và cách escape đúng cũng khác nhau.
- **CSP** (Content Security Policy — chính sách chặn script lạ) có thể khiến payload phản chiếu nguyên vẹn mà vẫn **không chạy**.

> Hệ quả quan trọng: "payload xuất hiện nguyên vẹn trong HTML" **chưa phải** bằng chứng XSS. Bằng chứng thật là **trình duyệt đã thực thi**. Xem mục 7.

### 1.3 Mấy lớp nên biết tên để mở rộng (1 dòng mỗi cái)
- **Command injection:** input lọt vào lệnh shell. Oracle: time (`sleep`) hoặc OOB.
- **Path traversal:** `../../etc/passwd`. Oracle: nội dung file biết trước.
- **SSRF** (server gửi request hộ attacker): oracle gần như bắt buộc OOB.
- **Open redirect:** oracle là header `Location` trỏ ra domain mình chèn.

---

## 2. Phát hiện (detection) vs Xác minh (verification) — lõi của đề tài

| | Phát hiện | Xác minh |
|---|---|---|
| Câu hỏi | "Có *dấu hiệu* lỗi không?" | "Có *chứng minh* được lỗi là thật không?" |
| Mục tiêu | Nhạy (ít bỏ sót) | Chính xác (ít báo nhầm) |
| Cách làm | Payload thăm dò rẻ, so khớp chuỗi/phản chiếu | Payload PoC (proof-of-concept — bằng chứng khai thác) có **kết quả đoán trước được** |
| Đầu ra | Ứng viên `suspected` | `verified` / `unconfirmed` / `refuted` |

**Oracle (bộ phán định)** = quy tắc trả lời "đúng/sai" cho một lần thử. Oracle tốt phải:
1. **Xác định (deterministic):** kết quả mong đợi biết trước, ví dụ marker ngẫu nhiên `WP3F9A...`.
2. **Không trùng hợp được:** nonce ngẫu nhiên mỗi lần, nên trang không thể "tình cờ" chứa nó.
3. **Vi sai (differential):** so cặp TRUE/FALSE, không so với một ngưỡng tuyệt đối.
4. **Lặp lại được:** chạy lại vẫn ra cùng kết quả (loại nhiễu từ trang động).
5. **Không phá hoại:** chỉ đọc (SELECT, sleep ngắn), không `DROP`/`UPDATE`/stacked query.

**Ba trạng thái và vì sao cần trạng thái giữa:**
- `verified`: có bằng chứng xác định, nên báo chắc.
- `unconfirmed` (giữ `suspected`): có tín hiệu nhưng chưa chứng minh được, nên **không được vứt**, vì vứt là tăng false negative.
- `refuted`: PoC chứng minh ngược lại (ví dụ đầu ra bị escape), nên loại và đếm là FP đã lọc.

---

## 3. False positive và cách đo

- **False positive** (FP — dương tính giả): báo lỗi nhưng không có lỗi. Tốn thời gian Dev, làm mất niềm tin vào tool.
- **False negative** (FN — âm tính giả): có lỗi mà không báo. Nguy hiểm hơn về an ninh.
- **Precision** = TP / (TP + FP): trong số báo ra, bao nhiêu đúng. Xác minh nhắm vào chỉ số này.
- **Recall / TPR** = TP / (TP + FN): trong số lỗi thật, bắt được bao nhiêu.
- **FPR** = FP / (FP + TN).

**Đánh đổi phải nói thẳng khi bảo vệ:** tầng xác minh làm **precision tăng** nhưng có thể làm **recall giảm** (lỗi thật mà PoC không chứng minh được). WebProof xử lý bằng cách giữ `suspected`, không xóa. Báo cáo phải đưa **cả hai** số, không chỉ "lọc được bao nhiêu FP".

**Bộ đánh giá chuẩn nên dùng:** OWASP Benchmark (có sẵn nhãn TP/FP cho từng test case, chấm theo TPR − FPR). Bài nền của mày (Shah 2020, Kaya trích) đo ZAP trên chính bộ này. DVWA/Juice Shop dùng để **demo**, không đủ để **đo** vì ít test case và không có nhãn FP đầy đủ.

---

## 4. Crawler (thu thập bề mặt tấn công)

- **Đầu ra cần có:** danh sách *injection point* (điểm chèn) = (URL, method, tên tham số, các tham số còn lại). Thiếu điểm chèn thì tầng sau giỏi mấy cũng vô ích.
- **Hai kiểu crawl:**
  - **Tĩnh** (parse HTML): nhanh, nhưng mù với SPA (React/Angular) vì link và form do JS sinh ra.
  - **Động** (chạy trình duyệt thật): để JS chạy rồi ghi lại mọi request app gửi đi, bắt được XHR/fetch, cần cho Juice Shop.
- **ĐÃ CHỐT dùng ZAP làm crawler** (xem `archive/05-so-sanh-crawler-zap-katana.md`): Spider thường lo phần tĩnh, **Client Spider** (ZAP ≥ 2.16, mở trình duyệt + gắn extension theo dõi DOM) lo phần động. Prototype dùng crawler tự viết chỉ để chạy tạm; bản thật thay bằng ZAP.
- **Phiên đăng nhập:** dùng context/user của ZAP; giữ cookie, tự lấy lại CSRF token (mã chống giả mạo request) mỗi lần gửi form.
- **Phạm vi và an toàn:** chỉ quét host trong allowlist, tránh link `logout`/`reset`/`delete`, giới hạn tốc độ request.

---

## 5. LLM trong pentest

**Dùng vào đâu trong WebProof:**
1. **Sinh payload theo ngữ cảnh:** đưa vào đoạn HTML quanh chỗ phản chiếu, thông báo lỗi DB, kết quả đã thử, để LLM đề xuất payload hợp ngữ cảnh (ví dụ input nằm trong `value='...'` thì cần đóng nháy đơn trước).
2. **Viết báo cáo cho Dev:** từ bằng chứng đã verified, sinh mô tả, tác động, cách sửa theo ngôn ngữ/framework.

**Rủi ro phải nêu, kèm cách chặn:**
| Rủi ro | Cách WebProof chặn |
|---|---|
| Hallucination (bịa) | LLM **chỉ đề xuất**, phán quyết luôn do oracle xác định. Nguyên tắc: *LLM đề xuất, oracle phán quyết* |
| Payload nguy hiểm | Bộ lọc an toàn trước khi gửi: cấm `DROP`, `DELETE`, `UPDATE`, stacked query, lệnh ghi file |
| Prompt injection từ chính trang web đích (trang chứa câu "ignore previous instructions...") | Nội dung trang đưa vào prompt là *dữ liệu*, được đóng khung và cắt ngắn; LLM không có quyền gọi tool |
| Không lặp lại được | Log lại prompt và payload đã dùng; kết quả cuối vẫn do oracle quyết |
| Lộ dữ liệu khách hàng lên API | Cho chọn LLM chạy local (Ollama...) hoặc che dữ liệu nhạy cảm |

**Related work gần nhất:** PentestGPT (Deng et al., USENIX Security 2024, LLM hướng dẫn pentest từng bước), PathSentinel (Lee 2024, LLM viết exploit để xác minh), add-on LLM của ZAP (để LLM chấm lại confidence của alert). Khác biệt của WebProof so với add-on ZAP: ZAP để LLM **kết luận**, WebProof để PoC **chứng minh**.

---

## 6. Tool hiện có — so sánh để định vị

| Tool | Loại | Có "xác minh" không? | Ghi chú |
|---|---|---|---|
| **OWASP ZAP** | DAST (quét động) mã nguồn mở | Không tự động. Confidence Low/Medium/High, "Confirmed" do **người** gán | Kaya 2026 dựa trên ZAP. TPR thấp trên OWASP Benchmark (Shah 2020). Crawl: Spider thường + Client Spider (≥ 2.16) cho SPA. WebProof dùng ZAP làm crawler + nguồn ứng viên bề mặt |
| **Burp Suite Pro** | DAST thương mại | Một phần: mỗi issue có confidence **Certain / Firm / Tentative**; Burp Collaborator cho OOB | Chuẩn công nghiệp cho pentester |
| **Invicti (Netsparker) / Acunetix** | DAST thương mại | **Có: "Proof-Based Scanning"** tự khai thác an toàn để xác nhận | ⚠️ Đây là đối thủ trực tiếp của ý tưởng "xác minh" |
| **sqlmap** | Chuyên SQLi, mã nguồn mở | Có, rất sâu (boolean/time/union/error/stacked) | Chỉ SQLi, cần chỉ sẵn điểm chèn, không crawl tốt |
| **Nuclei** | Quét theo template YAML | Không có tầng xác minh riêng, chỉ "matcher" trong template | Mạnh cho CVE đã biết, yếu cho lỗi logic của app tự viết |
| **Kaya et al. 2026** (bài thầy giao) | Ghép nhiều tool + ZAP | Không. Alg 1 kết luận SQLi khi status 200, Alg 2 chỉ xem payload có xuất hiện | Thế hệ "ghép tool", không đo precision/recall |

**Định vị trung thực (quan trọng):** "Xác minh để giảm FP" **không mới tuyệt đối**: Invicti thương mại đã làm, sqlmap làm cho riêng SQLi. Novelty của WebProof phải nói là:
1. **Mã nguồn mở, kiến trúc tách lớp** Detector → Verifier với oracle *cắm được* (plugin) cho nhiều lớp lỗi, có trạng thái `refuted` minh bạch và bằng chứng đi kèm từng finding.
2. **LLM sinh payload theo ngữ cảnh nhưng bị oracle kiểm soát**, khác cách ZAP add-on để LLM tự chấm.
3. **Đo bằng precision/recall trên benchmark có nhãn**, thứ bài Kaya không làm.

Nếu nói "chưa ai làm xác minh tự động" thì giám khảo biết Invicti sẽ đánh tụt điểm ngay.

---

## 7. Điểm yếu của prototype hiện tại (giám khảo soi là thấy)

Tao đọc code `webproof/` và thấy mấy chỗ này. Không cần sửa ngay cho sơ tuyển, nhưng **phải sửa trước bán kết** hoặc ít nhất biết để trả lời:

1. **XSS "verified" thực chất chỉ là kiểm tra phản chiếu raw** (`verifier.py`, `_verify_xss`: `if payload in body`). Payload nằm nguyên trong `<textarea>`, comment HTML, hoặc bị CSP chặn thì vẫn bị gắn `verified`, tức là chính verifier sinh FP. Cách đúng: mở trang bằng **headless browser**, payload gọi một hàm/ghi một nonce vào DOM, verified chỉ khi hàm đó thật sự chạy.
2. **Boolean oracle dùng ngưỡng độ dài cứng** (`abs(lt - lf) > 15`, lặp TRUE sai lệch ≤ 5). Trang có token/quảng cáo/thời gian động sẽ làm sai. Nên so **độ tương đồng nội dung** (kiểu `difflib` ratio, sqlmap làm vậy), lặp cả FALSE, và kiểm tra baseline ≈ TRUE.
3. **Signature `"loi truy van"` trong `payloads.py` là chuỗi riêng của app bia.** Giám khảo thấy sẽ hỏi "tool được may đo cho bia tự viết à?". Nên bỏ hoặc tách sang config của target.
4. **Quét DVWA không dùng crawler**: `scan_dvwa.py` khai báo cứng 2 injection point. Nếu demo nói "WebProof quét DVWA" mà không nói rõ điểm này là thiếu minh bạch. Cần crawler có login.
5. **Chưa có time-based SQLi và OOB**, nên lỗi blind không phản hồi khác gì sẽ rơi vào FN.
6. **Chưa có số đo precision/recall**, mới đếm "6 lỗ, 2 FP lọc" trên bia tự viết. Bia tự viết = tự ra đề tự chấm, sức thuyết phục thấp.
7. **Chưa có guard phạm vi** (allowlist host, rate limit). Với đề tài an ninh, giám khảo hỏi "tool có bị dùng bậy không" là gần như chắc.

---

## 8. Câu giám khảo dễ hỏi và ý trả lời

| Câu hỏi | Ý trả lời |
|---|---|
| Khác gì Burp/ZAP? | ZAP: confidence do người confirm. Burp: có mức Certain nhưng đóng, đắt. WebProof: tầng Verifier tách riêng, oracle xác định, bằng chứng đi kèm, mở mã |
| Invicti làm rồi mà? | Đúng, nên novelty không phải "xác minh" chung chung mà là kiến trúc mở + LLM bị oracle kiểm soát + đo minh bạch |
| LLM bịa payload/kết luận sai thì sao? | LLM không bao giờ kết luận. Verdict chỉ do oracle |
| Xác minh có làm sót lỗi? | Có thể, nên giữ `suspected`. Báo cả precision lẫn recall |
| Payload PoC có phá hệ thống? | Chỉ payload đọc, lọc từ khóa ghi/xóa, chỉ chạy trên scope cho phép |
| Đo thế nào? | OWASP Benchmark (có nhãn) + DVWA/Juice Shop để demo; so với ZAP baseline trên cùng tập |
| Quét web sau WAF/Cloudflare? | Ngoài phạm vi: chỉ test lab được phép. WAF chặn thì verifier trả `unconfirmed`, không đoán bừa |

---

### Nguồn
- Invicti Proof-Based Scanning: https://www.invicti.com/features/proof-based-scanning
- Burp issue confidence (Certain/Firm/Tentative): https://portswigger.net/burp/documentation/desktop/automated-scanning/results/issues
- Burp — false positives best practice: https://portswigger.net/burp/documentation/dast/user-guide/working-with-scans/false-positives-best-practice
- OWASP Benchmark: https://owasp.org/www-project-benchmark/
- Các bài Kaya 2026, Shah 2020, Lee 2024 (PathSentinel): xem `tim-hieu-bai-toan/cac-bai-lien-quan.md`
