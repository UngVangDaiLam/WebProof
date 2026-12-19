# Kế hoạch đánh giá WebProof (bán kết)

> Đánh giá có **2 tầng**:
> - **Tầng A, đo sâu (mục 1–6):** cho SQLi và XSS, hai mục đã chốt làm sâu cho bán kết. Mục tiêu là có số liệu minh bạch, lặp lại được, để trả lời: *tầng xác minh có giảm false positive mà không làm sót quá nhiều lỗi thật không?*
> - **Tầng B, đo độ phủ (mục 7):** cho cả 20 mục, để trả lời: *mỗi mục có được kiểm tra không, ai kiểm tra, kết quả ở mức nào?*

---

## 1. Ba câu hỏi cần trả lời bằng số (RQ — research question)

| RQ | Câu hỏi | Chỉ số |
|---|---|---|
| RQ1 | Verifier giảm FP được bao nhiêu, và làm mất bao nhiêu lỗi thật? | Precision, Recall, FPR trước và sau Verifier |
| RQ2 | WebProof so với ZAP (cách Kaya dùng) thì sao? | Cùng chỉ số, trên cùng tập dữ liệu |
| RQ3 | Cái giá phải trả là gì? | Số request, thời gian quét |

*(RQ4 về LLM sinh payload chỉ thêm vào nếu kịp làm phần LLM.)*

---

## 2. Tập dữ liệu: mỗi tập dùng vào một việc

| Tập | Dùng để | Vì sao |
|---|---|---|
| **OWASP Benchmark v1.2** | **Số liệu chính** (precision/recall) | Có nhãn sẵn cho từng test case. Đã đếm từ `expectedresults-1.2.csv`: **SQLi 504 case (272 lỗi thật / 232 bẫy FP), XSS 455 case (246 / 209)**. Các case bẫy chính là thứ đo FP |
| **DVWA**, 4 mức security | Demo, và đối chứng FP tự nhiên | Mức low/medium có lỗi, mức **impossible** đã sửa, nên mọi báo cáo ở mức impossible đều là FP. Nhãn tự lập, ít case |
| **Juice Shop** | Demo SPA, đo độ phủ crawler | Đếm số endpoint/điểm chèn Spider + Client Spider tìm được |
| App bia tự viết | **Chỉ để phát triển và test code** | Tự ra đề tự chấm nên **không** đưa vào kết quả chính |

**Nguyên tắc chống "may đo":** phát triển và chỉnh payload trên app bia + DVWA, **không chỉnh theo Benchmark**. Benchmark chỉ chạy để lấy số. Bỏ các signature riêng của app bia (như `"loi truy van"`) trước khi chạy Benchmark.

---

## 3. Các cấu hình so sánh (ablation — bỏ từng phần để thấy phần đó đóng góp gì)

| Mã | Cấu hình | Trả lời |
|---|---|---|
| **C0** | ZAP, bật đủ rule SQLi/XSS (baseline, cách làm kiểu Kaya) | RQ2 |
| **C1** | WebProof chỉ có Detector, tắt Verifier | Cho thấy Detector một mình báo nhầm bao nhiêu |
| **C2** | WebProof Detector + Verifier | RQ1 (so với C1), RQ2 (so với C0) |
| **C3** | Alert SQLi/XSS của ZAP (C0) cho đi qua Verifier | Verifier lọc được cả FP của tool khác, nên nó có giá trị độc lập với Detector |

C3 gần như không tốn công thêm, mà là bằng chứng mạnh nhất cho novelty: *"cùng đầu ra của ZAP, thêm Verifier thì FP giảm X%"*.

---

## 4. Cách tính

- **Đơn vị chấm:** một test case của Benchmark (mỗi case là một URL `BenchmarkTest0xxxx`). Báo trúng URL của case có nhãn true thì là TP, báo trúng case có nhãn false thì là FP, không báo thì là FN hoặc TN.
- **Tách khỏi crawler:** với Benchmark, nạp thẳng danh sách URL test case để đo riêng khâu phát hiện và xác minh. Độ phủ crawler đo riêng trên Juice Shop.
- **Hai mức báo cáo của WebProof:**
  - *Strict*: chỉ tính `verified`.
  - *Full*: tính `verified` + `suspected`.
  Báo cả hai để thấy rõ đánh đổi precision/recall.
- **Chỉ số:** Precision, Recall (TPR), FPR, F1, và **Benchmark score = TPR − FPR** (Youden index, cách OWASP Benchmark tự chấm), tách riêng cho SQLi và XSS.
- **Lặp lại được:** chạy 3 lần, ghi phiên bản ZAP, tag Docker image, commit code; lưu kết quả thô (JSON) cùng script tính điểm.

---

## 5. Bảng kết quả sẽ trông như này (để biết cần thu số gì)

| Cấu hình | Loại | TP | FP | FN | TN | Precision | Recall | FPR | Score |
|---|---|---|---|---|---|---|---|---|---|
| C0 ZAP | SQLi | | | | | | | | |
| C1 Detector | SQLi | | | | | | | | |
| C2 WebProof (strict) | SQLi | | | | | | | | |
| C2 WebProof (full) | SQLi | | | | | | | | |
| C3 ZAP + Verifier | SQLi | | | | | | | | |
| *(lặp lại cho XSS)* | | | | | | | | | |

Kèm theo: số request và thời gian của từng cấu hình (RQ3); số endpoint mà crawler tìm được trên Juice Shop.

---

## 6. Rủi ro cần biết trước

- **Recall trên Benchmark sẽ thấp với mọi tool DAST.** Benchmark được viết nhiều cho SAST, nên nhiều case cần input đặt đúng chỗ mới nổ. Shah 2020 đo ZAP chỉ được TPR khoảng 7,9%. Không sao: thứ mình so là **tương đối** (C0 với C2 với C3) và **FPR**, không phải con số tuyệt đối.
- **XSS verify bằng trình duyệt sẽ chậm** với 455 case. Cần chạy song song hoặc chỉ mở trình duyệt cho những case Detector đã nghi.
- **Benchmark chạy bằng Java/Docker khá nặng.** Cần thử dựng sớm, trong tuần này.
- **Thời gian:** hôm nay 17/12, bán kết 25–31/12. Thứ tự làm: dựng Benchmark → C0 → C1/C2 → C3 → DVWA impossible → Juice Shop.

---

## 7. Tầng B: đo độ phủ cả 20 mục

Phương pháp xác minh cho 18 mục còn lại **có sẵn** (xem `07-verifier-20-muc.md`), nhưng **code chưa cài** trước bán kết. Mục nào đã cài Verifier thì chuyển từ Tầng B lên Tầng A. Riêng 9 mục "sâu sau bán kết" hiện vẫn tạm giao ZAP. Vì vậy với 18 mục này chỉ đo **độ phủ**: có phát hiện được không, trên lỗi **đã biết chắc là có**.

**Nguồn lỗi đã biết (ground truth):**
- **DVWA:** có sẵn module Command Injection, File Inclusion (LFI/RFI), CSRF, Brute Force (Broken Auth), File Upload, Weak Session IDs, Open Redirect, CSP Bypass…
- **Juice Shop:** danh sách challenge có gắn sẵn loại lỗi, gồm Broken Access Control/IDOR, XXE, SSTI, Security Misconfiguration, Vulnerable Components, Improper Input Validation…
- **OWASP Benchmark:** có thêm **cmdi 251 case (126 thật / 125 bẫy)** và **pathtraver 268 case (133 / 135)**. Với 2 mục này **đo được cả FP của ZAP**. Đây chính là số liệu nền: khi viết xong plugin sâu cho CmdI/Traversal sau bán kết thì so lại trên đúng tập này.

**Bảng độ phủ sẽ trông như này:**

| # | Mục | Ai làm | Target có lỗi đã biết | Phát hiện? | Trạng thái | Ghi chú |
|---|---|---|---|---|---|---|
| 1 | SQLi | WebProof (sâu) | Benchmark, DVWA | (xem Tầng A) | verified | |
| 3 | Command Injection | ZAP (tạm) | DVWA, Benchmark cmdi | | chưa xác minh | |
| 11 | IDOR | ZAP (tạm) | Juice Shop | | chưa hỗ trợ | ZAP không tự làm được, cần Auth |
| … | (đủ 20 dòng) | | | | | |
| 13 | Port Scanning | Recon | máy lab | | quan sát | |

Mỗi mục ghi trung thực một trong 4 trạng thái: **verified** / **phát hiện, chưa xác minh** / **không phát hiện** / **chưa hỗ trợ**. Một bảng ghi đúng chỗ còn yếu sẽ thuyết phục hơn một bảng mục nào cũng tick xanh, và khác hẳn cách Kaya chỉ đếm số alert.

---

## 8. Số test case mỗi mục (đếm từ nguồn gốc)

**Benchmark v1.2** (đếm từ `expectedresults-1.2.csv`, mỗi dòng 1 test case, true=lỗi thật, false=bẫy FP):

| Mục (của mình) | CWE Benchmark | Tổng | true | false |
|---|---|---|---|---|
| SQLi | sqli (CWE-89) | 504 | 272 | 232 |
| XSS | xss (CWE-79) | 455 | 246 | 209 |
| Command Injection | cmdi (CWE-78) | 251 | 126 | 125 |
| Directory Traversal / LFI | pathtraver (CWE-22) | 268 | 133 | 135 |
| *(LDAP injection)* | ldapi | 59 | 27 | 32 |
| *(XPath injection)* | xpathi | 35 | 15 | 20 |

Benchmark **chỉ có** 4 mục khớp danh mục của mình (SQLi, XSS, CmdI, Traversal). Các mục khác (RFI, SSTI, XXE, IDOR, CSRF, Session Fixation, Broken Auth, 8 mục bề mặt) **Benchmark không có**, phải đếm ở DVWA/Juice Shop.

**DVWA:** mỗi loại là **1 module × 4 mức** (low / medium / high / impossible). Dùng 1–2 lỗi thật/module + mức impossible làm ca FP. Các module dùng được: SQLi, SQLi Blind, XSS (R/S/DOM), Command Injection, File Inclusion (LFI/RFI), CSRF, File Upload, Brute Force (Broken Auth), Weak Session IDs, Open Redirect, CSP Bypass, Authorisation Bypass (IDOR).

**Juice Shop:** số challenge theo category (đếm từ `challenges.yml`):

| Category Juice Shop | Số challenge | Khớp mục mình |
|---|---|---|
| Injection | 14 | SQLi, CmdI, SSTI… |
| Broken Access Control | 13 | IDOR |
| Improper Input Validation | 12 | nhiều |
| Broken Authentication | 10 | Broken Auth |
| XSS | 9 | XSS |
| Vulnerable Components | 9 | thư viện lỗi thời |
| Security Misconfiguration | 5 | security headers |
| XXE | 2 | XXE |
| Unvalidated Redirects | 2 | Open redirect |

### Hệ quả phải nói thẳng
Số test case **rất lệch nhau**. SQLi/XSS có hàng trăm ca có nhãn (đo precision/recall chắc chắn), còn phần lớn các mục chỉ có một module DVWA hoặc vài challenge Juice Shop (chỉ đủ nói "có phát hiện / có xác minh được", không đủ ra tỉ lệ). Vì vậy:
- **Số liệu precision/recall chỉ công bố cho SQLi, XSS** (và CmdI, Traversal nếu kịp cài Verifier), vì chỉ 4 mục này có đủ ca trên Benchmark.
- Các mục còn lại báo ở **bảng độ phủ** (Tầng B): mỗi mục chạy trên các ca có sẵn, ghi phát hiện được / xác minh được bao nhiêu trên tổng số ca đã biết, không ép ra tỉ lệ thống kê.
