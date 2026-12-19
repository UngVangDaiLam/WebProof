# Danh mục kiểm thử: 16 mục của Kaya, các mục con, và chỗ còn thiếu

> Phần 1 mô tả từng mục trong Table 3 kèm các mục con. Phần 2 trả lời câu "16 mục đã đủ chưa" bằng cách đối chiếu với OWASP Top 10:2025. Phần 3 chốt ai làm mục nào.
> ⚠️ **Nhãn "WebProof làm sâu / giao ZAP" trong Phần 1 là bản chia CŨ.** Bản chia chuẩn (sâu = 11 mục, ZAP bề mặt = 8 mục) ở **Phần 3** của file này và `02-kien-truc-he-thong.md` mục 2b. Đọc Phần 1 để hiểu *mục đó là gì*, không phải để biết *ai làm*. Số trong ngoặc là ID rule của ZAP.

---

## Phần 1. Mục con của từng mục

### 1. SQL Injection, **WebProof làm sâu**
Input bị nối vào câu SQL, nên attacker sửa được câu truy vấn.

| Mục con | Mô tả | Cách chứng minh (oracle) |
|---|---|---|
| Error-based | Trang lộ thông báo lỗi DB | Chỉ là tín hiệu, chưa đủ để chứng minh |
| Union-based | `UNION SELECT` kéo dữ liệu ra trang | Marker ngẫu nhiên do DB nối chuỗi trả về |
| Boolean-blind | Trang khác nhau khi điều kiện TRUE và khi FALSE | So vi sai TRUE/FALSE, lặp lại nhiều lần |
| Time-based blind | `SLEEP(n)` làm phản hồi chậm | Độ trễ tăng tỉ lệ với n, đo nhiều lần |
| Out-of-band | DB tự gửi DNS/HTTP ra ngoài | Có callback mang nonce |
| Second-order | Payload lưu vào DB, phát nổ ở request khác | Khó tự động, để sau |
| *Theo vị trí chèn* | Chuỗi hay số; trong `WHERE`, `ORDER BY`, `LIMIT`; nằm ở header hay cookie | Payload phải khớp vị trí |

### 2. Cross-Site Scripting, **WebProof làm sâu**
Input được trả ra trang mà không escape đúng ngữ cảnh, nên trình duyệt chạy nó như code.

| Mục con | Mô tả | Cách chứng minh |
|---|---|---|
| Reflected | Phản chiếu ngay trong response | Trình duyệt headless chạy payload và ghi nonce vào `window` |
| Stored | Lưu lại, hiện ra ở trang khác | Gửi payload xong, mở trang hiển thị để kiểm tra |
| DOM-based | JS phía client tự ghi input vào DOM, server không thấy | Chỉ trình duyệt mới phát hiện được |
| Blind XSS | Nổ ở trang admin mà mình không xem được | Cần OOB, để sau |
| *Theo ngữ cảnh* | Trong HTML body, trong thuộc tính, trong chuỗi JS, trong URL `href`, trong CSS | Mỗi ngữ cảnh cần payload riêng. LLM giúp được ở bước này |

### 3. Command Injection, **giao ZAP** (90020, 90037)
Input lọt vào lệnh shell.
- **In-band:** output của lệnh hiện ra trang.
- **Blind time-based:** dùng `sleep`.
- **OOB:** `nslookup` hay `curl` gọi ra ngoài.
- *Ký tự nối lệnh:* `;` `|` `&&` `` ` `` `$()`.

### 4. Directory Traversal, **giao ZAP** (6)
Dùng `../` để đọc file ngoài thư mục được phép.
- **Tương đối:** `../../etc/passwd`.
- **Tuyệt đối:** `/etc/passwd`.
- **Vượt bộ lọc:** `%2e%2e%2f`, mã hóa kép, `....//`.
- **Oracle:** nội dung đã biết trước, ví dụ `root:x:0:0`.

### 5. Local File Inclusion, **giao ZAP** (rule Path Traversal bắt được một phần)
Khác Traversal ở chỗ file được **include và chạy** (kiểu `include()` của PHP), không chỉ đọc. Kaya gộp hai mục này lại.
- **Đọc nguồn qua wrapper:** `php://filter/convert.base64-encode`.
- **Log poisoning dẫn tới RCE:** chèn code vào access.log rồi include file log.

### 6. Remote File Inclusion, **giao ZAP** (7)
Include một URL bên ngoài. Server PHP phải bật `allow_url_include`. Oracle: server gọi về URL của mình (OOB).

### 7. XXE, **giao ZAP** (90023)
Parser XML xử lý external entity.
- **In-band:** đọc file, ví dụ `<!ENTITY x SYSTEM "file:///etc/passwd">`.
- **Blind OOB:** entity gọi ra server của mình.
- **XXE dẫn tới SSRF:** entity trỏ vào IP nội bộ.
- **Billion Laughs:** gây DoS, **không chạy** trong lab.

### 8. CSRF, **giao ZAP** (10202 passive, 20012 beta)
Trang khác ép trình duyệt nạn nhân gửi request có kèm cookie.
- Không có anti-CSRF token.
- Có token nhưng không kiểm tra, dùng lại được, hoặc không gắn với session.
- Cookie thiếu `SameSite`.
- Đổi trạng thái bằng GET.
- Login CSRF.
- *ZAP chỉ chắc được ý đầu tiên (thiếu token). Muốn chứng minh khai thác được thì cần gửi lại request từ một origin khác.*

### 9. Session Fixation, **giao ZAP** (40013, beta)
Session ID không đổi sau khi đăng nhập, nên attacker cài trước được ID cho nạn nhân. Mục con gần với nó, thuộc quản lý phiên:
- Server nhận session ID qua URL.
- Cookie thiếu `HttpOnly` hoặc `Secure`.
- Logout không hủy session.
- Không có timeout.

### 10. Broken Authentication, **WebProof làm sau bán kết**
- Tài khoản mặc định (`admin/admin`).
- Brute force vì không khóa tài khoản và không giới hạn tốc độ.
- User enumeration: thông báo lỗi khác nhau khi sai user và khi sai pass.
- Chính sách mật khẩu yếu.
- Luồng quên mật khẩu lỗi.
- Vượt MFA.
- JWT: `alg:none`, secret yếu. ZAP có rule 40036 nhưng mới ở mức alpha.

### 11. IDOR, **WebProof làm sau bán kết**
Đổi ID là xem hoặc sửa được dữ liệu của người khác.
- **Ngang (horizontal):** user A xem dữ liệu của user B.
- **Dọc (vertical):** user thường gọi được chức năng admin.
- *ID nằm ở:* URL, body, API JSON, ID đoán được (tăng dần).
- **Mass assignment:** gửi thêm trường `role=admin`.
- **Oracle:** dùng 2 phiên user, phiên B lấy được tài nguyên của A.

### 12. Buffer Overflow, **giao ZAP** (30001, thêm Format String 30002)
Với web hiện đại hầu như không còn gặp. Chỉ có ý nghĩa với CGI hoặc module viết bằng C/C++. Dấu hiệu là gửi input rất dài thì server trả 500 hoặc sập. Ưu tiên thấp.

### 13. Port Scanning, **Recon**
TCP Connect, SYN, UDP, nhận diện service/version. Đây là bước trinh sát, không phải lỗ hổng.

### 14–16. Ngoài phạm vi, nhưng tách ra được phần kiểm tra trên web
| Mục Kaya | Vì sao loại | Phần web test được thì chuyển sang |
|---|---|---|
| Privilege Escalation (SSH/RDP) | Leo quyền ở hệ điều hành | Leo quyền **trong web app** chính là IDOR dọc (mục 11) |
| Man-in-the-Middle | Phải chặn mạng | Kiểm tra cấu hình TLS: thiếu HSTS (10035), cookie thiếu `Secure`, trang chạy HTTP |
| DoS | Trái quy tắc lab | Không làm |

---

## Phần 2. 16 mục đã đủ chưa? **Chưa.**

Đối chiếu với [OWASP Top 10:2025](https://top10.owasp.org/2025/0x00_2025-Introduction/): 16 mục của Kaya chủ yếu nằm ở Injection và một phần Access Control / Authentication. Có **4 nhóm Top 10 hầu như bỏ trống**. Riêng SSRF đã được gộp vào A01 trong bản 2025.

| OWASP 2025 | 16 mục Kaya đã có | **Còn thiếu** | ZAP có rule? |
|---|---|---|---|
| A01 Broken Access Control | IDOR, CSRF | **SSRF**, **CORS sai**, forced browsing (trang admin lộ; chính Section 4 của Kaya có nhắc mà Table 3 không có) | SSRF 40046 (beta), CORS 40040 (beta), Hidden File 40035 |
| A02 Security Misconfiguration | (XXE) | **Thiếu security header** (CSP, HSTS, X-Frame-Options), **directory listing** | Có, passive, release |
| A03 Software Supply Chain | — | **Thư viện JS lỗi thời** | 10003 (release) |
| A04 Cryptographic Failures | (MitM) | TLS yếu, dữ liệu nhạy cảm đi qua HTTP | Một phần |
| A05 Injection | SQLi, XSS, CmdI, XXE, LFI/RFI | **SSTI**, **NoSQL injection**, **CRLF injection** | SSTI 90035/90036 (release), NoSQL 40033 (beta), CRLF 40003 (release) |
| A06 Insecure Design | — | Lỗi logic nghiệp vụ | Không, khó tự động |
| A07 Authentication Failures | Broken Auth, Session Fixation | JWT (đã đưa vào mục con 10) | 40036 (alpha) |
| A08 Software/Data Integrity | — | **Insecure deserialization**, **upload file không kiểm soát** | 90002 (passive), File Upload 40041 (alpha) |
| A09 Logging & Alerting | — | Không kiểm được từ bên ngoài (black-box) | — |
| A10 Exceptional Conditions | — | **Lộ lỗi/stack trace**, fail-open | 90022 (passive, release) |
| (không thuộc nhóm nào) | — | **Open redirect** | 20019 (release) |

**ĐÃ CHỐT (16/12):** thêm các mục **ZAP có rule release** vào nhóm "giao ZAP". Gần như không tốn công code, chỉ cần bật rule rồi đưa alert qua Verifier:
- SSTI, CRLF, Open redirect, Security headers, Directory listing, Vulnerable JS library, Error disclosure.

Các mục **beta/alpha** (SSRF, CORS, NoSQL, File Upload, JWT) thì ghi "có, độ tin cậy thấp" hoặc để pha sau.

Nếu thêm như vậy, danh mục thành **16 − 3 mục loại + 7 mục mới = 20 mục** (19 mục lỗi web và Port Scanning ở Recon), và mỗi mục ghi rõ ai làm.

---

## Phần 3. Ai làm bao nhiêu trong 20 mục

Chia theo nguyên tắc "WebProof làm sâu, ZAP quét bề mặt" (chi tiết ở `02-kien-truc-he-thong.md` mục 2b):

| Ai làm | Số mục | Mục |
|---|---|---|
| WebProof làm sâu, bán kết | 2 | SQLi, XSS |
| WebProof làm sâu, sau bán kết | 9 | CmdI, Traversal, LFI, RFI, SSTI, XXE, IDOR, Broken Auth, Session Fixation |
| ZAP quét bề mặt | 8 | Security headers, Directory listing, Vulnerable JS, Error disclosure, CSRF, Open redirect, CRLF, Buffer Overflow |
| Recon | 1 | Port Scanning |

**Lộ trình oracle cho 9 mục sâu:**
- **Rẻ, tái dùng được hạ tầng sẵn có:** CmdI (time-based), Traversal/LFI (nội dung file biết trước), SSTI (`{{a*b}}` ra đúng tích).
- **Cần server OOB trong lab:** RFI, XXE dạng blind.
- **Cần module Auth với 2 phiên:** IDOR, Broken Auth, Session Fixation.

Ghi chú về Phần 1: nhãn "giao ZAP" ở mấy mục CmdI, Traversal, LFI, RFI, XXE, Session Fixation là theo cách chia cũ. **Bảng trên mới là bản đúng.**
