# Auth — đăng nhập và quản lý phiên

> Vì sao quan trọng: phần lớn lỗ hổng nằm **sau đăng nhập**. Không có phiên hợp lệ thì crawler chỉ thấy trang công khai, Detector/Verifier không chạm tới chỗ có lỗi → recall rớt thảm. Hai target chính cũng bắt buộc đăng nhập: **DVWA** (login + cookie security), **Juice Shop** (JWT).
> Nguyên tắc xuyên suốt: **một phiên dùng chung** cho crawler, Detector, Verifier và ZAP. Nếu mỗi module tự đăng nhập riêng thì cookie/token lệch nhau, kết quả sai.

---

## 1. Ba kiểu xác thực phải hỗ trợ

| Kiểu | Phiên giữ ở đâu | Target ví dụ | Ghi chú |
|---|---|---|---|
| **Form-based + cookie** | Cookie session (`Set-Cookie`) | DVWA | Gửi form `username/password` tới login URL; server trả cookie; mọi request sau kèm cookie. DVWA còn cookie `security=low` |
| **Token-based (JWT/Bearer)** | Header `Authorization: Bearer <token>` (token để ở localStorage) | Juice Shop | Login trả JWT trong JSON; client gắn vào header mỗi request. **Khó hơn**: token không nằm trong cookie nên ZAP cần session management kiểu header |
| **HTTP Basic / none** | Header `Authorization: Basic ...` hoặc không cần | một số app đơn giản | Hỗ trợ tối thiểu |

Bỏ qua OAuth/SSO: ngoài phạm vi lab bán kết.

---

## 2. Kiến trúc Auth trong WebProof

### 2.1 Đối tượng `Session` (ở `models.py`)
Một `Session` gói mọi thứ cần để "là người đã đăng nhập":
```
Session
  cookies: dict                 # cookie phiên (DVWA)
  headers: dict                 # vd {"Authorization": "Bearer <jwt>"} (Juice Shop)
  csrf_token: str | None        # token chống CSRF hiện tại
  logged_in_check: Callable     # hàm kiểm tra còn đăng nhập không
```

### 2.2 Module `auth.py`
- `login(cfg) -> Session`: thực hiện đăng nhập theo `cfg.auth.method`, trả `Session`.
- `is_logged_in(session) -> bool`: kiểm tra phiên còn sống (xem mục 3).
- `refresh_csrf(session, form_html) -> str`: trích token CSRF mới từ form trước khi submit.
- `ensure_session(session, cfg) -> Session`: nếu phát hiện đã bị đăng xuất thì **tự đăng nhập lại**.

### 2.3 Dùng chung phiên
- **Crawler/ZAP:** map `Session` sang **Context + User** của ZAP, bật **forced user mode** để spider và active scan chạy "dưới danh nghĩa user".
- **Detector/Verifier (script httpx):** nạp `session.cookies` và `session.headers` vào client httpx.
- Một chỗ đăng nhập (`auth.py`), mọi nơi khác chỉ nhận `Session`.

---

## 3. Phiên hết hạn và tự đăng nhập lại

Phiên có thể chết giữa chừng (timeout, bị server huỷ, hoặc chính payload làm logout). Phải phát hiện và login lại, nếu không nửa sau của lần quét chạy ở trạng thái vô danh mà không ai biết.

- **logged_in_indicator:** chuỗi/điều kiện chỉ xuất hiện khi đã đăng nhập (vd `Logout`, hoặc một endpoint `/profile` trả 200). Cấu hình ở `auth.logged_in_indicator`.
- **Chiến lược kiểm tra (theo cách ZAP):** sau mỗi N request, hoặc khi gặp dấu hiệu đăng xuất (redirect về `/login`, mất indicator), gọi `ensure_session` để login lại.
- **Tránh tự đăng xuất:** crawler đã loại link `logout/reset` (xem `exclude_patterns`). Detector/Verifier không bắn payload vào tham số điều khiển phiên.

---

## 4. Hai phiên cho IDOR và Broken Auth

Các mục này cần **2 user** để chứng minh (xem `07` mục 9–10):
- Cấu hình thêm user thứ hai (user B) trong config.
- `auth.py` đăng nhập cả hai, giữ `session_a` và `session_b`.
- Verifier IDOR: lấy tài nguyên của A bằng `session_a`, rồi thử lấy đúng tài nguyên đó bằng `session_b`. Verified khi B đọc được dữ liệu riêng của A.

Phần này thuộc nhóm **sau bán kết**, nhưng thiết kế `Session` và config phải chừa sẵn chỗ cho user thứ hai ngay từ đầu để khỏi sửa lớn về sau.

---

## 5. Config Auth (mở rộng từ `09` mục 4)

```yaml
auth:
  method: "form"                      # "form" | "json" | "basic" | "none"
  login_url: "http://127.0.0.1:8080/login.php"
  # form/json:
  username: "admin"
  password_env: "WP_TARGET_PASS"      # đọc từ biến môi trường
  username_field: "username"          # tên field (form) hoặc key (json)
  password_field: "password"
  extra_login_params: {"Login": "Login"}   # field phụ nếu form cần
  csrf_field: "user_token"            # tên field CSRF, bỏ trống nếu không có
  # token-based (Juice Shop):
  token_json_path: "authentication.token"  # vị trí token trong JSON trả về
  token_header: "Authorization"
  token_prefix: "Bearer "
  # kiểm tra phiên:
  logged_in_indicator: "Logout"
  login_check_url: "/profile"         # endpoint để poll khi cần
  # user thứ hai (IDOR/Broken Auth, pha sau):
  second_user:
    username: "hiep"
    password_env: "WP_TARGET_PASS2"
```

---

## 6. Hai ca cụ thể (để code bám theo)

**DVWA (form + cookie):**
1. GET `/login.php`, trích `user_token` (CSRF).
2. POST `username=admin&password=...&user_token=...&Login=Login`.
3. Server trả cookie `PHPSESSID`. Set thêm cookie `security=low`.
4. logged_in_indicator = `Logout`. Dùng cookie này cho ZAP context + httpx.

**Juice Shop (JSON + JWT):**
1. POST `/rest/user/login` với JSON `{"email":..., "password":...}`.
2. Lấy token ở `authentication.token` trong JSON trả về.
3. Mọi request sau gắn header `Authorization: Bearer <token>`.
4. ZAP: dùng **header-based session management** + script trích token. Đây là chỗ dễ vướng nhất, cần thử sớm.

---

## 7. An toàn
- Mật khẩu đọc từ **biến môi trường**, không ghi vào `config.yaml` hay commit lên git.
- Chỉ dùng **test creds của lab** (admin/password của DVWA...). Không nhập credential thật của bất kỳ dịch vụ nào.
- Không tự tạo tài khoản, không đổi mật khẩu trên target.

## 8. Khi backend chặn phiên vì gửi nhiều request "xấu"

Đây là vấn đề cốt lõi của mọi tool quét động: bản chất mình gửi request trông như tấn công, nên backend có rate limit / account lockout / WAF sẽ **chặn phiên hoặc khoá tài khoản** giữa chừng. Không có cách nào "tàng hình" tuyệt đối. Xử lý theo 4 hướng, kết hợp:

### 8.1 Giảm số request — thiết kế Verifier đã lo phần lớn
Mày lo đúng: không thể bắn nhỏ giọt cả nghìn payload. Nhưng kiến trúc Detector→Verifier chính là để **không bắn mù**:
- Detector chỉ gửi **vài probe rẻ** mỗi tham số.
- Chỉ khi có ứng viên mới bung bộ xác minh nặng (vd UNION 120 request), và **chỉ cho tham số đó**, không phải mọi tham số.
- Nhờ vậy số request thực tế thấp hơn nhiều so với "bắn hết payload vào hết tham số".

### 8.2 Phát hiện bị chặn (bắt buộc có)
Thêm **block detector** vào `http_client.py` (Scope Guard). Nhận diện dấu hiệu:
- HTTP `429 Too Many Requests`, `403` đột ngột sau một loạt 200.
- Redirect về `/login`, mất `logged_in_indicator` → phiên chết.
- Xuất hiện CAPTCHA / trang "tài khoản bị khoá".
- Response đổi kiểu đồng loạt (độ dài, status) → nghi WAF.

### 8.3 Phản ứng khi bị chặn
- **Backoff thích ứng:** gặp 429/403 thì **giảm tốc độ** và chờ tăng dần (exponential backoff), không giữ rate cố định.
- **Khôi phục phiên:** nếu chỉ rớt phiên → `ensure_session` login lại rồi **tiếp tục từ chỗ dừng** (xem 9.4).
- **Xoay tài khoản:** nếu bị khoá tài khoản → dùng user dự phòng (đã cấu hình `second_user`), hoặc dừng và báo rõ.
- **Giới hạn test phá phách:** riêng Broken Auth (#10) cố ý gửi N lần login sai → dễ tự khoá tài khoản. Để **N nhỏ**, chạy **cuối cùng**, và trên **tài khoản throwaway**, không phải tài khoản chính dùng để quét.

### 8.4 Checkpoint để không quét lại từ đầu
Engine ghi lại các điểm chèn đã xử lý. Khi bị chặn và login lại, **tiếp tục từ điểm chưa làm**, không restart. Tránh vừa tốn request vừa lặp vô ích.

### 8.5 Giải pháp gốc rễ: phối hợp với môi trường test
Đây là cách pentest thật làm, và hợp với bối cảnh cuộc thi:
- Tool quét bảo mật **vốn dĩ** tạo lưu lượng bất thường. Trong một engagement thật, pentester **xin whitelist IP scanner** hoặc **nâng/tắt rate limit trên môi trường staging**. Không ai chạy scanner mạnh qua WAF production rồi mong quét đủ.
- Với lab của mình thì mình **làm chủ target**: DVWA đặt `security=low`, tắt lockout; Juice Shop không có rate limit mặc định. Nên ở bán kết vấn đề này gần như không xảy ra.
- **Nếu WAF/rate limit vẫn chặn và không nới được:** Verifier trả `unconfirmed`, **không đoán bừa**. Báo cáo ghi rõ "bị chặn, không xác minh được" — trung thực hơn là báo nhầm.

> Tóm lại: giảm request bằng thiết kế (8.1), phát hiện và lùi khi bị chặn (8.2–8.3), không mất tiến độ nhờ checkpoint (8.4), và gốc rễ là test trên môi trường được phép nới giới hạn (8.5). Phần này **cần có từ bán kết** ở mức tối thiểu (block detector + backoff + re-login); xoay tài khoản và checkpoint có thể làm sau.

## 9. Việc còn mở
- ZAP header-based session management cho JWT của Juice Shop: cần dựng thử, có thể phải viết script auth cho ZAP.
- Thứ tự làm: form+cookie (DVWA) trước vì đơn giản; JWT (Juice Shop) sau.
