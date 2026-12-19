# Từ lab ra thực tế — yêu cầu để WebProof dùng được trong engagement thật

> Mục tiêu dài hạn: WebProof là **tool pentest dùng được trên hệ thống thật** (của khách hàng, trong engagement được cho phép), không chỉ chạy trên DVWA/Juice Shop.
> DVWA/Juice Shop/Benchmark **chỉ là bãi tập**: để phát triển, test regression, và đo precision/recall. Chúng không phải đích đến.
> File này ghi những gì phải có thêm khi rời lab. Phần lớn là **sau bán kết**, nhưng kiến trúc hiện tại phải **chừa chỗ** để không đập đi làm lại.

---

## 0. Ranh giới đạo đức & pháp lý (điều kiện tiên quyết, không bỏ qua)
"Ra thực tế" = chạy trên hệ thống **được chủ sở hữu cho phép bằng văn bản** (engagement, scope đã ký). Không phải "quét bất kỳ web nào". Đây vừa là ràng buộc bắt buộc, vừa là **điểm bán hàng** của tool làm nghiêm túc:
- **Bắt buộc có scope file:** tool chỉ chạy trên host/đường dẫn trong scope được khai báo; ngoài scope thì Scope Guard chặn cứng, không có cờ nào tắt được dễ dàng.
- **Cảnh báo và xác nhận** trước khi quét một target mới (tránh lỡ tay quét nhầm).
- **Ghi log đầy đủ** mọi request gửi đi, để chứng minh đã làm gì (phục vụ cả khách hàng lẫn tự bảo vệ).
> Nhắc lại khi demo/bảo vệ: một tool tấn công tự động mà không có guardrail scope là vô trách nhiệm. Mình coi guardrail là tính năng, không phải thủ tục.

---

## 1. Những gì thay đổi khi rời lab

| Khía cạnh | Trong lab | Ngoài thực tế | Việc phải thêm |
|---|---|---|---|
| Rate limit / WAF | Tự tắt được | **Không được tắt** (prod của khách) | Chế độ low-and-slow, backoff, tôn trọng `Retry-After` |
| Phá hoại | App bia, hỏng cũng được | **Tuyệt đối không được** làm hỏng dữ liệu/dịch vụ thật | Payload chỉ đọc, safe-by-default, chế độ "passive only" |
| Đăng nhập | form/JWT đơn giản | OAuth, SSO, MFA, SAML, 2FA | Mở rộng Auth (xem mục 3) |
| Tech stack | biết trước | đủ loại, SPA nặng, API GraphQL | Crawler mạnh (đã có ZAP), hỗ trợ API spec |
| Quy mô | vài chục trang | hàng nghìn–chục nghìn URL | Checkpoint/resume, concurrency, giới hạn thời gian |
| Người đọc báo cáo | mình | Dev/khách hàng không rành bảo mật | Báo cáo rõ, xuất nhiều định dạng (xem mục 4) |

---

## 2. An toàn khi chạy trên hệ thống thật (non-destructive)
Đây là điều kiện sống còn: quét nhầm làm sập hay hỏng dữ liệu của khách là chấm dứt sự nghiệp.
- **Payload chỉ đọc/thăm dò.** Safety Filter (đã có trong thiết kế) cấm `DROP/DELETE/UPDATE/INSERT`, stacked query, lệnh ghi file, DoS. Mở rộng: cấm cả hành vi đổi trạng thái (gửi form "xoá", "chuyển tiền"...).
- **Chế độ quét phân cấp:** `passive` (chỉ quan sát, không bắn payload) → `safe-active` (payload đọc) → `full` (có time-based, OOB). Mặc định an toàn, muốn mạnh hơn phải bật tay.
- **Time-based thận trọng:** `SLEEP` ngắn, số lần đo ít, để không nghẽn DB prod.
- **Dừng khẩn cấp:** phát hiện lỗi 5xx tăng vọt → tự dừng, báo người dùng (có thể đang làm hại dịch vụ).

---

## 3. Auth thực tế (mở rộng từ `11-auth.md`)
Lab chỉ cần form + JWT. Thực tế cần thêm:
- **OAuth2 / OIDC, SSO, SAML:** luồng redirect nhiều bước. Hướng xử lý: cho người dùng đăng nhập tay một lần qua proxy rồi **ghi lại phiên** (như ZAP manual auth), hoặc nạp cookie/token có sẵn.
- **MFA/2FA:** không tự động vượt (và không nên). Cho nhập token một lần, hoặc dùng phiên đã xác thực sẵn.
- **Phiên sống lâu:** token refresh tự động, giữ phiên qua cả lần quét dài.
> Quan trọng: tool **không** tự vượt MFA hay tạo tài khoản — đó là ranh giới an toàn, giữ nguyên cả ở bản thực tế.

---

## 4. Báo cáo cho người dùng thật (mở rộng Reporter)
Dev và khách hàng cần báo cáo dùng được ngay:
- **Xuất nhiều định dạng:** HTML (có sẵn dashboard), PDF, JSON (máy đọc), và **SARIF** (chuẩn để nhét vào GitHub/GitLab security).
- **Mỗi lỗi có:** mô tả, mức CVSS, PoC tái hiện được (request thô), vị trí (URL/tham số), và **cách sửa theo đúng stack** (đây là chỗ LLM phát huy).
- **Phân biệt rõ** `verified` (chắc chắn, ưu tiên sửa) vs `suspected` (cần người xem) — đúng tinh thần giảm false positive, giúp Dev không phải lọc rác.
- **Tích hợp CI/CD:** chạy trong pipeline, fail build nếu có lỗi verified mức cao.

---

## 5. Triển khai (deployment)
- **Đóng gói Docker:** WebProof + ZAP + trình duyệt trong một compose, chạy một lệnh. Đây là cách phân phối thực tế.
- **CLI + file config theo profile:** `--profile passive|safe|full`, scope file riêng cho từng khách.
- **Chạy không cần GUI:** headless hoàn toàn, log ra file, hợp server/pipeline.
- **Tài nguyên:** đặt giới hạn thời gian và bộ nhớ, vì site thật có thể rất lớn.

---

## 6. Hệ quả cho kiến trúc HIỆN TẠI (để không phải đập đi làm lại)
Những thứ phải thiết kế đúng ngay từ bán kết, dù chưa làm hết:
1. **Scope Guard là cửa cứng, không bypass dễ** — đã có trong `09`. Giữ nghiêm.
2. **Chế độ quét phân cấp** (passive/safe/full) — thêm vào config ngay, mặc định `safe`.
3. **Checkpoint/resume** — Engine ghi tiến độ từ đầu (đã nói ở `11` mục 8.4).
4. **Reporter tách định dạng** — viết Reporter sao cho dễ thêm PDF/SARIF sau, đừng hard-code HTML.
5. **Auth pluggable** — `auth.py` thiết kế theo method cắm được, để thêm OAuth/SSO sau mà không sửa lõi.
6. **LLM dùng được offline** (Ollama) — khách hàng thường không cho gửi dữ liệu ra API ngoài; chạy local là lợi thế thực tế.

---

## 7. Lộ trình thực tế (sau cuộc thi)
| Giai đoạn | Làm gì |
|---|---|
| Bán kết | SQLi/XSS sâu + đo; giữ đúng 6 điểm ở mục 6 |
| Chung kết | Thêm vài mục sâu, bật LLM (Ollama) viết báo cáo, chế độ passive/safe |
| Sau thi | OAuth/SSO, SARIF + PDF, Docker compose hoàn chỉnh, checkpoint/resume, thử trên bug bounty **có cho phép** |

> Chốt lại: mọi quyết định kiến trúc đã chốt (ZAP crawl, Detector→Verifier, oracle xác định, LLM local, Scope Guard) đều **hướng tới dùng thật**, không chỉ để đo trên benchmark. Benchmark là thước đo, không phải sản phẩm.
