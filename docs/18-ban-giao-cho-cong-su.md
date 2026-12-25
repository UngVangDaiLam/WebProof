# 18 — Bàn giao 3 bug cho cộng sự

> Tài liệu giao việc. Người nhận làm **cả 3 bug A, B, C** trên **máy riêng + stack
> Docker riêng**. Đồng bộ với nhánh chính qua git. Base vào commit mới nhất đã có
> fix #30 (host-header) + auto-reset bee.

## 0. Quy trình chung (để "cùng làm mà vẫn ổn")

- **Stack riêng, quét song song thoải mái.** Cộng sự dựng ZAP/Ollama/webproof trên
  máy mình (xem mục 4) → KHÔNG đụng ZAP/Ollama của máy chính. Hai bên chỉ đồng bộ
  **qua git**, không chia sẻ container.
  - ⚠️ Nhắc lại luật vàng: **trên CÙNG một stack chỉ được chạy 1 lượt quét tại 1 thời
    điểm** (1 ZAP + 1 Ollama + context "webproof" dùng chung). Vì mỗi người một stack
    nên luật này tự thỏa; đừng bao giờ trỏ 2 lượt quét vào cùng 1 ZAP.
- **Mỗi bug = một nhánh = một PR nhỏ.** Gợi ý tên nhánh:
  `fix/bwapp-relogin` (C), `fix/dvwa-redirect-point` (A), `fix/juiceshop-ssrf-url` (B).
- **Thứ tự nên làm: C → A → B.** C ảnh hưởng coverage nặng nhất; A và B đụng chung
  nhiều file (`scanner.py`, `http_client.py`, `verifier.py`, `zap_client.py`) nên làm
  **tuần tự**, merge A xong mới rebase B để tránh tự conflict với chính mình.
- **KHÔNG đụng vào fix #30 đã xong:** `_detect_host_header`, helper `_probe()`,
  hằng `_HOST_HEADER_UNSAFE_RE` trong `webproof/scanner.py`, và phần mục 4
  "DOUBLE HOST/CRLF" trong `payloads/host-header.txt`. Xem [docs/14 #30].
- **Kỷ luật test "red-on-buggy":** mọi fix phải có test, và phải **chứng minh test
  FAIL trên code cũ** (tạm hoàn tác fix → chạy test → thấy đỏ) rồi mới tin test.
  `pytest` chạy trên host, KHÔNG cần stack (dùng `httpx.MockTransport`).
- **Ghi lại mỗi fix vào `docs/14-nhat-ky-loi-va-sua.md`** (entry #31, #32, #33…),
  kèm mục "tránh đè" — để fix sau không vô tình ghi đè fix trước (xem #30 làm mẫu).
- **Ràng buộc bảo mật (bắt buộc giữ):** chỉ quét target trong scope file; payload
  chỉ đọc/non-destructive, cấm lệnh ghi/xoá/DoS; secret đọc từ biến môi trường, không
  commit; **tuyệt đối không port-forward** 8080/8081/8082/8090/5001/3389 ra internet.
- **Attribution commit** kết thúc bằng dòng:
  `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>` (nếu dùng Claude Code);
  mô tả PR kết thúc bằng `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
- **Push:** mỗi người tự push nhánh của mình; review chéo trước khi merge vào `main`.
- **⭐ GHI LOG MỖI LẦN QUÉT + PUSH (bắt buộc):** script tự ghi log vào `logs/scan-<lab>-<ts>.log`
  (thư mục được git track, có timestamp nên không đè). Sau mỗi lần quét:
  `git add logs/ && git commit -m "scan: log quét <lab> — <tóm tắt>" && git push`
  — để bên kia pull về đọc/phân tích, biết lần quét gặp lỗi gì/cần làm gì. CHỈ commit
  log; KHÔNG commit `output/results*.json|html` (gitignore, nặng). Soi log nhanh:
  `grep -cE "bỏ qua check" <log>`, `grep -nE "Traceback|AuthFailed|Re-login thất bại" <log>`.

---

## Bug A — DVWA: `/security.php?phpids` lặp redirect vô hạn → bỏ ~16 check

- **Triệu chứng (log quét DVWA):**
  `check <mọi check> tại http://dvwa/security.php param=phpids → bỏ qua check
  (lỗi HTTP: TooManyRedirectsError)` — lặp cho ~16 check ⇒ điểm chèn này không
  được kiểm gì cả.
- **Giả thuyết gốc rễ:** `security.php` chỉ để đổi mức bảo mật, redirect liên tục khi
  bị thêm param lạ. Nhiều khả năng **không nên coi `security.php` là điểm chèn** (giống
  cách đã loại trang logout). Hướng triệt để: (1) lọc endpoint kiểu toggle/redirect
  khỏi danh sách điểm chèn, HOẶC (2) với param gây redirect-loop, dừng theo redirect
  sớm thay vì để `TooManyRedirectsError`.
- **File khả năng đụng:** `webproof/zap_client.py` hoặc `webproof/url_discovery.py`
  (sinh/lọc điểm chèn), `webproof/http_client.py` (xử lý redirect, `TooManyRedirects`),
  `webproof/scanner.py`.
- **Tái hiện nhanh:** dựng DVWA, đăng nhập, gửi `GET /security.php?phpids=x` theo
  redirect → đếm số hop. Hoặc chạy `pytest` với 1 handler trả 302 vòng về chính nó.
- **Mức: trung bình** — phí request + mất coverage ở 1 endpoint rác của DVWA.

## Bug B — Juice Shop: probe SSRF dựng URL dị dạng → "Connection reset by peer"

- **Triệu chứng (log quét Juice Shop):**
  `[ERROR] POST http://juiceshop:3000/rest/products/\%22https:/steamcommunity.com/...
  ReadError: [Errno 104] Connection reset by peer` — và tương tự ở `/rest/user/whoami`,
  `/rest/user/security-question`, `/rest/products/search`, `/rest/admin/...`. Retry 3
  lần rồi bỏ check.
- **Giả thuyết gốc rễ:** URL chứa `\%22` = ký tự `"` bị escape lẫn vào **path** (dựng
  URL sai khi chèn payload SSRF vào giá trị lấy từ dữ liệu Juice Shop). Cần xác định:
  **lỗi dựng URL probe của mình** (nhiều khả năng) hay Juice Shop reset thật. Nếu do
  mình: sửa chỗ ghép payload vào URL/endpoint để không nhét ký tự `"` thô vào path.
- **File khả năng đụng:** `webproof/scanner.py` (`_detect_ssrf`, `ssrf_probes`, cách
  dựng request), `webproof/verifier.py` (`_verify_ssrf`), `webproof/zap_client.py`
  (điểm chèn từ zap-request), `webproof/http_client.py`.
- **Tái hiện nhanh:** dựng Juice Shop; soi đúng endpoint + giá trị gốc mà scanner lấy
  ra; in URL mà probe dựng ra trước khi gửi → sẽ thấy `\%22`.
- **Mức: trung bình** — nhiễu log + bỏ một số check SSRF trên Juice Shop.

## Bug C — bWAPP: re-login THẤT BẠI GIỮA scan → coverage thấp (chỉ 54 findings)

- **Triệu chứng (log quét bWAPP, ~dòng "Re-login thất bại sau Spider"):**
  `ERROR:webproof.engine:Re-login thất bại sau Spider: Đăng nhập thất bại tại
  http://bwapp:80/login.php: server không redirect và response không chứa 'logout'.`
- **Gốc rễ (ĐÃ XÁC ĐỊNH):** chính crawl của scanner đi qua **form đổi mật khẩu** của
  bWAPP → đổi mật khẩu user `bee` NGAY TRONG lúc quét. Sau Spider, re-login bằng
  `bee/bug` thất bại → các trang cần đăng nhập sau Spider bị quét ở trạng thái **chưa
  auth** → coverage bWAPP thấp. (Bằng chứng: sau quét, hash `bee` ≠ `SHA1('bug')`.)
- **Đã giảm nhẹ (KHÔNG phải fix triệt để):** script `scripts/scan-ba-lab.sh` giờ
  **tự reset `bee`** về `SHA1('bug')` + `activated=1` **trước mỗi lần quét bWAPP**
  (hàm `reset_bwapp_account`). Nhưng điều này chỉ chữa ĐẦU mỗi lần quét, **chưa chữa
  việc mất session GIỮA scan**.
- **Hướng triệt để (chọn 1 hoặc kết hợp):**
  1. **Loại form mutate-account (đổi mật khẩu/đổi profile) khỏi crawl** — mở rộng cơ
     chế đã loại link logout (xem log "Auth crawl: không ghé link đăng xuất").
  2. **Khi re-login thất bại giữa scan → tự reset `bee` + đăng nhập lại** rồi tiếp tục,
     thay vì bỏ session cho phần còn lại.
- **File khả năng đụng:** `webproof/engine.py` (chỗ `Re-login thất bại sau Spider`,
  `_login`), `webproof/auth.py` (`_login_form`, danh sách loại trừ crawl), có thể
  phần recon/crawl exclusion.
- **Tái hiện nhanh:** reset `bee` → quét bWAPP → quan sát log tới đoạn sau Spider sẽ
  thấy re-login fail; kiểm hash `bee` trong MySQL trước/sau (xem lệnh mục 4).
- **Mức: CAO với bWAPP** — đây là lý do bWAPP ra ít finding.

---

## 4. Dựng stack riêng trên máy cộng sự

```bash
git clone https://github.com/UngVangDaiLam/WebProof.git
cd WebProof

# (tùy máy) tạo mạng dùng chung nếu compose yêu cầu webproof-net external:
docker network create webproof-net   # bỏ qua nếu đã có

# Dựng 3 target + ZAP + Ollama + webproof:
docker compose up -d                                   # mặc định: DVWA + webproof + zap + ollama
docker compose -f docker-compose.bwapp.yml up -d       # bWAPP  (:8081)
docker compose -f docker-compose.juiceshop.yml up -d   # Juice Shop (:8082)
docker compose build webproof                          # rebuild sau khi sửa code

# Chạy test (KHÔNG cần stack):
python -m pytest -q                                    # kỳ vọng: all pass

# Quét 1 lab (tự reset bee nếu là bwapp):
bash scripts/scan-ba-lab.sh dvwa        # | bwapp | juiceshop | all
```

**Kiểm/sửa tay tài khoản bee của bWAPP (MySQL trong chính container bWAPP, root không
mật khẩu):**
```bash
# container tự dò theo image raesene/bwapp; nếu khác tên, thay cho đúng:
docker exec webproof-bwapp-1 mysql -uroot -e \
 "SELECT login,activated,(password=SHA1('bug')) AS pw_bug FROM bWAPP.users;"
# reset:
docker exec webproof-bwapp-1 mysql -uroot -e \
 "UPDATE bWAPP.users SET password=SHA1('bug'),activated=1,reset_code=NULL WHERE login='bee';"
```

**Cấu hình từng lab:** `config.docker.yaml` (DVWA, security=medium), `config.bwapp.yaml`
(bWAPP level 0, auth bee/bug, username_field='login', bắt buộc `form=submit`),
`config.juiceshop.yaml` (SPA JSON, không auth).

**Dashboard:** `http://localhost:5001` (chỉ dùng nội bộ, KHÔNG mở ra internet).
