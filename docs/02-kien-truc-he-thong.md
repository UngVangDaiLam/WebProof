# WebProof — Kiến trúc hệ thống

> Hai sơ đồ (ảnh để nhìn, mô tả bên dưới):
> - **Sơ đồ 4 tầng xử lý** — [so-do-kien-truc.png](so-do-kien-truc.png): một lần quét đi qua những tầng nào.
> - **Sơ đồ hạ tầng triển khai** — [so-do-ha-tang.png](so-do-ha-tang.png): phần mềm xếp thành mấy lớp, chạy trong mấy container.
>
> Nguồn sửa được của sơ đồ là hai file `*.src.html` cùng thư mục; render lại bằng lệnh ở cuối tài liệu.

---

## 1. Ba nguyên tắc thiết kế

Nói được ba câu này là nắm được kiến trúc:

1. **Tách Phát hiện và Xác minh.** Detector được phép nhạy và sai; Verifier phải chặt và có bằng chứng. Không module nào vừa đoán vừa tự kết luận.
2. **LLM đề xuất, oracle phán quyết.** LLM chỉ gợi ý payload và viết văn báo cáo. Trạng thái `verified` chỉ do oracle xác định trong Verifier gán, không bao giờ do LLM.
3. **Mọi request đi qua một cửa.** HTTP Client + Scope Guard là chỗ duy nhất gửi request ra ngoài, nên kiểm soát phạm vi, tốc độ và nhật ký ở một chỗ.

---

## 2. Sơ đồ 4 tầng xử lý — một lần quét đi qua đâu

![Sơ đồ 4 tầng](so-do-kien-truc.png)

Dữ liệu chảy từ trên xuống. Mỗi tầng nhận đầu ra của tầng trên làm đầu vào:

| Tầng | Câu hỏi nó trả lời | Làm gì |
|---|---|---|
| ① **Thu thập** | Có những chỗ nào để tấn công? | Recon dò hạ tầng; Auth đăng nhập; Crawler (ZAP Spider + Client Spider) bò ra danh sách **điểm chèn** = (URL, method, tham số). |
| ② **Phát hiện** | Chỗ này *có dấu hiệu* lỗi không? | 22 bộ dò của WebProof bơm probe rẻ, sinh `suspected`. ZAP quét bề mặt (header, thư viện cũ…) sinh `observed`. |
| ③ **Xác minh ★** | Lỗi đó *có thật* không? | Verifier gửi PoC, chạy oracle. Đây là điểm mới của đề tài — xem mục 4. |
| ④ **Báo cáo** | Người sửa cần biết gì? | Reporter gắn CVSS/PoC/cách sửa; Dashboard + SQLite để xem, tra lịch sử, so sánh. |

**LLM đứng ngoài bốn tầng**, chỉ nối vào hai chỗ: gợi ý payload cho tầng ② khi probe tĩnh không ra gì, và viết diễn giải cho tầng ④. Nó **không** được chạm vào việc kết luận lỗi.

**Không chồng lấn với ZAP:** mục nào WebProof tự làm sâu thì tắt rule tương ứng của ZAP, nên mỗi mục chỉ một bên làm (chi tiết ở `04-danh-muc-kiem-thu.md`).

---

## 3. Sơ đồ hạ tầng triển khai — phần mềm xếp thành mấy lớp

![Sơ đồ hạ tầng](so-do-ha-tang.png)

Khác với sơ đồ 4 tầng (nói *luồng xử lý*), sơ đồ này nói *cách code được xếp lớp và đóng gói*. Toàn bộ WebProof chạy trong **một** container Python; bên trong chia **5 lớp**, mỗi lớp chỉ gọi lớp ngay dưới:

| Lớp | File chính | Chức năng — nhiệm vụ |
|---|---|---|
| ① **Giao diện** | `dashboard/app.py`, `run_scan.py` | Nhận lệnh quét và trả kết quả. Ba đường vào cùng một Engine: trang web Flask (cổng 5001), luồng SSE đẩy tiến trình thời gian thực về trình duyệt, và CLI `run_scan.py` chạy không cần giao diện. Đầu ra chuẩn hoá về một `ScanConfig`. |
| ② **Điều phối** | `webproof/engine.py` | `Engine.run()` là bộ não: dựng từng giai đoạn theo đúng thứ tự, cô lập lỗi từng khối (recon hỏng không làm chết cả lần quét), ghi checkpoint sau mỗi điểm chèn để quét lại được từ chỗ dừng. |
| ③ **Xử lý** | `recon.py`, `auth.py`, `scanner.py`, `verifier.py`, `reporter.py` | Năm khối nghiệp vụ chạy tuần tự. Đây là nơi làm việc thật — mục 4 mô tả từng khối. |
| ④ **Ra mạng** | `webproof/http_client.py` | `ScopeGuard` — cổng duy nhất ra ngoài. Mọi khối ở lớp ③ đều gọi `guard.request()`; không khối nào tự mở `httpx.Client` riêng. Mục 5 mô tả. |
| ⑤ **Lưu trữ** | `webproof/db.py`, `output/` | SQLite giữ phần có cấu trúc, cần truy vấn (thông tin lần quét, danh sách phát hiện, độ phủ). Phần nặng — thân request/response, ảnh chụp — để ở file JSON và `output/evidence/`. Mỗi phát hiện giữ `idx` để tra ngược về bằng chứng đầy đủ. |

**Bốn container trên một mạng Docker riêng (`webproof-net`), không mở ra internet:**

| Container | Cổng | Vai trò | Trần tài nguyên |
|---|---|---|---|
| `webproof` | 5001 | Năm lớp ở trên + Chromium headless cho oracle XSS | 8 nhân · 2 GB |
| `zap` | 8090 | OWASP ZAP: Spider, Client Spider, quét thụ động bề mặt | 4 nhân · 4 GB |
| `ollama` | 11434 | LLM cục bộ `qwen2.5:3b`, gọn trong 6 GB VRAM. Chạy cục bộ nên **dữ liệu target không rời máy** | 4 nhân · 4 GB · 1 GPU |
| `bwapp`/`dvwa` | 80 | Target lab cố tình chứa lỗi, cùng mạng, **không** expose internet | 4 nhân · 768 MB |

Người dùng từ laptop ở xa mở Dashboard cổng 5001 qua Tailscale/RustDesk. Các cổng 5001/8090/11434/80 tuyệt đối không port-forward ra internet.

---

## 4. Năm khối ở lớp xử lý — chức năng và giao diện

Kiểu dữ liệu dùng chung (`webproof/models.py`): `ScanConfig` (cấu hình), `Session` (cookie/header), `InjectionPoint` (một tham số của một request), `Finding` (một phát hiện kèm `status` + `verification`), `ScanResult` (gói kết quả, có cả `findings` và `refuted`).

| # | Khối | Vào → Ra | Nhiệm vụ |
|---|---|---|---|
| 1 | **Recon** `recon.py` | target → `recon_summary` + URL mồi | Quét cổng (bằng socket, **không** gọi Nmap ngoài), nhận diện công nghệ/server, đọc TLS, cookie, robots/sitemap, đoán đường dẫn. Chạy trước đăng nhập nên chỉ thấy phần công khai; lỗi ở đây chỉ ghi cảnh báo rồi đi tiếp. |
| 2 | **Auth** `auth.py` | `ScanConfig.auth` → `Session` | Đăng nhập form, giữ phiên, làm mới CSRF, tự đăng nhập lại khi phiên hết hạn. Đăng nhập hỏng thì **dừng** — quét ẩn danh sẽ sót gần hết trang phía trong mà báo cáo vẫn trông bình thường. |
| 3 | **Detector** `scanner.py` | `InjectionPoint` → `Finding(suspected/observed)` | 22 bộ dò (bảng điều phối trong `find_candidates`). Bơm probe rẻ tìm *dấu hiệu*; được phép nhạy và sai vì Verifier sẽ lọc lại. Chạy 4 luồng song song, nhưng nhịp gửi vẫn do một ScopeGuard chung điều phối. |
| 4 | **Verifier ★** `verifier.py` | `Finding(suspected)` → `verified`/`unconfirmed`/`refuted` | Khối lõi của đề tài. Gửi PoC, chạy oracle xác định. Chỉ nó được gán `verified`. Mục 4b liệt kê oracle. |
| 5 | **Reporter** `reporter.py` | `ScanResult` → `results.json` + `report.html` | Tính CVSS, dựng PoC/cURL, gộp cảnh báo ZAP và phát hiện recon vào cùng danh sách nhưng giữ trường `source`. Phần diễn giải (impact/remediation/tóm tắt) do LLM viết, chạy sau cùng. |

### 4b. Oracle trong Verifier — bằng chứng phải là thứ chỉ lỗ hổng mới tạo ra được

Nguyên tắc chung: oracle **không** được lấy chính dữ liệu mình gửi làm bằng chứng. Trang web nào cũng hay in lại tham số nhập vào, nên "thấy chuỗi đánh dấu trong phản hồi" là bằng chứng vòng tròn. Oracle đúng dựa vào thứ hệ thống bị tấn công **tự sinh ra**:

| Lớp lỗi | Oracle (bằng chứng) |
|---|---|
| SQLi | UNION trả về giá trị do DB tính (marker ngẫu nhiên trong ô dữ liệu, trang 200) → chênh TRUE/FALSE → độ trễ thời gian |
| XSS | Trình duyệt thật (Chromium) chạy JS và ghi nonce vào `window` — chỉ engine JS làm được |
| CmdI | Output của lệnh `echo <nonce>` do shell hệ điều hành sinh |
| LFI / Path Traversal | Nội dung `/etc/passwd` do hệ thống file trả về |
| Open Redirect | Header `Location` do server đặt, kèm mã 3xx |
| CRLF | Marker nằm trong **header thật**, không phải body |
| SSRF / XXE blind | Target tự **gọi về** listener OOB |

Ba trạng thái còn lại: **observed** (ghi nhận trực tiếp — thiếu header, cookie thiếu cờ; không có gì để chứng minh), **suspected** (detector thấy dấu hiệu nhưng chưa có oracle — như CSRF), **unconfirmed** (oracle đã chạy nhưng không đủ cơ sở kết luận). Chi tiết phân biệt ở `architecture.py` (trang /about của Dashboard).

---

## 5. Lớp ra mạng — ScopeGuard là cổng duy nhất

Tất cả nằm trong `webproof/http_client.py`. Một request đi qua các bước, theo đúng thứ tự:

1. **Chặn phạm vi:** so cả host lẫn cổng với `scope_hosts`; ngoài danh sách → ném `OutOfScopeError`, gói tin không rời máy. Kiểm lại ở **từng bước** redirect, không cờ nào bypass.
2. **Giới hạn nhịp:** `rate_limit` request/giây, và tối đa `detect_concurrency` request bay đồng thời (hai thứ độc lập — 4 luồng không có nghĩa gửi gấp 4 lần).
3. **Back-off thích ứng:** tỷ lệ bị chặn/timeout tăng → hệ số chờ nhân 1.5× mỗi bước, trần 8×; target trả lời bình thường trở lại thì co dần.
4. **Hai mức phản ứng khi bị chặn:** từ 50% response bị chặn → cảnh báo mềm, ghi `blocked_reason`, vẫn quét chậm lại; từ 85% → dừng cứng (tránh bị ban).
5. **Dừng khẩn cấp:** 70% trong 50 request gần nhất là 5xx/lỗi kết nối → dừng để bảo vệ target.
6. **Nhật ký đã che bí mật:** URL được redact trước khi ghi log; secret (khoá ZAP, mật khẩu) đọc từ biến môi trường, không vào file cấu hình, không vào kho mã.

Chromium (oracle XSS) tự mở kết nối riêng nên **được truyền ScopeGuard** để vẫn kiểm phạm vi.

---

## 6. Ranh giới an toàn (bắt buộc)

- `scope_hosts` rỗng → Engine từ chối chạy.
- Payload chỉ đọc/thăm dò; bộ lọc loại payload ghi/xoá/DoS trước khi gửi, kể cả payload do LLM sinh.
- Target chặn >85% → tự dừng và nói rõ lý do.
- Báo cáo nói cả phần thiếu: độ phủ thấp, bị chặn giữa chừng, WAF can thiệp đều được ghi lại. Một lần quét sót trang mà im lặng còn nguy hiểm hơn không quét.
- Chỉ chạy trên lab huấn luyện hoặc hệ thống có văn bản cho phép.

---

## 7. Vẽ lại sơ đồ

Hai sơ đồ là SVG nhúng trong HTML, render ra PNG bằng Edge/Chrome headless:

```bash
EDGE="/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
"$EDGE" --headless --disable-gpu --hide-scrollbars --force-device-scale-factor=2 \
  --window-size=1400,1000 --screenshot=docs/so-do-kien-truc.png docs/so-do-kien-truc.src.html
"$EDGE" --headless --disable-gpu --hide-scrollbars --force-device-scale-factor=2 \
  --window-size=1400,1020 --screenshot=docs/so-do-ha-tang.png docs/so-do-ha-tang.src.html
```

Sửa nội dung trong file `.src.html` rồi chạy lại là ra PNG mới.
