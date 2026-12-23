# 14 — Nhật ký lỗi & cách sửa (chống tái phát)

> Mục đích: ghi lại từng bug đã gặp khi quét thật (bWAPP/DVWA), **nguyên nhân gốc**,
> cách sửa, file liên quan và **test bảo vệ**. Trước khi đụng vào tầng mạng
> (`http_client.py`), engine điều phối hoặc scanner, đọc file này để không phá lại
> những gì đã sửa. Mỗi mục có "Dấu hiệu tái phát" — nếu thấy lại thì mở đúng test.
>
> Quy ước: ✅ đã sửa + có test • 🔁 đang theo dõi • mỗi lần sửa mạng → **chạy
> `pytest tests/test_scope_guard.py tests/test_scanner.py tests/test_engine.py`**.

---

## #1 — Emergency-stop kích hoạt nhầm (dừng scan oan) ✅

- **Dấu hiệu:** scan dừng giữa chừng với lý do "target quá tải" dù server vẫn sống;
  log có `EMERGENCY` tăng nhanh khi quét app cố tình dễ lỗi (bWAPP/DVWA).
- **Nguyên nhân gốc:** bộ đếm "quá tải" cộng dồn **mọi** status `>= 500` và **mọi**
  lỗi transport. Nhưng `500` ở bWAPP/DVWA là **lỗi ứng dụng trên input cụ thể**
  (chính là thứ ta muốn tìm), không phải dấu hiệu server sắp sập.
- **Cách sửa:** chỉ coi là quá tải khi status ∈ `_OVERLOAD_STATUS = {502, 503, 504}`
  (gateway/quá tải thật) và khi gặp **lỗi mạng thật** (ConnectError/timeout).
  `ProtocolError` (Local/Remote) và `500` **không** tính vào emergency-stop.
- **File:** [webproof/http_client.py](../webproof/http_client.py) — `_OVERLOAD_STATUS`,
  `_record_outcome(failed=...)` trong `_send`.
- **Test bảo vệ:** `test_emergency_stop_on_overload_5xx_spike`,
  `test_app_500_does_not_emergency_stop`, `test_emergency_stop_on_connection_errors`
  trong [tests/test_scope_guard.py](../tests/test_scope_guard.py).
- **Dấu hiệu tái phát:** scan dừng sớm trên bWAPP → kiểm tra lại điều kiện `failed=`.

## #2 — RemoteProtocolError làm rớt hẳn request ✅

- **Dấu hiệu:** nhiều `[ERROR] ... RemoteProtocolError: Server disconnected without
  sending a response`; điểm chèn bị bỏ qua oan, sót finding.
- **Nguyên nhân gốc:** server HTTP/1.0 đóng keep-alive giữa chừng là lỗi **chập chờn**,
  nhưng trước đây gặp là bỏ luôn request.
- **Cách sửa:** vòng retry trong `_send` (`_SEND_MAX_TRIES = 3`, back-off nhân dần) cho
  các lỗi **vận chuyển chập chờn** (`_RETRYABLE_TRANSPORT`): RemoteProtocolError,
  ConnectError, ReadError, WriteError, ReadTimeout — thử lại bằng **kết nối mới**.
- **File:** [webproof/http_client.py](../webproof/http_client.py) — `_RETRYABLE_TRANSPORT`,
  vòng `for attempt in range(_SEND_MAX_TRIES)`.
- **Test bảo vệ:** `test_retries_remote_protocol_error_then_succeeds`,
  `test_gives_up_after_max_retries_on_transport_error`.
- **Lưu ý:** **KHÔNG** đưa `LocalProtocolError` vào `_RETRYABLE_TRANSPORT` — xem #3.

## #3 — LocalProtocolError chỉ ở POST: "Only Transfer-Encoding: chunked is supported" ✅

- **Dấu hiệu:** hàng trăm `LocalProtocolError` **chỉ trên POST**
  (user_extra, ba_pwd_attacks_1, sqli_drupal, portal...), kèm bùng nổ `[RETRY]`
  (779) và `[ERROR]` (388) trong log moderate; request mất hẳn (status 0).
  **Fail giống hệt cả 3 lần retry** trên cùng endpoint.
- **Nguyên nhân gốc (quan trọng):** đây **không** phải lỗi mạng hay bất đồng bộ.
  Check **HTTP Request Smuggling** (`_detect_http_smuggling`) và verifier của nó cố
  gửi request **đặt đồng thời `Content-Length` + `Transfer-Encoding` mơ hồ**. Thư viện
  HTTP của ta (httpx trên nền **h11**) **thực thi RFC 7230 §3.3.3** và **từ chối tự phát**
  một request framing mơ hồ → ném `LocalProtocolError` **ngay tại client, trước khi ra
  mạng**. Vì là lỗi **xác định** nên retry 3 lần luôn fail → chỉ nhân nhiễu + kéo dài scan.
  → Vì vậy mọi lần thử "reproduce" bằng request đơn lẻ (trả 200) đều 0 lỗi; lỗi chỉ lộ
  khi check smuggling chạy trên điểm chèn POST thật trong scan đầy đủ.
- **Vì sao test cũ không bắt được:** test smuggling dùng `MockTransport` — **bỏ qua
  tầng h11**, nên probe CL+TE "chạy được" trong test nhưng bất khả thi khi gửi thật.
- **Cách sửa (tận gốc):**
  1. `_send` bắt riêng `httpx.LocalProtocolError`: coi là "client từ chối phát",
     **trả `httpx.Response(status_code=0)`** (giống `_request` xử lý TransportError),
     **không retry, không log WARNING** (chỉ DEBUG `[SKIP]`). Caller nhận status 0 →
     không ra finding sai, không ném, không bùng nổ log.
  2. **Bỏ `LocalProtocolError` khỏi `_RETRYABLE_TRANSPORT`** (retry vô ích vì lỗi xác định).
- **Kết luận nghiệp vụ:** phát hiện request smuggling **đúng nghĩa cần raw socket**
  (như smuggler.py/Burp), **không khả thi qua httpx/h11** — nằm ngoài phạm vi một
  scanner non-destructive dựa trên thư viện HTTP. Check vẫn tồn tại nhưng trên transport
  tuân thủ RFC nó sẽ tự bỏ qua (status 0) thay vì phá scan.
- **File:** [webproof/http_client.py](../webproof/http_client.py) — nhánh
  `except httpx.LocalProtocolError` trong `_send`; ghi chú tại `_RETRYABLE_TRANSPORT`.
  Nguồn probe: [webproof/scanner.py](../webproof/scanner.py) `_detect_http_smuggling`,
  [webproof/verifier.py](../webproof/verifier.py) `_verify_http_smuggling`.
- **Dấu hiệu tái phát:** thấy lại `LocalProtocolError` trong log → **đừng** thêm nó vào
  retryable; tìm code nào set `Transfer-Encoding`/`Content-Length` thủ công.

## #4 — Một check lỗi làm mất TOÀN BỘ finding của điểm chèn ✅

- **Dấu hiệu:** điểm chèn có SQLi rõ ràng nhưng kết quả trống; log cho thấy một check
  khác (vd `xxe`) ném HTTP error trước.
- **Nguyên nhân gốc:** `find_candidates`/`_process_point` bắt lỗi HTTP ở **mức cả điểm
  chèn** → một check lỗi làm **loại bỏ finding của mọi check khác** đã chạy xong.
- **Cách sửa:** cô lập **từng check**: mỗi check bọc `try/except httpx.HTTPError` riêng,
  lỗi của check này không ảnh hưởng check khác. `EmergencyStopError`/`OutOfScopeError`
  **vẫn** được ném lên (không nuốt).
- **File:** [webproof/scanner.py](../webproof/scanner.py) — vòng dispatch check trong
  `find_candidates`.
- **Test bảo vệ:** `test_find_candidates_isolates_per_check_http_error`
  trong [tests/test_scanner.py](../tests/test_scanner.py).

## #5 — Bùng nổ số request (scan treo/chậm) ✅

- **Dấu hiệu:** full mode sinh ~134k request, scan rất lâu, tưởng như treo.
- **Nguyên nhân gốc:** mỗi check nạp toàn bộ danh sách payload lớn × nhiều điểm chèn.
- **Cách sửa:** ngân sách `max_probes_per_check` theo `scan_mode`
  (`_MODE_MAX_PROBES`: passive 30 → aggressive 120), cắt bớt mỗi danh sách probe.
  Moderate giảm còn ~9k request.
- **File:** [webproof/engine.py](../webproof/engine.py) `_MODE_MAX_PROBES`;
  [webproof/scanner.py](../webproof/scanner.py) `Detector.__init__(max_probes_per_check=...)`.
- **Dấu hiệu tái phát:** scan lâu bất thường → kiểm tra số probe mỗi check theo mode.

## #6 — SQLi mức 1 bWAPP không phát hiện (bổ sung oracle) ✅

- **Bối cảnh:** mức 1 bWAPP dùng `addslashes` (sqli_1/sqli_14 — chuỗi có nháy) nên
  **đúng là không injectable**; nhưng sqli_2/sqli_13 là **numeric** (`WHERE id = ...`),
  `addslashes` vô dụng → vẫn injectable. bWAPP chỉ hiện **dòng đầu** nên `1 OR 1=1`
  vô hình; phải dùng cặp boolean.
- **Cách sửa:** thêm **boolean-pair oracle** `_detect_sqli_boolean`: gửi cặp TRUE/FALSE,
  ngưỡng thích nghi theo nhiễu (đo nhiễu bằng 2 lần TRUE), tránh false-positive trên
  trang ổn định. Chạy sau khi error-based không thấy gì.
- **File:** [webproof/scanner.py](../webproof/scanner.py) `_SQL_BOOLEAN_PAIRS`,
  `_detect_sqli_boolean`, `_body_similarity`.
- **Test bảo vệ:** `test_sqli_boolean_blind_detected_when_errors_suppressed`,
  `test_sqli_boolean_blind_no_false_positive_on_stable_page`.

## #7 — Form "New Scan" thiếu tham số login phụ ✅

- **Dấu hiệu:** không truyền được `security_level`, `form=submit`... khi login bWAPP.
- **Cách sửa:** thêm field "Extra login params" (dạng `key=value`, phẩy ngăn cách) ở
  [dashboard/templates/scan.html](../dashboard/templates/scan.html); parse thành
  `extra_login_params` trong [dashboard/app.py](../dashboard/app.py).

---

## Checklist trước khi commit thay đổi tầng mạng/scan

1. `pytest tests/test_scope_guard.py tests/test_scanner.py tests/test_engine.py -q`
2. Quét thử bWAPP moderate (sau khi **hỏi người dùng**): kiểm tra log **0**
   `LocalProtocolError`, `EMERGENCY = 0`, tốc độ ổn định.
3. Không đưa lỗi client-side xác định (`LocalProtocolError`) vào cơ chế retry.
4. Không bắt lỗi HTTP ở mức cả điểm chèn (giữ cô lập từng check).
