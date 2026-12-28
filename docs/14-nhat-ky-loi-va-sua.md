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

## #8 — LLM sinh chữ không dừng, kéo cả lần quét đứng lại ✅

- **Dấu hiệu:** quét full/aggressive gần như đứng yên (đo 24/12/2026: 3/136 điểm sau
  8 phút); log có `Ollama không phản hồi: timed out` hàng loạt cùng một giây; GPU ~92%.
- **Nguyên nhân gốc:** `suggest_payloads` không đặt `num_predict`. Model 3B rơi vào lặp,
  sinh hơn 25.000 token cho tới khi hết `llm_timeout` (360 giây). `OLLAMA_NUM_PARALLEL=1`
  nên các luồng quét khác xếp hàng phía sau và hết giờ cùng lúc.
- **Cách sửa:** mọi lời gọi có trần `_DEFAULT_MAX_TOKENS`; gợi ý payload dùng trần ngắn
  hơn `_PAYLOAD_MAX_TOKENS`.
- **File:** [webproof/llm_interface.py](../webproof/llm_interface.py) — `_generate`.
- **Test bảo vệ:** `TestOutputCap` trong [tests/test_llm.py](../tests/test_llm.py).

---

## #9 — Một trang redirect vòng lặp làm chết cả lần quét ✅

- **Dấu hiệu:** quét dừng với lỗi `Quá 5 lần redirect: <url>`.
- **Nguyên nhân gốc:** `TooManyRedirectsError` kế thừa `Exception`, trong khi scanner và
  engine chỉ cô lập họ `httpx.HTTPError`, nên lỗi của một trang nổi lên tận engine.
- **Cách sửa:** cho nó kế thừa `httpx.TooManyRedirects`. Điểm chèn đó được ghi là quét dở.
- **File:** [webproof/http_client.py](../webproof/http_client.py).
- **Test bảo vệ:** `test_redirect_loop_on_one_page_does_not_kill_the_scan`.

## #10 — Sai/thiếu dữ liệu trong báo cáo ✅

- SSTI đã xác minh không có điểm CVSS (thiếu mẫu) → thêm mẫu, CWE-1336, WSTG-INPV-18.
- XSS stored bị chấm bằng mẫu reflected (nhánh stored không bao giờ chạy tới).
- Host header: dấu hiệu tô bằng chứng ghi nhầm marker ngẫu nhiên thay vì giá trị phản chiếu.
- **Test bảo vệ:** `test_verified_ssti_is_scored`, `test_every_detector_check_has_cvss_template`,
  `test_stored_xss_uses_its_own_vector`, `test_host_header_marker_is_the_reflected_value`.

---

## #11 — Bỏ sót phần lớn trang chức năng của bWAPP ✅

- **Dấu hiệu:** quét bWAPP chỉ thấy 34/125 trang trong menu bug (đo 24/12/2026); không có
  trang nào của nhóm xss, sm, csrf, lfi, ssrf, xxe.
- **Nguyên nhân gốc:** `discover_authenticated_urls` chỉ thử 40 mục đầu của mỗi menu, mà
  menu bWAPP có 159 mục. Menu lặp trên mọi trang nên phần ngân sách còn lại bị gửi trùng.
- **Cách sửa:** nâng trần (300 mục, 400 lần gửi), không gửi lại menu điều hướng đã đi hết,
  ghi cảnh báo khi chạm trần.
- **File:** [webproof/recon.py](../webproof/recon.py) — `discover_authenticated_urls`.
- **Test bảo vệ:** `test_long_menu_is_followed_to_the_end`,
  `test_same_menu_on_other_pages_is_not_resubmitted`.

---

## #12 — Tìm URL phụ thuộc vào kiểu web lab, bỏ sót trên web khác ✅

Đo trên web mẫu trong bộ nhớ (không phải web thật): trang 5/11 → 11/11, tham số 3/7 → 7/7.

- Cùng tên tham số ở nhiều trang (`/news?id=`, `/user?id=`) bị gộp thành một điểm chèn
  → lấy tham số theo từng URL, phân biệt cả `index.php?page=a` và `?page=b`.
- Regex chỉ hiểu thuộc tính có nháy → dùng `html.parser` (không nháy, `&amp;`, `<base>`,
  iframe, form không đóng, `<button name>`).
- Web trả 200 cho mọi URL làm recon báo hàng trăm đường dẫn giả → `drop_catch_all`.
- Hàng nghìn trang cùng dạng (`/product/1..n`) ăn hết ngân sách → chỉ lấy trang đại diện.
- Đọc thêm: đường dẫn trong JavaScript, sitemap index, sitemap khai trong robots.txt.
- Target có thư mục con bị ghép sai URL seed → `urljoin`.
- **An toàn:** crawler và ZAP Spider không ghé link đăng xuất/xoá.
- **Giới hạn còn lại:** thân request JSON và GraphQL chưa được fuzz.
- **File:** [webproof/url_discovery.py](../webproof/url_discovery.py), `recon.py`,
  `zap_client.py`, `engine.py`. **Test:** [tests/test_url_discovery.py](../tests/test_url_discovery.py).

---

## #13 — Form dùng chung bị quét lại trên từng trang; dashboard đọc trúng checkpoint rỗng ✅

- **Dấu hiệu:** bWAPP có 359 điểm chèn nhưng 259 là hai menu `bug` và `security_level`
  lặp trên mọi trang; log có `JSONDecodeError` ở `/api/scan/status`.
- **Cách sửa:** form giống hệt nhau có trên ≥ 10 trang và ≥ 30% số trang có form thì chỉ quét
  3 trang đại diện. Checkpoint ghi qua file tạm rồi đổi tên, dashboard chịu được file hỏng.
- **Đánh đổi:** trang xử lý riêng form chung khác các trang còn lại có thể bị sót.
- **File:** `url_discovery.py` (`site_wide_signatures`), `zap_client.py`, `engine.py`,
  `dashboard/app.py`. **Test:** `test_site_wide_form_is_sampled_but_page_forms_are_all_kept`,
  `test_unreadable_checkpoint_is_treated_as_missing`.

---

## #14 — 8 luồng quét chỉ dùng được 1 nhân CPU ✅

- **Dấu hiệu:** container webproof đứng ở ~100% CPU (1 nhân), bWAPP và GPU gần như rảnh.
- **Nguyên nhân gốc:** `_response_changed` dùng `difflib` so từng ký tự cả trang, khoảng 1 giây
  cho trang 11 KB. Lấy mẫu bằng py-spy: 95% CPU nằm ở đây, chủ yếu do check `nosqli` gọi.
  Python chỉ cho một luồng tính toán mỗi lúc (GIL) nên các luồng khác phải chờ.
- Cùng kiểu: SQLi boolean (`_body_similarity`) và `_similarity` của verifier.
- **Cách sửa:** module `text_compare` bỏ phần đầu/cuối giống nhau, chỉ so kỹ chỗ khác nhau.
- **File:** [webproof/text_compare.py](../webproof/text_compare.py). **Test:** `tests/test_response_compare.py`.

---

## #15 — Bỏ sót tham số GET nằm trong link trên trang ✅

- **Dấu hiệu:** trang chỉ nhận tham số qua link `?message=...` (không phải form) không được
  quét; điểm chèn thật bị bỏ nếu ZAP spider không tình cờ ghi lại URL kèm query.
- **Cách sửa:** khi đọc trang (direct-scrape), trích luôn tham số query từ các link in-scope
  trên chính trang đó, trừ link đăng xuất/xoá.
- **File:** [webproof/zap_client.py](../webproof/zap_client.py) — `_direct_scrape_forms`.
- **Test:** `test_get_param_in_page_link_becomes_injection_point`.

---

## #16 — Các ô khác trong form bị gửi rỗng; nhãn html-escaped luôn sai ✅

- **Dấu hiệu:** các trang XSS cơ bản của bWAPP (`xss_get`, `xss_post`) không ra phát hiện
  nào; mọi phản chiếu đều bị dán nhãn `context=html-escaped`.
- **Nguyên nhân gốc 1:** scanner chỉ điền ô đang thử, các ô còn lại gửi rỗng → trang bắt
  nhập đủ từ chối request trước khi xử lý, nên ô đó coi như chưa kiểm tra.
- **Nguyên nhân gốc 2:** `_reflection_context` so `html.escape(marker)` với body, mà marker
  chỉ gồm chữ+số nên bản escape bằng chính nó → điều kiện luôn đúng.
- **Cách sửa:** `companion_value` sinh giá trị mồi vô hại, đúng định dạng cho các ô còn lại
  (bỏ qua mật khẩu/file/hidden; `<select>` giữ option thật); verifier cũng điền các ô đó
  trước khi submit. Bỏ hẳn nhánh `html-escaped` sai.
- **Đánh đổi:** form được chấp nhận nhiều hơn nên trên web thật sẽ tạo thêm dữ liệu —
  chỉ quét bản staging.
- **File:** [webproof/url_discovery.py](../webproof/url_discovery.py),
  [webproof/scanner.py](../webproof/scanner.py), [webproof/verifier.py](../webproof/verifier.py).
- **Test:** `tests/test_reflection_context.py`, `test_companion_value`,
  `test_other_fields_are_filled_so_the_form_is_accepted`.

---

## #17 — Gửi cả checkbox chưa tick, kể cả ô "xoá" ✅

- **Dấu hiệu:** `htmli_stored.php` / `xss_stored_1.php` có checkbox `entry_delete`; scanner
  gửi mọi checkbox bất kể đã tick hay chưa, nên mỗi probe đều kèm lệnh xoá. Trước #16 form
  hay bị từ chối (các ô khác rỗng) nên chưa lộ; điền đủ ô là lệnh xoá chạy thật.
- **Cách sửa:** chỉ gửi checkbox có thuộc tính `checked`, đúng như trình duyệt. Thêm
  `is_destructive_name`: ô/nút tên gợi ý xoá-huỷ thì không gửi, không fuzz, không bấm.
  Radio vẫn lấy lựa chọn đầu để form hợp lệ.
- **Vì sao quan trọng:** CLAUDE.md yêu cầu payload non-destructive; đây là đường gây mất
  dữ liệu trên web thật.
- **File:** [webproof/url_discovery.py](../webproof/url_discovery.py).
- **Test:** `test_unticked_checkbox_is_not_sent`,
  `test_destructive_fields_are_never_sent_or_fuzzed`, `test_destructive_submit_button_is_not_pressed`.

---

## #18 — Một URL dị dạng kết thúc cả lần quét ✅

- **Dấu hiệu:** lần quét 03:46 ngày 24/12/2026 dừng ở điểm 14/169 với
  `For absolute URLs, path must be empty or begin with '/'`.
- **Nguyên nhân gốc:** `httpx.InvalidURL` kế thừa thẳng `Exception`, KHÔNG thuộc
  `httpx.HTTPError`, nên nó vượt qua lớp cô lập theo-check và theo-điểm rồi nổi lên engine
  (cùng loại lỗi với #9). Chưa xác định được chỗ sinh ra URL hỏng: log cũ chỉ ghi một dòng
  thông báo, không có traceback, và 8 luồng chạy song song nên request cuối trong log
  không chắc thuộc điểm gây lỗi.
- **Cách sửa:** gom `POINT_ERRORS = (httpx.HTTPError, httpx.InvalidURL, UnicodeError)` dùng
  chung cho scanner và engine. Dashboard đổi sang `logger.exception` để lần hỏng sau có
  traceback. Log `DETECT PHASE` in đủ danh sách check (trước chỉ in 5 cái đầu → đọc log
  tưởng chỉ bật 5 check).
- **Phần đã quét vẫn được giữ:** `recover_partial_scan` dựng báo cáo từ 25 phát hiện.
- **File:** [webproof/http_client.py](../webproof/http_client.py), `scanner.py`, `engine.py`,
  [dashboard/app.py](../dashboard/app.py).
- **Test:** `test_malformed_url_on_one_point_does_not_kill_the_scan`,
  `test_malformed_url_during_verify_is_isolated`.

---

## #19 — Timeout không làm scanner chậm lại → emergency stop cắt lần quét ✅

- **Dấu hiệu:** lần quét 04:01 ngày 24/12/2026 dừng ở 26/171 điểm sau 5 phút với
  `[EMERGENCY STOP] 42/50 request gần nhất bị 5xx hoặc lỗi kết nối`. Đếm được 127
  `ReadTimeout` rải trên nhiều trang; bWAPP không bị OOM, chỉ là không theo kịp.
- **Nguyên nhân gốc:** `_backoff_factor` chỉ đổi qua `_record_block`, vốn chạy theo **mã
  trạng thái**. Timeout ném exception nên không bao giờ chạm tới đó → scanner giữ nguyên
  tốc độ cho tới khi emergency stop cắt cả lần quét. Trước khi tăng tốc #14 thì scanner
  chậm sẵn nên chưa lộ.
- **Cách sửa:** `_slow_down()` giãn nhịp khi gặp timeout/lỗi kết nối (cả lúc retry) và khi
  nhận 5xx. Emergency stop vẫn giữ làm chốt chặn cuối.
- **File:** [webproof/http_client.py](../webproof/http_client.py).
- **Test:** [tests/test_backoff.py](../tests/test_backoff.py).

## #20 — Location không hợp lệ làm chết check; nhiễu từ trang liệt kê thư mục ✅

- **Nguyên nhân gốc của #18:** log mới chỉ thẳng ra — các check `rfi` / `path-traversal`
  trên tham số `url`, `ReturnUrl` của những trang chuyển hướng. Trang phản chiếu giá trị
  tham số vào header `Location`, nên `URL.join` ném `httpx.InvalidURL`.
  Giờ: dừng đi theo redirect, trả chính response đó, ghi log — không làm hỏng check.
- **Nhiễu:** link đổi thứ tự cột của trang liệt kê thư mục (`?C=N;O=D`) bị tạo thành điểm
  chèn (7 điểm ở lần quét 03:46). Thêm `is_index_sort_param` để bỏ.
- **Trần dò URL:** 150 → 400 trang; lần quét 04:01 vẫn báo "chạm trần 150 trang, còn 80 URL
  chưa mở".
- **File:** `http_client.py`, `url_discovery.py`, `zap_client.py`, `recon.py`.

---

## #21 — Số luồng quét: 8 → 4, và cho config quyết định ✅

- **Vấn đề:** `_DETECT_CONCURRENCY` bị hard-code. Nâng 4 → 8 ngày 23/12/2026 dựa trên phép
  đo "bWAPP trả lời 1,9 ms, chỉ dùng 0,09% CPU" — nhưng phép đo đó SAI ngữ cảnh: lúc ấy nút
  thắt là chính scanner (2,3 req/s, xem #14), nên target nhàn là đương nhiên. Scanner nhanh
  lên thì bWAPP mới lộ là nút thắt (#19).
- **Cách sửa:** thêm `ScanConfig.detect_concurrency`, mặc định **4**, cho phép 1..32, đọc từ
  YAML. `config.bwapp.yaml` để 4.
- **Về đa luồng:** luồng chỉ giúp trong lúc CHỜ mạng (Python chỉ cho một luồng tính toán mỗi
  lúc). Đo với server giả: 1 luồng 28 req/s, 8 luồng 50 req/s — vẫn tăng thông lượng, nhưng
  chỉ có ích nếu target theo kịp. Con số đúng phụ thuộc sức của TARGET, không phải số nhân CPU.
- **File:** [webproof/models.py](../webproof/models.py), `config_loader.py`, `engine.py`,
  [config.bwapp.yaml](../config.bwapp.yaml).
- **Test:** `test_detect_concurrency_comes_from_config`, `test_invalid_detect_concurrency_rejected`.

---

## #22 — Báo cáo LLM hiện ra dạng markdown thô trên trang chủ ✅

- **Dấu hiệu:** người dùng báo "dashboard chỉ thấy 1 phần thông tin".
- **Nguyên nhân:** LLM viết markdown (`## tiêu đề`, `**đậm**`), nhưng `index.html` render
  bằng `replace('\n', '<br>')|safe` thay vì filter `markdown` — nên `##` và `**` hiện ra
  thành ký tự thô, đọc như bị thiếu/lỗi. Trang chi tiết lỗi vốn đã dùng `|markdown` đúng.
- **Cách sửa:** trang chủ dùng `{{ report.executive_summary|markdown }}` + class `md-body`.
- **Dọn field chết:** `threat_analysis` luôn là `{}` kể từ khi gộp 4 lần gọi LLM thành một
  `full_report` — bỏ khỏi báo cáo để không trông như dữ liệu bị thiếu.
- **File:** [dashboard/templates/index.html](../dashboard/templates/index.html),
  [webproof/reporter.py](../webproof/reporter.py).
- **Test:** `test_executive_summary_is_rendered_as_markdown`.

---

## #23 — False positive: oracle nhầm "trang đội payload" thành "tiêm thành công" ✅

Phân tích lần quét 04:24→05:33 ngày 24/12/2026 (chế độ `full`, 161 điểm, 138.790 request,
57 phát hiện "đã xác minh").

- **Lỗi nặng nhất — phản chiếu bị tính là tiêm:** `_verify_sqli_union` và `_verify_rfi` chỉ
  kiểm tra `nonce in body`. Nonce nằm sẵn TRONG payload, nên trang nào in lại tham số
  (trang XSS, ô tìm kiếm, trang chuyển hướng) cũng thành "verified". Chính verifier
  open-redirect đã ghi chú tránh bẫy này, hai oracle kia thì chưa.
  → `_marker_beyond_echo()`: xoá mọi bản sao payload (thô, HTML-escape, URL-encode) rồi mới
  tìm marker. Vẫn báo lỗi khi trang vừa phản chiếu vừa tiêm thật.
  Ảnh hưởng: 6/6 RFI và một phần 14 SQLi (trên `http_response_splitting.php`,
  `unvalidated_redir_fwd_*`, `xss_ajax_*`) là FP của lớp này.
- **IDOR quá lỏng:** chỉ cần "HTTP 200 + body khác baseline". Đo được 57/74 phát hiện IDOR có
  giá trị gốc KHÔNG phải mã định danh (`ZAP`, `sci-fi`, `test`, `en`, `Date()`, URL, tên file)
  → thêm `is_object_reference()`. Thêm `SITE_WIDE_SOURCE`: menu điều hướng đổi giá trị thì
  trang đổi là thiết kế, không phải lỗ hổng (2 ca `param=bug`).
- **Trùng lặp:** 22/161 điểm chèn trùng vì ba nguồn (`url-query`, `link-query`,
  `direct-scrape`) cùng đọc một trang mà khoá chống trùng chỉ so trong từng nguồn → tốn ~14%
  thời gian, báo cáo hiện 12/57 phát hiện lặp. Thêm `_dedupe_across_sources` (chỉ gộp khi
  KHÁC nguồn, giữ bản nhiều field nhất) và `_dedupe_findings` trong reporter.
- **Đã kiểm tra là ĐÚNG, không sửa:** XSS (17 ca, trình duyệt chạy JS và ghi nonce vào
  `window`), CMDI (2, `echo nonce`), LFI/path-traversal (6, nội dung `/etc/passwd`),
  open-redirect (4, `Location` trỏ domain marker), CRLF (2, marker nằm trong header THẬT).
- **Tôi đã kết luận sai một lần:** `verification.similarity = 1.0` của IDOR là độ ổn định
  giữa hai lần gửi cùng payload, KHÔNG phải độ giống baseline. Verifier có so với baseline ở
  `_verify_idor`. Kết luận "chứng minh được cả 5 ca đều sai" ban đầu là sai.
- **File:** [webproof/verifier.py](../webproof/verifier.py), `scanner.py`, `zap_client.py`,
  `url_discovery.py`, `reporter.py`.
- **Test:** [tests/test_false_positives.py](../tests/test_false_positives.py) (28 test).

---

## #24 — FP còn sót: marker lấy từ trang 404 của Apache ✅

Kiểm lại sau lần quét 06:28 (chế độ `safe`, 10 check, 143 điểm, 15,2 phút, 28 phát hiện
"đã xác minh", **0 trùng lặp** — xác nhận #23 chạy đúng).

- **Vẫn còn FP:** `http_response_splitting.php?url=`, `unvalidated_redir_fwd_1.php?url=`,
  `unvalidated_redir_fwd_2.php?ReturnUrl=` vẫn bị báo SQLi. Dấu vết: `status_code: 404`.
- **Tái hiện bằng request thật:** trang trả 302 tới đúng giá trị payload → verifier đi theo
  → rơi vào trang 404 của Apache, trang này in lại đường dẫn:
  `The requested URL /' UNION SELECT 'WPUNION_...' was not found on this server.`
  Marker xuất hiện là do WEB SERVER in lỗi, không phải SQL chạy.
- **Vì sao #23 trượt:** trang 404 cắt mất phần sau dấu `#`, nên so nguyên chuỗi payload
  không khớp. Sửa: `_marker_beyond_echo` so theo **ngữ cảnh 8 ký tự đứng trước marker**
  (và các biến thể escape/encode), xét từng lần marker xuất hiện.
- **Thêm chốt chặn:** union-marker chỉ chấp nhận `status_code == 200` — UNION chạy được thì
  ứng dụng trả trang bình thường kèm dữ liệu, không phải trang lỗi 4xx/5xx.
- **Phần còn lại đã kiểm, đều vững:** 25/28 ca. SQLi đều `status 200` trên đúng các trang
  SQLi thật (`sqli_1/2/3/6/7/13`, `xss_login`); 14 XSS do trình duyệt chạy JS thật;
  2 path-traversal đọc được nội dung file.
- **File:** [webproof/verifier.py](../webproof/verifier.py).
- **Test:** `test_union_marker_from_error_page_is_not_sqli`,
  `test_union_oracle_requires_status_200`.

---

## #25 — Rà nhóm chưa xác minh và nhóm mức thấp ✅

Trước đây mới soi 28 ca "đã xác minh"; 314 mục còn lại chưa rà. Kết quả rà (lần quét 06:28,
342 mục):

- **SSRF — 30 ca, FP toàn bộ, CÙNG GỐC với #23.** Chữ ký `instance-id`, `ami-id`,
  `iam/security-credentials` là MỘT PHẦN của chính probe
  (`http://169.254.169.254/latest/meta-data/instance-id`). Trang in lại tham số — hoặc lỗi
  MySQL trích lại nó — là đủ khớp. Báo cả trên `firstname`, `lastname`, `title`.
  → Dùng `marker_beyond_echo` (chuyển từ `verifier.py` sang `scan_helpers.py` để dùng chung)
  trong `_detect_ssrf` và `_detect_deserialization`.
- **NoSQL — 13 ca, FP toàn bộ.** `param[$ne]=` biến giá trị thành mảng trong PHP nên MỌI app
  PHP đều đổi phản hồi. bWAPP chạy MySQL, không có MongoDB.
  → `_SQL_ENGINE_RE`: trang nào lộ ra backend là SQL thì không báo NoSQL injection.
- **Mức thấp (79 ca Low, CVSS 3.1) — KHÔNG phải FP, mà là nhiễu lặp.** Header
  `x-content-type-options` đúng là thiếu thật, nhưng bị báo lại trên 79 trang; `heuristic`
  lặp `server_version_header` trên 78 trang. 342 mục báo cáo chỉ ứng với 187 vấn đề riêng biệt.
  → `_collapse_site_wide`: gộp thành MỘT mục kèm số trang bị ảnh hưởng và 5 trang ví dụ.
- **CSRF — 41 ca `suspected`, đúng trên bWAPP** (không form nào có token). Giữ nguyên, nhưng
  lưu ý có cả form menu điều hướng `portal.php?bug=` — đổi menu không phải thay đổi trạng thái.
- **XSS 16 + SQLi 8 chưa xác nhận: hệ thống chạy ĐÚNG.** Đó là ứng viên mà trình duyệt/oracle
  không xác nhận được — mục đích của trạng thái "chưa xác nhận" chính là vậy.
- **File:** `scanner.py`, `scan_helpers.py`, `verifier.py`, `reporter.py`.
- **Test:** `test_ssrf_signature_inside_the_probe_is_not_ssrf`,
  `test_nosqli_not_reported_when_backend_is_sql`, `test_site_wide_config_issue_is_one_finding`.

---

## #26 — RFI: không thể xác minh bằng cách soi body ✅

Kiểm lại sau lần quét 07:21 (chế độ `full`, 6 check, 143 điểm, 22,3 phút, 116 mục, 10 ca
"đã xác minh", **0 trùng lặp**).

- **Các bản sửa trước đã ăn:** IDOR từ 5 ca "đã xác minh" về **0**; `heuristic` từ 79 mục
  còn **3**; không còn mục trùng lặp nào.
- **Còn FP:** 3 ca RFI trên `sqli_7.php`, `htmli_stored.php`, `xss_stored_1.php` — đều là
  tham số `entry` của trang lưu-rồi-hiển-thị. Đáng ngờ vì `rlfi.php`, trang RFI thật của
  bWAPP, lại KHÔNG có tên trong danh sách.
- **Tái hiện:** bài viết được lưu rồi in lại y nguyên trong ô bảng. Với payload dạng chữ thì
  `marker_beyond_echo` đã chặn đúng. Lọt là ở payload dạng HTML: trang này cố tình không
  escape HTML nên nó **render** ra đúng thứ mà một lần include thật cũng tạo ra —
  soi body không phân biệt nổi.
- **Cách sửa:** đổi oracle sang data URI **mã hoá base64**. Nonce dạng chữ không còn nằm
  trong payload, nên chỉ xuất hiện khi server thực sự nạp và giải mã data URI. Phản chiếu
  chỉ in lại chuỗi base64. Cùng nguyên tắc đã dùng cho LFI (`php-filter-base64`).
- **Bài học chung:** ba lần liên tiếp cùng một gốc — SQLi union (#23), SSRF (#25), RFI (#26)
  — đều do lấy dữ liệu mình gửi làm bằng chứng. Oracle phải dựa vào thứ **chỉ lỗ hổng mới
  sinh ra được**, không phải thứ mình cung cấp.
- **File:** [webproof/verifier.py](../webproof/verifier.py).
- **Test:** `test_rfi_uses_base64_so_reflection_cannot_pass`,
  `test_rfi_verified_when_server_decodes_the_data_uri`.

---

## #27 — Bằng chứng vô hình: trang chi tiết hiện request lúc dò, không phải PoC của oracle

- **Triệu chứng:** mở `/finding/9` (LFI đã xác minh, `rlfi.php`), phần request/response hiện
  một request trả về trang HTML bình thường 14 KB. Không thấy manh mối nào của bằng chứng,
  nên người đọc kết luận đây là false positive — trong khi oracle đã chứng minh đúng.
- **Nguyên nhân:** detector ghi `exchange` lúc *dò*, rồi Verifier gửi **PoC khác hẳn** để
  chứng minh (LFI dùng `php-filter-base64`) nhưng **không lưu lại** cặp request/response
  thắng cuộc. `verification` chỉ ghi `method`/`oracle`/`file`. Hệ quả kép: trang chi tiết
  hiện bằng chứng sai, và lệnh `curl` trong báo cáo (sinh từ `exchange`) tái lập nhầm
  request vô hại thay vì tái lập bằng chứng.
- **Đây KHÔNG phải lỗi phát hiện.** Oracle vẫn đúng: chỉ kết luận `verified` khi chuỗi
  base64 giải mã ra nội dung file hệ thống *và* baseline không có nội dung đó. Lỗi nằm ở
  tầng báo cáo — bằng chứng có thật nhưng không hiển thị được.
- **Cách sửa:** `_request` của Verifier nhớ response cuối; `verify()` reset trước khi chạy
  oracle, và khi verdict là `verified` thì thay `exchange` bằng ảnh chụp request/response
  mà oracle đã dùng. Sửa **một chỗ** nên áp dụng cho cả 27 điểm trả `verified`, thay vì vá
  từng oracle. Verdict khác `verified` giữ nguyên exchange lúc dò.
- **Bài học:** sau #23–#26 lo chuyện *bắt sai*, ca này là chiều ngược lại — bắt đúng nhưng
  **trình bày sai làm mất niềm tin vào kết quả đúng**. Một bằng chứng không nhìn thấy được
  thì với người đọc báo cáo cũng như không có.
- **File:** [webproof/verifier.py](../webproof/verifier.py).
- **Test:** `test_verified_finding_mang_bang_chung_cua_oracle`,
  `test_unconfirmed_khong_bi_gan_bang_chung_cua_oracle`.

---

## #28 — Bằng chứng lẫn giữa các luồng (bug do chính bản sửa #27 đẻ ra)

- **Triệu chứng:** lần quét full 22 hạng mục (24/12, 54,6 phút, 116.808 request) cho 30 ca
  `verified`. Soi lại thì ca `host-header` trên `ws_soap.php?wsdl` (payload
  `wp-bd4dc453.example`) lại mang exchange của một request hoàn toàn khác:
  `phpi.php?message=...UNION SELECT...`, và `Host` trong đó là `bwapp` chứ không phải host
  đã chèn. Bằng chứng của finding này là của finding khác.
- **Nguyên nhân:** #27 lưu "response cuối cùng" vào `self._last_response`. Nhưng engine tạo
  **một** Verifier (engine.py:517) rồi đưa vào `ThreadPoolExecutor` 4 luồng
  (engine.py:644). Biến ở `self` là dùng chung → luồng này ghi đè luồng kia giữa lúc oracle
  kết luận và lúc chụp bằng chứng.
- **Cách sửa:** đổi sang `threading.local()`. Mỗi luồng giữ response của riêng nó.
- **Bẫy đã sập lần hai — test xanh giả:** test đồng thời đầu tiên chỉ đồng bộ ở *đầu* mỗi
  luồng nên cửa sổ tranh chấp quá hẹp, **vẫn xanh trên bản có bug**. Phải viết lại: chặn cả
  4 luồng *ngay sau khi ghi response* và *trước khi chụp bằng chứng* mới ép lỗi lộ ra một
  cách tất định. Đã xác minh test **đỏ** trên bản có bug, **xanh** trên bản đã sửa.
- **Bài học:** (1) thêm trạng thái vào object dùng chung giữa các luồng là thêm bug, dù đoạn
  code trông vô hại; (2) sau #23 và lần này, quy tắc thành hình: **test cho bug đồng thời
  phải được chứng minh là đỏ trên bản có bug**, không thì nó chỉ là trang trí.
- **File:** [webproof/verifier.py](../webproof/verifier.py).
- **Test:** `test_bang_chung_khong_lan_giua_cac_luong`.

---

## #29 — Bề mặt tấn công thiếu: điểm chèn THÂN (XML/JSON qua JS) và XXE thật ✅

- **Triệu chứng:** 14/22 hạng mục cho **0 ca `verified`**. Trong đó `xxe`, `nosqli`,
  `deserialization` **chưa bao giờ được thử thật** — không phải vì web sạch, mà vì bề mặt
  không được mô hình hoá. Điểm chèn chỉ dựng từ *query URL* và *field form HTML*; những
  request có thân XML/JSON do JavaScript gửi (vd bWAPP `xxe-1.php` gửi XML qua
  `XMLHttpRequest` tới `xxe-2.php`) bị form scraper bỏ sót hoàn toàn.
- **Vì sao payload cũ trượt (đã đo 25/12/2026):** `xxe-2.php` chỉ **phản chiếu phần tử
  `<login>`** trong khuôn `<reset><login>…</login><secret>…</secret></reset>`. Detector/
  verifier cũ tự dựng `<foo>{nonce}&xxe;</foo>` chung chung → `<foo>` không nằm trong khuôn
  nên **không được phản chiếu**, oracle không thấy nội dung file → luôn `unconfirmed`. Đây
  là lý do bắt buộc phải chèn vào **khuôn thật**, không phải thêm payload.
- **Cách sửa (Mức 2 — khung chèn thân, 5 bước):**
  1. **Model** ([webproof/models.py](../webproof/models.py)): thêm hằng `BODY_MARKER`,
     và cho `InjectionPoint` các trường `body`, `content_type` + thuộc tính `is_body_point`.
     Dựng kiểu cũ (5 tham số) vẫn chạy vì trường mới có mặc định.
  2. **Gửi thân** ([webproof/scan_helpers.py](../webproof/scan_helpers.py)): `request_kwargs`
     nhận ra điểm chèn thân → gửi `content=` (thân thô, thay `BODY_MARKER` bằng payload) kèm
     đúng `Content-Type`, không còn gói vào `params/data`. Thêm hỗ trợ `PUT`. **Sửa kèm bug
     đè header** ở cả `scanner._request` và `verifier._request`: trước gán đè
     `kwargs["headers"] = session.headers` làm mất `Content-Type` của thân → đổi thành
     **gộp** `{**session.headers, **kwargs.get("headers", {})}`.
  3. **Nguồn `js-xhr`** ([webproof/url_discovery.py](../webproof/url_discovery.py) +
     [webproof/zap_client.py](../webproof/zap_client.py)): `parse_xhr_bodies` trích
     `XMLHttpRequest`/`fetch` (POST/PUT/PATCH có thân) từ HTML đã tải; `body_injection_variants`
     đặt `BODY_MARKER` vào từng lá XML / giá trị chuỗi JSON. `_direct_scrape_forms` sinh
     `InjectionPoint(source="js-xhr", body=…, content_type=…)`. Khoá dedupe thêm
     `is_body_point` để điểm thân **không bị gộp nhầm** với điểm form cùng (url, method, param).
  4. **Detector/verifier dùng khuôn thật** ([webproof/scanner.py](../webproof/scanner.py),
     [webproof/verifier.py](../webproof/verifier.py)): thêm helper `xxe_body_payload` — giữ
     nguyên khuôn, chỉ thêm `DOCTYPE` (tên gốc khớp phần tử gốc) và thay marker bằng
     `&entity;` đúng chỗ được phản chiếu. `_detect_xxe`/`_verify_xxe` có nhánh riêng cho
     điểm chèn thân; trích nội dung sau nonce bằng `_content_after_nonce` (bất kể thẻ đóng
     tên gì, không còn cứng `</foo>`). `find_candidates` **chặn** check theo-param
     (sqli/xss/…) chạy trên điểm chèn thân (`_BODY_AWARE_CHECKS = {"xxe"}`), và bỏ anomaly/LLM
     cho điểm thân để tránh nhiễu/FP.
- **Bằng chứng test đỏ-trên-bản-lỗi:** đã ép `is_body_point=False` (mô phỏng quay về `<foo>`
  chung) trên mock bWAPP trung thực (chỉ phản chiếu `<login>`) → verdict `unconfirmed`,
  tức test body-point **đỏ** đúng như yêu cầu; **xanh** trên bản đã sửa.
- **Mở rộng NoSQL-body (đã làm tiếp sau XXE):** `_BODY_AWARE_CHECKS` giờ gồm cả `nosqli`.
  - *Vì sao không thể thay marker như chuỗi thường:* `body_injection_variants` đặt marker
    *trong* nháy `{"user":"__WP_INJECT__"}`; thay thẳng toán tử vào đó sinh
    `{"user":"{"$ne":""}"}` → **JSON vỡ**, toán tử kẹt trong nháy thành chuỗi literal.
    Helper `json_operator_body` ([webproof/scan_helpers.py](../webproof/scan_helpers.py))
    thay **cả token có nháy** `"__WP_INJECT__"` → `{"$ne":""}` cho ra JSON hợp lệ.
  - *Hai hướng chèn:* **field-level** (toán tử `$ne/$gt/$gte/$lt/$lte/$regex/$in/$nin/$exists/
    $not` vào giá trị một field) và **whole-body** (object đủ field / `$where` gửi làm cả thân).
    Phân loại probe một lần trong `__init__` qua `_NOSQL_VALUE_OP_RE`. **Giữ `$where`** (toán
    tử truy vấn read-only, đã qua `safety_filter`), xếp vào nhóm whole-body vì nó không hợp lệ
    ở mức field-value.
  - *Oracle xác minh* ([webproof/verifier.py](../webproof/verifier.py) `_verify_nosqli`): cặp
    true/false là object toán tử hợp lệ — field-level `{"$ne":nonce}` vs `{"$eq":nonce}`, rồi
    whole-body `{"$where":"return true"}` vs `"return false"`. Verified khi chênh độ dài > 50,
    status < 400, và không dính dấu hiệu SQL-engine (`_SQL_ENGINE_RE` thêm vào verifier).
  - *Bằng chứng đỏ-trên-bản-lỗi:* ép `json_operator_body` về thay-marker-ngây-thơ, chạy
    verifier trên mock Mongo **không hỗ trợ `$where`** (để `$where` không che đường field-level)
    → `unconfirmed`; bản đã sửa → `verified`. Test `test_verify_nosqli_field_level_khong_can_where`
    khoá riêng đường này.
- **Nguồn thân JSON thật từ ZAP (`zap-request`) — xử lý JSON cho API SPA/REST:** parser
  JS-literal (`parse_xhr_bodies`) chỉ bắt được `.send("<literal>")` như bWAPP; app thật
  (Angular/React, vd OWASP Juice Shop) dựng thân JSON động bằng `JSON.stringify` nên literal
  không có trong HTML. Nhưng **AJAX/Client Spider của ZAP chạy app rồi gửi XHR thật**, và ZAP
  **ghi lại** request đó. Trước đây `_build_form_param_map`/`_scrape_forms_from_urls` đọc
  `core.messages` nhưng CHỈ lấy `responseBody`, **bỏ hẳn `requestBody`**. Đã thêm
  `_parse_zap_request_message` + `_scrape_json_bodies_from_messages`
  ([webproof/zap_client.py](../webproof/zap_client.py)): đọc `requestHeader`+`requestBody`,
  lọc POST/PUT/PATCH có thân JSON hợp lệ, trong scope → sinh điểm chèn thân `source="zap-request"`.
  Gọi ở bước 1b của `_extract_injection_points`.
- **Vá kèm — cổng XML cho `_detect_xxe` body:** nhánh body của `_detect_xxe` trước đó không
  kiểm content-type → với thân JSON sẽ gửi XML rác tới endpoint JSON. Đã chặn: chỉ chạy khi
  content-type là XML hoặc thân bắt đầu bằng `<`. Thân JSON để `_detect_nosqli` lo.
- **i18n nguồn:** thêm nhãn `fsrc.js-xhr` và `fsrc.zap-request` vào
  [dashboard/i18n.py](../dashboard/i18n.py) (trước đó `js-xhr` ở bước 3 chưa có nhãn).
- **Ba lab để test chéo:** DVWA = [config.docker.yaml](../config.docker.yaml) (form cổ điển),
  bWAPP = [config.bwapp.yaml](../config.bwapp.yaml) (form + XML XHR), Juice Shop (mới) =
  [config.juiceshop.yaml](../config.juiceshop.yaml) + [docker-compose.juiceshop.yml](../docker-compose.juiceshop.yml)
  (SPA + thân JSON, cổng host 8082, JWT nên quét không-đăng-nhập). Mỗi app bày ra một kiểu bề
  mặt khác nhau → test đủ cả form, thân XML, thân JSON.
- **Chưa kiểm chứng end-to-end trên lab:** bWAPP là MySQL, **không có MongoDB**, và chỉ gửi một
  thân XHR là XML → **0 điểm chèn JSON-body** trên lab này. NoSQL-body/JSON kiểm chứng bằng mock
  + dành cho Juice Shop (chạy khi người dùng kích hoạt). Vẫn cần quét lại để xác nhận **XXE**
  (bWAPP) và **thân JSON** (Juice Shop) ra kết quả end-to-end.
- **File:** models.py, scan_helpers.py, url_discovery.py, zap_client.py, scanner.py,
  verifier.py, evidence.py, dashboard/i18n.py; + config.juiceshop.yaml, docker-compose.juiceshop.yml.
- **Test:** `test_xhr_bat_duoc_request_xml_gui_qua_js`, `test_fetch_json_duoc_bat`,
  `test_bien_the_chen_xml_dat_marker_dung_cho`, `test_direct_scrape_sinh_diem_chen_than_tu_xhr`,
  `test_verify_xxe_diem_chen_than_dung_khuon_that_thi_verified`,
  `test_verify_xxe_payload_foo_chung_truot_tren_bwapp`,
  `test_xxe_detector_tren_diem_than_chen_vao_khuon_that`,
  `test_detector_theo_param_bi_chan_tren_diem_than`,
  `test_verify_nosqli_than_json_toan_tu_hop_le_thi_verified`,
  `test_verify_nosqli_than_json_thay_marker_ngay_tho_thi_truot`,
  `test_verify_nosqli_field_level_khong_can_where`,
  `test_nosqli_detector_tren_than_json_chen_toan_tu_hop_le`,
  `test_nosqli_detector_bo_qua_than_khong_phai_json`,
  `test_parse_zap_request_message_lay_dung_method_url_ct_body`,
  `test_parse_zap_request_origin_form_ghep_host`,
  `test_scrape_json_bodies_sinh_diem_chen_tu_request_that`,
  `test_scrape_json_bodies_bo_url_ngoai_scope`.


## #30 — Check host-header bị bỏ nguyên vì payload CRLF làm server đóng kết nối ✅

- **Phát hiện:** quét tự động 3 lab (DVWA→bWAPP→Juice Shop, exit 0). Log bWAPP lặp
  lại 20 lần (10 URL × 2 lần retry + 1 error) dạng:
  `[ERROR] GET http://bwapp/<page>.php RemoteProtocolError: Server disconnected without sending a response`
  ngay sau đó `check host-header tại … → bỏ qua check (lỗi HTTP: RemoteProtocolError)`.
  DVWA/Juice Shop không dính. Không phải crash (chỉ WARNING) nhưng check host-header
  bị **bỏ hoàn toàn** trên ~10 URL bWAPP → mất coverage.
- **Tái hiện (xác nhận gốc rễ):** gửi httpx từ container webproof lên
  `http://bwapp/xss_json.php` với từng giá trị Host. `evil.com`, `evil.com:443`,
  `target.com:evil`, `[::1]`, `evil com` → đều **302 OK**. Riêng
  `evil.com\r\nHost: target.com` (payload "double Host/CRLF" trong
  `payloads/host-header.txt`, lưu dạng escape literal `\r\n`) → **RemoteProtocolError:
  Server disconnected** — đúng lỗi trong log. Thủ phạm: đúng 5 dòng mục "4. DOUBLE
  HOST / X-FORWARDED-HOST".
- **Vì sao chí mạng:** `_detect_host_header` gọi `guard.request` KHÔNG bọc try/except
  theo từng probe. ScopeGuard coi `RemoteProtocolError` là retryable → retry 3 lần
  với **cùng giá trị Host độc** → Apache lại drop → raise lên dispatcher →
  `POINT_ERRORS` bắt → bỏ **cả check** cho URL đó; các probe sạch phía sau (evil.com,
  attacker.com…) không bao giờ được thử.
- **Vì sao payload đó vô dụng qua client an toàn:** h11 TỪ CHỐI CR/LF thật trong giá
  trị header (LocalProtocolError), còn lưu dạng literal `\r\n` thì không server nào
  phản chiếu mà server strict (Apache) lại đóng kết nối. Kỹ thuật CRLF-trên-Host cần
  raw socket — nằm ngoài phạm vi client an toàn của WebProof.
- **Sửa triệt để (2 tầng, không vá gọn):**
  1. **Cô lập lỗi per-probe:** `_detect_host_header` dùng helper `_probe()` bọc
     `try/except POINT_ERRORS` — một giá trị Host làm server drop chỉ bỏ probe đó,
     các probe còn lại vẫn chạy. Đây là fix robustness tổng quát: mọi payload độc
     tương lai / mọi target đều không thể giết cả check nữa.
  2. **Lọc giá trị không gửi được:** regex module-level `_HOST_HEADER_UNSAFE_RE =
     re.compile(r"[\r\n]|\\[rn]")` chặn CR/LF thật và escape literal `\r`/`\n`.
     Lọc tại `__init__` khi dựng `host_header_probes` (chặn từ file) và kiểm lại trong
     `_probe` (chặn nếu lọt vào từ LLM). Không phí request + không spam log.
  3. **Dọn dữ liệu:** gỡ 5 dòng CRLF chết khỏi `payloads/host-header.txt`, thay bằng
     comment giải thích vì sao không dùng được qua client an toàn.
- **Test (RED trên code cũ, GREEN sau sửa — đã kiểm cả hai chiều):**
  `test_host_header_isolates_poison_probe_and_still_finds_reflection` (bỏ try/except →
  FAIL do "bỏ qua check"), `test_host_header_loc_bo_gia_tri_crlf` (bỏ lọc init → FAIL).
  Full suite **851 passed** (từ 849; +2).
- **Xác thực run thật (quét lại bWAPP sạch sau rebuild):** login OK (auto-reset bee),
  scan hoàn tất, **"bỏ qua check" = 0** (trước 20), host-header finding=1 giữ nguyên.
  Các disconnect chập chờn của Apache bWAPP (HTTP/1.0 keep-alive) nay được retry +
  cô lập per-probe nên KHÔNG check nào bị bỏ (nhiều log RemoteProtocolError hơn chỉ vì
  check giờ chạy HẾT probe thay vì bail sớm) → bug ĐÓNG.
- **Lưu ý tránh đè #4:** KHÔNG gỡ `_HOST_HEADER_UNSAFE_RE` khỏi `__init__` lẫn `_probe`
  (hai tầng phòng thủ khác nguồn: file vs LLM). KHÔNG bỏ `try/except POINT_ERRORS`
  trong `_probe` (xem thêm #18/#28 về cô lập lỗi theo check). KHÔNG thêm lại payload
  chứa `\r`/`\n` vào `host-header.txt`.

---

## #31 — bWAPP mất đăng nhập giữa scan vì Spider tự gửi form đổi mật khẩu (bug C)

- **Triệu chứng:** `Re-login thất bại sau Spider: Đăng nhập thất bại tại
  http://bwapp:80/login.php`, sau đó hàng loạt trang bị `redirect về login`. Coverage
  bWAPP thấp (54 findings). Sau khi quét, hash của `bee` khác `SHA1('bug')`.
- **Bằng chứng:** `output/scan-bwapp-rescan3.log` có request
  `GET /csrf_1.php?action=change&password_conf=ZAP&password_new=ZAP`. `ZAP` là giá trị
  ZAP Spider tự điền vào ô form. User rác `ZAP` trong bảng `users` cùng nguồn này.
- **Gốc rễ (hai lớp):**
  1. ZAP Spider mặc định tự điền và gửi mọi form, kể cả form đổi mật khẩu và form tạo
     user. Crawler riêng (`recon.py`) không phải thủ phạm: nó đã bỏ qua form có ô nhập.
  2. `csrf_1.php` gửi bằng GET nên URL đổi mật khẩu nằm lại trong kết quả Spider và site
     tree. WebProof mở lại URL đó khi seed và khi trích điểm chèn, tức là đổi mật khẩu
     thêm lần nữa. Vì vậy chỉ reset `bee` rồi đăng nhập lại giữa scan là không đủ.
- **Cách sửa:**
  1. `ZapClient.crawl` gọi `spider.set_option_process_form("false")` trước khi chạy Spider.
     Điểm chèn của form vẫn đủ vì `_direct_scrape_forms` tự đọc form trên từng trang.
  2. `is_unsafe_link` nhận thêm URL có tham số mật khẩu mới/nhập lại
     (`PASSWORD_CHANGE_PARAM`). `SPIDER_EXCLUDE_REGEXES` dùng chung mẫu này, nên Client
     Spider cũng không ghé.
  3. Vòng seed lại URL của Spider bỏ qua mọi link không an toàn.
- **Test:** `test_crawl_khong_de_spider_gui_form`,
  `test_crawl_khong_seed_lai_url_doi_mat_khau`, thêm ca cho `test_unsafe_links` và
  `test_zap_spider_exclude_looks_at_path_not_hostname`. 6 ca FAIL trên code cũ, PASS sau
  khi sửa. Full suite 862 passed.
- **Đã xác thực trên bWAPP thật (25/12/2026, 21:03–22:05, full 22 check, tắt LLM):**
  `Re-login sau Spider: 2 cookies`. Access log Apache của bWAPP: 0 request
  `password_new=ZAP`. Sau khi quét, hash của `bee` vẫn là `SHA1('bug')`. Điểm chèn tăng
  từ 87 (rescan3) lên 124; 211 findings, 29 verified.
- **Còn sót:** Client Spider (Firefox) vẫn tự gửi form POST. Access log có 4 lần
  `POST /password_change.php` và 4 lần `POST /user_extra.php` của Firefox, nên user rác
  `ZAP` vẫn xuất hiện. `bee` không bị đổi mật khẩu trong lần quét này.
- **Đánh đổi:** trang chỉ tới được bằng cách gửi form có ô nhập sẽ không còn được Spider
  tìm ra. Menu `<select>` vẫn do `discover_authenticated_urls` xử lý.
- **Lưu ý tránh đè:** KHÔNG bật lại `process_form` của Spider. KHÔNG bỏ
  `PASSWORD_CHANGE_PARAM` khỏi `is_unsafe_link`: ZAP giữ site tree từ lần quét trước, nên
  URL cũ vẫn có thể quay lại. Giữ `reset_bwapp_account` trong `scripts/scan-ba-lab.sh`.

---

## #32 — Link nằm trong JSON thành URL dị dạng `/api/\"https:/...` (bug B)

- **Triệu chứng:** quét Juice Shop (25/12/2026) có 11 điểm chèn dạng
  `/rest/admin/\"https:/w.soundcloud.com/player/`. Server trả 500 cho gần như mọi request
  tới đó: tốn hàng nghìn request và sinh 11 SSRF không có bằng chứng.
- **Gốc rễ:** API trả JSON có chứa HTML, dấu nháy bị escape: `<a href=\"https://x\">`.
  `_PageParser` lấy nguyên `\"https://x\"` làm href, rồi `urljoin` coi là đường dẫn tương
  đối. ZAP không phải nguồn: site tree của ZAP có 884 URL, 0 URL dị dạng.
- **Cách sửa:** `_PageParser._url` bỏ dấu nháy escape và đổi `\/` về `/`, chỉ khi giá trị bắt
  đầu bằng `\"` hoặc `\'`. Link ra ngoài trở lại đúng là link ngoài scope nên bị loại.
- **Test:** `test_link_trong_json_khong_giu_dau_escape` (FAIL trên code cũ),
  `test_link_html_thuong_khong_bi_doi`. Chạy lại trên 15 phản hồi thật ZAP đã lưu: link dị
  dạng từ 110 còn 0, link của trang HTML thường không đổi.
- **Không liên quan:** 12 check `InvalidURL` trên bWAPP. Chúng nằm ở `ReturnUrl` và `url`
  của trang chuyển hướng, URL điểm chèn không dị dạng.
- **Lưu ý tránh đè:** KHÔNG bỏ bước gỡ escape trong `_url`; KHÔNG gỡ nháy cho mọi href, vì
  dấu nháy trong URL HTML thường là hợp lệ.

---

## #33 — ScopeGuard gắn lại query cũ sau redirect (bug A)

- **Triệu chứng:** DVWA mất 16 check tại `/security.php` param `phpids` với
  `TooManyRedirectsError`.
- **Gốc rễ:** `ScopeGuard.request` truyền nguyên `kwargs` cho mọi chặng. Server trả 302 về
  `/security.php`, tool lại gắn `?phpids=on` vào, server lại trả 302. Lỗi của tool, không
  phải của DVWA; xảy ra với mọi trang nhận tham số rồi chuyển hướng về chính nó. Trang
  chuyển hướng sang nơi khác thì bị gửi thừa tham số cũ.
- **Cách sửa:** bỏ `params` khỏi `kwargs` khi đi sang chặng sau, vì `Location` đã là URL đầy đủ.
- **Test:** `test_redirect_khong_gan_lai_params_cua_request_dau` (FAIL trên code cũ).
- **Kèm theo (phần còn sót của #31):** `SPIDER_EXCLUDE_REGEXES` thêm trang đổi mật khẩu theo
  tên đường dẫn, để Client Spider không vào đó gửi form. Regex này chỉ áp cho Spider; trang
  vẫn được trích điểm chèn. Chưa xác thực trên bWAPP thật. Client Spider vẫn có thể tạo user
  rác ở trang khác (vd `user_extra.php`); `scripts/scan-ba-lab.sh` dọn trước mỗi lần quét.
- **Xác thực trên DVWA thật (26/12/2026):** `TooManyRedirectsError` từ 16 còn 0, `phpids` đã
  được kiểm tra. Còn 6 check bị bỏ, đều do `ReadTimeout`.
- **Lưu ý tránh đè:** KHÔNG truyền lại `params` sau redirect.

---

## #34 — ZAP tự gửi request ra ngoài scope, kèm cookie phiên

- **Triệu chứng:** cây URL của ZAP sau các lần quét 25/12/2026 có `github.com`, `linkedin.com`,
  `twitter.com`, `itsecgames.blogspot.com`, `www.mmeit.be`. Đây là request thật, đã nhận 200.
- **Gốc rễ:** ScopeGuard chỉ chặn request do WebProof gửi, không chặn request do ZAP gửi.
  - `core.access_url(followredirects="true")`: trang chuyển hướng của bWAPP đưa ZAP sang
    LinkedIn, Twitter... Replacer gắn luôn cookie phiên (`PHPSESSID`) vào các request đó.
  - Client Spider để `scope_check = Flexible` (mặc định): trình duyệt mở link GitHub trong
    Juice Shop và tải mọi tài nguyên của trang đó.
- **Mức độ:** chỉ là request xem trang, không có payload; cookie bị gửi là của lab. Nhưng quét
  web thật thì phiên đăng nhập sẽ lộ ra bên thứ ba.
- **Cách sửa:** `followredirects="false"` ở cả hai chỗ; đặt Client Spider sang `Strict` trước
  khi chạy, không đặt được thì bỏ qua Client Spider.
- **Test:** `test_crawl_khong_de_zap_ra_ngoai_scope`,
  `test_khong_khoa_duoc_scope_thi_bo_client_spider` (cả hai FAIL trên code cũ).
- **Lưu ý tránh đè:** KHÔNG đổi lại `followredirects="true"`; KHÔNG để Client Spider ở `Flexible`.

---

## #35 — Crawl lặp đường dẫn vô tận làm Juice Shop hết bộ nhớ

- **Triệu chứng:** quét lại Juice Shop 26/12/2026 (log `130011`) chỉ gửi 681 request, 0 verified.
  Container thoát mã 139, `JavaScript heap out of memory`, ngay trong pha crawl. Kết quả lần
  quét này bỏ, không dùng.
- **Gốc rễ:** Juice Shop trả trang chủ cho mọi đường dẫn lạ, link trong trang là tương đối, nên
  Spider đi mãi `/assets/public/assets/public/...`. ZAP giữ cây URL giữa các lần quét nên lần
  sau phình thêm: 634 lên 3149 URL. Container cũng đã chạy hơn 15 giờ, qua một lần quét.
- **Cách sửa:** `SPIDER_EXCLUDE_REGEXES` thêm regex cụm 2-3 đoạn đường dẫn lặp liền nhau. Áp lên
  danh sách URL thật: Juice Shop loại 2154/3149 và 263/634; bWAPP 0/294; DVWA 0/172.
- **Test:** 4 ca trong `test_zap_spider_exclude_looks_at_path_not_hostname`.
- **Khi quét lại:** khởi động lại container Juice Shop; phiên ZAP mới thì tool tự mở (#36).
- **Lưu ý tránh đè:** KHÔNG nới thành loại cả một đoạn lặp đơn, vì `/api/1/1` là hợp lệ.

---

## #36 — Dùng lại phiên ZAP làm Client Spider dừng ngay ở trang chủ

- **Triệu chứng:** quét Juice Shop lần hai (26/12/2026, log `145714`) chỉ còn 21 điểm chèn, mất
  `/api/Feedbacks/`, `/rest/user/reset-password`, `/redirect`. Báo cáo lại có 2676 cảnh báo CSP
  dù chỉ crawl 437 URL.
- **Gốc rễ:** ZAP giữ dữ liệu client giữa các lần quét, trang đã thấy thì Client Spider không đi
  tiếp. Xoá cây URL không xoá phần này. Cảnh báo cũ cũng còn nguyên.
- **Đo:** cùng cấu hình, phiên mới 347 request/47 đường dẫn, dùng lại phiên cũ 29 request/19 đường
  dẫn rồi dừng sau 11 giây. `Strict` (#34) không phải nguyên nhân.
- **Cách sửa:** `Engine` gọi `ZapClient.new_session()` trước `setup_context`, nên quét bằng script,
  dòng lệnh hay dashboard đều có phiên riêng tên `webproof-<host>-<giờ>`. Phiên cũ vẫn nằm trong
  container ZAP (`/home/zap/.ZAP/session`). Mở không được thì cảnh báo rồi quét tiếp.
- **Xác thực trên Juice Shop thật (26/12/2026, log `152216`):** 22 phút, 24.513 request, 31 điểm
  chèn, 0 URL dị dạng (#32), app không sập (#35), ZAP chỉ có đúng một site là Juice Shop (#34).
  Có lại `/api/Feedbacks/` và `/redirect`, thêm `/rest/user/login`; `/rest/user/reset-password`
  không thấy lần này vì Client Spider hết 300 giây. Bỏ 8 check: 6 WebSocket, 2 SQLi do timeout.
- **Test:** `test_new_session_*` trong `tests/test_zap_client.py`,
  `test_engine_mo_phien_zap_moi_truoc_khi_dung_context` trong `tests/test_engine.py`.
- **Lưu ý tránh đè:** KHÔNG chuyển `new_session` xuống sau `setup_context`: context nằm trong phiên,
  mở phiên sau là mất context.

---

## Còn mở (26/12/2026)

- Bộ xác minh còn báo sai ở NoSQL, SSRF và SQLi, nên số `verified` của DVWA và Juice Shop
  chưa dùng cho báo cáo được. Phần này để Hiệp soát.
- Juice Shop: 6 `verified` đều là CORS, server trả `Access-Control-Allow-Origin: *` thật, nhưng
  nhãn `reflected-origin` là sai. Các mục SQLi, NoSQL còn ở mức `unconfirmed`.
- DVWA có lúc bật PHPIDS: chưa kết luận nguyên nhân, để Hiệp soát.
- Đã soát tay trên DVWA: Command Injection (`/vulnerabilities/exec/`) và Local File Inclusion
  (`/vulnerabilities/fi/`) là đúng, dựa trên response đã lưu.
- bWAPP quét lại (`logs/scan-bwapp-20261226-170823.log`, 59,6 phút, 99.667 request): 204 finding,
  28 `verified`, 15 check bị bỏ qua (12 `InvalidURL`, 3 `ReadTimeout`). Soát tay 28 mục theo
  response đã lưu:
  - Đúng: 3 open redirect, host header `ws_soap.php`, path traversal và LFI
    `directory_traversal_1.php` (cùng một lỗi, báo hai lần), path traversal `rlfi.php`,
    Command Injection `commandi.php`.
  - 7 SQLi: input làm hỏng câu SQL thật, nhưng marker chỉ nằm trong thông báo lỗi cú pháp của
    MySQL. Bằng chứng đã lưu không chứng minh UNION chạy được như nhãn ghi.
  - 12 XSS: dựa vào bước chạy trình duyệt của tool, response đã lưu không tự chứng minh được.
  - LFI `rlfi.php` qua php filter: chưa tự giải mã để kiểm tra.
  - CRLF `xss_stored_2.php` (`genre`): không thấy header chứa marker trong response đã lưu,
    chưa xác nhận được.
- Scanner vẫn gửi GET có `password_new`/`password_conf` tới `csrf_1.php` của bWAPP (1302 request).
  Mật khẩu `bee` không đổi sau lần quét, nhưng cần Hiệp xem có nên loại các tham số này.


## #37 — Verifier báo SSRF sai: "verified" chỉ vì response 500 ✅

- **Phát hiện:** soát tay lần quét 25/12 — Juice Shop có **11 ca SSRF `verified`** chỉ
  dựa vào phản hồi 500. Đây là một trong nhóm FP "số verified không tin được" (xem
  bàn giao của cộng sự, mục 4.1).
- **Gốc rễ (chung cho mọi lab):** `_verify_ssrf` khi không có OOB listener thì gửi
  `http://127.0.0.1:1/` rồi coi `status_code >= 500` là `verified`. **500 KHÔNG đặc
  hiệu** — bất kỳ app nào cũng có thể trả 500 khi gặp input lạ; nó không chứng minh
  server thật sự gọi tới tài nguyên nội bộ. (Cùng họ với gốc "oracle dựa trên tín hiệu
  yếu".)
- **Sửa triệt để (oracle, không vá riêng DVWA):**
  1. **Bỏ hẳn** oracle `status >= 500`.
  2. `verified` chỉ khi: (a) có **OOB callback** (server thật sự gọi ra ngoài tới ta),
     HOẶC (b) **tái lập chữ ký dịch vụ nội bộ** — gửi lại probe, một chữ ký trong
     `_SSRF_INTERNAL_SIGNATURES` (ami-id, instance-id, iam/security-credentials,
     computemetadata, redis_version, mongodb, ssh-2.0, root:) xuất hiện **NGOÀI chỗ
     echo probe** (`marker_beyond_echo`), **KHÔNG có trong baseline**, và **LẶP LẠI
     ổn định** (2 lần). Không thì `unconfirmed`.
- **Test (RED trên code cũ, GREEN sau sửa — đã kiểm hai chiều):**
  `test_ssrf_500_alone_khong_con_verified` (code cũ: 500→verified → FAIL),
  `test_ssrf_tai_lap_chu_ky_noi_bo_verifies` (oracle tái lập là load-bearing → code cũ
  FAIL), `test_ssrf_oob_callback_verifies`, `test_ssrf_chu_ky_khong_on_dinh_thi_khong_verified`.
  Đã bỏ dòng `("ssrf", ...Response(500), "verified")` khỏi parametrize trong
  `tests/test_verifiers_new.py`.
- **Lưu ý tránh đè #4:** KHÔNG khôi phục oracle `status >= 500` dưới bất kỳ hình thức
  nào. Giữ điều kiện beyond-echo + not-in-baseline + ổn định cho nhánh tái lập chữ ký.
  Giữ `_SSRF_INTERNAL_SIGNATURES` đồng bộ với `scanner._detect_ssrf`.


## #38 — Verifier SQLi time-based: trung bình mẫu bị outlier kéo thành "verified" ✅

- **Phát hiện:** soát tay 25/12 — Juice Shop có ca SQLi time-based `verified` với hai
  lần đo **0,09 giây và 98 giây**. Rõ ràng không phải tác dụng của `SLEEP` đã tiêm.
- **Gốc rễ (chung):** `_verify_sqli_time` lấy **trung bình** các mẫu payload rồi so
  baseline: `mean(samples) - baseline >= 0.6×delay`. Một mẫu 98s (server stall / nhiễu
  mạng) kéo mean lên 49s → vượt ngưỡng dù SLEEP chỉ 2s. Không kiểm tính **ổn định**,
  không có **chặn trên** (độ trễ phải ≈ sleep đã tiêm).
- **Sửa triệt để:**
  1. So **min(mẫu payload)** với **max(mẫu baseline)** — mẫu payload NHANH NHẤT vẫn phải
     trễ hơn baseline CHẬM NHẤT → MỌI lần tiêm đều trễ (ổn định); một outlier đơn lẻ
     không còn kéo kết luận lên.
  2. Thêm **biên trên**: `delta <= delay + max(2, delay)`. Mọi mẫu ~98s khi chỉ tiêm
     SLEEP(2) là stall → vượt trần → loại. (Sàn giữ `>= max(1, 0.6×delay)`.)
  - oracle đổi tên `stable-delay-over-baseline` → `stable-delay-within-band`.
- **Test (RED/GREEN đã kiểm):** `test_sqli_time_on_dinh_trong_bien_thi_verified`,
  `test_sqli_time_outlier_98s_khong_verified` (code cũ dùng mean → verified → FAIL),
  `test_sqli_time_stall_vuot_tran_khong_verified` (code cũ → verified → FAIL). Lưu ý
  test stub `_request` để ScopeGuard không ngốn `time.monotonic` của clock giả.
- **Lưu ý tránh đè #4:** KHÔNG quay lại dùng trung bình mẫu. Giữ cả sàn LẪN trần
  (bỏ trần thì ca stall 98s lại lọt).


## #39 — Verifier SQLi UNION: nonce trong thông báo lỗi SQL bị coi là UNION chạy ✅

- **Phát hiện:** soát tay 26/12 — bWAPP có **7 mục SQLi `verified` gắn nhãn UNION**
  (`sqli_1/2/3/6/7/13`, `xss_login`) nhưng marker chỉ nằm trong **thông báo lỗi cú
  pháp MySQL**, không phải kết quả truy vấn.
- **Gốc rễ (chung, cùng họ #27/#28 "bằng chứng từ trang lỗi"):** `_verify_sqli_union`
  chỉ loại response `status != 200`. Nhưng **bWAPP trả HTTP 200 kèm lỗi SQL inline**,
  câu lỗi in lại truy vấn kèm nonce ở vị trí khác chỗ echo → `marker_beyond_echo`=True
  → kết luận UNION chạy. `_SQL_ENGINE_RE` có sẵn nhưng union **không dùng**.
- **Sửa triệt để:** thêm `_SQL_ERROR_RE` (chữ ký TRANG LỖI SQL đa engine: "sql syntax",
  "sqlstate", "unclosed quotation mark", "ora-NNNNN", "unterminated quoted string"…,
  tách khỏi `_SQL_ENGINE_RE` vốn gồm tên engine có thể xuất hiện vô hại). Trong
  `_verify_sqli_union`, sau check status 200, **bỏ qua response nếu `_SQL_ERROR_RE`
  khớp** → nonce-trong-lỗi không còn là UNION.
- **Test (RED/GREEN đã kiểm):** `test_union_marker_in_sql_error_page_http200_is_not_sqli`
  (handler trả HTTP 200 + lỗi MySQL chứa nonce ngoài echo; code cũ → verified → FAIL).
- **Lưu ý tránh đè #4:** KHÔNG bỏ bước `_SQL_ERROR_RE` trong union. Giữ `_SQL_ERROR_RE`
  tách riêng với `_SQL_ENGINE_RE` (đừng gộp — gộp dễ loại nhầm trang UNION thật chỉ vì
  có chữ "mysql").


## #40 — Verifier NoSQL báo sai trên backend SQL: chỉ cần chênh độ dài là "verified" ✅

- **Phát hiện:** soát tay — **DVWA (dùng MySQL)** vẫn có mục NoSQL `verified`.
- **Gốc rễ (chung):** nhánh theo-param của `_verify_nosqli` chỉ cần
  `len([$ne]) > len([$eq])+50` là verified. Nhưng **mọi app PHP** cũng đổi phản hồi khi
  `param[$ne]=` biến tham số thành MẢNG — chênh độ dài KHÔNG chứng minh `$ne` được diễn
  giải như toán tử NoSQL. Nhánh này cũng **không loại backend SQL**.
- **Sửa triệt để (áp cả body JSON lẫn non-body):**
  - Non-body: 3 trạng thái — giá trị thường, `[$ne]=` (match-all), `[$eq]=<nonce>`
    (match-none). `verified` chỉ khi: (a) phản hồi `[$ne]` **không** có chữ ký SQL
    (`_SQL_ENGINE_RE`/`_SQL_ERROR_RE`) hay cảnh báo mảng PHP (`_PHP_ARRAY_RE` mới:
    "Array to string conversion", "expects parameter N", "illegal offset"); (b)
    match-all **rộng hơn** match-none ỔN ĐỊNH qua nhiều lần (`_similarity`); (c) input
    có **tác động** lên trang (khác "giá trị thường" > 50 byte). oracle:
    `operator-differential:ne-vs-eq`.
  - Body JSON: thêm loại `_SQL_ERROR_RE` (ngoài `_SQL_ENGINE_RE` đã có).
- **Test (RED/GREEN đã kiểm):** `test_nosqli_param_backend_sql_khong_verified` &
  `test_nosqli_param_backend_php_array_khong_verified` (bỏ bước loại SQL/PHP → verify
  sai → FAIL), `test_nosqli_param_khong_on_dinh_khong_verified`,
  `test_nosqli_param_mongo_that_verified`. Cập nhật `_nosqli_verified_handler` trong
  `test_verifiers_new.py` theo oracle mới (phân biệt [$ne]/[$eq] qua `url.params` đã decode).
- **Lưu ý tránh đè #4:** KHÔNG quay lại oracle "chỉ chênh độ dài". Giữ bộ loại
  SQL/PHP + yêu cầu ổn định + tác động. `_PHP_ARRAY_RE` chỉ nhắm cảnh báo mảng PHP
  (đừng nới thành bắt mọi "warning").


## #41 — Verifier CORS gán nhãn sai: wildcard `*` bị ghi là `origin-reflection` ✅

- **Phát hiện:** soát tay — Juice Shop có **6 mục CORS** với `Access-Control-Allow-Origin:
  *` nhưng nhãn ghi `reflected-origin`. Header có thật nhưng **nhãn sai**.
- **Gốc rễ (nhãn gán cứng):** `_verify_cors` gộp `acao in {evil, "*"}` rồi gán cùng một
  oracle `origin-reflection`. Nhưng `*` KHÁC phản chiếu Origin: nó không dội theo Origin,
  và `*` + credentials bị trình duyệt chặn nên tác động thường thấp.
- **Sửa triệt để:** tách hai nhánh:
  - `acao == evil` (dội lại đúng Origin độc ta gửi) → oracle `origin-reflection`, ghi
    thêm `allow_credentials` (kèm credentials thì đọc được dữ liệu có phiên — nguy hiểm).
  - `acao == "*"` → oracle `wildcard-acao` (đúng nhãn), ghi `allow_credentials`, evidence
    nói rõ là wildcard chứ không phải phản chiếu.
  - Cả hai vẫn `verified` (header là sự thật kiểm chứng được), chỉ khác NHÃN + mức.
- **Test (RED/GREEN đã kiểm):** `test_cors_wildcard_khong_phai_reflected_origin`
  (code cũ gán `origin-reflection` cho `*` → FAIL), `test_cors_reflected_origin_dung_nhan`
  (thiếu khóa `allow_credentials` ở code cũ → FAIL), `test_cors_khong_co_acao_unconfirmed`.
- **Lưu ý tránh đè #4:** KHÔNG gộp lại `{evil, "*"}` về một nhãn. Giữ `wildcard-acao`
  riêng với `origin-reflection`.


## #42 — Verifier CRLF: marker trong GIÁ TRỊ header bị coi là header-injection ✅

- **Phát hiện:** soát tay — CRLF ở `xss_stored_2.php` (`genre`) báo `verified` nhưng
  **không thấy marker trong header của response đã lưu**.
- **Gốc rễ (tín hiệu không đặc hiệu):** `_verify_crlf` kiểm `marker in str(response.headers)`.
  `str(headers)` gồm cả TÊN lẫn GIÁ TRỊ → khớp cả khi server chỉ **phản chiếu value**
  chứa marker (ví dụ `X-Reflected-Genre: ...X-WP-xxx:verified`) mà KHÔNG tách header.
  Đó không phải CRLF splitting thật.
- **Sửa triệt để:** CRLF thật tạo **HEADER MỚI tên = marker**. Đổi điều kiện sang
  `marker in {tên header}` (`response.headers.keys()`) — chỉ `verified` khi marker là
  TÊN một header response, không phải chuỗi con trong value. (Đúng cho mọi lab: trong
  lần quét thật httpx parse header bị tách thành key riêng.)
- **Test (RED/GREEN đã kiểm):** `test_crlf_marker_chi_trong_value_khong_verified`
  (code cũ dùng `str(headers)` → verified → FAIL), `test_crlf_header_moi_bi_tach_thi_verified`.
- **Lưu ý tránh đè #4:** KHÔNG quay lại `marker in str(response.headers)`. Giữ kiểm theo
  TÊN header (`.keys()`).


## #43 — SSRF verified oan: chữ ký nằm trong chính URL payload (tinh chỉnh #37) ✅

- **Phát hiện:** quét 27/12 bWAPP báo 5 SSRF verified. Soi `exchange`: 3 ca
  (`unvalidated_redir_fwd_1/2.php`, `http_response_splitting.php`) payload
  `http://169.254.169.254/latest/meta-data/instance-id` → chữ ký `instance-id` khớp,
  nhưng server chỉ **nhắc/phản chiếu lại URL**, KHÔNG fetch metadata. (2 ca còn lại
  `file:///etc/passwd` là đọc file THẬT — `root:x:0:0` trong body — giữ nguyên verified.)
- **Gốc rễ (tín hiệu không đặc hiệu):** chữ ký như `instance-id` LUÔN nằm sẵn trong URL
  payload (vì ta request đúng đường dẫn đó). `marker_beyond_echo` so ngữ cảnh đứng trước
  marker, nhưng khi server biến dạng/giải mã URL thì ngữ cảnh lệch → coi là "ngoài echo" →
  verified oan.
- **Sửa triệt để:** loại khỏi tập chữ ký mọi dấu hiệu là **chuỗi con của payload** (giải mã
  2 lớp): `usable_sigs = [s for s in _SSRF_INTERNAL_SIGNATURES if s not in probe và
  s not in unquote(unquote(probe))]`. Chữ ký "tên đường dẫn metadata" tự bị loại; chỉ giữ
  chữ ký đến từ NỘI DUNG dịch vụ nội bộ (`root:`, `redis_version`, `ssh-2.0`, `mongodb`).
- **Test (RED/GREEN):** `test_ssrf_chu_ky_nam_trong_payload_khong_verified` (code cũ verified
  → FAIL), `test_ssrf_scheme_mang_tra_ve_passwd_van_verified` (giữ TP `root:`).
- **Lưu ý tránh đè #4:** KHÔNG bỏ bước lọc `usable_sigs`. Chữ ký nằm trong payload không bao
  giờ chứng minh được server fetch.
- ⚠️ **Đã sửa lại ở [#47](#47--ssrf-gán-nhãn-sai-đọc-file-qua-file-bị-kết-luận-là-ssrf-):**
  mục này từng kết luận "2 ca `file://` là TP nên để lại". Sai — phát hiện là thật nhưng
  **nhãn sai và trùng với LFI**. Xem #47.

## #44 — NoSQL verified oan trên PHP: thiếu probe đối chứng khóa-ngoặc (tinh chỉnh #40) ✅

- **Phát hiện:** quét 27/12 DVWA (không có MongoDB) báo **7 NoSQL verified**
  (`login.php` password, `security.php`, `xss_s.php`...), payload `[$ne]=`, `[$lt]=~`.
- **Gốc rễ (hành vi khác ≠ toán tử Mongo):** DVWA tắt `display_errors` nên không có cảnh báo
  PHP để `_PHP_ARRAY_RE` loại. PHP **array-hoá mọi khóa ngoặc** → `[$ne]=` cho trang dài hơn
  `[$eq]=nonce` → điều kiện cũ `len(ne)>len(eq)+50` đủ để verified. Nhưng đó chỉ là PHP coi
  param thành mảng, KHÔNG phải Mongo diễn giải `$ne`.
- **Sửa triệt để:** thêm **probe đối chứng khóa-ngoặc-KHÔNG-phải-toán-tử** `[wpzz]=`. Đòi
  `$ne` rộng hơn hẳn CẢ `[$eq]=nonce` LẪN `[wpzz]=` (`operator_interpreted = all(len(ne) >
  len(ctl)+50)`). PHP array-hoá `[$ne]` và `[wpzz]` y hệt → `ne ~ ctl` → loại; Mongo thì
  `$ne` match-all rộng hơn khóa bịa (match-none) → giữ.
- **Test (RED/GREEN):** `test_nosqli_param_php_array_moi_khoa_ngoac_khong_verified` (code cũ
  verified → FAIL), `test_nosqli_param_mongo_that_verified` vẫn verified.
- **Lưu ý tránh đè #4:** KHÔNG bỏ probe `[wpzz]` / điều kiện `operator_interpreted`. Chênh
  độ dài `$ne` vs `$eq` KHÔNG đặc hiệu cho Mongo trên app PHP.


## #45 — Location dị dạng (IP bát phân/CRLF) làm httpx ném, bỏ cả check ✅

- **Phát hiện:** quét 27/12 bWAPP, 12 check bị `bỏ qua check (lỗi HTTP: InvalidURL)` trên
  `unvalidated_redir_fwd_1/2.php`, `http_response_splitting.php`. Log tầng mạng:
  `RemoteProtocolError: Invalid URL in location header: Invalid IPv4 address: '0177.0.0.1'`
  (RETRY lần 1, lần 2, rồi ERROR).
- **Gốc rễ (httpx):** các trang này phản chiếu payload (IP **bát phân** `0177.0.0.1`,
  dạng open-redirect) vào header `Location`. httpx 0.29 **DỰNG `next_request` để kiểm tra
  Location NGAY CẢ khi `follow_redirects=False`**, nên `client.send()` NÉM
  `RemoteProtocolError` *trước khi* trả response. ScopeGuard đã bắt `InvalidURL` ở bước
  `current.join(location)` nhưng không kịp — lỗi bật ra sớm hơn, trong `send()` → ta mất
  response và cả check bị bỏ (đúng các trang open-redirect/path-traversal cần test nhất).
- **Sửa triệt để:** trong `_send`, bắt riêng `RemoteProtocolError` có chuỗi "location header"
  → lấy response THÔ qua `self._client._transport.handle_request(request)` (helper
  `_raw_redirect_send`, bỏ tầng dựng-redirect). Vòng lặp redirect sau đó tự xử Location dị
  dạng qua `join → InvalidURL` (đã có), log `blocked-redirect` và trả chính response 302 cho
  tầng check. RemoteProtocolError KHÁC (ví dụ "Server disconnected") vẫn `raise` → retry như cũ.
- **Test (RED/GREEN):** `test_redirect_location_ip_bat_phan_khong_lam_hong_check` (code cũ
  ném RemoteProtocolError sau 2 retry → FAIL; sau sửa trả 302 + Location).
- **Lưu ý tránh đè #4:** KHÔNG bỏ `_raw_redirect_send` / nhánh bắt "location header". Giữ
  điều kiện chỉ-khi-"location header" để lỗi mạng thật vẫn được retry.

## #46 — Location chứa dấu hai chấm (`O:8:"stdClass"`) vẫn làm httpx ném, bỏ 12 check ✅

- **Phát hiện:** quét lại 27/12 (sau #45) vẫn còn **đúng 12 check** bị `bỏ qua check (lỗi
  HTTP: InvalidURL)` — `lfi`, `rfi`, `path-traversal`, `deserialization` × 3 trang
  `unvalidated_redir_fwd_1/2.php`, `http_response_splitting.php`. Fix #45 còn nguyên trong
  code nhưng không chặn được ca này.
- **Tái hiện (trên bWAPP thật, 3/3 trang):** gửi payload deserialization
  `O:8:"stdClass":0:{}` vào param `url`/`ReturnUrl`. Trang dội nguyên văn vào `Location`.
  httpx đọc `O:` thành **scheme** → `validate_path` ném
  `InvalidURL: For absolute URLs, path must be empty or begin with '/'`.
- **Gốc rễ (cùng chỗ với #45, khác loại exception):** traceback chỉ đúng
  `_send_handling_redirects → _build_redirect_request → _redirect_url → copy_with`. Tức
  httpx dựng redirect-request **dù `follow_redirects=False`**, y như #45, nhưng lần này ném
  `httpx.InvalidURL` chứ không phải `RemoteProtocolError` — nên nhánh lọc theo chuỗi
  "location header" của #45 không với tới.
- **Sửa triệt để:** mở rộng except trong `_send` thành
  `(httpx.RemoteProtocolError, httpx.InvalidURL, UnicodeError)`, cùng đi vào
  `_raw_redirect_send`. Ba loại lỗi — một nguyên nhân (dựng URL redirect từ Location dị
  dạng): `RemoteProtocolError` = hỏng mức header, `InvalidURL` = parse ra URL vô lý,
  `UnicodeError` = host không mã hoá IDNA được. `RemoteProtocolError` vẫn giữ bộ lọc theo
  thông điệp vì nó còn nguyên nhân thật (server đóng kết nối).
- **Ranh giới:** `build_request` nằm **NGOÀI** try, nên `InvalidURL` do CHÍNH url/params của
  ta sai vẫn nổi lên, không bị nuốt thành raw-send.
- **Test (RED/GREEN):** `test_redirect_location_co_dau_hai_cham_khong_lam_hong_check` (code
  cũ ném InvalidURL → FAIL) và `test_url_request_that_su_sai_van_phai_nem_invalidurl` (giữ
  ranh giới trên).
- **Lưu ý tránh đè #4:** KHÔNG thu hẹp except về mỗi `RemoteProtocolError`, và KHÔNG đưa
  `build_request` vào trong try.

## #47 — SSRF gán nhãn sai: đọc file qua `file://` bị kết luận là SSRF ✅

- **Phát hiện:** quét lại 27/12 bWAPP, 2 ca `ssrf verified` với oracle
  `internal-signature-reproduced`, chữ ký `root:` — tại `directory_traversal_1.php?page` và
  `rlfi.php?language`, payload `file:///etc/passwd`. **Cùng param đó** đã có
  `lfi verified` + `path-traversal verified`.
- **Gốc rễ (nhãn sai, không phải phát hiện sai):** `root:` là chữ ký **nội dung file**, bị
  xếp chung vào `_SSRF_INTERNAL_SIGNATURES`. Scheme `file://` **không khiến máy chủ gửi
  request nào ra mạng** — theo định nghĩa, "Server-Side Request **Forgery**" đòi server tự
  gửi một request. Đọc được `/etc/passwd` qua `file://` là LFI/Path Traversal; oracle `lfi`
  và `path-traversal` đã xác minh ĐÚNG nhãn rồi, nên `verified` ở đây chỉ đẻ thêm một **bản
  sao sai nhãn** (3 dòng báo cáo cho cùng 1 lỗ hổng, 1 dòng sai tên).
- **Sửa triệt để:** thêm `_SSRF_LOCAL_SCHEMES` (`file:`, `netdoc:`, `php:`, `phar:`, `zip:`,
  `data:`, `expect:`, `glob:`, `jar:file:`…) và chặn đầu `_verify_ssrf`: probe dùng scheme
  đọc tài nguyên cục bộ → `unconfirmed`, oracle `local-scheme-not-a-network-request`. Đặt
  TRƯỚC request baseline nên còn tiết kiệm được 1 request mỗi ca.
- **Giữ true positive:** `jar:http:` vẫn là request mạng nên KHÔNG nằm trong danh sách; probe
  không có scheme (`//127.0.0.1/`, `169.254.169.254/...`) cũng không bị chặn.
- **Test (RED/GREEN):** `test_ssrf_scheme_file_doc_duoc_passwd_van_khong_phai_ssrf` (code cũ
  verified → FAIL) và `test_ssrf_scheme_mang_tra_ve_passwd_van_verified` (cùng chữ ký `root:`
  nhưng probe `gopher://127.0.0.1:6379/_INFO` → vẫn verified, chứng minh không làm thịt oracle).
- **Sửa lại kết luận cũ:** mục #43 từng ghi "2 ca `file://` là TP nên để lại". Kết luận đó
  **sai** — phát hiện là thật nhưng nhãn sai và trùng lặp. Mục này thay thế.
- **Lưu ý tránh đè #4:** KHÔNG bỏ cổng chặn scheme cục bộ, và KHÔNG thêm `file:`/`php:` vào
  nhánh cho phép. Nếu cần báo "SSRF qua file scheme", phải là subtype của LFI, không phải SSRF.

## #48 — Retry `RemoteProtocolError` 0% hiệu quả: 1008 request thừa, 1512 dòng log giả ✅

- **Phát hiện:** log quét lại 27/12 có **1512 dòng** `Server disconnected without sending a
  response`, trông như bWAPP sắp sập. Thống kê:
  `[RETRY] lần 1 = 504` → `[ERROR] = 504`, tức **504/504 ca retry đều hỏng (0% cứu được)**.
  DVWA: **0 ca / 27.640 request**; bWAPP: 1512 dòng / 101.136 request.
- **Không phải lỗi mới:** lần quét trước đó có **513** `[ERROR] RemoteProtocolError`, lần
  này **504** — gần như y hệt (chênh vì lần trước quét cả Juice Shop). Lỗi này đã có **từ
  commit đầu** `e297e15`, chỉ là trước nay chưa ai đối chiếu số `[RETRY]` với số `[ERROR]`
  để thấy nó cứu được 0%.
- **Gốc rễ (lỗi tất định, không chập chờn):** toàn bộ là **POST, đúng 7 ca/endpoint × ~72
  endpoint**. Đó chính là probe của check `http-smuggling`: 1 probe CL.TE + 13 biến thể
  `Transfer-Encoding` trong `payloads/http-smuggling.txt`, gửi `Content-Length` và
  `Transfer-Encoding` cùng lúc. **Apache đóng kết nối là phản hồi ĐÚNG** với framing mơ hồ —
  đó là **kết quả đo**, không phải sự cố vận chuyển, nên retry không thể cứu.
- **Sửa triệt để (có cân nhắc, không cắt bừa):** lần sửa đầu định bỏ hẳn
  `httpx.RemoteProtocolError` khỏi `_RETRYABLE_TRANSPORT`, nhưng **2 test có sẵn đỏ ngay**
  (`test_retries_remote_protocol_error_then_succeeds`, `test_gives_up_after_max_retries_on_transport_error`)
  — và chúng **đúng**: một cú disconnect trên request bình thường *có thể* chập chờn thật
  (worker Apache bị tái sinh giữa chừng). Nên sửa chính xác hơn: thêm `_is_framing_probe()`
  — request có **cả** `Content-Length` lẫn `Transfer-Encoding` (đúng định nghĩa probe
  CL.TE/TE.TE, không request bình thường nào đặt cả hai) → **chỉ** loại retry cho những
  request đó. Đồng thời ghi `ProtocolError` thành sự kiện riêng `disconnected` mức DEBUG
  (helper `_log_event_file`) thay vì `[ERROR]` mức WARNING; vẫn ghi đủ vào nhật ký JSON.
- **Hiệu quả:** bỏ 1008 request thừa, log quét không còn 504 dòng đỏ gây hiểu nhầm, mà
  **vẫn giữ lưới an toàn** cho disconnect chập chờn thật. **Không mất kết quả nào** —
  `_detect_http_smuggling` vốn đã bắt exception và `continue`.
- **Test (RED/GREEN):** `test_probe_framing_mo_ho_bi_dong_ket_noi_thi_khong_retry` (code cũ
  gửi 3 lần → FAIL) và `test_request_binh_thuong_bi_dong_ket_noi_van_retry` (giữ ranh giới:
  request thường vẫn thử đủ 3 lần). Hai test cũ nói trên vẫn xanh.
- **Lưu ý tránh đè #4:** KHÔNG bỏ `_is_framing_probe` và KHÔNG mở rộng nó thành "mọi
  RemoteProtocolError". Hai test cũ chính là hàng rào: nếu sửa sai hướng, chúng sẽ đỏ.
  Nhánh "location header" của #45/#46 nằm **trước** chỗ này trong `_send`, không bị ảnh hưởng.

## #49 — Retry timeout chỉ chờ 0,2s: gửi lại vào giữa cơn khựng, mất true positive ✅

- **Phát hiện:** 79 `ReadTimeout` → chỉ **23 ca (29%) hồi** ở lần thử 2 → **54 ca hỏng hẳn**,
  kéo theo **5 bước verify bị bỏ**, trong đó có **SQL Injection tại `sqli_2.php`** (lab SQLi
  thật của bWAPP → mất một true positive) và `phpi.php`. `directory_traversal_2.php` ra
  **0 finding** dù là lab path-traversal thật.
- **Gốc rễ (nhịp retry sai loại lỗi):** log cho thấy timeout **nổ đồng loạt trong ~20 dòng**
  trên 6-7 trang khác nhau cùng lúc (`phpi`, `sqli_2`, `xss_eval`, `directory_traversal_2`,
  `smgmt_admin_portal`, `xss_ajax_1-2`) → không phải trang nào chậm, mà **cả bWAPP khựng
  một lúc**. Mà `_sleep(_SEND_RETRY_BACKOFF * (attempt+1))` = 0,2s rồi 0,4s: cả 3 lần thử
  nằm gọn trong cơn khựng. Back-off của ScopeGuard có giãn nhịp (x2.2 → x8.0) nhưng đó là
  khoảng cách giữa các request MỚI, không áp cho retry của CHÍNH request đang hỏng.
- **Sửa triệt để:** tách nhịp retry theo loại lỗi. `httpx.TimeoutException` → chờ
  `min(1.5 × 2^lần × hệ_số_backoff, 12s)`: lần thử sau rơi ra ngoài cơn khựng. Các lỗi chập
  chờn tức thời khác (connect/read/write reset) giữ nhịp nhanh 0,2/0,4s như cũ để không kéo
  dài lần quét vô ích.
- **Test (RED/GREEN):** `test_timeout_van_retry_va_cho_lau_hon_disconnect` (code cũ chờ tối đa
  0,4s → FAIL; sau sửa ≥1,5s, vẫn đủ 3 lần thử).
- **Lưu ý tránh đè #4:** KHÔNG gộp lại thành một công thức chờ chung cho mọi loại lỗi. Timeout
  và disconnect là hai loại lỗi ngược nhau: một cái đã ăn trọn cửa sổ chờ, một cái trả lời
  tức thì. Giữ trần 12s để lần quét không phình thời gian.

## #50 — SQLi time-based verified oan: độ trễ do CHÍNH ta gây ra, không phải target ✅

- **Phát hiện:** lượt quét sau khi sửa #46–#49, DVWA ra **2 `verified` MỚI**, cả hai là
  `sqli` time-based: `/vulnerabilities/sqli/?id` (đúng) và **`/vulnerabilities/csp/?include`
  (SAI — trang CSP không hề truy vấn SQL)**. Bằng chứng trông rất đẹp: baseline 0,03s →
  payload 2,01s, lặp 2 lần, khớp đúng mức `SLEEP(2)` đã tiêm.
- **Không tái hiện được khi chạy một mình:** gửi tay `' AND SLEEP(2)-- ` vào trang đó
  (cả GET lẫn POST, có đăng nhập, `security=medium`) → **0,010s**, không trễ chút nào.
  Kể cả trang SQLi thật của DVWA cũng không trễ với payload này.
- **Gốc rễ (giả định của oracle sai khi quét song song):** oracle ngầm giả định *"thời gian
  trôi qua = thời gian server xử lý request CỦA TA"*. Sai. `engine.py` chạy **4 luồng**, mỗi
  luồng tự detect + verify, và **tất cả dùng chung MỘT `PHPSESSID`**. PHP khoá file session
  theo từng request → một luồng đang chạy `SLEEP(2)` thật (trên trang `brute`/`sqli` vốn
  injectable) làm **mọi request còn lại đứng đúng ~2 giây**. Bằng chứng quyết định trong log:
  | URL | số lần chậm ~2000ms |
  |---|---|
  | `POST /security.php` (chỉ đặt cookie, **không có SQL**) | 344 |
  | `POST /vulnerabilities/upload/` | 142 |
  | `POST /vulnerabilities/csp/` | 428 |
  Một trang chỉ set cookie mà chậm 2007ms thì độ trễ không thể do payload SQL.
- **Sửa triệt để:** thêm **vòng XÁC NHẬN có mẫu kẹp**. Vòng sàng lọc rẻ giữ nguyên; chỉ khi
  nó nghi ngờ mới chạy vòng xác nhận: mỗi mẫu payload được **kẹp giữa hai request vô hại**
  (`kẹp → payload → kẹp`). Hai điều kiện mới:
  (a) không mẫu kẹp nào được chậm quá sàn — chậm nghĩa là cả server đang khựng;
  (b) **mọi** lần tiêm phải trễ hơn mẫu kẹp của **chính nó**, trong biên.
  Khi server khựng, mẫu kẹp chậm theo → delta ≈ 0 → loại. Khi lỗ hổng thật, mẫu kẹp nhanh
  còn payload trễ ~2s → giữ. Oracle đổi tên `stable-delay-within-band` →
  **`stable-delay-beyond-paired-control`** cho đúng việc nó thật sự chứng minh.
- **Chi phí:** vòng xác nhận chỉ chạy khi vòng rẻ đã nghi ngờ, nên trường hợp phổ biến
  (không có lỗ hổng) không tốn thêm request nào.
- **Test (RED/GREEN):** `test_sqli_time_ca_server_khung_thi_khong_verified` — code cũ trả về
  `verified` với `observed_min_delta: 1.9` (tái hiện đúng ca thật) → FAIL;
  `test_sqli_time_on_dinh_trong_bien_thi_verified` giữ true positive.
- **Lưu ý tránh đè #4:** KHÔNG bỏ vòng xác nhận, và KHÔNG thay mẫu kẹp bằng baseline đo từ
  đầu — mấu chốt là mẫu đối chứng phải đo **sát ngay cạnh** mẫu payload, cùng điều kiện tải.
  Nếu sau này cho mỗi luồng một session riêng thì tranh chấp khoá giảm, nhưng **vẫn giữ**
  vòng xác nhận: ZAP và các luồng khác vẫn có thể làm target chậm.

## #51 — Oracle http-smuggling tự chế ra lỗ hổng từ thời gian chờ của chính mình ✅

- **Phát hiện:** soi tiếp sau #50 thì thấy `_verify_http_smuggling` mắc **đúng cùng một giả
  định sai**, nhưng nặng hơn: nó gán `verified` chỉ vì *"2/3 lần probe chậm quá 5 giây"*,
  **không có mẫu đối chứng nào**. Chưa thấy trong kết quả thật, nhưng đã đủ điều kiện nổ.
- **Gốc rễ (hai đường, đều đã tồn tại thật):**
  1. **Cả máy chủ đang khựng** — y như #50: 4 luồng dùng chung một `PHPSESSID`, PHP khoá
     file session theo từng request → mọi request chậm, không riêng probe. Log 27/12 cho
     thấy back-off đã lên tới **x8.0**, tức target khựng nặng nhiều lần.
  2. **Ta ngủ chờ retry** — `_SEND_TIMEOUT_RETRY_MAX` của #49 chờ tới **12 giây**, mà cửa
     sổ đo của oracle chỉ lấy ngưỡng **5 giây**, và `guard.request()` ôm trọn giấc ngủ đó.
     Một probe timeout → ngủ 1,5s + 3s → `time.monotonic() - started > 5` thành đúng.
     Hai lần như vậy là ra một phát hiện **HTTP request smuggling mức nghiêm trọng** hoàn
     toàn do thời gian chờ của chính ta. Đây là **tương tác xấu do #49 sinh ra**: trước #49
     chờ chỉ 0,2s nên không chạm ngưỡng 5s.
- **Sửa triệt để (2 chỗ):**
  1. `verifier.py` — mỗi probe framing được **kẹp cặp với một POST thường** tới cùng URL;
     chỉ tính là chậm khi probe chậm **mà** request thường ngay cạnh vẫn nhanh, và thêm
     điều kiện chặn `max(control_samples) <= 5s`. Oracle đổi tên `timing-differential` →
     **`timing-differential-vs-paired-control`**.
  2. `http_client.py` — mở rộng `_is_framing_probe` từ chỗ chỉ chặn retry với
     `RemoteProtocolError` sang **mọi lỗi vận chuyển**. Timeout trên probe framing cũng là
     kết quả đo (máy chủ đang đợi nốt body theo `Content-Length`), retry không cứu được,
     và quan trọng nhất là **không được ngủ trong cửa sổ đo của oracle**.
- **Test (RED/GREEN):**
  - `test_http_smuggling_ca_server_cham_thi_khong_verified` — code cũ trả `verified` → FAIL.
  - `test_http_smuggling_chi_probe_cham_thi_verified` — giữ true positive (probe 6s, đối
    chứng 0,01s).
  - `test_probe_framing_mo_ho_bi_timeout_cung_khong_retry` — code cũ retry 3 lần và ngủ
    chờ → FAIL. Lưu ý: test này phải thay hẳn `guard.request` chứ không đếm mốc
    `time.monotonic`, vì patch `time.monotonic` tác động lên cả module `time` dùng chung
    (ScopeGuard cũng gọi nó cho rate-limit) nên đếm mốc không còn tất định.
- **Lưu ý tránh đè #4:** ngưỡng 5 giây của oracle này **phải luôn lớn hơn** thời gian chờ
  retry tối đa, hoặc probe phải tuyệt đối không retry. Nếu sau này nâng
  `_SEND_TIMEOUT_RETRY_MAX` thì kiểm lại ràng buộc này. Và KHÔNG bỏ POST đối chứng.

## #52 — Quét cả một lượt 3 lab trên CODE CŨ mà không biết ✅

> Không phải bug trong sản phẩm, mà là **lỗi quy trình** — và nó tốn nhiều giờ hơn mọi
> bug code trong ngày, suýt dẫn tới kết luận sai về chất lượng bản sửa.

- **Phát hiện:** sau khi sửa #46–#49, chạy trọn một lượt 3 lab để xác nhận. Log cho ra
  **những con số y hệt lượt trước**: 12 check bị bỏ vì `InvalidURL` (đúng 4 check × 3 trang
  như cũ), 504 vs 513 `RemoteProtocolError`. Suýt kết luận "bản sửa #46 không ăn" và đi
  truy ngược một lỗi không tồn tại — đã mất khá nhiều công tái hiện offline (332 payload,
  2.586 URL replay từ log) mà không ca nào nổ, đúng như code đã sửa thì phải thế.
- **Gốc rễ:** `Dockerfile` dùng `COPY . .` và `docker-compose.yml` chỉ mount
  `./output:/app/output` → **mã nguồn nằm TRONG image**. Sửa file trên host mà không
  `docker compose build` thì container vẫn chạy bản cũ. Image khi đó build từ **14:43**,
  không chứa fix nào. Kiểm bằng cách hỏi thẳng container:
  ```bash
  docker exec webproof-webproof-1 grep -c "_SSRF_LOCAL_SCHEMES" /app/webproof/verifier.py
  ```
- **Một cái bẫy phụ đã sập ngay trong lúc truy:** lần kiểm đầu tôi `grep -c` một chuỗi
  cũng xuất hiện trong **dòng chú thích**, nên nó trả về 1 và tôi tưởng fix đã có trong
  image. Phải grep đúng **dòng code**, hoặc grep nhiều fix một lượt rồi đối chiếu.
- **Sửa triệt để:** `scripts/scan-ba-lab.sh` nay **chặn cứng** — so thời điểm build image
  với file nguồn mới nhất (`webproof/`, `scripts/`, `payloads/`, `requirements.txt`,
  `Dockerfile`), và `exit 2` kèm hướng dẫn rebuild nếu image cũ hơn. Ghi chú suông ở phần
  `DÙNG` của script (vốn đã có từ trước: *"SAU KHI đã rebuild"*) rõ ràng là **không đủ**.
  Cố ý quét bản cũ để đối chứng: `WEBPROOF_BO_QUA_KIEM_IMAGE=1`.
- **Sửa kèm:** dòng log `bỏ qua check` trước đây chỉ in **tên** loại ngoại lệ, giấu mất
  thông điệp — chính nó làm việc truy #46 tốn công. Nay in cả `str(e)[:200]`.
- **Lưu ý tránh đè #4:** KHÔNG sửa `scripts/scan-ba-lab.sh` **trong lúc nó đang chạy** —
  bash đọc script theo từng đoạn, chèn thêm dòng ở đầu làm lệch offset và kết thúc bằng
  một mã thoát vô nghĩa (đã gặp: `EXIT=2` dù cả 3 lab đều báo XONG).

## #53 — Mọi lần quét thật đều KHÔNG lên giao diện ✅

- **Phát hiện:** mở trang Lịch sử của dashboard thì lần quét mới nhất là **24/12**, trong
  khi từ 25/12 đến 27/12 đã quét hàng chục lượt. Hỏi thẳng DB:
  ```sql
  SELECT target, started_at FROM scans ORDER BY started_at DESC LIMIT 3;
  -- mới nhất: 2026-12-24T11:43:06
  ```
- **Gốc rễ:** hàm ghi DB (`_save_scan`) **chỉ tồn tại trong `dashboard/app.py`**, tức chỉ
  lần quét **bấm từ dashboard** mới được lưu. `run_scan.py` — đường mà
  `scripts/scan-ba-lab.sh` dùng, tức gần như **toàn bộ** các lần quét thật — chỉ ghi
  `results-<lab>.json` + `.html` rồi kết thúc, không chạm tới DB. Trang Lịch sử đọc từ
  SQLite nên không thấy gì. Đây là lỗi **phân lớp**: việc lưu trữ bị đặt nhầm ở tầng giao
  diện thay vì tầng chạy quét.
- **Sửa triệt để:** `run_scan.py` nay gọi `_luu_vao_db()` sau khi ghi báo cáo, làm đúng hai
  việc như dashboard để hai đường cho ra cùng một trạng thái:
  1. ghi thêm **bản lưu trữ có dấu thời gian** `results_<YYYYmmdd>_<HHMMSS>.json` — đúng
     mẫu tên mà dashboard chấp nhận cho `?scan=`;
  2. `db.save_report(..., report_path=<bản lưu trữ>)`. Trỏ vào bản lưu trữ **chứ không
     phải** file `--output`, vì `results-dvwa.json` sẽ bị lần quét sau của cùng lab ghi
     đè — nếu DB trỏ vào đó thì mọi mục lịch sử của một lab đều chỉ về cùng một file.
  Lỗi DB chỉ ghi `warning`, không được ném ra ngoài: báo cáo JSON đã ghi xong, để lần quét
  chết ở bước này là mất trắng công quét.
- **Nạp bù:** `python scripts/import_reports.py` đã nạp 20 file trong `output/` → DB có
  đủ 16 lần quét của cả 3 lab. Script này **cũng đang hỏng**: nó `print` tiếng Việt nên
  chết ngay trên console Windows (cp1252, `UnicodeEncodeError` ở `'\u1ec7'`) → đã ép
  `sys.stdout.reconfigure(encoding="utf-8")`.
- **Test (RED/GREEN):** `test_quet_tu_cli_duoc_ghi_vao_db`,
  `test_db_tro_vao_ban_luu_tru_chu_khong_phai_file_output` — code cũ FAIL cả hai;
  `test_loi_db_khong_lam_hong_lan_quet` canh ranh giới.
- **Lưu ý tránh đè #4:** KHÔNG gộp `_luu_vao_db` trở lại vào dashboard. Bất kỳ đường chạy
  quét nào mới thêm (CLI khác, cron, API) đều phải gọi nó, nếu không kết quả lại vô hình.

---

## #54 — Lịch sử có đủ dòng nhưng bấm dòng nào cũng ra cùng một lần quét ✅

- **Phát hiện:** sau khi sửa #53, trang Lịch sử hiện đủ 16 lần quét của 3 lab — nhưng
  **mọi dòng đều mang nhãn "mới nhất"** và đều trỏ về `/`. Đếm trong HTML: 0 link
  `?scan=`, 16 nhãn `latest-tag`. Tức nhìn thì có lịch sử, mà không mở được lần nào.
- **Gốc rễ (lỗi ranh giới hệ điều hành):** `scripts/import_reports.py` chạy trên **host
  Windows** nên lưu `report_path = "output\results_x.json"`. Dashboard lại chạy **trong
  container Linux**, ở đó `Path("output\results_x.json").name` trả về **nguyên cả chuỗi**
  (dấu `\` không phải ký tự phân cách trên POSIX). Tên đó không khớp
  `_SAFE_JSON_RE = ^[A-Za-z0-9._-]+\.json$` → `file` bị quy về rỗng → rỗng nghĩa là "lần
  quét đang ở trang chủ" → mọi dòng cùng trỏ `/`.
- **Sửa triệt để (hai đầu, cố ý làm cả hai):**
  1. **Đầu vào** — `db.save_report` chuẩn hoá `report_path` về dạng POSIX khi ghi, nên
     dòng mới không bao giờ lặp lại lỗi này, ghi từ HĐH nào cũng vậy.
  2. **Đầu đọc** — `dashboard/app.py::_ten_file()` tách tên file theo **cả** `/` lẫn `\`,
     để những dòng đã lỡ lưu sai từ trước vẫn mở được mà không cần sửa DB.
  Đã chạy thêm một lệnh `UPDATE` một lần để chuẩn hoá 16 dòng cũ: sau đó HTML có 16 link
  `?scan=`, 0 nhãn "mới nhất", và `/?scan=...` mở đúng DVWA / bWAPP / Juice Shop.
- **Test (RED/GREEN):** `test_duong_dan_kieu_windows_van_mo_duoc` (code cũ FAIL),
  `test_db_chuan_hoa_duong_dan_khi_ghi`, `test_ten_file_chiu_duoc_moi_kieu_phan_cach`.
- **Lưu ý tránh đè #4:** đây là dự án **đa hệ điều hành theo thiết kế** — code chạy trong
  container Linux còn script tiện ích chạy trên host Windows, cùng đọc ghi một file
  `output/webproof.db`. Mọi đường dẫn đi vào DB hoặc vào URL phải là POSIX; đừng dùng
  `Path(...).name` cho chuỗi lấy từ DB.

## #55 — Trang chủ dashboard trưng lần quét cũ mèm ✅

- **Phát hiện:** sau khi sửa #53/#54, trang Lịch sử đã đúng, nhưng **trang chủ** — thứ
  người dùng mở lên đầu tiên — vẫn hiện lần quét bWAPP ngày **24/12**.
- **Gốc rễ:** `_requested_report()` đọc cứng `output/results.json`. File đó **chỉ** được
  ghi bởi lần quét bấm từ dashboard; lần quét chạy bằng `scripts/scan-ba-lab.sh` ghi ra
  `results-<lab>.json`. Nên quét xong cả 3 lab mà trang chủ không đổi gì → tưởng lần quét
  không chạy.
- **Sửa triệt để:** thêm `_ban_moi_nhat()` — lấy lần quét mới nhất **theo DB** và mở bản
  lưu trữ của nó; chỉ khi DB trống hoặc lỗi mới quay về `results.json`.
  Có một **nhánh ranh giới** cố ý giữ: nếu `results.json` có `mtime` **mới hơn** bản lưu
  trữ thì ưu tiên nó, vì lần quét bấm từ dashboard ghi `results.json` TRƯỚC rồi mới vào DB
  SAU (phần LLM viết báo cáo chạy lâu) — không có nhánh này thì trong khoảng đó trang chủ
  sẽ **lùi về** lần quét trước.
- **Test (RED/GREEN):** `test_trang_chu_lay_lan_quet_moi_nhat_theo_db` (code cũ FAIL),
  `test_results_json_moi_hon_thi_uu_tien_no`, `test_db_trong_thi_quay_ve_results_json`.
- **Lưu ý vận hành:** dashboard chạy **cùng container** với bộ quét (`Dockerfile` CMD là
  flask, còn quét thì `docker compose exec` vào chính container đó). Nên **không** chạy
  `docker compose build/up` khi đang có lượt quét — nó sẽ tạo lại container và giết lượt
  quét giữa chừng. Sửa giao diện thì chờ quét xong rồi mới rebuild.

## #56 — Cả 6/6 phát hiện `verified` của Juice Shop chỉ là một header cấu hình ✅

- **Phát hiện:** lượt quét Juice Shop ra 497 phát hiện, trong đó **6 `verified` — và cả 6
  đều là `cors` với oracle `wildcard-acao`**, tức chỉ vì máy chủ trả
  `Access-Control-Allow-Origin: *` trên 6 endpoint khác nhau. Ai đọc báo cáo cũng sẽ tưởng
  đã **chứng minh được 6 lỗ hổng** trên Juice Shop.
- **Gốc rễ:** `_verify_cors` trả `verified` cho `*`, trong khi **chính chú thích ngay bên
  trên nó** đã ghi *"'*' + credentials bị trình duyệt chặn nên tác động thường thấp"*.
  Code tự mâu thuẫn: biết là chưa chứng minh được gì nhưng vẫn gán nhãn "đã chứng minh".
  `*` không dội theo `Origin`, và trình duyệt **chặn hẳn** tổ hợp `*` + credentials, nên
  không đọc được dữ liệu có phiên của ai. Đó là **quan sát cấu hình**, không phải khai thác.
  Lỗi #41 trước đây đã sửa đúng **NHÃN** oracle (tách `wildcard-acao` khỏi
  `origin-reflection`) nhưng **quên sửa VERDICT** đi kèm.
- **Sửa triệt để:** `*` → trả **`observed`** thay vì `verified`, vẫn ghi `allow_credentials`
  vào `verification` để người đọc tự đánh giá. Phản chiếu `Origin` tùy ý thì **giữ nguyên**
  `verified` kể cả khi chưa có `Allow-Credentials` — cái đó khai thác được thật.
- **Test (RED/GREEN):** `test_cors_wildcard_khong_phai_reflected_origin` (đổi kỳ vọng sang
  `observed`), thêm `test_cors_wildcard_kem_credentials_van_chi_la_observed` và
  `test_cors_phan_chieu_origin_khong_credentials_van_verified` canh hai ranh giới.
- **Lưu ý tránh đè #4:** nguyên tắc chung rút ra — **sửa nhãn oracle thì phải xét lại
  verdict đi kèm**. Nhãn mô tả *ta thấy gì*, verdict khẳng định *ta chứng minh được gì*;
  đổi một cái mà quên cái kia thì báo cáo nói sai. Khi soát các oracle còn lại, hỏi đúng
  một câu: *"PoC ở đâu?"* — không chỉ ra được thì không phải `verified`.

## #57 — IDOR `verified` cho hành vi bình thường của mọi API ✅

> Tìm ra bằng cách **soát toàn bộ 19 oracle** với đúng một câu hỏi rút từ #56: *"PoC ở
> đâu?"*. Đây là ca thứ hai trả lời được "không có".

- **Phát hiện:** đếm `verified` theo oracle trên mọi file kết quả →
  `idor / different-valid-response-for-different-id: 5 ca`. Xem cả 5 thì **cả 5 đều sai**,
  và tham số thậm chí không phải mã định danh đối tượng:
  | URL | param | thực chất là gì |
  |---|---|---|
  | `xss_ajax_1-2.php`, `xss_ajax_2-2.php` | `title` | ô **tìm kiếm** của trang XSS |
  | `restrict_folder_access.php` | `file` | **đường dẫn tệp** (`documents/bWAPP_intro.pdf`) |
  | `insecure_crypt_storage_2.php`, `sm_webdav.php` | `bug` | ô **chọn mức khó** của bWAPP |
- **Gốc rễ:** oracle chỉ đòi *"đổi id → object khác, hợp lệ, lặp lại ổn định"*. Đó đúng là
  hành vi **bình thường** của mọi endpoint tài nguyên (`/product?id=1` so với `?id=2`), và
  không nói gì về **phân quyền**. IDOR thật đòi thêm điều mà **một tài khoản không thể
  chứng minh**: object đó thuộc về *người khác* và phiên hiện tại lẽ ra không được xem —
  muốn chứng minh phải có **hai tài khoản** (A thấy thì B không được thấy).
- **Một lỗi phụ trong chính bằng chứng:** trường `similarity` luôn bằng `1.0` ở cả 5 ca, vì
  nó lưu **nhầm** — đo độ giống giữa *hai lần gửi cùng một probe* (tức độ lặp lại) chứ không
  phải so với baseline. Đọc báo cáo sẽ tưởng "giống hệt baseline".
- **Sửa triệt để:** trả **`suspected`** thay vì `verified` — đúng mô hình của đề tài: bộ dò
  thấy dấu hiệu, oracle không chứng minh được thì **giữ nguyên mức nghi ngờ**. Tách hẳn hai
  con số thành `similarity_vs_baseline` và `repeatability`, bỏ trường `similarity` gây hiểu
  nhầm, và ghi `can_hai_tai_khoan: true` để nói rõ cần gì mới chứng minh được. Câu bằng
  chứng cũng sửa lại: *"mới là DẤU HIỆU, chưa phải bằng chứng IDOR"*.
- **Ghi chú:** tầng bộ dò **đã có** chốt chặn (`test_idor_skips_values_that_are_not_object_references`,
  `..._site_wide_navigation_params`) nhưng vẫn lọt — nên chặn ở cả hai tầng là đúng.
- **Test (RED/GREEN):** `test_idor_doi_id_ra_object_khac_khong_duoc_verified`,
  `test_idor_tach_hai_con_so_do_giong` (cả hai FAIL trên code cũ),
  `test_idor_khong_co_session_van_unconfirmed`.
- **Lưu ý tránh đè #4:** nếu sau này muốn IDOR đạt `verified` thật thì phải thêm **tài
  khoản thứ hai** vào config, không phải nới lỏng ngưỡng giống nhau.

---

## #58 — Host header: marker ở bất kỳ đâu trong trang cũng tính là bằng chứng ✅

- **Phát hiện:** cùng đợt soát 19 oracle. `_verify_host_header` trả `verified` khi marker
  xuất hiện **bất kỳ đâu trong body** — đúng cái bẫy *"marker chỉ là chuỗi con"* mà dự án
  đã phải sửa cho CRLF (đòi marker là **tên** header) và SSRF (đòi chữ ký nằm **ngoài** chỗ
  echo). Một trang chẩn đoán in `Host: <marker>` thì không đầu độc được link hay cache.
- **Lỗi thứ hai, nặng hơn:** phát hiện `host-header verified` duy nhất trong kết quả
  (`ws_soap.php?wsdl`) có **`response_body` rỗng** — tức một kết luận "đã chứng minh" mà
  **không kèm mẩu bằng chứng nào** để người đọc báo cáo kiểm lại.
- **Sửa triệt để:**
  - `Location` chứa marker → `verified`, `where="location"` (đầu độc redirect / link đặt
    lại mật khẩu).
  - Marker nằm **trong một URL** trong body (regex `(?:https?:)?//…marker`) → `verified`,
    `where="url-in-body"`. Giữ đúng ca thật: WSDL `<soap:address location="http://…"/>`
    dựng từ Host ta gửi, nên client bị chỉ sang máy chủ kẻ tấn công.
  - Marker có nhưng **ngoài mọi URL** → `observed`, oracle `host-echoed-outside-url`
    (cùng lập luận với wildcard CORS ở #56).
  - Mọi nhánh đều **lưu `snippet`** — đoạn văn bản quanh marker — vào `verification`.
- **Test (RED/GREEN):** `test_host_header_in_ra_ngoai_url_chi_la_observed` (code cũ FAIL),
  `test_host_header_trong_url_thi_verified`, `test_host_header_trong_location_thi_verified`,
  `test_host_header_khong_phan_chieu_unconfirmed`. Ca trong bộ test gộp ở đầu file cũng đã
  đổi sang dạng URL trong WSDL cho đúng ca thật.
- **Lưu ý tránh đè #4:** đây là **lần thứ ba** cùng một bẫy (CRLF → SSRF → host-header).
  Khi viết oracle mới, hỏi trước: *"marker này xuất hiện ở ĐÂU thì mới có nghĩa?"* —
  "ở đâu đó trong response" gần như luôn là câu trả lời sai.

## Đợt soát toàn bộ 19 oracle ngày 27/12 — kết luận cho từng cái

Sau #56 rút ra nguyên tắc *"PoC ở đâu?"*, đã soát **tất cả** oracle đang trả `verified`.
Ghi lại cả những cái **giữ nguyên** để sau này không phải soát lại.

| Oracle | Phán quyết | Lý do |
|---|---|---|
| `oob-callback` (cmdi, xxe, ssrf, deserialization) | ✅ giữ | Máy chủ **thật sự gọi ra ngoài** tới ta — bằng chứng mạnh nhất có thể |
| `window-nonce-equals` (xss) | ✅ giữ | Trình duyệt thật **đã chạy** JS của ta |
| `unique-marker-in-response` (cmdi) | ✅ giữ | `\| echo <nonce>` — nonce chỉ có thể xuất hiện nếu lệnh chạy |
| `unique-marker-in-response` (rfi) | ✅ giữ | Nonce gửi đi dạng **base64**, thấy nonce dạng chữ nghĩa là máy chủ đã giải mã và nạp. Không thể là bằng chứng vòng tròn. *(`data://` tuy là stream cục bộ, nhưng PHP gác nó bằng đúng `allow_url_include` như `http://` — nên nó chứng minh được điều kiện tiên quyết của RFI.)* |
| `computed-result-in-response` (ssti) | ✅ giữ | Biểu thức được **tính**, kết quả khác hẳn chuỗi gửi đi |
| `file-content-signature`, `decoded-file-content` (path-traversal, lfi) | ✅ giữ | Nội dung file hệ thống, và đã đối chiếu **không có trong baseline** |
| `location-header-contains-marker` (open-redirect) | ✅ giữ | `Location` trỏ sang **tên miền của ta** |
| `header-injection` (crlf) | ✅ giữ | Marker là **tên** một header, không phải chuỗi con trong giá trị |
| `none-alg-bypass` (jwt) | ✅ giữ | Token giả được nhận còn token hỏng bị từ chối → qua mặt xác thực |
| `operator-differential:ne-vs-eq` (nosqli) | ✅ giữ | Đã có probe đối chứng khoá-ngoặc-bịa từ #44 |
| `origin-reflection` (cors) | ✅ giữ | Dội lại **đúng** Origin độc ta gửi |
| `unique-marker-in-response` (sqli union) | ✅ giữ | Đã loại trang có chữ ký lỗi SQL; đã soi tận mắt body của 4 ca bWAPP |
| `stable-delay-beyond-paired-control` (sqli time) | 🔧 sửa #50 | Thêm vòng xác nhận kẹp cặp |
| `timing-differential-vs-paired-control` (smuggling) | 🔧 sửa #51 | Thêm POST đối chứng + cấm retry trong cửa sổ đo |
| `internal-signature-reproduced` (ssrf) | 🔧 sửa #47 | Chặn scheme cục bộ |
| `wildcard-acao` (cors) | 🔧 sửa #56 | Hạ xuống `observed` |
| `different-valid-response-for-different-id` (idor) | 🔧 sửa #57 | Hạ xuống `suspected` |
| `host-reflection` (host-header) | 🔧 sửa #58 | Đòi marker nằm trong URL + lưu `snippet` |

> **Lưới an toàn của dự án đã làm việc:** sau loạt sửa trên, `tests/test_evidence_i18n.py`
> đỏ 5 ca — nó đọc mã nguồn bằng AST, rút ra **mọi** chuỗi dùng làm evidence rồi đòi mỗi
> chuỗi có một mục trong `webproof/evidence.py`. Nhờ vậy việc đổi câu bằng chứng mà quên
> bổ sung bản dịch bị bắt ngay, thay vì âm thầm hiện tiếng Anh trên giao diện. Đổi câu
> evidence thì **luôn** phải thêm mục vào catalog đó. Tương tự, thêm khoá mới vào dict
> `verification` thì thêm nhãn vào `dashboard/i18n.py` (`verif.<khoá>`), nếu không trang
> chi tiết in trơ tên khoá máy.

## #59 — Bỏ sót SQLi THẬT trên DVWA vì oracle chỉ tiêm dạng nháy ✅

> Đây là loại lỗi ngược với #50–#58: không phải báo động giả, mà **bỏ sót lỗ hổng có
> thật** (false negative) — nguy hiểm hơn với một công cụ pentest.

- **Phát hiện:** sau khi #50 dọn sạch FP time-based, trang SQLi thật của DVWA
  (`/vulnerabilities/sqli/?id`) tụt từ `verified` xuống **`unconfirmed`**. Nghi là dọn
  quá tay, nên đo thẳng trên target (DVWA mức `medium`):
  | Payload | Thời gian | |
  |---|---|---|
  | `1' AND SLEEP(2)-- ` | 0,010s | không ăn — medium **thoát dấu nháy** |
  | `1 AND SLEEP(2)` | **2,013s / 2,005s** | **SQLi thật** |
  | `1 AND 1=1` vs `1 AND 1=2` | nội dung khác ổn định | boolean cũng ăn |
- **Gốc rễ:** cả ba oracle SQLi (union, boolean, time-based) **chỉ** sinh payload mở đầu
  bằng dấu nháy `'`. Điểm tiêm **dạng số** — tham số nằm trong truy vấn không có dấu nháy
  bao quanh (`... WHERE id = $x`) — thì biến thể nháy không bao giờ khớp cú pháp, nên WebProof
  **không xác minh nổi một lớp SQLi rất phổ biến**, ngay trên lab chủ lực. Đây là FP #50
  che mất: trước đó trang này vẫn `verified`, nhưng **nhờ lý do sai** (độ trễ do tranh chấp
  session, không phải do payload) — sửa #50 xong mới lộ ra là payload thật chưa từng ăn.
- **Sửa triệt để:** thêm họ biến thể **dạng số** cho cả hai oracle:
  - time-based: thêm `{benign} AND SLEEP(n)-- `, `{benign} AND SLEEP(n)#`,
    `{benign} AND pg_sleep(n)-- ` bên cạnh các biến thể nháy;
  - boolean: lặp qua các cặp `(1=1, 1=2)` ở cả ngữ cảnh nháy lẫn số, trả về cặp đầu tiên
    cho khác biệt ổn định; ghi thêm `true_payload` vào `verification` để biết biến thể nào ăn.
- **Test (RED/GREEN):** `test_sqli_time_dang_so_khong_nhay_van_verified`,
  `test_sqli_boolean_dang_so_khong_nhay_van_verified` — cả hai FAIL trên code cũ (chỉ có
  biến thể nháy). Đồng thời viết lại helper `_time_verifier` để buộc thời gian theo
  **payload** thay vì một danh sách mốc cố định — danh sách cũ vỡ ngay khi thêm biến thể,
  một dấu hiệu cho thấy test trước đó mong manh.
- **Lưu ý tránh đè #4:** KHÔNG rút gọn danh sách `candidates`/`families` về mỗi biến thể
  nháy. Dạng số và dạng nháy là hai lớp lỗ hổng tách biệt; bỏ một bên là bỏ sót thật. Nếu
  thêm DBMS khác (vd MSSQL `WAITFOR DELAY`) thì thêm vào cả hai họ.

## #60 — Biến thể SQLi dạng số vô dụng vì thiếu toán hạng trái (nối tiếp #59) ✅

- **Phát hiện:** rebuild với #59 xong, quét lại — trang SQLi thật của DVWA **vẫn**
  `unconfirmed`. #59 chưa đủ.
- **Gốc rễ:** scanner lưu điểm tiêm với giá trị gốc (`benign`) **rỗng** — request thật là
  `id=%27&Submit=Submit` tức `id='`, không có số nào. #59 dựng payload dạng số bằng
  `f"{benign} AND SLEEP(2)"` → với benign rỗng thành `" AND SLEEP(2)"` → truy vấn
  `WHERE user_id =  AND SLEEP(2)` → **lỗi cú pháp**, không bao giờ trễ. Khai thác thật cần
  một toán hạng trái hợp lệ: `1 AND SLEEP(2)`.
- **Sửa:** thêm `_numeric_seed(benign)` — giữ giá trị gốc nếu là số nguyên, ngược lại thay
  bằng `1`. Mọi biến thể dạng số của cả time-based lẫn boolean dùng seed này.
- **Kiểm trên target thật** (mô phỏng đúng điểm tiêm benign rỗng, chạy trong container):
  time-based trả `verified` — baseline 0,009s, payload (`1 AND SLEEP(2)`) 2,01s, mẫu kẹp
  đối chứng 0,004s (server không khựng) → `stable-delay-beyond-paired-control`.
- **Test (RED):** `test_sqli_boolean_benign_rong_van_seed_duoc_so_hop_le` — handler chỉ phân
  biệt true/false khi vế trái là số hợp lệ; FAIL trên code #59 (benign rỗng → ` AND 1=1`).
- **Lưu ý tránh đè:** KHÔNG bỏ `_numeric_seed`, cũng đừng đổi về dùng thẳng `benign` cho
  biến thể số. Benign rỗng là trường hợp **thường gặp nhất** (form gửi ô trống), không phải
  ngoại lệ.

## #61 — Nối tiếp probe time-based để cứu SQLi thật khi quét đa luồng ✅ (một phần)

> Mặt trái của #50, lộ ra sau khi #60 làm payload dạng số chạy được.

- **Hiện tượng:** rebuild với #60, quét lại — trang SQLi DVWA **vẫn** `unconfirmed`. Soi
  log thấy POST tới `/vulnerabilities/sqli/` **có** chậm 2010ms (payload `1 AND SLEEP(2)`
  chạy đúng), thậm chí 3992ms. Gọi thẳng `_verify_sqli_time` một luồng → `verified`. Khác
  biệt duy nhất: lượt quét thật chạy **4 luồng**.
- **Gốc rễ:** 4 luồng verify dùng chung **một PHPSESSID**; PHP khoá file session theo từng
  request. Khi luồng A đo payload SLEEP(2), luồng B chạy SLEEP(2) trên điểm tiêm khác cùng
  lúc → mẫu kẹp đối chứng của A (#50) chậm theo → `max(confirm_control) >= delta_floor` →
  #50 loại. Cùng cơ chế gây **FP #50** (trang vô can chậm) nay gây **FN**: SQLi thật bị bỏ.
- **Sửa:** `_TIME_BASED_LOCK = threading.Lock()` nối tiếp mọi probe time-based —
  `_verify_sqli_time` giữ khoá suốt một lần đo, gọi `_verify_sqli_time_impl` bên trong. Chỉ
  MỘT probe SLEEP chạy tại một thời điểm → ít nhất khử được nhiễu do probe time-based khác.
- **Hiệu quả ĐO ĐƯỢC (so hai lượt quét thật 3 lab):**
  | | bWAPP sqli time-based verified | DVWA sqli |
  |---|---|---|
  | **final2** (không khoá, #60) | 0 | unconfirmed |
  | **final3** (có khoá, #61) | **2** (`sqli_2.php`, `sqli_13.php`) | unconfirmed |
  Khoá cứu được **2 SQLi THẬT** trên bWAPP (đều qua `stable-delay-beyond-paired-control`,
  mẫu kẹp sạch), **0 FP**, lượt quét 3 lab vẫn xong trong ~1h51 (không chậm bệnh lý như lo
  ngại ban đầu). Đã cân nhắc gỡ khoá nhưng **giữ lại** vì bằng chứng cho thấy nó có ích.
- **GIỚI HẠN còn lại (DVWA):** DVWA có TỚI 3 điểm time-based cùng lúc (`/sqli/`,
  `/sqli_blind/`, `/brute/` username) trên session dùng chung. Dù khoá chặn hai probe SLEEP
  chồng nhau, **lưu lượng non-time-based** của các luồng khác vẫn xếp hàng trên session và
  làm trễ mẫu kẹp của chủ-khoá → DVWA sqli vẫn `unconfirmed`. Đây là **FN AN TOÀN** (không
  FP), đúng triết lý Detector/Verifier: thà bỏ sót còn hơn báo verified sai.
- **Hai hướng sửa triệt để phần còn lại (đề xuất, cần duyệt — đụng auth/threshold):**
  1. **Session riêng mỗi luồng** cho probe time-based (PHPSESSID khác → hết tranh chấp khoá
     file session). Đúng gốc nhất nhưng engine phải login phiên thứ hai và truyền vào Verifier.
  2. **Oracle boolean tương đối, miễn nhiễm đa luồng** (không cần timing). Bằng chứng đã thu
     (đo thật trên DVWA, lặp 2 lần, rất tất định):
     | | trong-lớp sim | giữa-lớp sim(true,false) | true vs base | false vs base |
     |---|---|---|---|---|
     | **SQLi thật** | 1.0000 | 0.9928 | **0.9991** | **0.9937** (bất đối xứng) |
     | **Param echo (XSS, không SQL)** | 1.0000 | 0.9998 | 0.9991 | 0.9991 (đối xứng) |
     Chữ ký boolean-blind: `1 AND 1=1` cho kết quả GIỐNG baseline (dòng dữ liệu còn),
     `1 AND 1=2` KHÁC (mất dòng) — **bất đối xứng**. Param echo thì đối xứng → loại được.
     Rủi ro: biên hẹp (~0.005), phụ thuộc target → phải hiệu chỉnh + test FP trên cả
     DVWA/bWAPP/Juice Shop trước khi bật. Làm khi tỉnh, không làm vội ban đêm.
- **Lưu ý tránh đè:** KHÔNG bỏ khoá để "chạy nhanh hơn" — đã chứng minh nó cứu được TP thật
  trên bWAPP. Luôn gọi qua `_verify_sqli_time` (không gọi thẳng `_verify_sqli_time_impl`).
  `_verify_sqli_time` trả None khi nhiễu là CỐ Ý — đừng "sửa" bằng cách nới `delta_floor` hay
  bỏ vòng kẹp #50, sẽ mở lại FP #50.

---

## #62 — Tóm tắt điều hành bỏ sót lỗi `verified` nằm sau vị trí 15 ✅

- **Phát hiện:** đọc code ngày 28/12/2026 khi đối chiếu sơ đồ kiến trúc (không phải từ log
  quét). Lần quét có hơn 15 phát hiện thì phần tóm tắt do LLM viết có thể không nhận được
  chi tiết của lỗi `verified` nghiêm trọng. Danh sách phát hiện trong báo cáo vẫn đủ.
- **Nguyên nhân gốc:** `full_report` cắt `findings[:15]` theo **thứ tự quét**, không xét
  trạng thái hay CVSS.
- **Cách sửa:** `_most_important_findings` xếp `verified` → `suspected` → `unconfirmed` →
  `observed`, cùng trạng thái thì CVSS cao trước, rồi mới cắt. Trần 15 giữ nguyên.
- **File:** [webproof/llm_interface.py](../webproof/llm_interface.py).
- **Test bảo vệ:** `TestFullReportPrioritisesFindings` (3 test, đều đỏ trên code cũ) trong
  [tests/test_llm.py](../tests/test_llm.py).
- **Lưu ý tránh đè:** KHÔNG sắp xếp tại chỗ `report["findings"]` — DB lưu `idx` là vị trí
  trong mảng đó, đảo thứ tự sẽ làm phát hiện trỏ nhầm request/response. Chỉ sắp bản sao đưa
  vào prompt. Đừng bỏ trần 15 để "gửi hết": prompt sẽ phình theo lần quét.

---

## Soi lượt quét code-mới 27/12 (sau #46–#58) — những cờ KHÔNG phải bug

Chạy `scripts/audit-scan-log.py` trên lượt quét đầu tiên có đủ #46–#58. Kết quả xác nhận
các bản sửa, và ba điểm script cảnh báo đều đã truy và kết luận **không phải lỗi code**:

- **Xác nhận bản sửa có tác dụng trên target thật:**
  - `RemoteProtocolError`: 510 hỏng hẳn (0% cứu) → **0 hỏng (100% cứu)**. Fix #48/#51.
  - Check bị bỏ vì `InvalidURL`: **20 → 0**. Fix #46.
  - SSRF phantom (`file://`) trên `directory_traversal_1.php`, `rlfi.php`: **mất hẳn**. Fix #47.
  - Juice Shop: **6 `cors verified` → 0** (còn `observed`). Fix #56.
  - DVWA: FP `csp/?include` time-based và các FP khác **mất hẳn**, chỉ còn `lfi` + `cmdi`.
- **ReadError 8 → 21 (script báo "xấu đi"):** toàn bộ 21 ca ở Juice Shop, chủ yếu endpoint
  **WebSocket** `/socket.io/?EIO=4&transport=websocket` và `/rest/user`. Client HTTP thường
  chạm endpoint nâng cấp WebSocket thì đứt đọc là **đúng bản chất**, không phải lỗi. Quan
  trọng: **0 check bị bỏ, 0 verify của Juice Shop bị mất** vì chuyện này. Không sửa — nếu
  sau này muốn gọn log thì cho check `websocket` tự nuốt ReadError thay vì để nó nổi lên.
- **2 verify bỏ ở `bwapp/phpi.php` (ReadTimeout):** một trang bWAPP khựng nặng dưới tải 4
  luồng; đã giảm nhờ #49 nhưng chưa hết hẳn. Là hành vi của bWAPP, không phải lỗi WebProof.
- **`directory_traversal_1.php?page` và `rlfi.php?language` ra 2 nhãn (path-traversal +
  lfi):** chồng lấn khái niệm thật — một đằng là đọc file, một đằng là nạp/thực thi file.
  Cả hai dùng oracle `file-content-signature` nên đều chứng minh đọc được file. Muốn tách
  bạch cần một oracle chứng minh **thực thi mã** cho LFI — đó là **tính năng**, không phải
  sửa lỗi. Ghi lại để cân nhắc sau, không đụng tối nay.

---

## #63 — Sửa script lúc nó đang chạy → bash nhảy vào chỗ rác ✅

- **Dấu hiệu:** lượt chấm 2 tiếng chết lặng ngay trước bước tổng hợp, không báo lỗi gì.
- **Nguyên nhân gốc:** bash đọc script theo **vị trí byte**, không nạp sẵn cả file. Sửa
  file đang chạy làm con trỏ byte rơi vào giữa một lệnh khác.
- **Cách sửa:** script **tự chép sang `/tmp` rồi `exec` bản sao** (`CHAM6_BAN_SAO=1`).
  Sửa file gốc lúc đang chạy từ đó trở đi là vô hại.
- **File:** [scripts/cham-6-cong-cu.sh](../scripts/cham-6-cong-cu.sh) — khối đầu file.
- **Lưu ý tránh đè:** đừng bỏ khối tự-sao-chép để "cho gọn". Không có nó thì mọi lần sửa
  script giữa chừng đều có thể giết lượt đo mà **không để lại dấu vết**.

## #64 — Bản tự-sao-chép thoát IM LẶNG, đẻ kết quả ra ngoài repo ✅

- **Dấu hiệu:** chạy script xong không có gì trong `output/`; thư mục lạ
  `C:\Program Files\Git\output` xuất hiện.
- **Nguyên nhân gốc:** bản sao ở `/tmp` tự tính `dirname(/tmp/cham6-xxx)/..` = `/`, và
  **`cd /` THÀNH CÔNG** nên chốt `cd ... || exit 1` hoàn toàn vô dụng.
- **Cách sửa:** truyền `CHAM6_REPO_DIR` sang bản sao, **và** kiểm sự tồn tại của file dấu
  hiệu (`docker-compose.wackopicko.yml`, `config.wackopicko.yaml`, `run_scan.py`).
- **Test thật:** chạy từ `/tmp` → báo `LỖI: '/' không phải thư mục repo WebProof` và từ chối.
- **Lưu ý tránh đè:** `cd` thành công **không** chứng minh đã vào đúng chỗ. Luôn kiểm bằng
  một file dấu hiệu, không chỉ bằng mã thoát của `cd`.

## #65 — Hai lượt chấm chạy chồng lên nhau ✅

- **Dấu hiệu:** hai tiến trình cùng quét một target, số liệu nhiễu hoàn toàn.
- **Nguyên nhân gốc:** `LOCK_FILE` dùng **đường dẫn tương đối**. Lượt chạy nhầm từ `/` giữ
  khoá `/output/.../lock`, lượt đúng giữ `<repo>/output/.../lock` → hai khoá khác nhau,
  cơ chế chống chạy chồng **không bảo vệ gì cả**.
- **Cách sửa:** `LOCK_FILE="$REPO_DIR/output/danh-gia-wackopicko/.dang-chay.lock"`.
- **Lưu ý tránh đè:** mọi đường dẫn khoá/trạng thái phải **tuyệt đối**. Khoá tương đối là
  khoá giả.

## #66 — Nikto 0 phát hiện trong 0,64 giây ✅

- **Dấu hiệu:** nikto chạy 0,64s, exit 0, "0 phát hiện".
- **Nguyên nhân gốc:** hai lỗi cờ, và nikto **in bảng trợ giúp rồi thoát 0** nên trông như
  chạy thành công: (1) Nikto 2.1.6 **không có cờ `-H`** để gửi header; (2) `-maxtime 1800`
  thiếu đơn vị.
- **Cách sửa:** `-Option "STATIC-COOKIE=$ck"` + `-maxtime 30m`.
- **Kết quả:** 0 → **23 phát hiện**, 72,69s.
- **Lưu ý tránh đè:** **exit 0 không có nghĩa là đã chạy**. Đó là lý do có
  `canh_bao_dang_ngo()` — hét lên khi công cụ chạy <5s hoặc 0 phát hiện quá nhanh.

## #67 — Mất trắng báo cáo Wapiti ✅

- **Nguyên nhân gốc:** ghi báo cáo vào `/tmp` **trong container**; khi `docker kill` thì
  container bay, báo cáo bay theo.
- **Cách sửa:** mount `-v "$(pwd -W)/$OUT_ROOT/wapiti:/ketqua"` và ghi vào `/ketqua/`.
- **Lưu ý tránh đè:** mọi kết quả phải rơi vào **bind-mount**, không bao giờ vào filesystem
  tạm của container.

## #68 — Bộ dò treo suýt giết nhầm công cụ đang chạy ✅

- **Dấu hiệu:** ZAP đang quét bình thường thì bị báo "đứng im".
- **Nguyên nhân gốc:** bộ dò **so chuỗi** cột NetIO, mà `docker stats` chỉ in **3 chữ số có
  nghĩa** → `132,0MB` và `132,4MB` đều hiện `"132MB"`, nhìn như không đổi.
- **Cách sửa:** parse NetIO **ra byte** (`NGUONG_BYTE = 512*1024`) **và** đòi thêm điều kiện
  `CPU < 1%` mới coi là treo.
- **Test trên dữ liệu thật 5 ca:** wapiti treo thật → cắt ✓ · zap/nuclei/webproof đang chạy
  → tha ✓ · zap lượt cũ CPU đỉnh 10,76% → tha ✓.
- **Lưu ý tránh đè:** không bao giờ so sánh chuỗi do `docker stats` in ra. Nó làm tròn.

## #69 — Báo cáo ZAP 0 byte sau 40 và 57 phút quét ✅

- **Dấu hiệu:** "0 phát hiện" sau gần một tiếng — một **số 0 giả**.
- **Nguyên nhân gốc:** `zap-full-scan.py` chỉ xuất báo cáo **ở cuối**. `docker kill` khi hết
  giờ làm mất sạch công sức.
- **Cách sửa:** đặt ngân sách để ZAP **tự dừng rồi tự xuất**:
  `-config scanner.maxScanDurationInMins` + `maxRuleDurationInMins`.
- **Đã kiểm tên khoá thật:** dựng ZAP daemon, truyền song song `scanner.*=5` và `ascan.*=7`,
  API trả **5** → tiền tố `scanner.` đúng (dù API view nằm dưới `/JSON/ascan/`).
- **Lưu ý tránh đè:** đừng đổi sang `ascan.maxScanDurationInMins` — đã thử, không ăn.

## #70 — Target sập lần 1: MySQL hết kết nối ✅

- **Dấu hiệu:** 57 lỗi `Too many connections`, 251 tiến trình Apache.
- **Nguyên nhân gốc:** `max_connections = 151` mặc định, mà WackoPicko dùng
  `mysql_connect()` → **1 kết nối mỗi request**.
- **Cách sửa:** `SET GLOBAL max_connections = 1000` sau **mỗi** lần reset target.
- **Ghi chú:** file `.cnf` bind-mount từ Windows **không dùng được** — MySQL bỏ qua file
  cấu hình quyền 0777 ("World-writable config file ... is ignored"). Phải dùng `SET GLOBAL`.

## #71 — Bản vá Apache KHÔNG ăn dù file đã ghi đúng ✅

- **Dấu hiệu:** `MaxRequestWorkers 400` đã nằm trong file, nhưng target vẫn sập; đếm được
  **257 tiến trình = 256 + 1**.
- **Nguyên nhân gốc:** Apache tự ghi vào `error.log`:
  `AH00179: changing ServerLimit to 400 from original value of 256 not allowed during restart`
  → **`ServerLimit` chỉ đổi được khi khởi động lại hẳn**, `reload`/`graceful` không đủ.
- **Cách sửa:** `supervisorctl restart apache2` (PID 1 của container là `supervisord`), rồi
  **kiểm chính error.log** tìm `AH00179|AH00181`; nếu có thì **báo số liệu lượt đó không dùng được**.
- **Kết quả đo được:** trần 256 → sập phút 14 · trần 400 (ăn thật, đếm 401 tiến trình) →
  sập phút 17. Tức ZAP **vét cạn mọi trần**, không phải thiếu cấu hình.
- **Lưu ý tránh đè:** đừng bỏ bước kiểm `AH00179`. Không có nó thì một lượt đo hỏng vẫn
  trông như hợp lệ, và kết luận rút ra sẽ sai.

## #72 — `replace()` âm thầm không khớp làm vỡ slide 🔁

- **Dấu hiệu:** `docs/19-bao-cao-cho-thay.md` có slide trùng nội dung, và **hai tiêu đề `#`
  dính trong cùng một slide** (thiếu `---`) → chiếu lên sẽ vỡ.
- **Nguyên nhân gốc:** sửa file bằng nhiều `str.replace()` liên tiếp. Khi chuỗi tìm không
  khớp, `replace()` **không báo lỗi** — nó lặng lẽ trả về nguyên văn.
- **Cách sửa:** sau mỗi lần sửa, chạy kiểm tự động: đếm slide có **>1 tiêu đề cấp 1**, đếm
  slide rỗng.
- **Lưu ý tránh đè:** với file nhiều lần sửa, **phải xác minh sau khi ghi**, không tin
  `replace()`. Hoặc dùng chỉ số (cắt theo `index`) thay vì so khớp chuỗi.

## #73 — Ground-truth dựng thiếu, dẫn tới chấm điểm sai 🔁

- **Dấu hiệu:** ban đầu liệt WackoPicko có **7** lỗ hổng, kết luận "không công cụ nào bắt
  được lỗi nghiêm trọng" và "WebProof bỏ sót RFI".
- **Nguyên nhân gốc:** chỉ `grep` vài mẫu injection thay vì **liệt kê mọi chỗ đọc
  `$_GET/$_POST/$_FILES` rồi truy từng chỗ**.
- **Hậu quả, tất cả đều sai lệch theo hướng THIỆT cho WebProof:**
  - 7 → **18** lỗ hổng sau khi đọc có hệ thống.
  - WebProof **có** dò ra File Inclusion (`unconfirmed`), không hề bỏ sót.
  - Nikto **có** trúng File Inclusion ("PHP include error may indicate…"), mình ghi là 0.
  - Tìm thêm lỗ hổng **chỉ WebProof phát hiện**: `/users/sample.php` đặt `$usercheck=False`
    rồi `include("view.php")` → **bỏ qua `require_login()`**. Xác minh: `view.php` → **303**,
    `sample.php` → **200**.
- **Lưu ý tránh đè:** khi dựng ground-truth, **đừng tin pattern-matching**. WackoPicko bật
  tắt lỗ hổng bằng cờ `$vuln` truyền từ nơi gọi, nên phải truy ngược từng chỗ gọi hàm.

## Checklist trước khi commit thay đổi tầng mạng/scan

1. `pytest tests/test_scope_guard.py tests/test_scanner.py tests/test_engine.py -q`
2. Quét thử bWAPP moderate (sau khi **hỏi người dùng**): kiểm tra log **0**
   `LocalProtocolError`, `EMERGENCY = 0`, tốc độ ổn định.
3. Không đưa lỗi client-side xác định (`LocalProtocolError`) vào cơ chế retry.
4. Không bắt lỗi HTTP ở mức cả điểm chèn (giữ cô lập từng check).
