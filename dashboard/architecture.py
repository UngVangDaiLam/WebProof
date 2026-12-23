"""Nội dung trang Kiến trúc, song ngữ.

Để ở đây chứ không nhét vào ``dashboard/i18n.py``: trang này là văn bản dài
theo đoạn, còn i18n.py là từ điển nhãn ngắn. Trộn vào đó thì một trang nội
dung sẽ chiếm quá nửa file khoá và không còn tra cứu được.

Phần nào CODE đã biết thì KHÔNG chép lại thành chữ: bảng chế độ quét đọc
thẳng ``_MODE_FLAGS`` / ``_MODE_MAX_PROBES`` của engine, nên không thể lệch
với hành vi thật. Phần phải viết tay (danh sách 22 check) có test đối chiếu
với bảng điều phối trong ``webproof/scanner.py`` để bắt lệch sớm.
"""

from __future__ import annotations

from webproof.engine import _MODE_FLAGS, _MODE_MAX_PROBES
from webproof.models import DEFAULT_LLM_MODEL

DEFAULT_LANG = "vi"


def pick(value, lang: str = DEFAULT_LANG):
    """Lấy bản dịch; thiếu thì rơi về tiếng Việt, rồi về chính giá trị đó."""
    if isinstance(value, dict):
        return value.get(lang) or value.get(DEFAULT_LANG) or ""
    return value


# ---------------------------------------------------------------------------
# 1. Sơ đồ khối tổng thể — 5 lớp, dữ liệu chảy từ trên xuống
# ---------------------------------------------------------------------------

LAYERS = [
    {
        "tag": {"vi": "Lớp giao diện", "en": "Interface layer"},
        "nodes": [
            {"name": "Flask Dashboard",
             "meta": ":5001 · dashboard/app.py",
             "desc": {"vi": "Trang quét, bảng điều khiển, lịch sử, so sánh",
                      "en": "Scan form, dashboard, history, compare"}},
            {"name": "SSE /api/events",
             "meta": "text/event-stream",
             "desc": {"vi": "Đẩy tiến trình từng bước về trình duyệt",
                      "en": "Streams step-by-step progress to the browser"}},
            {"name": "CLI",
             "meta": "webproof/cli.py",
             "desc": {"vi": "Chạy không cần giao diện, cùng một Engine",
                      "en": "Headless run, same Engine underneath"}},
        ],
        "link": {"vi": "ScanConfig — target, scope_hosts, chế độ, danh sách check, auth",
                 "en": "ScanConfig — target, scope_hosts, mode, check list, auth"},
    },
    {
        "tag": {"vi": "Lớp điều phối", "en": "Orchestration layer"},
        "nodes": [
            {"name": "Engine.run()",
             "meta": "webproof/engine.py",
             "desc": {"vi": "Dựng từng giai đoạn theo thứ tự, bắt lỗi từng khối, "
                            "ghi checkpoint sau mỗi điểm chèn",
                      "en": "Sequences the phases, isolates failures per block, "
                            "checkpoints after each injection point"}},
        ],
        "link": {"vi": "Gọi từng khối xử lý, truyền đi cùng một ScopeGuard",
                 "en": "Calls each processing block, passing one shared ScopeGuard"},
    },
    {
        "tag": {"vi": "Lớp xử lý", "en": "Processing layer"},
        "nodes": [
            {"name": "Recon", "meta": "recon.py",
             "desc": {"vi": "Hạ tầng, công nghệ, TLS, đường dẫn",
                      "en": "Infrastructure, tech, TLS, paths"}},
            {"name": "Auth", "meta": "auth.py",
             "desc": {"vi": "Đăng nhập, giữ phiên", "en": "Login, session upkeep"}},
            {"name": "Detector", "meta": "scanner.py",
             "desc": {"vi": "22 bộ dò, sinh nghi ngờ", "en": "22 checks, raises suspicions"}},
            {"name": "Verifier", "meta": "verifier.py",
             "desc": {"vi": "Oracle chứng minh hoặc bác bỏ",
                      "en": "Oracles prove or refute"}},
            {"name": "Reporter", "meta": "reporter.py",
             "desc": {"vi": "CVSS, JSON, HTML", "en": "CVSS, JSON, HTML"}},
        ],
        "link": {"vi": "MỌI request đi ra đều đi qua đây — không khối nào tự mở kết nối",
                 "en": "EVERY outbound request goes through here — no block opens its own"},
        "link_strong": True,
    },
    {
        "tag": {"vi": "Lớp ra mạng", "en": "Egress layer"},
        "nodes": [
            {"name": "ScopeGuard",
             "meta": "http_client.py",
             "desc": {"vi": "Chặn phạm vi · giới hạn nhịp · nhận diện WAF · "
                            "back-off · dừng khẩn cấp · ghi nhật ký đã che bí mật",
                      "en": "Scope gate · rate cap · WAF detection · "
                            "back-off · emergency stop · redacted logging"}},
        ],
        "accent": True,
        "link": {"vi": "HTTP/1.1, không keep-alive, không theo redirect tự động",
                 "en": "HTTP/1.1, no keep-alive, no automatic redirect following"},
    },
    {
        "tag": {"vi": "Bên ngoài", "en": "External"},
        "nodes": [
            {"name": "Target",
             "meta": {"vi": "chỉ host trong scope", "en": "in-scope hosts only"},
             "desc": {"vi": "Ứng dụng web đang kiểm thử",
                      "en": "The web application under test"}},
            {"name": "OWASP ZAP", "meta": ":8090",
             "desc": {"vi": "Spider, AJAX Spider, cảnh báo thụ động",
                      "en": "Spider, AJAX Spider, passive alerts"}},
            {"name": "Ollama", "meta": f":11434 · {DEFAULT_LLM_MODEL}",
             "desc": {"vi": "Diễn giải và viết báo cáo, chạy cục bộ",
                      "en": "Explanation and write-up, runs locally"}},
        ],
    },
]


# ---------------------------------------------------------------------------
# 2. Luồng một lần quét — vào / làm / ra của từng giai đoạn
# ---------------------------------------------------------------------------

PIPELINE = [
    {
        "name": {"vi": "Nạp cấu hình", "en": "Load configuration"},
        "io_in": {"vi": "config.yaml hoặc form trên web",
                  "en": "config.yaml or the web form"},
        "io_out": "ScanConfig",
        "note": {"vi": "scope_hosts rỗng là lỗi cấu hình, Engine từ chối chạy. "
                       "Secret (api_key ZAP, mật khẩu) đọc từ biến môi trường, "
                       "không nằm trong file cấu hình.",
                 "en": "An empty scope_hosts is a configuration error and the Engine "
                       "refuses to start. Secrets (ZAP api_key, passwords) come from "
                       "environment variables, never from the config file."},
    },
    {
        "name": {"vi": "Trinh sát", "en": "Recon"},
        "io_in": {"vi": "target", "en": "target"},
        "io_out": {"vi": "recon_summary + danh sách URL mồi",
                   "en": "recon_summary + seed URL list"},
        "note": {"vi": "Chạy trước khi đăng nhập nên chỉ thấy phần công khai. "
                       "Lỗi ở bước này không làm hỏng lần quét — Engine ghi cảnh báo "
                       "rồi đi tiếp với mỗi target làm mồi.",
                 "en": "Runs before login, so it only sees the public surface. A failure "
                       "here does not abort the scan — the Engine logs a warning and "
                       "continues with the target alone as the seed."},
    },
    {
        "name": {"vi": "Đăng nhập", "en": "Authenticate"},
        "io_in": {"vi": "cấu hình auth", "en": "auth config"},
        "io_out": {"vi": "Session (cookie)", "en": "Session (cookies)"},
        "note": {"vi": "Đăng nhập hỏng thì DỪNG, không quét tiếp. Quét ẩn danh vẫn "
                       "ra báo cáo trông bình thường nhưng sót gần hết trang phía "
                       "trong — im lặng ở đây là kiểu sai tốn hàng giờ mới phát hiện.",
                 "en": "A failed login STOPS the scan. Scanning anonymously still "
                       "produces a normal-looking report while missing nearly every "
                       "page behind the login — the kind of silent failure that costs "
                       "hours to notice."},
    },
    {
        "name": {"vi": "Dò URL sau đăng nhập", "en": "Post-login URL discovery"},
        "io_in": {"vi": "Session + URL mồi từ recon", "en": "Session + recon seeds"},
        "io_out": {"vi": "thêm URL mồi", "en": "more seed URLs"},
        "note": {"vi": "Nhiều trang chức năng chỉ hiện sau khi đăng nhập, nấp sau "
                       "menu hoặc form điều hướng. Bước này bò qua chúng để Spider "
                       "có mồi tốt hơn.",
                 "en": "Many functional pages appear only after login, hidden behind "
                       "menus or navigation forms. This pass crawls them so the Spider "
                       "starts from better seeds."},
    },
    {
        "name": {"vi": "ZAP Spider", "en": "ZAP Spider"},
        "io_in": {"vi": "URL mồi + Session", "en": "seed URLs + Session"},
        "io_out": {"vi": "cây site + danh sách URL", "en": "site tree + URL list"},
        "note": {"vi": "Spider hay ghé logout.php làm mất phiên, nên logout bị loại "
                       "bằng regex, và khi có xác thực thì việc trích điểm chèn được "
                       "hoãn lại tới sau khi đăng nhập lại.",
                 "en": "The Spider tends to hit logout.php and drop the session, so "
                       "logout URLs are excluded by regex and, when auth is in play, "
                       "injection-point extraction is deferred until after re-login."},
    },
    {
        "name": {"vi": "Đăng nhập lại + trích điểm chèn",
                 "en": "Re-login + extract injection points"},
        "io_in": {"vi": "cây site ZAP", "en": "ZAP site tree"},
        "io_out": {"vi": "danh sách InjectionPoint", "en": "InjectionPoint list"},
        "note": {"vi": "Mỗi điểm chèn là một bộ (URL, method, tham số, nguồn). "
                       "Nguồn ghi rõ do ZAP Spider, AJAX Spider hay crawler nội bộ "
                       "tìm ra — xem ở panel «Phạm vi đã quét» trên bảng điều khiển.",
                 "en": "Each injection point is a (URL, method, parameter, source) "
                       "tuple. The source records whether ZAP Spider, the AJAX Spider "
                       "or the built-in crawler found it — shown in the “Scan "
                       "coverage” panel on the dashboard."},
    },
    {
        "name": {"vi": "Phát hiện", "en": "Detect"},
        "io_in": {"vi": "InjectionPoint", "en": "InjectionPoint"},
        "io_out": {"vi": "Finding trạng thái suspected / observed",
                   "en": "Findings marked suspected / observed"},
        "note": {"vi": "4 luồng song song, mỗi điểm chèn một luồng. Nhịp gửi và "
                       "lệnh dừng khẩn cấp vẫn do một ScopeGuard chung điều phối, "
                       "nên song song không làm vỡ giới hạn tốc độ.",
                 "en": "Four worker threads, one injection point each. Request pacing "
                       "and the emergency stop stay under a single shared ScopeGuard, "
                       "so parallelism never breaks the rate cap."},
    },
    {
        "name": {"vi": "Xác minh", "en": "Verify"},
        "io_in": {"vi": "Finding nghi ngờ", "en": "Suspected finding"},
        "io_out": {"vi": "verified / refuted / unconfirmed",
                   "en": "verified / refuted / unconfirmed"},
        "note": {"vi": "Xác minh chạy ngay sau phát hiện trên cùng luồng, nên dừng "
                       "sớm được: đã chứng minh thì không thử tiếp payload khác.",
                 "en": "Verification runs on the same thread right after detection, "
                       "which allows early exit: once proven, no further payloads are "
                       "tried."},
    },
    {
        "name": {"vi": "Báo cáo", "en": "Report"},
        "io_in": {"vi": "ScanResult", "en": "ScanResult"},
        "io_out": {"vi": "results.json + report.html", "en": "results.json + report.html"},
        "note": {"vi": "Cảnh báo ZAP và phát hiện từ recon được gộp vào cùng một "
                       "danh sách, nhưng giữ nguyên trường source để biết cái nào "
                       "do công cụ nào tìm ra.",
                 "en": "ZAP alerts and recon findings are merged into the same list "
                       "but keep their source field, so it stays clear which tool "
                       "found what."},
    },
]


# ---------------------------------------------------------------------------
# 3. Chi tiết từng khối
# ---------------------------------------------------------------------------

BLOCKS = [
    {
        "name": "ScopeGuard",
        "file": "webproof/http_client.py",
        "role": {"vi": "Cổng ra duy nhất của toàn bộ công cụ",
                 "en": "The tool's single egress gate"},
        "accent": True,
        "facts": [
            {"vi": "Recon, Auth, Detector, Verifier đều gọi `guard.request()`. "
                   "Không khối nào tự mở `httpx.Client` riêng, nên không có đường "
                   "vòng nào né được kiểm tra phạm vi.",
             "en": "Recon, Auth, Detector and Verifier all call `guard.request()`. "
                   "No block opens its own `httpx.Client`, so there is no side door "
                   "around the scope check."},
            {"vi": "**Chặn phạm vi:** so cả host lẫn cổng với `scope_hosts`. "
                   "Ngoài danh sách → ném `OutOfScopeError`, gói tin không bao giờ "
                   "rời máy.",
             "en": "**Scope gate:** matches both host and port against `scope_hosts`. "
                   "Outside the list → `OutOfScopeError`, and the packet never leaves "
                   "the machine."},
            {"vi": "**Giới hạn nhịp:** `rate_limit` request/giây, tối đa 4 request "
                   "bay đồng thời. Hai thứ này độc lập — 4 luồng không có nghĩa là "
                   "gửi gấp 4 lần.",
             "en": "**Rate cap:** `rate_limit` requests per second with at most 4 "
                   "requests in flight. The two are independent — 4 threads does not "
                   "mean 4× the request rate."},
            {"vi": "**Tôn trọng `Retry-After`** của target, trần 120 giây.",
             "en": "**Honours the target's `Retry-After`**, capped at 120 seconds."},
            {"vi": "**Back-off thích ứng:** tỷ lệ response bị chặn tăng → hệ số chờ "
                   "nhân 1.5× mỗi bước, trần 8×.",
             "en": "**Adaptive back-off:** as the blocked-response ratio climbs, the "
                   "wait factor grows by 1.5× per step, capped at 8×."},
            {"vi": "**Hai mức phản ứng khi bị chặn.** Từ 50% response bị chặn: cảnh "
                   "báo mềm, ghi `blocked_reason`, vẫn quét tiếp nhưng chậm hơn. Từ "
                   "85%: dừng cứng. Phân biệt hai mức để không bỏ quét oan vì vài "
                   "cú 403 lác đác.",
             "en": "**Two levels of response to blocking.** From 50% blocked: a soft "
                   "warning, `blocked_reason` recorded, scanning continues more slowly. "
                   "From 85%: a hard stop. The split keeps a few stray 403s from "
                   "aborting a good scan."},
            {"vi": "**Dừng khẩn cấp:** 70% trong 50 request gần nhất thất bại → dừng "
                   "toàn bộ lần quét.",
             "en": "**Emergency stop:** 70% of the last 50 requests failing aborts the "
                   "whole scan."},
            {"vi": "**Nhận diện WAF** qua header và dấu hiệu trong body, rồi tự giảm tốc.",
             "en": "**WAF detection** from headers and body signatures, then automatic "
                   "slow-down."},
            {"vi": "**Tắt keep-alive và HTTP/2.** Target cũ (Apache "
                   "`MaxKeepAliveRequests`) đóng connection giữa chừng; httpx tái dùng "
                   "connection đã chết sinh lỗi chập chờn, đủ để kích hoạt dừng khẩn "
                   "cấp oan.",
             "en": "**Keep-alive and HTTP/2 are off.** Older targets (Apache "
                   "`MaxKeepAliveRequests`) close pooled connections mid-scan; httpx "
                   "reusing a dead one produces flaky errors — enough to trip the "
                   "emergency stop for no reason."},
            {"vi": "**Nhật ký đã che bí mật:** `redact_url()` xoá token và mật khẩu "
                   "trong query string trước khi ghi.",
             "en": "**Redacted logging:** `redact_url()` strips tokens and passwords "
                   "from query strings before anything is written."},
        ],
    },
    {
        "name": "Recon",
        "file": "webproof/recon.py",
        "role": {"vi": "Dựng bức tranh hạ tầng trước khi chạm vào ứng dụng",
                 "en": "Builds the infrastructure picture before touching the app"},
        "facts": [
            {"vi": "**Phân giải DNS** → danh sách địa chỉ IP của target.",
             "en": "**DNS resolution** → the target's IP addresses."},
            {"vi": "**Quét 47 cổng web thường gặp** bằng TCP connect thường, không "
                   "dùng SYN raw — không cần quyền root và không để lại nửa kết nối.",
             "en": "**47 common web ports** probed with an ordinary TCP connect, not "
                   "raw SYN — no root needed and no half-open connections left behind."},
            {"vi": "**Nhận dạng dịch vụ web** trên mỗi cổng mở: server header, tiêu đề trang.",
             "en": "**Web service identification** on every open port: server header, "
                   "page title."},
            {"vi": "**16 dấu hiệu công nghệ** đối chiếu từ header và body (ngôn ngữ, "
                   "framework, web server).",
             "en": "**16 technology fingerprints** matched against headers and body "
                   "(language, framework, web server)."},
            {"vi": "**TLS:** phiên bản, bộ mã yếu, hạn chứng chỉ, chứng chỉ tự ký.",
             "en": "**TLS:** version, weak ciphers, certificate expiry, self-signed "
                   "certificates."},
            {"vi": "**HSTS:** có header hay không, có `includeSubDomains` hay không.",
             "en": "**HSTS:** present or not, with or without `includeSubDomains`."},
            {"vi": "**Cookie:** từng cookie có đủ `Secure`, `HttpOnly`, `SameSite` không.",
             "en": "**Cookies:** whether each one carries `Secure`, `HttpOnly` and "
                   "`SameSite`."},
            {"vi": "**Dò đường dẫn:** 51 đường dẫn thường gặp ở chế độ thường, 136 ở "
                   "chế độ sâu. Mỗi đường dẫn ghi lại mã trạng thái, kích thước, đích "
                   "chuyển hướng.",
             "en": "**Path discovery:** 51 common paths in normal mode, 136 in deep "
                   "mode. Each records its status code, size and redirect target."},
            {"vi": "**robots.txt và sitemap.xml** đọc để lấy thêm đường dẫn.",
             "en": "**robots.txt and sitemap.xml** are read for additional paths."},
            {"vi": "**Đo hiệu năng:** trung bình, nhỏ nhất, lớn nhất, p95 thời gian "
                   "phản hồi và tốc độ tải — dùng để đặt kỳ vọng cho các check dựa "
                   "trên thời gian.",
             "en": "**Performance measurement:** mean, min, max and p95 response time "
                   "plus download speed — used to calibrate timing-based checks."},
            {"vi": "Toàn bộ kết quả đi vào `recon_summary` của báo cáo, đồng thời "
                   "trở thành URL mồi cho ZAP Spider.",
             "en": "Everything lands in the report's `recon_summary` and doubles as "
                   "seed URLs for the ZAP Spider."},
        ],
    },
    {
        "name": "Auth",
        "file": "webproof/auth.py",
        "role": {"vi": "Lấy phiên đăng nhập và giữ nó sống suốt lần quét",
                 "en": "Obtains a session and keeps it alive through the scan"},
        "facts": [
            {"vi": "Ba kiểu: đăng nhập bằng form, dùng cookie có sẵn, hoặc không "
                   "xác thực.",
             "en": "Three modes: form login, pre-supplied cookies, or no "
                   "authentication."},
            {"vi": "**Gửi kèm field của nút submit.** PHP thường kiểm `isset($_POST"
                   "['login'])`; thiếu field đó thì form gửi đi đúng tên đúng mật khẩu "
                   "vẫn không đăng nhập được.",
             "en": "**Submit-button fields are sent too.** PHP commonly checks "
                   "`isset($_POST['login'])`; without that field the right username "
                   "and password still fail to log in."},
            {"vi": "**CSRF token** đọc từ trang đăng nhập rồi gửi lại cùng form.",
             "en": "**CSRF tokens** are read from the login page and sent back with "
                   "the form."},
            {"vi": "**Xác nhận đã vào được** bằng một trong ba dấu hiệu: có chuyển "
                   "hướng, có chuỗi chỉ dấu do người dùng khai, hoặc trang có link "
                   "đăng xuất.",
             "en": "**Login success is confirmed** by one of three signals: a "
                   "redirect, a user-declared indicator string, or a logout link on "
                   "the page."},
            {"vi": "**Thất bại thì ném `AuthFailed` và dừng quét,** kèm chẩn đoán "
                   "liệt kê đúng những field đã gửi để sửa cấu hình.",
             "en": "**On failure it raises `AuthFailed` and stops the scan,** with a "
                   "diagnostic listing exactly which fields were sent so the config "
                   "can be fixed."},
            {"vi": "**Đăng nhập lại sau Spider,** vì ZAP có thể đã làm mất phiên; "
                   "cookie mới được tiêm lại vào ZAP qua replacer.",
             "en": "**Re-login after the Spider,** since ZAP may have invalidated the "
                   "session; the fresh cookies are injected back into ZAP via its "
                   "replacer."},
        ],
    },
    {
        "name": "ZAP Client",
        "file": "webproof/zap_client.py",
        "role": {"vi": "Điều khiển OWASP ZAP để bò trang và thu cảnh báo thụ động",
                 "en": "Drives OWASP ZAP for crawling and passive alerts"},
        "facts": [
            {"vi": "**Gieo cây site:** truy cập target cùng mọi URL recon tìm được "
                   "qua proxy ZAP, để ZAP biết các nhánh mà Spider khó tự tìm.",
             "en": "**Seeds the site tree:** visits the target and every recon URL "
                   "through the ZAP proxy, so ZAP knows branches the Spider would "
                   "struggle to reach."},
            {"vi": "**Loại logout khỏi Spider** bằng regex, nếu không Spider tự đăng "
                   "xuất giữa chừng rồi bò tiếp bằng phiên ẩn danh.",
             "en": "**Excludes logout URLs from the Spider** by regex; otherwise the "
                   "Spider logs itself out mid-crawl and continues anonymously."},
            {"vi": "**Traditional Spider** đi qua proxy ZAP, nơi replacer tiêm cookie "
                   "vào từng request — bò có xác thực mà không cần bật forced-user.",
             "en": "**The traditional Spider** runs through the ZAP proxy, where the "
                   "replacer injects cookies into each request — authenticated "
                   "crawling without turning on forced-user mode."},
            {"vi": "**AJAX (Client) Spider** cho trang dựng bằng JavaScript, nơi link "
                   "không nằm trong HTML tĩnh.",
             "en": "**The AJAX (client) Spider** handles JavaScript-rendered pages "
                   "where links are not in the static HTML."},
            {"vi": "**Trích điểm chèn** theo ba đường: tham số ZAP đã ghi nhận, form "
                   "đọc từ cây site, và form đọc trực tiếp bằng phiên của ta.",
             "en": "**Injection points are extracted** three ways: parameters ZAP "
                   "recorded, forms read from the site tree, and forms fetched "
                   "directly with our own session."},
            {"vi": "**`surface_alerts()`** chuyển cảnh báo thụ động của ZAP thành "
                   "Finding với `source=\"zap-alert\"`. Bằng chứng của nhóm này giữ "
                   "nguyên văn tiếng Anh — đó là trích đoạn response thật, dịch đi "
                   "là làm sai bằng chứng.",
             "en": "**`surface_alerts()`** turns ZAP's passive alerts into findings "
                   "with `source=\"zap-alert\"`. Their evidence stays verbatim in "
                   "English — it quotes the real response, and translating it would "
                   "falsify the evidence."},
        ],
    },
    {
        "name": "Detector",
        "file": "webproof/scanner.py",
        "role": {"vi": "Chạy 22 bộ dò trên từng điểm chèn, sinh ra nghi ngờ",
                 "en": "Runs 22 checks over each injection point, raising suspicions"},
        "facts": [
            {"vi": "**Lấy baseline trước, so sánh sau.** Mỗi điểm chèn được gửi một "
                   "giá trị vô hại trước để có mốc, rồi payload mới được đánh giá "
                   "theo độ lệch so với mốc đó.",
             "en": "**Baseline first, compare after.** Each injection point is first "
                   "sent a harmless value to establish a reference, and payloads are "
                   "then judged by how far they deviate from it."},
            {"vi": "**So sánh bốn chiều:** độ giống nhau của nội dung, khung thẻ HTML "
                   "(bỏ nội dung, chỉ giữ cấu trúc thẻ), mã trạng thái, kích thước.",
             "en": "**Four comparison axes:** body similarity, HTML tag skeleton "
                   "(structure only, content stripped), status code, and size."},
            {"vi": "**6 check ở mức endpoint** — csrf, session-fixation, cors, "
                   "host-header, http-smuggling, websocket — chạy một lần cho mỗi URL "
                   "thay vì lặp theo từng tham số, vì kết quả không phụ thuộc giá trị "
                   "tham số.",
             "en": "**6 endpoint-level checks** — csrf, session-fixation, cors, "
                   "host-header, http-smuggling, websocket — run once per URL instead "
                   "of once per parameter, because their result does not depend on the "
                   "parameter value."},
            {"vi": "**Ngân sách probe theo chế độ** giới hạn số payload mỗi check "
                   "được thử, để một check tham lam không nuốt cả lần quét.",
             "en": "**A per-mode probe budget** caps how many payloads each check may "
                   "try, so one greedy check cannot eat the whole scan."},
            {"vi": "**Né bộ lọc và fuzzer** chỉ bật ở chế độ cao: biến thể mã hoá, "
                   "đổi hoa thường, chèn ký tự — để vượt bộ lọc đơn giản, không phải "
                   "để né phát hiện.",
             "en": "**Evasion and fuzzing** are enabled only in higher modes: encoding "
                   "variants, case changes, character insertion — to get past naive "
                   "filters, not to hide from detection."},
            {"vi": "**Phát hiện bất thường thống kê** bật khi đã có từ 5 mẫu cho một "
                   "URL: kích thước hay mã trạng thái lệch khỏi phân bố → ghi nhận "
                   "trạng thái `observed`.",
             "en": "**Statistical anomaly detection** kicks in once a URL has 5 "
                   "samples: a size or status code outside the distribution is "
                   "recorded as `observed`."},
            {"vi": "**LLM gợi ý payload** chỉ chạy khi probe chuẩn không ra gì, và "
                   "payload do LLM sinh vẫn phải qua bộ lọc an toàn như mọi payload khác.",
             "en": "**LLM payload suggestion** runs only when the standard probes find "
                   "nothing, and LLM-generated payloads still pass through the same "
                   "safety filter as any other."},
            {"vi": "**Mỗi check cô lập lỗi HTTP.** Một check hỏng chỉ mất check đó, "
                   "không vứt những phát hiện mà các check trước đã tìm ra.",
             "en": "**Each check isolates its HTTP errors.** One failing check loses "
                   "only itself and does not discard what earlier checks already found."},
        ],
    },
    {
        "name": "Verifier",
        "file": "webproof/verifier.py",
        "role": {"vi": "Mỗi loại lỗ hổng một oracle: chứng minh hoặc bác bỏ",
                 "en": "One oracle per vulnerability class: prove it or refute it"},
        "accent": True,
        "facts": [
            {"vi": "Một nghi ngờ chưa phải phát hiện. Verifier mới là chỗ quyết định "
                   "trạng thái cuối, và đây cũng là chỗ dương tính giả bị loại.",
             "en": "A suspicion is not a finding. The verifier decides the final "
                   "status, and this is where false positives get removed."},
            {"vi": "**SQL injection** có ba oracle: UNION (lấy giá trị đánh dấu ra "
                   "khỏi cơ sở dữ liệu), boolean (so hai nhánh đúng/sai, lặp nhiều "
                   "lần để loại nhiễu), và dựa trên thời gian.",
             "en": "**SQL injection** has three oracles: UNION (pulling a marker value "
                   "out of the database), boolean (comparing true/false branches, "
                   "repeated to filter noise), and time-based."},
            {"vi": "**XSS mở trình duyệt thật.** Chromium headless tải trang, và chỉ "
                   "khi hộp thoại alert thật sự bật lên thì mới tính là đã xác minh — "
                   "payload phản chiếu trong HTML mà trình duyệt không chạy thì không "
                   "phải lỗ hổng.",
             "en": "**XSS uses a real browser.** Headless Chromium loads the page, and "
                   "only an alert dialog that actually fires counts as verified — a "
                   "payload reflected into HTML that the browser never executes is not "
                   "a vulnerability."},
            {"vi": "**Oracle ngoài băng (OOB):** listener ở cổng 9999 chờ target tự "
                   "gọi về. Có tiếng gọi về nghĩa là payload đã chạy ở phía máy chủ, "
                   "kể cả khi response không lộ gì.",
             "en": "**Out-of-band oracle:** a listener on port 9999 waits for the "
                   "target to call back. A callback proves the payload executed "
                   "server-side even when the response reveals nothing."},
            {"vi": "**Kết quả bác bỏ không bị vứt đi** — chúng vào danh sách `refuted` "
                   "riêng trong báo cáo, để người đọc thấy công cụ đã loại những gì "
                   "chứ không chỉ thấy phần còn lại.",
             "en": "**Refuted results are not discarded** — they go into a separate "
                   "`refuted` list in the report, so a reader sees what the tool ruled "
                   "out, not just what survived."},
            {"vi": "**Dừng sớm:** đã chứng minh được thì ngừng thử payload còn lại "
                   "cho điểm chèn đó.",
             "en": "**Early exit:** once proven, the remaining payloads for that "
                   "injection point are skipped."},
        ],
    },
    {
        "name": {"vi": "Bộ lọc payload", "en": "Payload safety filter"},
        "file": "webproof/payloads.py",
        "role": {"vi": "Chặn mọi payload có thể ghi, xoá hoặc làm nghẽn mục tiêu",
                 "en": "Blocks any payload that could write, delete or stall the target"},
        "accent": True,
        "facts": [
            {"vi": "**Chặn theo từ khoá:** `drop`, `delete`, `update`, `insert`, "
                   "`truncate`, `alter`, `grant`, `revoke`, `shutdown`, `reboot`, "
                   "`mkfs`.",
             "en": "**Keyword block:** `drop`, `delete`, `update`, `insert`, "
                   "`truncate`, `alter`, `grant`, `revoke`, `shutdown`, `reboot`, "
                   "`mkfs`."},
            {"vi": "**Chặn theo mẫu:** dấu `;` (câu lệnh xếp chồng), `INTO OUTFILE`, "
                   "`LOAD_FILE(`, `xp_cmdshell`, `rm -rf`, `curl … | sh`, "
                   "`wget … | sh`, và `sleep() / benchmark() / pg_sleep()`.",
             "en": "**Pattern block:** `;` (stacked queries), `INTO OUTFILE`, "
                   "`LOAD_FILE(`, `xp_cmdshell`, `rm -rf`, `curl … | sh`, "
                   "`wget … | sh`, and `sleep() / benchmark() / pg_sleep()`."},
            {"vi": "**Ngoại lệ cho XML:** payload XXE cần dấu `;` để đóng entity, nên "
                   "ở chế độ XML chỉ riêng mẫu `;` được bỏ qua; mọi mẫu còn lại vẫn áp.",
             "en": "**XML exception:** XXE payloads need `;` to close an entity, so in "
                   "XML mode that one pattern is skipped while every other still "
                   "applies."},
            {"vi": "**Áp cho cả payload do LLM sinh ra.** Mô hình không được tin "
                   "tưởng hơn bảng payload tĩnh.",
             "en": "**Applies to LLM-generated payloads too.** The model is not "
                   "trusted more than the static payload table."},
            {"vi": "Payload dựa trên thời gian không bị cấm hoàn toàn — chúng đi qua "
                   "oracle thời gian của Verifier, nơi độ trễ và số lần lặp do chế độ "
                   "quét quy định, chứ không tự do chèn `sleep()` vào mọi chỗ.",
             "en": "Time-based payloads are not banned outright — they go through the "
                   "verifier's timing oracle, where the delay and repetition count are "
                   "set by the scan mode, rather than `sleep()` being injected freely."},
        ],
    },
    {
        "name": {"vi": "Lớp LLM", "en": "LLM layer"},
        "file": "webproof/llm_interface.py",
        "role": {"vi": "Diễn giải và viết, không bao giờ quyết định an toàn",
                 "en": "Explains and writes; never makes a safety decision"},
        "facts": [
            {"vi": f"Chạy cục bộ qua Ollama với `{DEFAULT_LLM_MODEL}`. Không có dữ liệu "
                   "nào rời khỏi máy.",
             "en": f"Runs locally through Ollama with `{DEFAULT_LLM_MODEL}`. No data "
                   "leaves the machine."},
            {"vi": "**Mô hình chỉ nhận telemetry của chính công cụ** — loại lỗ hổng, "
                   "tham số, trạng thái, số liệu — **không nhận body response của "
                   "target.** Ranh giới này giữ cho nội dung từ mục tiêu không trở "
                   "thành chỉ thị cho mô hình.",
             "en": "**The model only receives the tool's own telemetry** — vulnerability "
                   "class, parameter, status, counters — **never the target's response "
                   "body.** That boundary keeps target-controlled content from becoming "
                   "instructions to the model."},
            {"vi": "Việc của nó: viết phần tác động, viết khuyến nghị khắc phục, gợi "
                   "ý payload khi probe chuẩn bí, diễn giải khi target chặn, và viết "
                   "báo cáo tổng.",
             "en": "Its jobs: writing the impact section, writing remediation advice, "
                   "suggesting payloads when standard probes run dry, explaining a "
                   "block, and writing the overall report."},
            {"vi": "**Quyết định an toàn và luồng điều khiển thuộc về code.** Dừng "
                   "hay không dừng, trong hay ngoài scope, payload có an toàn không — "
                   "đều do code quyết, LLM không có tiếng nói.",
             "en": "**Safety decisions and control flow belong to the code.** Stop or "
                   "continue, in or out of scope, payload safe or not — the code "
                   "decides; the LLM has no vote."},
            {"vi": "**Tắt LLM thì quét vẫn đủ.** `NullLLM` thay thế bằng 22 mẫu mô tả "
                   "tác động và mẫu khuyến nghị viết sẵn; không check nào bị mất.",
             "en": "**With the LLM off the scan is still complete.** `NullLLM` falls "
                   "back to 22 written impact templates and remediation templates; no "
                   "check is lost."},
            {"vi": "Ngôn ngữ đầu ra theo `llm_lang` và được ghi vào báo cáo, nên khi "
                   "mở lại báo cáo cũ phần bằng chứng vẫn khớp ngôn ngữ mà LLM đã viết.",
             "en": "Output language follows `llm_lang` and is stored in the report, so "
                   "reopening an old report keeps the evidence in the same language the "
                   "LLM wrote in."},
        ],
    },
    {
        "name": "Reporter",
        "file": "webproof/reporter.py",
        "role": {"vi": "Chấm điểm, xếp hạng và xuất báo cáo",
                 "en": "Scores, ranks and exports the report"},
        "facts": [
            {"vi": "**CVSS 3.1:** 23 mẫu vector theo loại lỗ hổng, tính ra điểm số và "
                   "mức nghiêm trọng.",
             "en": "**CVSS 3.1:** 23 vector templates by vulnerability class, producing "
                   "a score and a severity rating."},
            {"vi": "**Hai định dạng:** `results.json` để máy đọc và tra cứu lại, "
                   "`report.html` để người đọc.",
             "en": "**Two formats:** `results.json` for machines and later lookup, "
                   "`report.html` for people."},
            {"vi": "**Bằng chứng dịch lúc hiển thị,** không dịch lúc ghi — nên báo "
                   "cáo cũ cũng đổi ngôn ngữ được. Riêng bằng chứng của ZAP giữ "
                   "nguyên văn.",
             "en": "**Evidence is translated at display time,** not at write time, so "
                   "old reports can switch language too. ZAP evidence is the exception "
                   "and stays verbatim."},
            {"vi": "Báo cáo mang theo toàn bộ siêu dữ liệu lần quét: chế độ, cờ tính "
                   "năng, cảnh báo độ phủ, trạng thái bị chặn, và danh sách URL cùng "
                   "điểm chèn đã chạm tới.",
             "en": "The report carries the full scan metadata: mode, feature flags, "
                   "coverage warning, block state, and the list of URLs and injection "
                   "points actually reached."},
        ],
    },
    {
        "name": "Dashboard",
        "file": "dashboard/app.py",
        "role": {"vi": "Chạy quét và đọc kết quả từ trình duyệt",
                 "en": "Runs scans and reads results from the browser"},
        "facts": [
            {"vi": "Flask ở cổng 5001. Quét chạy trong luồng nền, trang không bị treo.",
             "en": "Flask on port 5001. Scans run on a background thread, so the page "
                   "never hangs."},
            {"vi": "**SSE tại `/api/events`** đẩy từng sự kiện tiến trình về trình "
                   "duyệt ngay khi xảy ra: giai đoạn, số điểm đã xử lý, phát hiện mới.",
             "en": "**SSE at `/api/events`** streams each progress event to the browser "
                   "as it happens: phase, points processed, new findings."},
            {"vi": "**Checkpoint ghi xuống đĩa** sau mỗi điểm chèn, nên biết lần quét "
                   "đã đi tới đâu kể cả khi tiến trình chết.",
             "en": "**Checkpoints are written to disk** after each injection point, so "
                   "the scan's progress is known even if the process dies."},
            {"vi": "Cấu hình trên form **không kế thừa** phần auth của `config.yaml` "
                   "khi hai bên khác host — nếu không, quét host A vẫn kéo theo cookie "
                   "và URL đăng nhập của host B mà giao diện không báo gì.",
             "en": "Form configuration **does not inherit** the `config.yaml` auth block "
                   "when the hosts differ — otherwise scanning host A would silently "
                   "drag in host B's cookies and login URL with nothing on screen to "
                   "say so."},
            {"vi": "Giao diện hai ngôn ngữ Việt / Anh, lưu bằng cookie.",
             "en": "Bilingual Vietnamese / English interface, remembered in a cookie."},
        ],
    },
]


# ---------------------------------------------------------------------------
# 4. Danh sách 22 check — phải khớp bảng điều phối trong scanner.py
#    (tests/test_architecture.py đối chiếu bằng AST)
# ---------------------------------------------------------------------------

CHECKS = [
    ("sqli", {"vi": "SQL injection", "en": "SQL injection"}),
    ("xss", {"vi": "Cross-site scripting", "en": "Cross-site scripting"}),
    ("cmdi", {"vi": "Chèn lệnh hệ điều hành", "en": "OS command injection"}),
    ("ssti", {"vi": "Chèn mã vào template máy chủ", "en": "Server-side template injection"}),
    ("path-traversal", {"vi": "Vượt thư mục", "en": "Path traversal"}),
    ("lfi", {"vi": "Nhúng file cục bộ", "en": "Local file inclusion"}),
    ("xxe", {"vi": "Thực thể ngoài trong XML", "en": "XML external entity"}),
    ("rfi", {"vi": "Nhúng file từ xa", "en": "Remote file inclusion"}),
    ("open-redirect", {"vi": "Chuyển hướng mở", "en": "Open redirect"}),
    ("csrf", {"vi": "Giả mạo yêu cầu liên trang", "en": "Cross-site request forgery"}),
    ("session-fixation", {"vi": "Cố định phiên", "en": "Session fixation"}),
    ("security-headers", {"vi": "Thiếu header bảo mật", "en": "Missing security headers"}),
    ("idor", {"vi": "Tham chiếu đối tượng trực tiếp", "en": "Insecure direct object reference"}),
    ("ssrf", {"vi": "Giả mạo yêu cầu phía máy chủ", "en": "Server-side request forgery"}),
    ("cors", {"vi": "Cấu hình CORS sai", "en": "CORS misconfiguration"}),
    ("crlf", {"vi": "Chèn CRLF", "en": "CRLF injection"}),
    ("host-header", {"vi": "Chèn Host header", "en": "Host header injection"}),
    ("jwt", {"vi": "Điểm yếu JWT", "en": "JWT weaknesses"}),
    ("nosqli", {"vi": "NoSQL injection", "en": "NoSQL injection"}),
    ("deserialization", {"vi": "Giải tuần tự hoá không an toàn", "en": "Insecure deserialization"}),
    ("http-smuggling", {"vi": "Lén lút request HTTP", "en": "HTTP request smuggling"}),
    ("websocket", {"vi": "Điểm yếu WebSocket", "en": "WebSocket weaknesses"}),
]


# ---------------------------------------------------------------------------
# 5. Bảng chế độ quét — sinh thẳng từ engine, không chép tay
# ---------------------------------------------------------------------------

MODE_ORDER = ["passive", "safe", "moderate", "full", "aggressive"]

MODE_NOTES = {
    "passive": {"vi": "Chỉ quan sát. Không bơm payload vào tham số nào.",
                "en": "Observation only. No payload is injected into any parameter."},
    "safe": {"vi": "Bơm payload nhưng không né lọc, không fuzz, không đo thời gian.",
             "en": "Injects payloads but no evasion, no fuzzing, no timing."},
    "moderate": {"vi": "Thêm biến thể né lọc. Ngân sách probe thấp nhất trong các "
                       "chế độ chủ động — đổi độ phủ lấy tốc độ.",
                 "en": "Adds filter-evasion variants. The lowest probe budget of the "
                       "active modes — coverage traded for speed."},
    "full": {"vi": "Bật mọi tính năng ở mức tiêu chuẩn: fuzzer, LLM, OOB, đo thời "
                   "gian, trinh sát sâu, giả lập lưu lượng.",
             "en": "Every feature at standard depth: fuzzer, LLM, OOB, timing, deep "
                   "recon, traffic simulation."},
    "aggressive": {"vi": "Như `full` nhưng sâu hơn và lặp nhiều hơn. Gửi nhiều "
                         "request nhất, dễ chạm ngưỡng chặn của target nhất.",
                   "en": "Like `full` but deeper and with more repetitions. Sends the "
                         "most requests and is the most likely to trip the target's "
                         "blocking thresholds."},
}

MODE_FLAG_LABELS = [
    ("passive_only", {"vi": "Chỉ quan sát", "en": "Observe only"}),
    ("deep_recon", {"vi": "Trinh sát sâu", "en": "Deep recon"}),
    ("evasion", {"vi": "Né lọc", "en": "Evasion"}),
    ("fuzzer", {"vi": "Fuzzer", "en": "Fuzzer"}),
    ("time_based", {"vi": "Dựa trên thời gian", "en": "Time-based"}),
    ("oob", {"vi": "OOB", "en": "OOB"}),
    ("llm_detect", {"vi": "LLM gợi ý payload", "en": "LLM payload hints"}),
    ("traffic_sim", {"vi": "Giả lập lưu lượng", "en": "Traffic simulation"}),
]

MODE_DEPTH_LABELS = [
    ("evasion_depth", {"vi": "Độ sâu né lọc", "en": "Evasion depth"}),
    ("fuzzer_depth", {"vi": "Độ sâu fuzz", "en": "Fuzz depth"}),
    ("time_delay", {"vi": "Độ trễ (giây)", "en": "Delay (s)"}),
    ("time_reps", {"vi": "Lặp đo thời gian", "en": "Timing repeats"}),
    ("boolean_reps", {"vi": "Lặp boolean", "en": "Boolean repeats"}),
]


def mode_rows() -> list[dict]:
    """Một dòng cho mỗi chế độ, đọc thẳng từ bảng cờ của engine."""
    rows = []
    for name in MODE_ORDER:
        flags = _MODE_FLAGS[name]
        rows.append({
            "name": name,
            "note": MODE_NOTES.get(name, ""),
            "probes": _MODE_MAX_PROBES.get(name),
            "flags": {key: bool(flags.get(key)) for key, _ in MODE_FLAG_LABELS},
            "depths": {key: flags.get(key) for key, _ in MODE_DEPTH_LABELS},
        })
    return rows


# ---------------------------------------------------------------------------
# 6. Trạng thái một phát hiện
# ---------------------------------------------------------------------------

STATUSES = [
    {"key": "verified",
     "label": {"vi": "Đã xác minh", "en": "Verified"},
     "desc": {"vi": "Oracle đã chứng minh. Có bằng chứng tái lập được: giá trị lấy "
                    "ra khỏi cơ sở dữ liệu, hộp thoại alert bật trong trình duyệt "
                    "thật, hoặc target gọi về listener OOB.",
              "en": "An oracle proved it. There is reproducible evidence: a value "
                    "pulled out of the database, an alert dialog firing in a real "
                    "browser, or the target calling back to the OOB listener."}},
    {"key": "suspected",
     "label": {"vi": "Nghi ngờ", "en": "Suspected"},
     "desc": {"vi": "Bộ dò thấy dấu hiệu nhưng oracle chưa chạy được hoặc chưa kết "
                    "luận. Cần người kiểm lại.",
              "en": "A detector saw a signal but the oracle could not run or could "
                    "not conclude. Needs a human to confirm."}},
    {"key": "observed",
     "label": {"vi": "Ghi nhận", "en": "Observed"},
     "desc": {"vi": "Sự kiện quan sát được chứ không phải khai thác: thiếu header, "
                    "cookie thiếu cờ, bất thường thống kê, cảnh báo thụ động của ZAP.",
              "en": "An observation rather than an exploit: a missing header, a cookie "
                    "without flags, a statistical anomaly, a ZAP passive alert."}},
    {"key": "unconfirmed",
     "label": {"vi": "Chưa kết luận", "en": "Unconfirmed"},
     "desc": {"vi": "Oracle đã chạy nhưng không đủ cơ sở kết luận cả hai chiều — "
                    "thường do target phản hồi bất ổn hoặc bị chặn giữa chừng.",
              "en": "The oracle ran but could not conclude either way — usually an "
                    "unstable target or blocking part-way through."}},
    {"key": "refuted",
     "label": {"vi": "Đã bác bỏ", "en": "Refuted"},
     "desc": {"vi": "Oracle chứng minh là KHÔNG có lỗ hổng. Giữ lại trong báo cáo ở "
                    "danh sách riêng, để thấy công cụ đã loại những gì.",
              "en": "The oracle proved there is NO vulnerability. Kept in the report "
                    "in a separate list, so it is visible what the tool ruled out."}},
]


# ---------------------------------------------------------------------------
# 7. Ranh giới an toàn
# ---------------------------------------------------------------------------

SAFETY = [
    {"title": {"vi": "Phạm vi là bắt buộc", "en": "Scope is mandatory"},
     "body": {"vi": "`scope_hosts` rỗng thì Engine không chạy. Mọi request so khớp "
                    "host và cổng trước khi gửi; ngoài danh sách là ném lỗi, không "
                    "phải cảnh báo rồi gửi tiếp.",
              "en": "With an empty `scope_hosts` the Engine refuses to run. Every "
                    "request matches host and port before being sent; out of scope "
                    "raises an error rather than warning and sending anyway."}},
    {"title": {"vi": "Payload chỉ đọc", "en": "Read-only payloads"},
     "body": {"vi": "Bộ lọc loại payload ghi, xoá, hoặc gây nghẽn trước khi gửi, "
                    "kể cả payload do LLM sinh ra.",
              "en": "The filter removes payloads that write, delete or stall before "
                    "they are sent, LLM-generated ones included."}},
    {"title": {"vi": "Bí mật từ biến môi trường", "en": "Secrets from the environment"},
     "body": {"vi": "Khoá API ZAP và thông tin đăng nhập đọc từ biến môi trường, "
                    "không nằm trong file cấu hình, không vào kho mã.",
              "en": "The ZAP API key and login credentials are read from environment "
                    "variables, not stored in the config file and never committed."}},
    {"title": {"vi": "Tự dừng khi bị chặn", "en": "Stops itself when blocked"},
     "body": {"vi": "Target chặn trên 85% request thì công cụ dừng và nói rõ lý do, "
                    "thay vì cố gửi tiếp cho tới khi bị ban cứng.",
              "en": "If the target blocks more than 85% of requests the tool stops and "
                    "says why, instead of pushing on until it earns a hard ban."}},
    {"title": {"vi": "Báo cáo nói cả phần thiếu", "en": "The report states its gaps"},
     "body": {"vi": "Độ phủ thấp, bị chặn giữa chừng, hay WAF can thiệp đều được ghi "
                    "vào báo cáo. Một lần quét sót trang mà không nói gì còn nguy "
                    "hiểm hơn là không quét.",
              "en": "Low coverage, mid-scan blocking and WAF interference are all "
                    "recorded in the report. A scan that misses pages silently is more "
                    "dangerous than no scan at all."}},
    {"title": {"vi": "Chỉ dùng khi được phép", "en": "Authorised use only"},
     "body": {"vi": "Lab huấn luyện nội bộ, hoặc hệ thống có văn bản cho phép kiểm "
                    "thử. Không có hai thứ đó thì không chạy.",
              "en": "Internal training labs, or systems with written permission to "
                    "test. Without one of those, do not run it."}},
]


# ---------------------------------------------------------------------------
# 8. Hạ tầng
# ---------------------------------------------------------------------------

STACK = [
    {"name": "webproof", "port": "5001",
     "desc": {"vi": "Python 3.12, Flask, httpx, Chromium headless cho oracle XSS",
              "en": "Python 3.12, Flask, httpx, headless Chromium for the XSS oracle"}},
    {"name": "zap", "port": "8090",
     "desc": {"vi": "OWASP ZAP bản stable, chạy ở chế độ daemon, gọi qua API",
              "en": "OWASP ZAP stable, running as a daemon, driven over its API"}},
    {"name": "ollama", "port": "11434",
     "desc": {"vi": f"Máy chủ mô hình cục bộ, nạp {DEFAULT_LLM_MODEL}",
              "en": f"Local model server hosting {DEFAULT_LLM_MODEL}"}},
    {"name": "bwapp / dvwa", "port": "80",
     "desc": {"vi": "Mục tiêu lab để thử công cụ, nằm trong cùng mạng Docker",
              "en": "Lab targets for exercising the tool, on the same Docker network"}},
]
