import json
import logging
import random
import re
import threading
import time
from collections import deque
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .waf import detect_waf, is_block_status

logger = logging.getLogger("webproof.scope")

_DEFAULT_PORTS = {"http": 80, "https": 443}
_BODY_KWARGS = ("content", "data", "files", "json")

# Retry khi gặp lỗi vận chuyển chập chờn (kết nối bị reset / server đóng keep-alive
# giữa chừng). KHÔNG retry lỗi do server từ chối hẳn (những lỗi đó ném ra ngoài).
# LƯU Ý: KHÔNG đưa LocalProtocolError vào đây. Đó là lỗi client-side xác định (h11 từ
# chối tự phát một request vi phạm RFC framing, ví dụ Transfer-Encoding khác "chunked"):
# retry với kết nối mới KHÔNG bao giờ thành công, chỉ nhân 3 lần số log nhiễu và kéo dài
# scan. Nguồn phát sinh phải được sửa tại chỗ (xem _detect_http_smuggling) thay vì retry.
_RETRYABLE_TRANSPORT = (
    httpx.RemoteProtocolError,  # server đóng kết nối giữa chừng — CÓ THỂ chập chờn (worker
                                # Apache bị tái sinh...) nên vẫn đáng thử lại, TRỪ khi chính
                                # request của ta cố tình sai framing — xem _is_framing_probe
    httpx.ConnectError,
    httpx.ReadError,
    httpx.WriteError,
    httpx.ReadTimeout,
)
_SEND_MAX_TRIES = 3
_SEND_RETRY_BACKOFF = 0.2  # giây, nhân dần theo số lần thử
# Timeout là loại lỗi KHÁC HẲN: nó có nghĩa target đang khựng, và request trước đã ăn
# trọn cửa sổ timeout rồi. Retry sau 0,2s là gửi lại vào GIỮA cơn khựng → hỏng tiếp.
# Đo 27/12: 79 ReadTimeout → chỉ 23 ca (29%) hồi ở lần 2, 54 ca hỏng hẳn, kéo theo 5
# bước verify bị bỏ (mất cả SQL Injection tại sqli_2.php — true positive). Chờ theo cấp
# số nhân, nhân thêm hệ số back-off hiện tại, để lần thử sau rơi ra NGOÀI cơn khựng.
_SEND_TIMEOUT_RETRY_BASE = 1.5   # giây
_SEND_TIMEOUT_RETRY_MAX = 12.0   # trần, giữ cho lần quét không phình thời gian


def _is_framing_probe(request: httpx.Request | None) -> bool:
    """Request có CỐ TÌNH đặt framing mơ hồ không (Content-Length và Transfer-Encoding
    cùng lúc)?

    Đây đúng là định nghĩa của probe CL.TE / TE.TE mà ``_detect_http_smuggling`` gửi, và
    không request bình thường nào đặt cả hai header này. Với những probe đó, việc máy chủ
    **đóng kết nối chính là KẾT QUẢ ĐO** (Apache từ chối framing mơ hồ = hành vi đúng),
    không phải sự cố vận chuyển → retry không bao giờ cứu được.

    Số liệu bWAPP 27/12: 504 ca `[RETRY]` → 504 ca `[ERROR]`, tức **0% cứu được**; toàn bộ
    là POST, đúng 7 ca/endpoint × ~72 endpoint = 14 probe framing của check http-smuggling.
    Retry đẻ 1008 request thừa và 1512 dòng log đỏ khiến người đọc tưởng target sắp sập.
    Xem nhật ký lỗi #48.
    """
    if request is None:
        return False
    headers = request.headers
    return "transfer-encoding" in headers and "content-length" in headers

# Status báo hiệu target quá tải (cho emergency stop). 500 KHÔNG nằm đây: đó là lỗi
# ứng dụng trên input cụ thể, không phải dấu hiệu server sắp sập.
_OVERLOAD_STATUS = frozenset({502, 503, 504})
_SENSITIVE_PARAM = re.compile(
    r"pass|pwd|token|secret|sess|^sid$|auth|api[-_]?key|^key$|jwt|csrf|signature|^sig$|^code$",
    re.IGNORECASE,
)

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
]

_ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.9",
    "vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7",
    "fr-FR,fr;q=0.9,en;q=0.8",
    "de-DE,de;q=0.9,en;q=0.8",
    "ja-JP,ja;q=0.9,en;q=0.8",
    "zh-CN,zh;q=0.9,en;q=0.8",
    "ko-KR,ko;q=0.9,en;q=0.8",
    "es-ES,es;q=0.9,en;q=0.8",
    "pt-BR,pt;q=0.9,en;q=0.8",
]


def redact_url(url) -> str:
    """Che giá trị tham số nhạy cảm (token, mật khẩu, session...) và userinfo trước khi ghi log."""
    try:
        u = httpx.URL(url)
    except (httpx.InvalidURL, TypeError):
        return "<URL không hợp lệ>"
    if u.userinfo:
        u = u.copy_with(username=None, password=None)
    if not u.query:
        return str(u)
    items = [
        (k, "REDACTED" if _SENSITIVE_PARAM.search(k) else v) for k, v in u.params.multi_items()
    ]
    return str(u.copy_with(params=items))


# Lỗi chỉ làm hỏng MỘT điểm chèn, không được giết cả lần quét. httpx.InvalidURL
# KHÔNG thuộc httpx.HTTPError (nó kế thừa thẳng Exception), nên nếu chỉ bắt HTTPError
# thì một URL dị dạng sẽ kết thúc toàn bộ lần quét — đã xảy ra ngày 24/12/2026.
POINT_ERRORS = (httpx.HTTPError, httpx.InvalidURL, UnicodeError)


class OutOfScopeError(Exception):
    def __init__(self, url: str, reason: str = "host ngoài scope"):
        super().__init__(f"Request bị chặn ({reason}): {url}")
        self.url = url
        self.reason = reason


class EmergencyStopError(Exception):
    """Dừng khẩn cấp vì target có dấu hiệu bị quá tải (5xx/lỗi kết nối tăng vọt)."""


class TargetBlockedError(EmergencyStopError):
    """Dừng vì target ĐANG CHỦ ĐỘNG CHẶN ta (token/session/IP bị ban: 403/429/406...).

    Khác EmergencyStopError (quá tải): ở đây target vẫn khoẻ nhưng từ chối request của
    ta → chạy tiếp là vô ích (toàn false-negative) và dễ bị ban cứng hơn. Là subclass
    nên handler ``except EmergencyStopError`` cũ vẫn bắt được, nhưng engine phân biệt
    được để báo cáo cụ thể (hybrid: LLM diễn giải sau khi CODE đã quyết định dừng)."""


class TooManyRedirectsError(httpx.TooManyRedirects):
    """Trang redirect vòng lặp.

    Là lỗi của MỘT trang nên phải thuộc họ httpx.HTTPError: scanner và engine chỉ
    bỏ qua riêng check/điểm chèn khi gặp họ lỗi đó. Trước đây kế thừa Exception
    nên một trang redirect vòng lặp làm chết cả lần quét."""


def _parse_target(url) -> httpx.URL:
    # Dùng chính parser của httpx để URL được kiểm tra trùng với URL thực sự được gửi.
    try:
        u = httpx.URL(url)
    except (httpx.InvalidURL, TypeError) as e:
        raise OutOfScopeError(str(url), "URL không hợp lệ") from e
    if u.scheme not in _DEFAULT_PORTS:
        raise OutOfScopeError(str(url), "chỉ cho phép http/https")
    if u.userinfo:
        raise OutOfScopeError(str(url), "URL chứa userinfo")
    if not u.host:
        raise OutOfScopeError(str(url), "thiếu host")
    return u


def _parse_scope_entry(entry: str) -> tuple[str, int | None]:
    entry = str(entry).strip()
    if "://" in entry:
        raise ValueError(f"scope_hosts chỉ ghi host[:port], không ghi scheme: {entry!r}")
    try:
        parts = urlsplit("//" + entry)
        port = parts.port
        host = httpx.URL("http://" + entry).host
    except (ValueError, httpx.InvalidURL) as e:
        raise ValueError(f"scope_hosts không hợp lệ: {entry!r}") from e
    if not host or parts.path or parts.query or parts.username is not None:
        raise ValueError(f"scope_hosts không hợp lệ: {entry!r}")
    return host, port


def _retry_after_seconds(value: str) -> float | None:
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


class ScopeGuard:
    """
    Cửa duy nhất gửi HTTP request ra ngoài. Chặn cứng mọi URL ngoài scope_hosts,
    kiểm tra lại ở từng bước redirect; không có cờ nào bypass.

    scope_hosts: "host:port" chỉ cho đúng port đó; "host" cho port mặc định (80/443).
    """

    def __init__(
        self,
        scope_hosts: list[str],
        rate_limit: float = 20.0,
        *,
        log_path: str | Path | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
        max_redirects: int = 5,
        stop_window: int = 50,
        stop_min_samples: int = 20,
        stop_ratio: float = 0.7,
        block_min_samples: int = 10,
        block_ratio: float = 0.5,
        block_stop_ratio: float = 0.85,
        backoff_step: float = 1.5,
        max_backoff: float = 8.0,
        max_retry_after: float = 120.0,
        simulate_traffic: bool = False,
        jitter_range: tuple[float, float] = (0.5, 1.5),
        max_concurrency: int = 4,
        sleep=time.sleep,
    ):
        if not scope_hosts:
            raise ValueError("scope_hosts rỗng: phải khai báo ít nhất một host được phép quét")
        if rate_limit <= 0:
            raise ValueError("rate_limit phải > 0")
        if max_redirects < 0 or stop_window < 1 or stop_min_samples < 1:
            raise ValueError("các giới hạn ScopeGuard phải là số dương hợp lệ")
        if not 0 < stop_ratio <= 1:
            raise ValueError("stop_ratio phải nằm trong khoảng (0, 1]")
        if not 0 < block_ratio <= 1:
            raise ValueError("block_ratio phải nằm trong khoảng (0, 1]")
        if not 0 < block_stop_ratio <= 1 or block_stop_ratio < block_ratio:
            raise ValueError("block_stop_ratio phải trong (0, 1] và >= block_ratio "
                             "(cảnh báo mềm phải kích hoạt trước khi dừng cứng)")
        if block_min_samples < 1:
            raise ValueError("block_min_samples phải >= 1")
        if backoff_step < 1 or max_backoff < 1:
            raise ValueError("backoff_step và max_backoff phải >= 1")
        if max_concurrency < 1:
            raise ValueError("max_concurrency phải >= 1")
        self._scope: dict[str, set[int | None]] = {}
        for entry in scope_hosts:
            host, port = _parse_scope_entry(entry)
            self._scope.setdefault(host, set()).add(port)

        self._min_interval = 1.0 / rate_limit
        self._log_path = Path(log_path) if log_path else None
        # Tắt keep-alive: mỗi request mở connection mới rồi đóng. Target cũ (Apache
        # MaxKeepAliveRequests=100, HTTP/1.0) đóng connection trong pool giữa chừng;
        # khi quét dài + đồng thời, httpx tái dùng connection đã chết → LocalProtocolError/
        # RemoteProtocolError chập chờn (gây emergency stop oan + mất coverage).
        # Mở connection mới loại hẳn lớp lỗi này. http2=False: target plaintext dùng
        # HTTP/1.1, bỏ h2 state machine vốn mong manh khi nhiều luồng.
        self._client = httpx.Client(
            transport=transport, timeout=timeout, follow_redirects=False,
            http2=False, limits=httpx.Limits(max_keepalive_connections=0),
        )
        self._max_redirects = max_redirects
        self._recent_failures: deque[bool] = deque(maxlen=stop_window)
        self._stop_min_samples = stop_min_samples
        self._stop_ratio = stop_ratio
        # Block detection + adaptive back-off: khác emergency stop — KHÔNG dừng hẳn,
        # chỉ chậm lại + đánh dấu "nghi bị chặn" để báo cáo trung thực (tránh false negative).
        self._recent_blocks: deque[bool] = deque(maxlen=stop_window)
        self._block_min_samples = block_min_samples
        self._block_ratio = block_ratio
        self._block_stop_ratio = block_stop_ratio
        # True nếu lần halt là do bị-chặn (TargetBlockedError) chứ không phải quá tải.
        self._halt_blocked = False
        self._backoff_step = backoff_step
        self._max_backoff = max_backoff
        self._backoff_factor = 1.0
        self._waf_detected: str | None = None
        self._blocked_reason: str | None = None
        self._max_retry_after = max_retry_after
        self._simulate_traffic = simulate_traffic
        self._jitter_range = jitter_range
        self._sleep = sleep

        self._next_allowed = 0.0
        self._requests_sent = 0
        self._halt_reason: str | None = None
        # Lock nhỏ chỉ bảo vệ state (nhịp rate-limit, bộ đếm, emergency stop, log).
        # KHÔNG ôm trọn quá trình gửi+chờ response → cho phép nhiều request song song.
        self._state_lock = threading.Lock()
        # Giới hạn số request bay đồng thời (vẫn tôn trọng rate cap ở _next_allowed).
        self._concurrency_sem = threading.BoundedSemaphore(max_concurrency)

    # ---- scope -------------------------------------------------------------

    def _check(self, url) -> httpx.URL:
        u = _parse_target(url)
        allowed_ports = self._scope.get(u.host)
        port = u.port or _DEFAULT_PORTS[u.scheme]
        if allowed_ports is None or not (
            port in allowed_ports or (None in allowed_ports and port == _DEFAULT_PORTS[u.scheme])
        ):
            raise OutOfScopeError(str(url))
        return u

    def is_in_scope(self, url) -> bool:
        try:
            self._check(url)
        except OutOfScopeError:
            return False
        return True

    # ---- gửi request ---------------------------------------------------------

    def _raise_halt(self) -> None:
        """Ném đúng loại lỗi dừng: TargetBlockedError nếu bị chặn, EmergencyStopError nếu quá tải."""
        exc = TargetBlockedError if self._halt_blocked else EmergencyStopError
        raise exc(self._halt_reason)

    def request(self, method: str, url, **kwargs) -> httpx.Response:
        if "follow_redirects" in kwargs:
            raise ValueError("ScopeGuard tự xử lý redirect để kiểm tra scope từng bước; không truyền follow_redirects")
        if self._halt_reason:
            self._raise_halt()

        method = method.upper()
        try:
            current = self._check(url)
        except OutOfScopeError as e:
            self._log_event("blocked", method, str(url), reason=e.reason)
            raise

        history: list[httpx.Response] = []
        for _ in range(self._max_redirects + 1):
            resp = self._send(method, current, **kwargs)
            if not resp.is_redirect:
                resp.history = history
                return resp

            history.append(resp)
            try:
                target = current.join(resp.headers["location"])
            except (httpx.InvalidURL, UnicodeError) as e:
                # Trang phản chiếu giá trị tham số vào Location (open-redirect) nên
                # Location có thể không phải URL hợp lệ. Dừng đi theo redirect và trả
                # chính response đó — đây là chuyện của MỘT trang, không phải lỗi quét.
                self._log_event("blocked-redirect", method, resp.headers["location"][:200],
                                reason=f"Location không hợp lệ: {e}")
                resp.history = history[:-1]
                return resp
            try:
                current = self._check(target)
            except OutOfScopeError as e:
                self._log_event("blocked-redirect", method, str(target), reason=e.reason)
                resp.history = history[:-1]
                return resp

            # Location đã là URL đầy đủ: gắn lại params của request đầu thì trang kiểu
            # ?mode=on → 302 → /settings sẽ chuyển hướng lặp mãi.
            kwargs.pop("params", None)
            if (resp.status_code == 303 and method != "HEAD") or (
                resp.status_code in (301, 302) and method == "POST"
            ):
                method = "GET"
                for k in _BODY_KWARGS:
                    kwargs.pop(k, None)

        raise TooManyRedirectsError(f"Quá {self._max_redirects} lần redirect: {url}")

    def _send(self, method: str, url: httpx.URL, **kwargs) -> httpx.Response:
        # 1. Đặt chỗ nhịp rate-limit trong lock nhỏ (nhanh), rồi sleep NGOÀI lock
        #    để các request khác không phải chờ nhau suốt thời gian chờ response.
        with self._state_lock:
            if self._halt_reason:
                self._raise_halt()
            now = time.monotonic()
            scheduled = self._next_allowed if self._next_allowed > now else now
            # back-off nhân vào khoảng cách giữa các request: bị chặn → giãn ra, OK → co lại.
            self._next_allowed = scheduled + self._min_interval * self._backoff_factor
        wait = scheduled - time.monotonic()
        if self._simulate_traffic:
            jitter = random.uniform(*self._jitter_range)
            wait = max(0.0, wait) * jitter
        if wait > 0:
            self._sleep(wait)

        if self._simulate_traffic:
            headers = dict(kwargs.pop("headers", None) or {})
            if "user-agent" not in {k.lower() for k in headers}:
                headers["User-Agent"] = random.choice(_USER_AGENTS)
            if "accept-language" not in {k.lower() for k in headers}:
                headers["Accept-Language"] = random.choice(_ACCEPT_LANGUAGES)
            kwargs["headers"] = headers

        # 2. Gửi + chờ response NGOÀI state-lock; semaphore giới hạn số luồng đồng thời.
        #    Lỗi kết nối chập chờn (server HTTP/1.0 đóng keep-alive giữa chừng →
        #    RemoteProtocolError, hoặc read/connect reset) được THỬ LẠI với kết nối mới
        #    thay vì bỏ nguyên điểm chèn — đây là lỗi vận chuyển, không phải target từ chối.
        start = time.monotonic()
        request: httpx.Request | None = None   # để nhánh except đọc được header đã gửi
        with self._concurrency_sem:
            for attempt in range(_SEND_MAX_TRIES):
                try:
                    # build_request Ở NGOÀI try: InvalidURL do CHÍNH url/params của ta
                    # sai thì phải nổi lên, không được nuốt thành raw-send.
                    request = self._client.build_request(method, url, **kwargs)
                    try:
                        resp = self._client.send(request, follow_redirects=False)
                    except (httpx.RemoteProtocolError, httpx.InvalidURL, UnicodeError) as e:
                        # httpx 0.29 DỰNG next_request để kiểm tra Location NGAY CẢ khi
                        # follow_redirects=False (_send_handling_redirects → _redirect_url),
                        # nên Location dị dạng do trang phản chiếu payload khiến send() NÉM
                        # TRƯỚC khi trả response → ta mất response và cả CHECK bị bỏ (chính
                        # các trang open-redirect/http_response_splitting/unvalidated_redir).
                        # Ba loại lỗi, cùng một nguyên nhân, nên cùng một cách xử:
                        #   RemoteProtocolError — Location hỏng ở mức header (CRLF, IP bát phân)
                        #   InvalidURL          — Location parse ra URL vô lý, vd payload
                        #                         'O:8:"stdClass":0:{}' bị đọc thành scheme 'O'
                        #                         → "path must be empty or begin with '/'"
                        #   UnicodeError        — host trong Location không mã hoá IDNA được
                        # RemoteProtocolError còn có nguyên nhân THẬT (server đóng kết nối),
                        # nên nhánh đó vẫn lọc theo thông điệp rồi mới raw-send; hai loại kia
                        # trong send() chỉ có thể đến từ việc dựng URL redirect.
                        if isinstance(e, httpx.RemoteProtocolError) and "location header" not in str(e).lower():
                            raise
                        # Lấy response THÔ qua transport (bỏ tầng dựng-redirect) để vòng lặp
                        # redirect tự xử Location dị dạng (join → InvalidURL → blocked-redirect).
                        resp = self._raw_redirect_send(request)
                    break
                except httpx.LocalProtocolError as e:
                    # h11 TỪ CHỐI tự phát request này vì vi phạm RFC framing (ví dụ
                    # probe HTTP smuggling đặt Transfer-Encoding/Content-Length mơ hồ).
                    # Đây KHÔNG phải lỗi mạng và KHÔNG thể khắc phục bằng retry: request
                    # chưa từng rời client. Trả response giả status-0 (như _request làm
                    # với TransportError) để caller bỏ qua, thay vì ném + retry 3 lần +
                    # spam log. Chỉ ghi DEBUG vì đây là giới hạn transport, không phải bug target.
                    with self._state_lock:
                        self._requests_sent += 1
                    logger.debug("[SKIP] %s %s — h11 từ chối phát (LocalProtocolError: %s)",
                                 method, redact_url(url), str(e)[:80])
                    return httpx.Response(status_code=0, request=httpx.Request(method, url))
                except httpx.TransportError as e:
                    retryable = isinstance(e, _RETRYABLE_TRANSPORT)
                    # Ngoại lệ: với probe framing mơ hồ của check http-smuggling, phản ứng
                    # của máy chủ CHÍNH LÀ kết quả đo, không phải lỗi vận chuyển → retry
                    # không bao giờ cứu được (đo 504/504 ca hỏng). Xem _is_framing_probe.
                    # Áp cho MỌI lỗi vận chuyển, không riêng RemoteProtocolError: timeout
                    # trên probe framing cũng là kết quả đo (máy chủ đang đợi nốt body theo
                    # Content-Length). Quan trọng hơn: `_verify_http_smuggling` kết luận
                    # bằng thời gian trôi qua, nên nếu ta ngủ chờ retry (tới 12s, xem #49)
                    # thì chính giấc ngủ đó bị tính là "máy chủ giữ request" → tự chế ra
                    # một lỗ hổng mức nghiêm trọng. Xem lỗi #51.
                    if retryable and _is_framing_probe(request):
                        retryable = False
                    if retryable and attempt < _SEND_MAX_TRIES - 1:
                        self._log_event("retry", method, str(url),
                                        reason=f"{type(e).__name__} (lần {attempt + 1}): {str(e)[:120]}")
                        # Cùng lập luận với _record_outcome bên dưới: ProtocolError là
                        # artifact tái dùng connection, KHÔNG phải bằng chứng target đuối
                        # → giãn nhịp vì nó chỉ làm quét chậm đi vô ích.
                        if not isinstance(e, httpx.ProtocolError):
                            with self._state_lock:
                                self._slow_down(type(e).__name__)
                        # Timeout = target đang khựng → chờ ĐỦ LÂU để lần thử sau rơi ra
                        # ngoài cơn khựng, thay vì gửi lại ngay vào giữa nó. Các lỗi khác
                        # (connect/read/write reset) là chập chờn tức thời → giữ nhịp
                        # nhanh như cũ, không làm lần quét dài ra vô ích.
                        if isinstance(e, httpx.TimeoutException):
                            with self._state_lock:
                                factor = self._backoff_factor
                            delay = min(_SEND_TIMEOUT_RETRY_BASE * (2 ** attempt) * factor,
                                        _SEND_TIMEOUT_RETRY_MAX)
                        else:
                            delay = _SEND_RETRY_BACKOFF * (attempt + 1)
                        self._sleep(delay)
                        continue
                    with self._state_lock:
                        self._requests_sent += 1
                        # Server đóng kết nối là CÂU TRẢ LỜI hợp lệ của target với một
                        # request framing mơ hồ (probe http-smuggling), không phải sự cố
                        # của ta. Ghi thành sự kiện riêng mức DEBUG thay vì [ERROR], để
                        # log quét không còn 504 dòng đỏ làm người đọc tưởng target sắp
                        # sập. Vẫn ghi đủ vào file nhật ký JSON để truy vết được.
                        if isinstance(e, httpx.ProtocolError):
                            logger.debug("[DISCONNECTED] %s %s — %s", method, redact_url(url),
                                         str(e)[:100])
                            self._log_event_file("disconnected", method, str(url),
                                                 reason=f"{type(e).__name__}: {str(e)[:120]}")
                        else:
                            self._log_event("error", method, str(url),
                                            reason=f"{type(e).__name__}: {str(e)[:120]}")
                        # ProtocolError (Local/Remote) là câu trả lời của target cho một
                        # request cụ thể, KHÔNG phải dấu hiệu target quá tải → không tính
                        # vào emergency stop. Lỗi mạng thật (ConnectError/timeout) thì có.
                        self._record_outcome(failed=not isinstance(e, httpx.ProtocolError))
                        if not isinstance(e, httpx.ProtocolError):
                            self._slow_down(type(e).__name__)
                    raise
        elapsed_ms = (time.monotonic() - start) * 1000

        # 3. Cập nhật thống kê + retry-after + WAF/block + emergency stop trong lock nhỏ.
        with self._state_lock:
            self._requests_sent += 1
            if resp.status_code in (429, 503) and "retry-after" in resp.headers:
                delay = _retry_after_seconds(resp.headers["retry-after"])
                if delay is not None:
                    self._next_allowed = max(
                        self._next_allowed, time.monotonic() + min(delay, self._max_retry_after)
                    )
            self._detect_waf(resp)
            self._record_block(is_block_status(resp.status_code))
            if resp.status_code >= 500:
                self._slow_down(f"HTTP {resp.status_code}")
            logger.info("[SCAN] %s %s → %d %.0fms", method, redact_url(url), resp.status_code, elapsed_ms)
            self._log_event("sent", method, str(url), status=resp.status_code, elapsed_ms=round(elapsed_ms))
            # Emergency stop chỉ nhắm "target quá tải": lỗi gateway/503 + lỗi kết nối
            # (đã failed=True ở nhánh except). KHÔNG đếm 500 — đó là lỗi ứng dụng trên
            # input cụ thể (app cố tình dễ lỗi như bWAPP/DVWA), không phải quá tải.
            self._record_outcome(failed=resp.status_code in _OVERLOAD_STATUS)
        return resp

    def _raw_redirect_send(self, request: httpx.Request) -> httpx.Response:
        """Gửi thẳng qua transport, BỎ tầng dựng-redirect của httpx (vốn ném
        RemoteProtocolError/InvalidURL/UnicodeError khi Location dị dạng dù
        follow_redirects=False — xem nhật ký lỗi #45 và #46). Trả về
        response redirect thô đã đọc body, để caller tự quyết (thường là trang
        open-redirect phản chiếu payload vào Location)."""
        resp = self._client._transport.handle_request(request)
        resp.request = request
        resp.read()
        resp.close()
        return resp

    # ---- phát hiện WAF + block + back-off -----------------------------------

    def _detect_waf(self, resp: httpx.Response) -> None:
        """Nhận diện WAF một lần (header/cookie luôn xét; body chỉ khi status gợi ý chặn)."""
        if self._waf_detected is not None:
            return
        body = ""
        if is_block_status(resp.status_code):
            try:
                body = resp.content[:4000].decode("utf-8", "ignore")
            except (httpx.StreamError, UnicodeError):
                body = ""
        waf = detect_waf(resp.status_code, dict(resp.headers), body)
        if waf:
            self._waf_detected = waf
            logger.warning("[WAF] Phát hiện %s trên target", waf)
            self._log_event("waf-detected", "-", str(resp.request.url), reason=waf)

    def _slow_down(self, reason: str) -> None:
        """Giãn nhịp gửi khi target đuối (timeout/5xx).

        Trước đây back-off CHỈ phản ứng với mã trạng thái bị-chặn, còn timeout thì ném
        exception nên không chạm tới đây: scanner cứ gửi hết tốc độ cho tới khi
        emergency stop cắt cả lần quét (đo 24/12/2026: 127 timeout → dừng ở 26/171 điểm).
        """
        before = self._backoff_factor
        self._backoff_factor = min(self._backoff_factor * self._backoff_step, self._max_backoff)
        if self._backoff_factor != before:
            logger.info("[BACK-OFF] %s → giãn nhịp x%.1f", reason, self._backoff_factor)

    def _record_block(self, blocked: bool) -> None:
        """Theo dõi tỉ lệ bị chặn + điều chỉnh back-off.

        Hai mức:
        - Mềm (>= block_ratio): cảnh báo + giảm tốc, VẪN chạy tiếp.
        - Cứng (>= block_stop_ratio): target đang ban token/session/IP ta → DỪNG hẳn
          (TargetBlockedError). Chạy tiếp chỉ toàn false-negative và dễ bị ban cứng hơn.
        """
        self._recent_blocks.append(blocked)
        if blocked:
            self._backoff_factor = min(self._backoff_factor * self._backoff_step, self._max_backoff)
        elif self._backoff_factor > 1.0:
            # Phục hồi dần khi target trả lời bình thường trở lại.
            self._backoff_factor = max(1.0, self._backoff_factor / self._backoff_step)

        n = len(self._recent_blocks)
        if n < self._block_min_samples:
            return
        ratio = sum(self._recent_blocks) / n
        waf = f"WAF {self._waf_detected}" if self._waf_detected else "WAF/rate-limit"

        # --- Mức CỨNG: dừng hẳn vì bị ban ---
        if ratio >= self._block_stop_ratio:
            self._halt_blocked = True
            self._halt_reason = (
                f"{sum(self._recent_blocks)}/{n} request gần nhất bị chặn ({waf}) — "
                "target đang CHẶN token/session/IP của ta. Đã DỪNG quét: chạy tiếp chỉ "
                "sinh false-negative và dễ bị ban cứng hơn."
            )
            if self._blocked_reason is None:
                self._blocked_reason = self._halt_reason
            logger.error("[TARGET BLOCKED - STOP] %s", self._halt_reason)
            self._log_event("target-blocked-stop", "-", "target", reason=self._halt_reason)
            self._raise_halt()

        # --- Mức MỀM: cảnh báo + giảm tốc, chạy tiếp ---
        if self._blocked_reason is None and ratio >= self._block_ratio:
            self._blocked_reason = (
                f"{sum(self._recent_blocks)}/{n} request gần nhất bị chặn ({waf}) — "
                "đã giảm tốc; kết quả quét có thể KHÔNG đầy đủ (nghi false negative)"
            )
            logger.error("[BLOCKED] %s", self._blocked_reason)
            self._log_event("blocked-detected", "-", "target", reason=self._blocked_reason)

    # ---- dừng khẩn cấp + log -----------------------------------------------

    def _record_outcome(self, failed: bool) -> None:
        self._recent_failures.append(failed)
        n = len(self._recent_failures)
        if n >= self._stop_min_samples and sum(self._recent_failures) / n >= self._stop_ratio:
            self._halt_reason = (
                f"{sum(self._recent_failures)}/{n} request gần nhất bị 5xx hoặc lỗi kết nối — "
                "target có thể đang bị quá tải, đã dừng quét"
            )
            logger.error("[EMERGENCY STOP] %s", self._halt_reason)
            raise EmergencyStopError(self._halt_reason)

    def _log_event(self, event: str, method: str, url: str, **extra) -> None:
        if event != "sent":
            logger.warning("[%s] %s %s %s", event.upper(), method, redact_url(url),
                           extra.get("reason", ""))
        self._log_event_file(event, method, url, **extra)

    def _log_event_file(self, event: str, method: str, url: str, **extra) -> None:
        """Chỉ ghi vào file nhật ký JSON, KHÔNG in ra console. Dùng cho sự kiện cần
        truy vết được nhưng không phải lỗi (vd target đóng kết nối với probe framing)."""
        url = redact_url(url)
        if not self._log_path:
            return
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "method": method,
            "url": url,
            **extra,
        }
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    # ---- tiện ích ------------------------------------------------------------

    @property
    def requests_sent(self) -> int:
        return self._requests_sent

    @property
    def halted(self) -> bool:
        return self._halt_reason is not None

    @property
    def halt_reason(self) -> str | None:
        """Lý do dừng (None nếu chưa dừng)."""
        return self._halt_reason

    @property
    def halt_blocked(self) -> bool:
        """True nếu đã dừng vì bị target CHẶN (token/session/IP), False nếu do quá tải/chưa dừng."""
        return self._halt_blocked

    @property
    def block_rate(self) -> float:
        """Tỉ lệ request gần nhất bị chặn (0..1) — telemetry cho báo cáo/LLM."""
        n = len(self._recent_blocks)
        return (sum(self._recent_blocks) / n) if n else 0.0

    @property
    def waf_detected(self) -> str | None:
        """Tên WAF nhận diện được trên target, hoặc None."""
        return self._waf_detected

    @property
    def blocked(self) -> bool:
        """True nếu tool nghi đang bị chặn (kết quả có thể thiếu)."""
        return self._blocked_reason is not None

    @property
    def blocked_reason(self) -> str | None:
        return self._blocked_reason

    def clear_cookies(self) -> None:
        """Xóa cookie jar để request tiếp theo không gửi cookies cũ."""
        self._client.cookies.clear()

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
