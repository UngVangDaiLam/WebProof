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

logger = logging.getLogger("webproof.scope")

_DEFAULT_PORTS = {"http": 80, "https": 443}
_BODY_KWARGS = ("content", "data", "files", "json")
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


class OutOfScopeError(Exception):
    def __init__(self, url: str, reason: str = "host ngoài scope"):
        super().__init__(f"Request bị chặn ({reason}): {url}")
        self.url = url
        self.reason = reason


class EmergencyStopError(Exception):
    """Dừng khẩn cấp vì target có dấu hiệu bị quá tải (5xx/lỗi kết nối tăng vọt)."""


class TooManyRedirectsError(Exception):
    pass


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
        rate_limit: float = 10.0,
        *,
        log_path: str | Path | None = None,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
        max_redirects: int = 5,
        stop_window: int = 50,
        stop_min_samples: int = 20,
        stop_ratio: float = 0.7,
        max_retry_after: float = 120.0,
        simulate_traffic: bool = False,
        jitter_range: tuple[float, float] = (0.5, 1.5),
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
        self._scope: dict[str, set[int | None]] = {}
        for entry in scope_hosts:
            host, port = _parse_scope_entry(entry)
            self._scope.setdefault(host, set()).add(port)

        self._min_interval = 1.0 / rate_limit
        self._log_path = Path(log_path) if log_path else None
        self._client = httpx.Client(
            transport=transport, timeout=timeout, follow_redirects=False, http2=True
        )
        self._max_redirects = max_redirects
        self._recent_failures: deque[bool] = deque(maxlen=stop_window)
        self._stop_min_samples = stop_min_samples
        self._stop_ratio = stop_ratio
        self._max_retry_after = max_retry_after
        self._simulate_traffic = simulate_traffic
        self._jitter_range = jitter_range
        self._sleep = sleep

        self._next_allowed = 0.0
        self._requests_sent = 0
        self._halt_reason: str | None = None
        self._request_lock = threading.Lock()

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

    def request(self, method: str, url, **kwargs) -> httpx.Response:
        if "follow_redirects" in kwargs:
            raise ValueError("ScopeGuard tự xử lý redirect để kiểm tra scope từng bước; không truyền follow_redirects")
        if self._halt_reason:
            raise EmergencyStopError(self._halt_reason)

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
            target = current.join(resp.headers["location"])
            try:
                current = self._check(target)
            except OutOfScopeError as e:
                self._log_event("blocked-redirect", method, str(target), reason=e.reason)
                resp.history = history[:-1]
                return resp

            if (resp.status_code == 303 and method != "HEAD") or (
                resp.status_code in (301, 302) and method == "POST"
            ):
                method = "GET"
                for k in _BODY_KWARGS:
                    kwargs.pop(k, None)

        raise TooManyRedirectsError(f"Quá {self._max_redirects} lần redirect: {url}")

    def _send(self, method: str, url: httpx.URL, **kwargs) -> httpx.Response:
        with self._request_lock:
            wait = self._next_allowed - time.monotonic()
            if self._simulate_traffic:
                jitter = random.uniform(*self._jitter_range)
                wait = max(0, wait) * jitter
            if wait > 0:
                self._sleep(wait)

            if self._simulate_traffic:
                headers = dict(kwargs.pop("headers", None) or {})
                if "user-agent" not in {k.lower() for k in headers}:
                    headers["User-Agent"] = random.choice(_USER_AGENTS)
                if "accept-language" not in {k.lower() for k in headers}:
                    headers["Accept-Language"] = random.choice(_ACCEPT_LANGUAGES)
                kwargs["headers"] = headers

            start = time.monotonic()
            self._requests_sent += 1
            try:
                request = self._client.build_request(method, url, **kwargs)
                resp = self._client.send(request, follow_redirects=False)
            except httpx.TransportError as e:
                self._next_allowed = time.monotonic() + self._min_interval
                self._log_event("error", method, str(url), reason=type(e).__name__)
                self._record_outcome(failed=True)
                raise
            elapsed_ms = (time.monotonic() - start) * 1000

            self._next_allowed = time.monotonic() + self._min_interval
            if resp.status_code in (429, 503) and "retry-after" in resp.headers:
                delay = _retry_after_seconds(resp.headers["retry-after"])
                if delay is not None:
                    self._next_allowed = max(
                        self._next_allowed, time.monotonic() + min(delay, self._max_retry_after)
                    )

            logger.info("[SCAN] %s %s → %d %.0fms", method, redact_url(url), resp.status_code, elapsed_ms)
            self._log_event("sent", method, str(url), status=resp.status_code, elapsed_ms=round(elapsed_ms))
            self._record_outcome(failed=resp.status_code >= 500)
            return resp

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
        url = redact_url(url)
        if event != "sent":
            logger.warning("[%s] %s %s %s", event.upper(), method, url, extra.get("reason", ""))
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

    def clear_cookies(self) -> None:
        """Xóa cookie jar để request tiếp theo không gửi cookies cũ."""
        self._client.cookies.clear()

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
