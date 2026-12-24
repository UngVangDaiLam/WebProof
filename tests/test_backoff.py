"""Timeout và 5xx phải làm scanner giãn nhịp, thay vì gửi hết tốc độ tới khi bị cắt."""

import httpx
import pytest

from webproof.http_client import ScopeGuard


def _guard(handler, **kw):
    return ScopeGuard(["t.test"], 100, transport=httpx.MockTransport(handler),
                      sleep=lambda _: None, **kw)


def test_timeout_increases_backoff():
    def handler(request):
        raise httpx.ReadTimeout("timed out", request=request)

    guard = _guard(handler)
    assert guard._backoff_factor == 1.0
    with pytest.raises(httpx.ReadTimeout):
        guard.request("GET", "http://t.test/slow")
    assert guard._backoff_factor > 1.0
    guard.close()


def test_server_error_increases_backoff():
    guard = _guard(lambda request: httpx.Response(500))
    guard.request("GET", "http://t.test/boom")
    assert guard._backoff_factor > 1.0
    guard.close()


def test_healthy_responses_keep_full_speed():
    guard = _guard(lambda request: httpx.Response(200))
    for _ in range(3):
        guard.request("GET", "http://t.test/ok")
    assert guard._backoff_factor == 1.0
    guard.close()


def test_unparseable_location_stops_redirect_without_killing_the_scan():
    """Trang phản chiếu tham số vào Location → Location có thể không phải URL hợp lệ."""
    def handler(request):
        if request.url.path == "/redir":
            return httpx.Response(302, headers={"location": "http://["})
        return httpx.Response(200)

    guard = _guard(handler)
    response = guard.request("GET", "http://t.test/redir")
    assert response.status_code == 302        # không ném, trả chính response đó
    guard.close()


def test_protocol_error_does_not_slow_the_scan():
    """ProtocolError là artifact tái dùng connection, không phải target đuối."""
    def handler(request):
        raise httpx.RemoteProtocolError("server disconnected", request=request)

    guard = _guard(handler)
    with pytest.raises(httpx.RemoteProtocolError):
        guard.request("GET", "http://t.test/x")
    assert guard._backoff_factor == 1.0
    guard.close()
