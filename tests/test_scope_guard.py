import json

import httpx
import pytest

from webproof.config_loader import load_config
from webproof.consent import confirm_scan
from webproof.http_client import (
    EmergencyStopError,
    OutOfScopeError,
    ScopeGuard,
    TargetBlockedError,
    TooManyRedirectsError,
    redact_url,
)
from webproof.models import ScanConfig


def _mock(handler):
    """MockTransport ghi lại mọi URL đi qua; không có kết nối mạng thật."""
    seen: list[str] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return handler(request)

    return httpx.MockTransport(wrapped), seen


def _guard(scope, handler=lambda r: httpx.Response(200), **kw):
    transport, seen = _mock(handler)
    kw.setdefault("rate_limit", 1000)
    kw.setdefault("sleep", lambda s: None)
    return ScopeGuard(scope, transport=transport, **kw), seen


# ---- chuẩn hoá URL -----------------------------------------------------------

def test_hostname_case_insensitive():
    g, _ = _guard(["localhost:8080"])
    assert g.is_in_scope("http://LOCALHOST:8080/x")
    assert g.is_in_scope("HTTP://LocalHost:8080/")


def test_default_ports():
    g, _ = _guard(["example.test"])
    assert g.is_in_scope("http://example.test/")
    assert g.is_in_scope("https://example.test/")
    assert g.is_in_scope("http://example.test:80/")
    assert not g.is_in_scope("http://example.test:8080/")

    g2, _ = _guard(["example.test:8080"])
    assert not g2.is_in_scope("http://example.test/")
    assert g2.is_in_scope("https://example.test:8080/")


def test_userinfo_rejected():
    g, _ = _guard(["127.0.0.1:8080"])
    assert not g.is_in_scope("http://user:pw@127.0.0.1:8080/")
    assert not g.is_in_scope("http://evil.test\\@127.0.0.1:8080/")


@pytest.mark.parametrize("url", ["", "not a url", "ftp://127.0.0.1:8080/", "javascript:alert(1)", "//127.0.0.1:8080/"])
def test_invalid_urls_fail_closed(url):
    g, seen = _guard(["127.0.0.1:8080"])
    assert not g.is_in_scope(url)
    with pytest.raises(OutOfScopeError):
        g.request("GET", url)
    assert seen == []


@pytest.mark.parametrize("bad", ["http://127.0.0.1:8080", "127.0.0.1:8080/path", "u@127.0.0.1"])
def test_bad_scope_entry_rejected(bad):
    with pytest.raises(ValueError):
        ScopeGuard([bad])


def test_empty_scope_rejected():
    with pytest.raises(ValueError):
        ScopeGuard([])


# ---- redirect ----------------------------------------------------------------

def test_redirect_out_of_scope_not_followed(tmp_path):
    log = tmp_path / "requests.jsonl"
    g, seen = _guard(
        ["127.0.0.1:8080"],
        lambda r: httpx.Response(302, headers={"location": "http://evil.test/steal"}),
        log_path=log,
    )
    resp = g.request("GET", "http://127.0.0.1:8080/start")
    assert resp.status_code == 302
    assert seen == ["http://127.0.0.1:8080/start"]
    events = [json.loads(line)["event"] for line in log.read_text(encoding="utf-8").splitlines()]
    assert events == ["sent", "blocked-redirect"]


def test_redirect_in_scope_followed_and_post_becomes_get():
    methods = []

    def handler(r):
        methods.append(r.method)
        if r.url.path == "/login":
            return httpx.Response(302, headers={"location": "/home"})
        return httpx.Response(200)

    g, seen = _guard(["127.0.0.1:8080"], handler)
    resp = g.request("POST", "http://127.0.0.1:8080/login", data={"a": "b"})
    assert resp.status_code == 200
    assert seen == ["http://127.0.0.1:8080/login", "http://127.0.0.1:8080/home"]
    assert methods == ["POST", "GET"]


def test_redirect_khong_gan_lai_params_cua_request_dau():
    """Location đã là URL đầy đủ. Gắn lại ?mode=on → server chuyển hướng lặp mãi (#33)."""
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if "mode" in request.url.params:
            return httpx.Response(302, headers={"location": "/settings?saved=1"})
        return httpx.Response(200)

    guard = ScopeGuard(["shop.test"], 100000, transport=httpx.MockTransport(handler))
    resp = guard.request("GET", "http://shop.test/settings", params={"mode": "on"})
    assert resp.status_code == 200
    assert seen == ["http://shop.test/settings?mode=on", "http://shop.test/settings?saved=1"]


def test_redirect_loop_capped():
    g, seen = _guard(["127.0.0.1:8080"], lambda r: httpx.Response(302, headers={"location": "/loop"}), max_redirects=3)
    with pytest.raises(TooManyRedirectsError):
        g.request("GET", "http://127.0.0.1:8080/loop")
    assert len(seen) == 4


def test_follow_redirects_kwarg_refused():
    g, seen = _guard(["127.0.0.1:8080"])
    with pytest.raises(ValueError):
        g.request("GET", "http://127.0.0.1:8080/", follow_redirects=True)
    assert seen == []


# ---- dừng khẩn cấp / Retry-After --------------------------------------------

def test_emergency_stop_on_overload_5xx_spike():
    # 503 = dấu hiệu target quá tải → phải dừng khẩn cấp.
    g, seen = _guard(["127.0.0.1:8080"], lambda r: httpx.Response(503), stop_min_samples=10)
    for _ in range(9):
        g.request("GET", "http://127.0.0.1:8080/")
    with pytest.raises(EmergencyStopError):
        g.request("GET", "http://127.0.0.1:8080/")
    assert g.halted
    with pytest.raises(EmergencyStopError):
        g.request("GET", "http://127.0.0.1:8080/")
    assert len(seen) == 10


def test_app_500_does_not_emergency_stop():
    # 500 = lỗi ứng dụng trên input cụ thể (app dễ lỗi như bWAPP/DVWA), KHÔNG phải
    # quá tải → không được dừng cả scan dù lặp lại nhiều.
    g, seen = _guard(["127.0.0.1:8080"], lambda r: httpx.Response(500), stop_min_samples=10)
    for _ in range(30):
        g.request("GET", "http://127.0.0.1:8080/")
    assert not g.halted
    assert len(seen) == 30


def test_retries_remote_protocol_error_then_succeeds():
    # Server HTTP/1.0 đóng keep-alive giữa chừng → RemoteProtocolError chập chờn.
    # ScopeGuard phải thử lại với kết nối mới thay vì bỏ cuộc.
    calls = {"n": 0}

    def handler(r):
        calls["n"] += 1
        if calls["n"] < 3:
            raise httpx.RemoteProtocolError("server disconnected without response")
        return httpx.Response(200, text="ok")

    g, seen = _guard(["127.0.0.1:8080"], handler)
    resp = g.request("GET", "http://127.0.0.1:8080/")
    assert resp.status_code == 200
    assert len(seen) == 3            # 2 lần lỗi + 1 lần thành công
    assert g.requests_sent == 1      # chỉ đếm 1 request thành công
    assert not g.halted


def test_gives_up_after_max_retries_on_transport_error():
    def handler(r):
        raise httpx.RemoteProtocolError("always broken")

    g, seen = _guard(["127.0.0.1:8080"], handler)
    with pytest.raises(httpx.RemoteProtocolError):
        g.request("GET", "http://127.0.0.1:8080/")
    assert len(seen) == 3            # _SEND_MAX_TRIES lần rồi mới ném


def test_local_protocol_error_returns_status0_without_retry():
    # h11 TỪ CHỐI tự phát request vi phạm RFC framing (vd probe HTTP smuggling đặt
    # Transfer-Encoding mơ hồ) → LocalProtocolError client-side XÁC ĐỊNH. ScopeGuard
    # phải trả response status-0 (caller bỏ qua), KHÔNG retry (vô ích), KHÔNG ném,
    # KHÔNG dừng khẩn cấp, KHÔNG tính là target quá tải.
    calls = {"n": 0}

    def handler(r):
        calls["n"] += 1
        raise httpx.LocalProtocolError("Only Transfer-Encoding: chunked is supported")

    g, seen = _guard(["127.0.0.1:8080"], handler, stop_min_samples=3)
    for _ in range(10):
        resp = g.request("POST", "http://127.0.0.1:8080/x",
                         content=b"0\r\n\r\n",
                         headers={"Content-Length": "0", "Transfer-Encoding": "bad"})
        assert resp.status_code == 0
    assert calls["n"] == 10          # mỗi request gửi ĐÚNG 1 lần, không retry
    assert not g.halted              # không coi là quá tải


def test_hard_stop_when_target_blocks_token():
    # Target CHẶN chủ động (403 liên tục) → sau khi vượt block_stop_ratio phải DỪNG HẲN
    # với TargetBlockedError, không chạy mù tới cuối.
    g, seen = _guard(["127.0.0.1:8080"], lambda r: httpx.Response(403),
                     block_min_samples=10, block_ratio=0.5, block_stop_ratio=0.85)
    with pytest.raises(TargetBlockedError):
        for _ in range(20):
            g.request("GET", "http://127.0.0.1:8080/")
    assert g.halted
    assert g.halt_blocked is True
    assert "CHẶN" in g.halt_reason
    # Request sau đó bị chặn ngay bằng TargetBlockedError (không gửi tiếp)
    with pytest.raises(TargetBlockedError):
        g.request("GET", "http://127.0.0.1:8080/")


def test_block_soft_warning_does_not_hard_stop():
    # Tỉ lệ chặn ở mức MỀM (50% < 85%) → chỉ cảnh báo + giảm tốc, KHÔNG dừng.
    responses = iter([httpx.Response(403), httpx.Response(200)] * 15)
    g, _ = _guard(["127.0.0.1:8080"], lambda r: next(responses),
                  block_min_samples=10, block_ratio=0.4, block_stop_ratio=0.85)
    for _ in range(30):
        g.request("GET", "http://127.0.0.1:8080/")
    assert not g.halted           # không dừng cứng
    assert g.blocked              # nhưng có cảnh báo mềm
    assert not g.halt_blocked


def test_emergency_stop_on_connection_errors():
    def handler(r):
        raise httpx.ConnectError("refused")

    g, _ = _guard(["127.0.0.1:8080"], handler, stop_min_samples=3)
    for _ in range(2):
        with pytest.raises(httpx.ConnectError):
            g.request("GET", "http://127.0.0.1:8080/")
    with pytest.raises(EmergencyStopError):
        g.request("GET", "http://127.0.0.1:8080/")


def test_occasional_5xx_does_not_stop():
    count = {"n": 0}

    def handler(r):
        count["n"] += 1
        return httpx.Response(500 if count["n"] % 5 == 0 else 200)

    g, _ = _guard(["127.0.0.1:8080"], handler)
    for _ in range(40):
        g.request("GET", "http://127.0.0.1:8080/")
    assert not g.halted


def test_retry_after_respected():
    slept = []
    responses = iter([httpx.Response(429, headers={"retry-after": "3"}), httpx.Response(200)])
    g, _ = _guard(["127.0.0.1:8080"], lambda r: next(responses), sleep=slept.append)
    g.request("GET", "http://127.0.0.1:8080/")
    g.request("GET", "http://127.0.0.1:8080/")
    assert slept and max(slept) > 2.5


def test_retry_after_capped():
    slept = []
    responses = iter([httpx.Response(503, headers={"retry-after": "99999"}), httpx.Response(200)])
    g, _ = _guard(["127.0.0.1:8080"], lambda r: next(responses), sleep=slept.append, max_retry_after=30)
    g.request("GET", "http://127.0.0.1:8080/")
    g.request("GET", "http://127.0.0.1:8080/")
    assert max(slept) <= 30


# ---- log request -------------------------------------------------------------

def test_request_log_written(tmp_path):
    log = tmp_path / "logs" / "requests.jsonl"
    g, _ = _guard(["127.0.0.1:8080"], log_path=log)
    g.request("GET", "http://127.0.0.1:8080/a")
    with pytest.raises(OutOfScopeError):
        g.request("GET", "http://evil.test/")
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert records[0]["event"] == "sent" and records[0]["status"] == 200
    assert records[1]["event"] == "blocked" and records[1]["url"] == "http://evil.test/"
    assert all("ts" in r for r in records)


@pytest.mark.parametrize(
    "url,hidden,kept",
    [
        ("http://h/x?user_token=abc123&id=1", "abc123", "id=1"),
        ("http://h/x?PHPSESSID=s3cr3t&q=hello", "s3cr3t", "q=hello"),
        ("http://h/x?api_key=K1&password=P1&access_token=T1", "K1", None),
        ("http://h/cb?code=oauthcode&state=1", "oauthcode", "state=1"),
    ],
)
def test_redact_url(url, hidden, kept):
    out = redact_url(url)
    assert hidden not in out
    assert "REDACTED" in out
    if kept:
        assert kept in out


def test_redact_keeps_ordinary_params():
    assert redact_url("http://h/x?zipcode=70000&keyword=abc") == "http://h/x?zipcode=70000&keyword=abc"


def test_log_file_has_no_token(tmp_path):
    log = tmp_path / "requests.jsonl"
    g, seen = _guard(["127.0.0.1:8080"], log_path=log)
    g.request("GET", "http://127.0.0.1:8080/vuln?id=1&user_token=SECRETTOKEN")
    assert "SECRETTOKEN" in seen[0]
    assert "SECRETTOKEN" not in log.read_text(encoding="utf-8")


def test_ipv6_scope():
    g, _ = _guard(["[::1]:8080"])
    assert g.is_in_scope("http://[::1]:8080/")
    assert not g.is_in_scope("http://[::2]:8080/")
    assert not g.is_in_scope("http://[::1]:9090/")


# ---- xác nhận trước khi quét --------------------------------------------------

def _cfg():
    return ScanConfig(
        target="http://127.0.0.1:8080", scope_hosts=["127.0.0.1:8080"], enabled_checks=["sqli"],
        use_llm=False, rate_limit=10, max_pages=10, scan_mode="safe", zap={},
    )


@pytest.mark.parametrize("answer,expected", [("yes", True), (" yes \n", True), ("y", False), ("YES", False), ("", False)])
def test_confirm_scan(answer, expected):
    assert confirm_scan(_cfg(), input_fn=lambda _: answer, print_fn=lambda *a: None) is expected


def test_confirm_scan_eof():
    def eof(_):
        raise EOFError

    assert confirm_scan(_cfg(), input_fn=eof, print_fn=lambda *a: None) is False


# ---- config ------------------------------------------------------------------

def _write_cfg(tmp_path, target, login_url="http://127.0.0.1:8080/login.php"):
    p = tmp_path / "c.yaml"
    p.write_text(
        f"""
target: "{target}"
scope_hosts: ["127.0.0.1:8080"]
enabled_checks: ["sqli"]
auth:
  method: form
  login_url: "{login_url}"
  username: admin
  password: "${{WEBPROOF_PASSWORD}}"
  logged_in_indicator: Logout
""",
        encoding="utf-8",
    )
    return str(p)


def test_config_target_out_of_scope(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBPROOF_PASSWORD", "x")
    with pytest.raises(ValueError, match="target"):
        load_config(_write_cfg(tmp_path, "http://other.test/"))


def test_config_login_url_out_of_scope(tmp_path, monkeypatch):
    monkeypatch.setenv("WEBPROOF_PASSWORD", "x")
    with pytest.raises(ValueError, match="login_url"):
        load_config(_write_cfg(tmp_path, "http://127.0.0.1:8080", "http://sso.other.test/login"))


def test_redirect_location_ip_bat_phan_khong_lam_hong_check():
    """Location phản chiếu payload = IP bát phân '0177.0.0.1'. httpx 0.29 ném
    RemoteProtocolError khi dựng next_request NGAY CẢ lúc không follow → trước đây cả check
    bị bỏ (bWAPP 12 skip InvalidURL 27/12). ScopeGuard phải trả CHÍNH response 302 để tầng
    check đọc được Location (open-redirect / path-traversal / http_response_splitting)."""
    loc = "http://0177.0.0.1/latest/meta-data/instance-id"
    def handler(request):
        return httpx.Response(302, headers={"Location": loc})
    g, _ = _guard(["bwapp:80"], handler=handler)
    resp = g.request("GET", "http://bwapp/http_response_splitting.php?url=0177.0.0.1")
    assert resp.status_code == 302
    assert resp.headers["location"] == loc


def test_redirect_location_co_dau_hai_cham_khong_lam_hong_check():
    """Location phản chiếu payload deserialization 'O:8:"stdClass":0:{}'. httpx đọc 'O:'
    thành scheme nên _redirect_url() ném httpx.InvalidURL ("path must be empty or begin
    with '/'") — KHÁC loại lỗi với test IP bát phân ở trên, nhưng cùng một chỗ: httpx dựng
    redirect-request dù follow_redirects=False. Trước khi sửa, 12 check (lfi/rfi/
    path-traversal/deserialization × 3 trang bWAPP) bị bỏ hẳn trong lần quét 27/12.
    ScopeGuard phải trả CHÍNH response 302 thay vì để lỗi nổi lên."""
    loc = 'O:8:"stdClass":0:{}'
    def handler(request):
        return httpx.Response(302, headers={"Location": loc})
    g, _ = _guard(["bwapp:80"], handler=handler)
    resp = g.request("GET", "http://bwapp/unvalidated_redir_fwd_1.php",
                     params={"url": 'O:8:"stdClass":0:{}'})
    assert resp.status_code == 302
    assert resp.headers["location"] == loc


def test_probe_framing_mo_ho_bi_dong_ket_noi_thi_khong_retry():
    """Probe CL.TE của check http-smuggling (Content-Length VÀ Transfer-Encoding cùng
    lúc): máy chủ đóng kết nối CHÍNH LÀ kết quả đo — Apache từ chối framing mơ hồ là
    hành vi đúng — nên retry không bao giờ cứu được. Đo bWAPP 27/12: 504 ca retry →
    504 ca vẫn hỏng (0%), đẻ 1008 request thừa và 1512 dòng log đỏ. Phải gửi ĐÚNG 1 lần."""
    def handler(request):
        raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
    g, seen = _guard(["bwapp:80"], handler=handler)
    with pytest.raises(httpx.RemoteProtocolError):
        g.request("POST", "http://bwapp/xss_post.php",
                  headers={"Content-Length": "0", "Transfer-Encoding": "chunked"},
                  content=b"0\r\n\r\n")
    assert len(seen) == 1, f"phải gửi 1 lần, thực tế {len(seen)} lần"


def test_probe_framing_mo_ho_bi_timeout_cung_khong_retry():
    """Mở rộng bản sửa trên sang MỌI lỗi vận chuyển, không riêng disconnect.

    Timeout trên probe framing cũng là kết quả đo (máy chủ đang đợi nốt body theo
    Content-Length). Quan trọng hơn: `_verify_http_smuggling` kết luận bằng thời gian
    trôi qua và ngưỡng của nó chỉ 5 giây, trong khi timeout retry chờ tới 12 giây
    (#49). Giấc ngủ đó nằm trọn trong cửa sổ đo → ta tự chế ra một lỗ hổng
    'HTTP request smuggling' mức nghiêm trọng từ chính thời gian chờ của mình (#51).
    Phải gửi ĐÚNG 1 lần và KHÔNG ngủ chờ."""
    def handler(request):
        raise httpx.ReadTimeout("timed out")
    waits: list[float] = []
    g, seen = _guard(["bwapp:80"], handler=handler, sleep=waits.append)
    with pytest.raises(httpx.ReadTimeout):
        g.request("POST", "http://bwapp/xss_post.php",
                  headers={"Content-Length": "0", "Transfer-Encoding": "chunked"},
                  content=b"0\r\n\r\n")
    assert len(seen) == 1, f"phải gửi 1 lần, thực tế {len(seen)} lần"
    assert not [w for w in waits if w > 0], (
        f"không được ngủ chờ trong cửa sổ đo của oracle smuggling, thực tế {waits}")


def test_request_binh_thuong_bi_dong_ket_noi_van_retry():
    """Ranh giới của bản sửa trên: request BÌNH THƯỜNG (không tự đặt framing mơ hồ) bị
    đóng kết nối thì vẫn có thể là chập chờn thật (worker Apache bị tái sinh giữa chừng)
    → vẫn phải retry đủ 3 lần. Chỉ probe framing mới bị tắt retry."""
    def handler(request):
        raise httpx.RemoteProtocolError("Server disconnected without sending a response.")
    g, seen = _guard(["bwapp:80"], handler=handler)
    with pytest.raises(httpx.RemoteProtocolError):
        g.request("GET", "http://bwapp/sqli_1.php?title=x")
    assert len(seen) == 3, f"request thường phải thử 3 lần, thực tế {len(seen)}"


def test_timeout_van_retry_va_cho_lau_hon_disconnect():
    """Ranh giới của bản sửa trên: ReadTimeout nghĩa là target đang KHỰNG, vẫn phải
    retry (3 lần) và phải chờ LÂU hơn nhiều so với lỗi chập chờn thường — nếu không,
    lần thử sau rơi vào giữa cơn khựng và hỏng tiếp (27/12: 54/79 ca hỏng hẳn, kéo
    theo mất verify SQL Injection tại sqli_2.php)."""
    waits: list[float] = []
    def handler(request):
        raise httpx.ReadTimeout("timed out")
    g, seen = _guard(["bwapp:80"], handler=handler, sleep=waits.append)
    with pytest.raises(httpx.ReadTimeout):
        g.request("GET", "http://bwapp/sqli_2.php?title=x")
    assert len(seen) == 3, f"timeout phải thử 3 lần, thực tế {len(seen)}"
    retry_waits = [w for w in waits if w > 0]
    assert retry_waits, "phải có thời gian chờ giữa các lần thử"
    assert max(retry_waits) >= 1.5, (
        f"chờ lâu nhất {max(retry_waits)}s là quá ngắn cho một cơn khựng của target")


def test_url_request_that_su_sai_van_phai_nem_invalidurl():
    """Ranh giới của bản sửa trên: InvalidURL do CHÍNH url ta yêu cầu (không phải do
    Location của target) vẫn phải nổi lên, không được nuốt thành raw-send. build_request
    nằm NGOÀI try chính là để giữ ranh giới này."""
    g, _ = _guard(["bwapp:80"])
    with pytest.raises((httpx.InvalidURL, OutOfScopeError, UnicodeError)):
        g.request("GET", 'http://bwapp\x00/x')
