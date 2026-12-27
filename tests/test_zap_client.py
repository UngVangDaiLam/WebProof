"""Test zap_client.py — dùng mock ZAP object, không cần ZAP daemon."""

import re
from unittest.mock import MagicMock

import httpx
import pytest

from webproof.models import Session
from webproof.zap_client import ZapClient


def _mock_zap():
    """Tạo mock ZAPv2 object với các namespace cần thiết."""
    zap = MagicMock()

    # context
    zap.context.new_context.return_value = "1"
    zap.context.include_in_context.return_value = "OK"

    # spider
    zap.spider.scan.return_value = "0"
    zap.spider.status.return_value = "100"
    zap.spider.results.return_value = [
        "http://127.0.0.1:8080/",
        "http://127.0.0.1:8080/vulnerabilities/sqli/",
    ]
    zap.spider.stop.return_value = "OK"

    # client spider
    zap.clientSpider.scan.return_value = "0"
    zap.clientSpider.status.return_value = "stopped"

    # params
    zap.params.params.return_value = {
        "Parameters": [
            {"site": "http://127.0.0.1:8080/vulnerabilities/sqli/", "name": "id", "type": "url"},
            {"site": "http://127.0.0.1:8080/vulnerabilities/sqli/", "name": "Submit", "type": "postdata"},
            {"site": "http://127.0.0.1:8080/vulnerabilities/sqli/", "name": "id", "type": "url"},  # trùng
        ]
    }

    # alerts
    zap.core.alerts.return_value = [
        {
            "name": "X-Frame-Options Header Not Set",
            "risk": "Low",
            "url": "http://127.0.0.1:8080/",
            "method": "GET",
            "param": "",
            "evidence": "X-Frame-Options header missing",
        },
        {
            "name": "SQL Injection",
            "risk": "High",
            "url": "http://127.0.0.1:8080/sqli",
            "method": "GET",
            "param": "id",
            "evidence": "",
        },
    ]

    # ascan
    zap.ascan.set_scanner_alert_threshold.return_value = "OK"

    # httpsessions
    zap.httpsessions.add_session_token.return_value = "OK"
    zap.httpsessions.set_session_token_value.return_value = "OK"

    # replacer
    zap.replacer.add_rule.return_value = "OK"

    zap.clientSpider.set_option_scope_check.return_value = "OK"
    return zap


# ---- setup context -----------------------------------------------------------

def test_setup_context_with_cookies():
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    session = Session(cookies={"PHPSESSID": "abc123"})
    ctx_id = client.setup_context("http://127.0.0.1:8080", session)

    assert ctx_id == "1"
    zap.context.new_context.assert_called_once()
    zap.context.include_in_context.assert_called_once()
    zap.httpsessions.add_session_token.assert_called()


def test_setup_context_with_headers():
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    session = Session(headers={"Authorization": "Bearer jwt.test"})
    client.setup_context("http://127.0.0.1:8080", session)

    zap.replacer.add_rule.assert_called()
    call_kwargs = zap.replacer.add_rule.call_args
    assert "Authorization" in str(call_kwargs)


def test_setup_context_form_auth_uses_cookie_injection_not_browser():
    """auth form → KHÔNG dùng ZAP browser-based auth/forced-user (tránh treo),
    chỉ tiêm cookie/header + cookie-based session management + logged-in indicator."""
    from webproof.models import AuthConfig
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    session = Session(cookies={"PHPSESSID": "abc123"})
    auth = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form",
        username="admin",
        password="password",
        logged_in_indicator="logout",
        username_field="login",
        password_field="password",
        extra_login_params={"security_level": "1", "form": "submit"},
    )
    client.setup_context("http://127.0.0.1:8080", session, auth_config=auth)

    # KHÔNG bật browser-based auth / forced-user (nguồn gây treo)
    zap.authentication.set_authentication_method.assert_not_called()
    zap.forcedUser.set_forced_user.assert_not_called()
    zap.forcedUser.set_forced_user_mode_enabled.assert_not_called()
    assert client._forced_user_id is None
    assert client._context_id == "1"
    # Cookie-based session management + logged-in indicator vẫn được set
    zap.sessionManagement.set_session_management_method.assert_called_once()
    assert "cookieBasedSessionManagement" in str(
        zap.sessionManagement.set_session_management_method.call_args)
    zap.authentication.set_logged_in_indicator.assert_called_once()
    # Session được tiêm: httpsessions + replacer cookie rule
    zap.httpsessions.add_session_token.assert_called()
    assert any("webproof-auth-cookies" in str(c)
               for c in zap.replacer.add_rule.call_args_list)


def test_crawl_uses_plain_spider_scan():
    """Không còn forced-user → crawl dùng spider.scan thường (không scan_as_user)."""
    from webproof.models import AuthConfig
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    auth = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php", method="form",
        username="admin", password="password", logged_in_indicator="logout",
    )
    session = Session(cookies={"PHPSESSID": "abc"})
    client.setup_context("http://127.0.0.1:8080", session, auth_config=auth)
    client.crawl("http://127.0.0.1:8080", session, max_duration=1, poll_interval=0.1)

    zap.spider.scan.assert_called()
    zap.spider.scan_as_user.assert_not_called()


def test_crawl_khong_de_spider_gui_form():
    """Spider tự điền 'ZAP' vào form đổi mật khẩu → khoá tài khoản đang quét (#31)."""
    zap = _mock_zap()
    order = []
    zap.spider.set_option_process_form.side_effect = lambda v: order.append(("form", v))
    zap.spider.scan.side_effect = lambda **kw: order.append("scan") or "0"
    ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap).crawl(
        "http://127.0.0.1:8080", Session(), max_duration=1, poll_interval=0.1)
    assert order == [("form", "false"), "scan"]


def test_crawl_khong_seed_lai_url_doi_mat_khau():
    """Site tree của ZAP còn URL từ lần quét cũ: mở lại là đổi mật khẩu lần nữa."""
    zap = _mock_zap()
    bad = "http://127.0.0.1:8080/csrf_1.php?password_new=ZAP&password_conf=ZAP&action=change"
    zap.spider.results.return_value = [bad, "http://127.0.0.1:8080/ok"]
    ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap).crawl(
        "http://127.0.0.1:8080", Session(), max_duration=1, poll_interval=0.1)
    opened = [c.kwargs["url"] for c in zap.core.access_url.call_args_list]
    assert bad not in opened and "http://127.0.0.1:8080/ok" in opened


def test_crawl_khong_de_zap_ra_ngoai_scope():
    """ZAP theo redirect/link ra github.com, linkedin.com kèm cookie của phiên (#34)."""
    zap = _mock_zap()
    zap.clientSpider.scan.return_value = "0"
    zap.clientSpider.status.return_value = "100"
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    client.crawl("http://127.0.0.1:8080", Session(), max_duration=1, poll_interval=0.1)
    calls = zap.core.access_url.call_args_list
    assert calls and all(c.kwargs["followredirects"] == "false" for c in calls)
    zap.clientSpider.set_option_scope_check.assert_called_with("Strict")
    assert zap.clientSpider.scan.called


def test_khong_khoa_duoc_scope_thi_bo_client_spider():
    zap = _mock_zap()
    zap.clientSpider.set_option_scope_check.return_value = "illegal_parameter"
    ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap).crawl(
        "http://127.0.0.1:8080", Session(), max_duration=1, poll_interval=0.1)
    assert not zap.clientSpider.scan.called


def test_refresh_session_reinjects_cookies():
    """refresh_session (sau re-login) xoá rule cũ rồi tiêm cookie mới."""
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    client.refresh_session("http://127.0.0.1:8080", Session(cookies={"PHPSESSID": "new"}))
    zap.replacer.remove_rule.assert_called_with("webproof-auth-cookies")
    assert any("webproof-auth-cookies" in str(c)
               for c in zap.replacer.add_rule.call_args_list)


# ---- crawl -------------------------------------------------------------------

def test_crawl_returns_injection_points():
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    session = Session(cookies={"PHPSESSID": "abc"})

    points = client.crawl("http://127.0.0.1:8080", session, max_duration=1, poll_interval=0.1)

    assert len(points) >= 1  # id (GET), Submit bị skip vì nằm trong skip_names
    names = {p.param for p in points}
    assert "id" in names

    zap.spider.scan.assert_called_once()


def test_crawl_deduplicates():
    zap = _mock_zap()
    zap.params.params.return_value = {
        "Parameters": [
            {"site": "http://127.0.0.1:8080/search/", "name": "q", "type": "url"},
            {"site": "http://127.0.0.1:8080/search/", "name": "q", "type": "url"},
            {"site": "http://127.0.0.1:8080/search/", "name": "q", "type": "url"},
        ]
    }
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    points = client.crawl("http://127.0.0.1:8080", Session(), max_duration=1, poll_interval=0.1)
    assert len(points) == 1


def test_crawl_respects_context_name():
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    points = client.crawl(
        "http://127.0.0.1:8080", Session(), max_duration=1,
        poll_interval=0.1, context_name="lab-scope",
    )
    assert len(points) >= 1
    zap.spider.scan.assert_called_once_with(
        url="http://127.0.0.1:8080", contextname="lab-scope"
    )
    zap.clientSpider.scan.assert_called_once_with(
        url="http://127.0.0.1:8080", contextname="lab-scope"
    )


# ---- surface alerts ----------------------------------------------------------

def test_surface_alerts_includes_all_risks():
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    findings = client.surface_alerts("http://127.0.0.1:8080")

    assert len(findings) == 2
    types = {f.vuln_type for f in findings}
    assert "X-Frame-Options Header Not Set" in types
    assert "SQL Injection" in types
    for f in findings:
        assert f.status == "observed"
        assert f.source == "zap-alert"


# ---- disable rules -----------------------------------------------------------

def test_disable_rules():
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    client.disable_rules()

    assert zap.ascan.set_scanner_alert_threshold.call_count == len(
        [40018, 40019, 40020, 40021, 40022, 40024, 40012, 40014, 40016, 40017]
    )


def test_disable_rules_custom():
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)
    client.disable_rules([99999])
    zap.ascan.set_scanner_alert_threshold.assert_called_once()


def test_setup_context_uses_strict_scope_regex():
    """Khi scope_hosts được truyền, ZAP context include dùng regex chặt cho từng host."""
    zap = _mock_zap()
    client = ZapClient(
        "http://127.0.0.1:8090", "testkey",
        zap_instance=zap,
        scope_hosts=["127.0.0.1:8080", "10.0.0.5"],
    )
    session = Session()
    client.setup_context("http://127.0.0.1:8080", session)

    calls = zap.context.include_in_context.call_args_list
    assert len(calls) == 2
    regexes = [c[0][1] for c in calls]
    assert any("127\\.0\\.0\\.1:8080" in r for r in regexes)
    assert any("10\\.0\\.0\\.5" in r for r in regexes)


def test_direct_scrape_sinh_diem_chen_than_tu_xhr():
    """Trang gửi XML qua XHR (như bWAPP xxe-1.php) phải ra điểm chèn THÂN,
    điều mà form scraper không làm được. Đây là phần mở khoá XXE."""
    from webproof.http_client import ScopeGuard

    xxe_html = (
        "<html><body><form><input name='x'></form><script>"
        "function R(){var h=new XMLHttpRequest();"
        'h.open("POST","xxe-2.php",true);'
        'h.setRequestHeader("Content-type","text/xml");'
        'h.send("<reset><login>bee</login><secret>s</secret></reset>");}'
        "</script></body></html>"
    )

    def handler(request):
        return httpx.Response(200, text=xxe_html,
                              headers={"Content-Type": "text/html"})

    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(handler), sleep=lambda _: None)
    zap = _mock_zap()
    client = ZapClient("http://127.0.0.1:8090", "testkey",
                       zap_instance=zap, scope_guard=guard)
    try:
        points = client._direct_scrape_forms(
            ["http://127.0.0.1:8080/xxe-1.php"], Session())
    finally:
        guard.close()

    body_pts = [p for p in points if p.is_body_point]
    assert body_pts, "không sinh điểm chèn thân nào từ XHR"
    assert all(p.source == "js-xhr" for p in body_pts)
    assert all(p.method == "POST" for p in body_pts)
    assert all(p.url.endswith("/xxe-2.php") for p in body_pts)
    assert {p.param for p in body_pts} == {"login", "secret"}
    # thân mang marker để detector chèn payload vào
    from webproof.models import BODY_MARKER
    assert all(BODY_MARKER in p.body and "text/xml" in p.content_type for p in body_pts)


def _msg(method, url, ctype, body, host="127.0.0.1:8080"):
    """Dựng một message kiểu ZAP ghi lại (requestHeader + requestBody)."""
    header = (f"{method} {url} HTTP/1.1\r\nHost: {host}\r\n"
              f"Content-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n")
    return {"id": "1", "requestHeader": header, "requestBody": body,
            "responseHeader": "HTTP/1.1 200 OK\r\n", "responseBody": "ok"}


def test_parse_zap_request_message_lay_dung_method_url_ct_body():
    msg = _msg("POST", "http://127.0.0.1:8080/rest/user/login",
               "application/json", '{"email":"a@b.c","password":"x"}')
    out = ZapClient._parse_zap_request_message(msg)
    assert out == ("POST", "http://127.0.0.1:8080/rest/user/login",
                   "application/json", '{"email":"a@b.c","password":"x"}')


def test_parse_zap_request_origin_form_ghep_host():
    """Dòng request dạng origin-form (/path) phải ghép Host thành URL tuyệt đối."""
    msg = _msg("PUT", "/api/Products/1", "application/json", '{"name":"x"}')
    out = ZapClient._parse_zap_request_message(msg)
    assert out[1] == "http://127.0.0.1:8080/api/Products/1"


def test_scrape_json_bodies_sinh_diem_chen_tu_request_that():
    """Thân JSON mà ZAP ghi lại (app SPA/REST như Juice Shop) → điểm chèn thân,
    thứ mà form-scrape và parser JS-literal đều bỏ sót."""
    from webproof.http_client import ScopeGuard
    zap = _mock_zap()
    zap.core.messages.return_value = [
        _msg("POST", "http://127.0.0.1:8080/rest/user/login",
             "application/json", '{"email":"admin@x.io","password":"pw"}'),
        _msg("GET", "http://127.0.0.1:8080/rest/products", "application/json", ""),  # GET bỏ
        _msg("POST", "http://127.0.0.1:8080/rest/feedback",
             "text/html", "notjson"),                                               # không JSON bỏ
    ]
    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       sleep=lambda _: None)
    client = ZapClient("http://127.0.0.1:8090", "testkey",
                       zap_instance=zap, scope_guard=guard)
    try:
        points = client._scrape_json_bodies_from_messages("http://127.0.0.1:8080")
    finally:
        guard.close()
    assert all(p.is_body_point and p.source == "zap-request" for p in points)
    assert all(p.method == "POST" for p in points)
    assert {p.param for p in points} == {"email", "password"}
    from webproof.models import BODY_MARKER
    assert all(BODY_MARKER in p.body and "json" in p.content_type for p in points)


def test_scrape_json_bodies_bo_url_ngoai_scope():
    from webproof.http_client import ScopeGuard
    zap = _mock_zap()
    zap.core.messages.return_value = [
        _msg("POST", "http://evil.example/rest/x", "application/json",
             '{"a":"b"}', host="evil.example"),
    ]
    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       sleep=lambda _: None)
    client = ZapClient("http://127.0.0.1:8090", "testkey",
                       zap_instance=zap, scope_guard=guard)
    try:
        points = client._scrape_json_bodies_from_messages("http://127.0.0.1:8080")
    finally:
        guard.close()
    assert points == []   # ngoài scope → không tạo điểm chèn


def test_new_session_mo_phien_co_ten_va_khong_de_phien_cu():
    zap = _mock_zap()
    zap.core.new_session.return_value = "OK"
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)

    assert client.new_session("http://127.0.0.1:8080/bWAPP/") is True
    kwargs = zap.core.new_session.call_args.kwargs
    assert re.fullmatch(r"webproof-127\.0\.0\.1-8080-\d{8}-\d{6}", kwargs["name"])
    assert kwargs["overwrite"] == "false"


@pytest.mark.parametrize("loi", [{"return_value": "url_not_found"},
                                 {"side_effect": ConnectionError("zap")}])
def test_new_session_loi_thi_canh_bao_va_quet_tiep(loi, caplog):
    zap = _mock_zap()
    zap.core.new_session.configure_mock(**loi)
    client = ZapClient("http://127.0.0.1:8090", "testkey", zap_instance=zap)

    assert client.new_session("http://127.0.0.1:8080") is False
    assert "phiên ZAP" in caplog.text
