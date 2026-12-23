"""Test zap_client.py — dùng mock ZAP object, không cần ZAP daemon."""

from unittest.mock import MagicMock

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
