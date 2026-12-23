"""Test auth.py — dùng httpx.MockTransport, không gửi request mạng thật."""

import json

import httpx
import pytest

from webproof.auth import (
    AuthFailed,
    _extract_csrf,
    _resolve_json_path,
    ensure_session,
    is_logged_in,
    login,
    refresh_csrf,
)
from webproof.http_client import ScopeGuard
from webproof.models import AuthConfig, Session


def _guard(handler):
    transport = httpx.MockTransport(handler)
    return ScopeGuard(["127.0.0.1:8080"], rate_limit=1000, transport=transport, sleep=lambda s: None)


# ---- CSRF extraction --------------------------------------------------------

def test_extract_csrf_normal():
    html = '<input type="hidden" name="user_token" value="abc123def" />'
    assert _extract_csrf(html, "user_token") == "abc123def"


def test_extract_csrf_reversed_attrs():
    html = '<input value="tok999" name="csrf" type="hidden"/>'
    assert _extract_csrf(html, "csrf") == "tok999"


def test_extract_csrf_missing():
    assert _extract_csrf("<html><body>no form</body></html>", "user_token") is None


# ---- JSON path ---------------------------------------------------------------

def test_resolve_json_path():
    data = {"authentication": {"token": "jwt.abc.xyz"}}
    assert _resolve_json_path(data, "authentication.token") == "jwt.abc.xyz"


def test_resolve_json_path_missing():
    assert _resolve_json_path({"a": 1}, "a.b.c") is None


# ---- login form (DVWA-style) ------------------------------------------------

def test_login_form():
    call_count = {"n": 0}

    def handler(request: httpx.Request):
        call_count["n"] += 1
        if request.method == "GET":
            return httpx.Response(
                200,
                html='<form><input name="user_token" value="csrf_tok_1" /></form>',
                headers={"set-cookie": "PHPSESSID=sess123; Path=/"},
            )
        # POST
        body = request.content.decode()
        assert "username=admin" in body
        assert "user_token=csrf_tok_1" in body
        return httpx.Response(
            302,
            headers={
                "location": "/index.php",
                "set-cookie": "PHPSESSID=sess456; Path=/",
            },
        )

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form",
        username="admin",
        password="password",
        logged_in_indicator="Logout",
        csrf_field="user_token",
    )
    guard = _guard(handler)
    session = login(cfg, guard)

    assert "PHPSESSID" in session.cookies
    assert session.csrf_token == "csrf_tok_1"
    # 3 request: GET login → POST login → GET redirect /index.php
    assert call_count["n"] == 3


def test_login_form_extra_cookies_override():
    def handler(request: httpx.Request):
        if request.method == "GET":
            return httpx.Response(200, html='<form></form>',
                                  headers={"set-cookie": "security=impossible; Path=/"})
        return httpx.Response(302, headers={"location": "/index.php"})

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form", username="admin", password="password",
        logged_in_indicator="Logout",
        extra_cookies={"security": "medium"},
    )
    session = login(cfg, _guard(handler))
    # extra_cookies ép security=medium, override cookie server trả về (impossible)
    assert session.cookies["security"] == "medium"



def test_login_form_failure_raises_instead_of_scanning_anonymously():
    """Sai tên trường -> AuthFailed, không âm thầm quét bằng phiên ẩn danh.

    Tái hiện đúng cái bẫy bWAPP: app đọc $_POST["login"], ta lại gửi "username",
    nên server trả 200 kèm form đăng nhập chứ không redirect.
    """
    def handler(request: httpx.Request):
        if request.method == "GET":
            return httpx.Response(200, html='<form><input name="login" /></form>')
        body = request.content.decode()
        if "login=bee" in body:
            return httpx.Response(302, headers={"location": "/portal.php"})
        return httpx.Response(200, html="<form>Invalid credentials or user not activated</form>")

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form", username="bee", password="bug",
        logged_in_indicator="logout",
        username_field="username",      # SAI: bWAPP cần "login"
    )
    with pytest.raises(AuthFailed) as err:
        login(cfg, _guard(handler))
    msg = str(err.value)
    assert "username_field='username'" in msg      # nói rõ đang dùng gì
    assert "login" in msg                           # và gợi ý đúng tên trường


def test_login_form_succeeds_with_correct_field_name():
    """Cùng server đó, đổi đúng tên trường thì login chạy."""
    def handler(request: httpx.Request):
        if request.method == "GET":
            return httpx.Response(200, html='<form><input name="login" /></form>')
        body = request.content.decode()
        if "login=bee" in body and "form=submit" in body:
            return httpx.Response(302, headers={"location": "/portal.php",
                                                "set-cookie": "PHPSESSID=ok; Path=/"})
        return httpx.Response(200, html="<form>Invalid credentials</form>")

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form", username="bee", password="bug",
        logged_in_indicator="logout",
        username_field="login",
        extra_login_params={"form": "submit", "security_level": "0"},
    )
    session = login(cfg, _guard(handler))
    assert "PHPSESSID" in session.cookies


def test_login_form_accepts_indicator_without_redirect():
    """Không redirect nhưng response có indicator thì vẫn tính là thành công."""
    def handler(request: httpx.Request):
        if request.method == "GET":
            return httpx.Response(200, html="<form></form>")
        return httpx.Response(200, html="<a href='logout.php'>logout</a>")

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form", username="bee", password="bug",
        logged_in_indicator="logout",
    )
    session = login(cfg, _guard(handler))
    assert session is not None


# ---- login json (Juice Shop-style) ------------------------------------------

def test_login_json():
    def handler(request: httpx.Request):
        data = json.loads(request.content)
        assert data["email"] == "admin@juice-shop.op"
        return httpx.Response(
            200,
            json={"authentication": {"token": "eyJhb.test.jwt", "bid": 1}},
        )

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/rest/user/login",
        method="json",
        username="admin@juice-shop.op",
        password="admin123",
        logged_in_indicator="",
        username_field="email",
        password_field="password",
        token_json_path="authentication.token",
    )
    guard = _guard(handler)
    session = login(cfg, guard)

    assert "Authorization" in session.headers
    assert session.headers["Authorization"] == "Bearer eyJhb.test.jwt"


# ---- login basic -------------------------------------------------------------

def test_login_basic():
    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/",
        method="basic",
        username="admin",
        password="pass",
        logged_in_indicator="",
    )
    guard = _guard(lambda r: httpx.Response(200))
    session = login(cfg, guard)
    assert "Authorization" in session.headers
    assert session.headers["Authorization"].startswith("Basic ")


# ---- login none --------------------------------------------------------------

def test_login_none():
    cfg = AuthConfig(
        login_url="",
        method="none",
        username="",
        password="",
        logged_in_indicator="",
    )
    guard = _guard(lambda r: httpx.Response(200))
    session = login(cfg, guard)
    assert session.cookies == {}
    assert session.headers == {}


# ---- is_logged_in + ensure_session -------------------------------------------

def test_is_logged_in_true():
    def handler(r):
        return httpx.Response(200, html="<html>Welcome <a>Logout</a></html>")

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form",
        username="admin",
        password="password",
        logged_in_indicator="Logout",
    )
    guard = _guard(handler)
    session = Session(cookies={"PHPSESSID": "abc"})
    assert is_logged_in(session, guard, cfg) is True


def test_is_logged_in_false_triggers_relogin():
    call_count = {"n": 0}

    def handler(request: httpx.Request):
        call_count["n"] += 1
        if call_count["n"] == 1:
            return httpx.Response(200, html="<html>Please login</html>")
        if request.method == "GET":
            return httpx.Response(
                200,
                html='<form><input name="user_token" value="new_csrf" /></form>',
                headers={"set-cookie": "PHPSESSID=new_sess; Path=/"},
            )
        # Đăng nhập lại thành công: phải có indicator, nếu không _login_form
        # ném AuthFailed — đúng hành vi mong muốn cho một lần login hỏng.
        return httpx.Response(200, html="<a href='logout.php'>Logout</a>",
                              headers={"set-cookie": "PHPSESSID=new_sess2; Path=/"})

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/login.php",
        method="form",
        username="admin",
        password="password",
        logged_in_indicator="Logout",
        csrf_field="user_token",
    )
    guard = _guard(handler)
    old_session = Session(cookies={"PHPSESSID": "expired"})
    new_session = ensure_session(old_session, cfg, guard)

    assert new_session is not old_session
    assert call_count["n"] >= 2


# ---- refresh_csrf ------------------------------------------------------------

def test_refresh_csrf():
    session = Session(csrf_token="old")
    html = '<input name="user_token" value="new_token_42" />'
    result = refresh_csrf(session, html, "user_token")
    assert result == "new_token_42"
    assert session.csrf_token == "new_token_42"


# ---- login OAuth2 -----------------------------------------------------------

def test_login_oauth2():
    """OAuth2 authorization code flow: authorize → callback with code → token endpoint."""

    def handler(request: httpx.Request):
        url_str = str(request.url)
        # Step 1: authorize → redirect to callback?code=...
        if "/authorize" in url_str and request.method == "GET":
            return httpx.Response(
                302,
                headers={"location": "http://127.0.0.1:8080/callback?code=auth_code_123&state=ok"},
            )
        # ScopeGuard follows redirect to callback endpoint
        if "/callback" in url_str and "code=auth_code_123" in url_str:
            return httpx.Response(200, text="code=auth_code_123 delivered")
        # Step 2: token endpoint
        if "/oauth/token" in url_str and request.method == "POST":
            return httpx.Response(
                200,
                json={"access_token": "at_xyz789", "token_type": "Bearer", "expires_in": 3600},
            )
        return httpx.Response(200, text="ok")

    cfg = AuthConfig(
        login_url="",
        method="oauth2",
        username="",
        password="",
        logged_in_indicator="",
        oauth_authorize_url="http://127.0.0.1:8080/authorize",
        oauth_token_url="http://127.0.0.1:8080/oauth/token",
        oauth_client_id="test_client",
        oauth_client_secret="test_secret",
        oauth_redirect_uri="http://127.0.0.1:8080/callback",
        oauth_scope="read",
    )
    guard = _guard(handler)
    session = login(cfg, guard)
    assert session.headers["Authorization"] == "Bearer at_xyz789"


def test_login_oauth2_missing_config():
    cfg = AuthConfig(
        login_url="",
        method="oauth2",
        username="",
        password="",
        logged_in_indicator="",
    )
    guard = _guard(lambda r: httpx.Response(200))
    with pytest.raises(ValueError, match="oauth_authorize_url"):
        login(cfg, guard)


# ---- login SSO --------------------------------------------------------------

def test_login_sso():
    """SSO redirect chain: ScopeGuard follows redirects, final response has cookies."""

    def handler(request: httpx.Request):
        url_str = str(request.url)
        if "/sso/login" in url_str:
            return httpx.Response(
                302,
                headers={"location": "http://127.0.0.1:8080/idp/auth"},
            )
        if "/idp/auth" in url_str:
            return httpx.Response(
                302,
                headers={"location": "http://127.0.0.1:8080/app/callback"},
            )
        # Final response with cookies
        return httpx.Response(
            200,
            text="Welcome",
            headers={"set-cookie": "app_session=ghi; Path=/"},
        )

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/sso/login",
        method="sso",
        username="",
        password="",
        logged_in_indicator="Welcome",
    )
    guard = _guard(handler)
    session = login(cfg, guard)
    assert "app_session" in session.cookies


def test_login_sso_with_json_token():
    """SSO redirect ending with JSON token response."""
    step = {"n": 0}

    def handler(request: httpx.Request):
        step["n"] += 1
        if step["n"] == 1:
            return httpx.Response(
                302,
                headers={"location": "http://127.0.0.1:8080/token-endpoint"},
            )
        return httpx.Response(
            200,
            json={"auth": {"token": "sso_jwt_abc"}},
            headers={"content-type": "application/json"},
        )

    cfg = AuthConfig(
        login_url="http://127.0.0.1:8080/sso/start",
        method="sso",
        username="",
        password="",
        logged_in_indicator="",
        token_json_path="auth.token",
    )
    guard = _guard(handler)
    session = login(cfg, guard)
    assert session.headers["Authorization"] == "Bearer sso_jwt_abc"


def test_login_unsupported_method():
    cfg = AuthConfig(
        login_url="",
        method="kerberos",
        username="",
        password="",
        logged_in_indicator="",
    )
    guard = _guard(lambda r: httpx.Response(200))
    with pytest.raises(ValueError, match="không hỗ trợ"):
        login(cfg, guard)
