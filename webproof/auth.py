"""
Đăng nhập và quản lý phiên.
Hỗ trợ: form-based (DVWA), JSON/JWT (Juice Shop), HTTP Basic, none.
Một phiên dùng chung cho crawler, detector, verifier.
"""

from __future__ import annotations

import logging
import re
from base64 import b64encode

from webproof.http_client import ScopeGuard
from webproof.models import AuthConfig, Session

logger = logging.getLogger("webproof.auth")


def _extract_csrf(html: str, field_name: str) -> str | None:
    """Trích giá trị CSRF token từ HTML form."""
    pattern = rf"""<input[^>]*name\s*=\s*['"]?{re.escape(field_name)}['"]?[^>]*value\s*=\s*['"]([^'"]+)['"]"""
    m = re.search(pattern, html, re.IGNORECASE)
    if m:
        return m.group(1)
    pattern2 = rf"""value\s*=\s*['"]([^'"]+)['"][^>]*name\s*=\s*['"]?{re.escape(field_name)}['"]?"""
    m2 = re.search(pattern2, html, re.IGNORECASE)
    return m2.group(1) if m2 else None


def _resolve_json_path(data: dict, path: str):
    """Trích giá trị theo đường dẫn JSON (vd 'authentication.token')."""
    for key in path.split("."):
        if isinstance(data, dict):
            data = data.get(key)
        else:
            return None
    return data


def login(cfg: AuthConfig, guard: ScopeGuard) -> Session:
    """Đăng nhập theo cấu hình, trả về Session dùng chung."""
    method = cfg.method.lower()
    if method == "none":
        logger.info("Auth method=none, bỏ qua đăng nhập")
        session = Session()
    elif method == "basic":
        session = _login_basic(cfg)
    elif method == "json":
        session = _login_json(cfg, guard)
    elif method == "form":
        session = _login_form(cfg, guard)
    elif method == "oauth2":
        session = _login_oauth2(cfg, guard)
    elif method == "sso":
        session = _login_sso(cfg, guard)
    else:
        raise ValueError(f"Auth method không hỗ trợ: {cfg.method!r}")
    # Form POST sau login để set trạng thái app (vd DVWA security=medium).
    if cfg.post_login_url and session.cookies:
        try:
            _post_login_form(cfg, guard, session)
        except Exception as e:
            logger.warning("post-login setup (%s) lỗi: %s", cfg.post_login_url, e)
    # Ép cookie tùy chỉnh (override cookie server trả về), vd DVWA security=medium.
    if cfg.extra_cookies:
        session.cookies.update(cfg.extra_cookies)
        logger.info("Áp %d extra_cookie(s): %s", len(cfg.extra_cookies), list(cfg.extra_cookies.keys()))
    return session


def _post_login_form(cfg: AuthConfig, guard: ScopeGuard, session: Session) -> None:
    """Sau login, GET post_login_url lấy CSRF+hidden rồi POST post_login_params.

    Dùng cho app cần thiết lập trạng thái sau đăng nhập (vd DVWA security.php
    đặt security=medium vào $_SESSION, điều mà cookie đơn thuần không làm được).
    """
    resp = guard.request("GET", cfg.post_login_url,
                         cookies=session.cookies, headers=session.headers)
    hidden = _extract_form_inputs(resp.text)
    token = _extract_csrf(resp.text, cfg.csrf_field) if cfg.csrf_field else None
    form = {**hidden, **cfg.post_login_params}
    if token and cfg.csrf_field:
        form[cfg.csrf_field] = token
    post_resp = guard.request("POST", cfg.post_login_url, data=form,
                              cookies=session.cookies, headers=session.headers)
    session.cookies.update(dict(post_resp.cookies))
    for h in (post_resp.history or []):
        session.cookies.update(dict(h.cookies))
    logger.info("post-login POST %s fields=%s → %d",
                cfg.post_login_url, list(form.keys()), post_resp.status_code)


class AuthFailed(RuntimeError):
    """Đăng nhập không thành công.

    Ném ra thay vì chỉ ghi cảnh báo: nếu để chạy tiếp, scanner quét bằng phiên
    ẩn danh và trả về kết quả trông như bình thường nhưng sót gần hết trang
    phía trong — người dùng mất hàng giờ mới phát hiện.
    """


def _login_basic(cfg: AuthConfig) -> Session:
    cred = b64encode(f"{cfg.username}:{cfg.password}".encode()).decode()
    logger.info("Auth basic cho user=%s", cfg.username)
    return Session(headers={"Authorization": f"Basic {cred}"})


def _extract_form_inputs(html: str) -> dict[str, str]:
    """Trích tất cả input fields từ form HTML (bao gồm submit buttons)."""
    inputs: dict[str, str] = {}
    for m in re.finditer(
        r'<input\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']'
        r'(?:[^>]*\bvalue\s*=\s*["\']([^"\']*)["\'])?',
        html, re.IGNORECASE,
    ):
        name, value = m.group(1), m.group(2) or ""
        inputs[name] = value
    return inputs


def _login_form(cfg: AuthConfig, guard: ScopeGuard) -> Session:
    """Form-based login (DVWA): GET trang login, trích CSRF, POST form, lấy cookie."""
    logger.info("Auth form: GET %s", cfg.login_url)
    resp = guard.request("GET", cfg.login_url)
    resp.raise_for_status()

    cookies = dict(resp.cookies)

    csrf_value = None
    if cfg.csrf_field:
        csrf_value = _extract_csrf(resp.text, cfg.csrf_field)
        if csrf_value is None:
            logger.warning("Không tìm thấy CSRF field '%s' trong form", cfg.csrf_field)

    # Trích tất cả input (kể cả submit) để không thiếu field bắt buộc
    hidden_fields = _extract_form_inputs(resp.text)

    form_data = {
        **hidden_fields,
        cfg.username_field: cfg.username,
        cfg.password_field: cfg.password,
        **cfg.extra_login_params,
    }
    if csrf_value and cfg.csrf_field:
        form_data[cfg.csrf_field] = csrf_value

    logger.info("Auth form: POST %s user=%s fields=%s",
                cfg.login_url, cfg.username, list(form_data.keys()))
    login_resp = guard.request(
        "POST",
        cfg.login_url,
        data=form_data,
        cookies=cookies,
    )

    all_cookies = {**cookies, **dict(login_resp.cookies)}
    for redirect_resp in login_resp.history if hasattr(login_resp, "history") else []:
        all_cookies.update(dict(redirect_resp.cookies))

    # Kiểm tra login thành công: redirect (302→200) hoặc indicator
    login_ok = bool(login_resp.history) or (
        cfg.logged_in_indicator and cfg.logged_in_indicator in login_resp.text
    )
    if not login_ok:
        sent = sorted(form_data.keys())
        raise AuthFailed(
            f"Đăng nhập thất bại tại {cfg.login_url}: server không redirect và "
            f"response không chứa dấu hiệu '{cfg.logged_in_indicator}'.\n"
            f"Đã gửi các trường: {', '.join(sent)}\n"
            f"Thường do sai tên trường hoặc thiếu tham số bắt buộc. Mỗi app đặt tên "
            f"khác nhau — bWAPP dùng username_field='login' (không phải 'username') "
            f"và bắt buộc có 'form=submit' trong tham số đăng nhập thêm. "
            f"Hiện đang dùng username_field='{cfg.username_field}', "
            f"password_field='{cfg.password_field}'."
        )

    session = Session(
        cookies=all_cookies,
        csrf_token=csrf_value,
    )
    logger.info("Auth form thành công, %d cookie(s)", len(all_cookies))
    return session


def _login_json(cfg: AuthConfig, guard: ScopeGuard) -> Session:
    """JSON/JWT login (Juice Shop): POST JSON, trích token từ response."""
    payload = {
        cfg.username_field: cfg.username,
        cfg.password_field: cfg.password,
    }
    logger.info("Auth JSON: POST %s user=%s", cfg.login_url, cfg.username)
    resp = guard.request("POST", cfg.login_url, json=payload)
    resp.raise_for_status()

    data = resp.json()
    if not cfg.token_json_path:
        raise ValueError("auth.token_json_path chưa cấu hình cho method=json")

    token = _resolve_json_path(data, cfg.token_json_path)
    if not token:
        raise ValueError(
            f"Không tìm thấy token tại '{cfg.token_json_path}' trong response JSON"
        )

    auth_header = f"{cfg.token_prefix}{token}"
    session = Session(
        headers={cfg.token_header: auth_header},
    )
    logger.info("Auth JSON thành công, token header=%s", cfg.token_header)
    return session


def _login_oauth2(cfg: AuthConfig, guard: ScopeGuard) -> Session:
    """OAuth2 Authorization Code flow — authorize → extract code → token endpoint."""
    from urllib.parse import urlencode, urlparse, parse_qs

    if not cfg.oauth_authorize_url or not cfg.oauth_token_url:
        raise ValueError("oauth2 cần oauth_authorize_url và oauth_token_url")
    if not cfg.oauth_client_id:
        raise ValueError("oauth2 cần oauth_client_id")

    params = {
        "response_type": "code",
        "client_id": cfg.oauth_client_id,
        "redirect_uri": cfg.oauth_redirect_uri,
    }
    if cfg.oauth_scope:
        params["scope"] = cfg.oauth_scope

    authorize_url = cfg.oauth_authorize_url
    if "?" in authorize_url:
        authorize_url += "&" + urlencode(params)
    else:
        authorize_url += "?" + urlencode(params)

    logger.info("Auth OAuth2: GET %s", authorize_url)

    login_cookies: dict = {}
    if cfg.username and cfg.password and cfg.login_url:
        pre_session = _login_form(cfg, guard)
        login_cookies = pre_session.cookies

    resp = guard.request("GET", authorize_url, cookies=login_cookies)

    # ScopeGuard tự follow redirect trong scope, nên code có thể nằm ở:
    # 1) Location header (nếu redirect ra ngoài scope → ScopeGuard trả 3xx)
    # 2) URL cuối cùng mà response trả về (ScopeGuard đã follow)
    # 3) Body response (một số IdP render form)
    code = None

    # Thử location header trước (redirect chưa follow)
    location = resp.headers.get("location", "")
    if location:
        qs = parse_qs(urlparse(location).query)
        code = qs.get("code", [None])[0]

    # Thử URL thực tế của response (sau khi ScopeGuard follow redirect)
    if not code and hasattr(resp, "url"):
        qs = parse_qs(urlparse(str(resp.url)).query)
        code = qs.get("code", [None])[0]

    # Thử tìm trong body
    if not code:
        m = re.search(r'[?&]code=([^&"\'<>\s]+)', resp.text if hasattr(resp, "text") else "")
        if m:
            code = m.group(1)

    if not code:
        raise ValueError("OAuth2: không lấy được authorization code từ authorize endpoint")

    token_data = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": cfg.oauth_client_id,
        "redirect_uri": cfg.oauth_redirect_uri,
    }
    if cfg.oauth_client_secret:
        token_data["client_secret"] = cfg.oauth_client_secret

    logger.info("Auth OAuth2: POST %s", cfg.oauth_token_url)
    token_resp = guard.request("POST", cfg.oauth_token_url, data=token_data)
    token_resp.raise_for_status()

    data = token_resp.json()
    access_token = data.get("access_token")
    if not access_token:
        raise ValueError("OAuth2: response không chứa access_token")

    auth_header = f"{cfg.token_prefix}{access_token}"
    session = Session(
        headers={cfg.token_header: auth_header},
        cookies=login_cookies,
    )
    logger.info("Auth OAuth2 thành công, token type=%s", data.get("token_type", "unknown"))
    return session


def _login_sso(cfg: AuthConfig, guard: ScopeGuard) -> Session:
    """SSO redirect chain — ScopeGuard tự follow redirect trong scope và thu thập cookies."""
    logger.info("Auth SSO: bắt đầu từ %s", cfg.login_url)

    # ScopeGuard follow redirect tự động trong scope, trả response cuối cùng.
    # Cookies được thu thập từ response cuối.
    resp = guard.request("GET", cfg.login_url)
    all_cookies = dict(resp.cookies)

    token = None
    ct = resp.headers.get("content-type", "")
    if cfg.token_json_path and "application/json" in ct:
        data = resp.json()
        token = _resolve_json_path(data, cfg.token_json_path)

    headers: dict = {}
    if token:
        headers[cfg.token_header] = f"{cfg.token_prefix}{token}"

    session = Session(cookies=all_cookies, headers=headers)
    logger.info("Auth SSO thành công, %d cookie(s), token=%s", len(all_cookies), bool(token))
    return session


def refresh_csrf(session: Session, html: str, csrf_field: str) -> str | None:
    """Trích CSRF token mới từ HTML, cập nhật session."""
    token = _extract_csrf(html, csrf_field)
    if token:
        session.csrf_token = token
    return token


def is_logged_in(session: Session, guard: ScopeGuard, cfg: AuthConfig) -> bool:
    """Kiểm tra phiên còn hợp lệ bằng cách tìm logged_in_indicator trong response."""
    check_url = cfg.login_check_url or cfg.login_url
    try:
        resp = guard.request(
            "GET",
            check_url,
            cookies=session.cookies,
            headers=session.headers,
        )
    except Exception:
        return False
    return cfg.logged_in_indicator in resp.text


def ensure_session(session: Session, cfg: AuthConfig, guard: ScopeGuard) -> Session:
    """Nếu phiên hết hạn, đăng nhập lại và trả session mới."""
    if is_logged_in(session, guard, cfg):
        return session
    logger.warning("Phiên hết hạn, đăng nhập lại...")
    return login(cfg, guard)
