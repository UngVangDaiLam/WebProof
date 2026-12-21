"""
Tích hợp OWASP ZAP: điều khiển Spider + Client Spider, lấy site tree
thành InjectionPoint[], lấy surface alert.
ZAP daemon phải đang chạy (Docker) và kết nối qua API.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import parse_qsl, urlencode

from webproof.models import Finding, InjectionPoint, Session

logger = logging.getLogger("webproof.zap")

# Rule ID các mục mà WebProof tự làm sâu — tắt để ZAP không quét trùng
SQLI_RULES = [40018, 40019, 40020, 40021, 40022, 40024]
XSS_RULES = [40012, 40014, 40016, 40017]

# Regex URL mà Spider KHÔNG được ghé: logout huỷ session giữa crawl →
# phần còn lại thành unauthenticated → mất URL. Loại để spider giữ session.
SPIDER_EXCLUDE_REGEXES = [
    r".*[/.]logout.*",
    r".*[/.]logoff.*",
    r".*[/.]signout.*",
    r".*[/.]sign-out.*",
]


class ZapClient:
    """Wrapper quanh ZAP API (thư viện zaproxy/zapv2)."""

    def __init__(
        self,
        api_url: str,
        api_key: str,
        *,
        zap_instance=None,
        scope_guard=None,
        scope_hosts: list[str] | None = None,
    ):
        """
        api_url: vd "http://127.0.0.1:8090"
        api_key: ZAP API key
        zap_instance: truyền mock ZAPv2 object khi test; None thì tạo thật.
        scope_hosts: danh sách "host:port" để xây regex include chặt cho ZAP context.
        """
        if zap_instance is not None:
            self._zap = zap_instance
        else:
            from zapv2 import ZAPv2
            self._zap = ZAPv2(apikey=api_key, proxies={"http": api_url, "https": api_url})
        self._api_url = api_url
        self._api_key = api_key
        self._scope_guard = scope_guard
        self._scope_hosts = scope_hosts or []
        self._last_spider_urls: list[str] = []
        # Set khi ZAP form-auth + forced-user cấu hình thành công →
        # Spider crawl có xác thực (scan_as_user) thay vì dán cookie.
        self._context_id: str | None = None
        self._forced_user_id: str | None = None

    # ---- tắt rule trùng -------------------------------------------------------

    def disable_rules(self, rule_ids: list[int] | None = None) -> None:
        """Tắt các active scan rule mà WebProof tự làm (SQLi, XSS)."""
        ids = (SQLI_RULES + XSS_RULES) if rule_ids is None else rule_ids
        for rid in ids:
            try:
                self._zap.ascan.set_scanner_alert_threshold(
                    id=rid, alertthreshold="OFF"
                )
                logger.debug("Tắt ZAP rule %d", rid)
            except Exception as e:
                logger.warning("Không tắt được rule %d: %s", rid, e)

    # ---- setup context + auth -------------------------------------------------

    def setup_context(
        self,
        target: str,
        session: Session,
        auth_config=None,
        context_name: str = "webproof",
    ) -> str:
        """Tạo context trong ZAP, nạp session cookie/header, trả context id.

        Khi scope_hosts được cung cấp, dùng regex chặt cho từng host:port
        thay vì regex lỏng dựa trên target URL.
        """
        # Cleanup cũ
        try:
            self._zap.context.remove_context(context_name)
            logger.info("Đã xóa context cũ '%s'", context_name)
        except Exception:
            pass
        try:
            self._zap.replacer.remove_rule("webproof-auth-cookies")
        except Exception:
            pass
        try:
            ctx_id = self._zap.context.new_context(context_name)
            logger.info("Tạo context mới '%s' (id=%s)", context_name, ctx_id)
        except Exception:
            existing = self._zap.context.context(context_name)
            ctx_id = existing.get("id", "0") if isinstance(existing, dict) else "0"
            logger.info("Context '%s' đã tồn tại (id=%s), dùng lại", context_name, ctx_id)
        if self._scope_hosts:
            for entry in self._scope_hosts:
                pattern = _scope_host_regex(entry)
                self._zap.context.include_in_context(context_name, pattern)
        else:
            self._zap.context.include_in_context(context_name, f".*{_escape_regex(target)}.*")

        # Loại logout khỏi context để Spider không huỷ session giữa chừng
        for regex in SPIDER_EXCLUDE_REGEXES:
            try:
                self._zap.context.exclude_from_context(context_name, regex)
            except Exception as e:
                logger.warning("Exclude '%s' khỏi context lỗi: %s", regex, e)

        # --- ZAP form-auth + forced-user: để Spider TỰ crawl có xác thực ---
        # (thay cho mẹo dán cookie — mới crawl được trang con trên app thật).
        self._context_id = str(ctx_id)
        self._forced_user_id = None
        if (auth_config is not None
                and getattr(auth_config, "method", "") == "form"
                and getattr(auth_config, "login_url", "")):
            try:
                self._forced_user_id = self._setup_zap_auth(
                    context_name, str(ctx_id), auth_config)
            except Exception as e:
                logger.warning("Cấu hình ZAP forced-user auth lỗi: %s — fallback cookie", e)
                self._forced_user_id = None

        # Chỉ dán cookie (fallback) khi KHÔNG có forced-user; nếu không replacer
        # sẽ ĐÈ session đã xác thực của forced-user → hỏng crawl.
        if self._forced_user_id is None and session.cookies:
            logger.info("Truyền %d cookie(s) vào ZAP context", len(session.cookies))
            # Cách 1: httpsessions API
            for name, value in session.cookies.items():
                try:
                    result = self._zap.httpsessions.add_session_token(target, name)
                    logger.info("  add_session_token(%s): %s", name, result)
                except Exception as e:
                    logger.warning("  add_session_token(%s) lỗi: %s", name, e)
                try:
                    result = self._zap.httpsessions.set_session_token_value(
                        target, "webproof-session", name, value
                    )
                    logger.info("  set_session_token_value(%s): %s", name, result)
                except Exception as e:
                    logger.warning("  set_session_token_value(%s) lỗi: %s", name, e)
            # Cách 2: replacer — inject Cookie header trực tiếp vào mọi request ZAP gửi
            cookie_str = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
            try:
                self._zap.replacer.add_rule(
                    description="webproof-auth-cookies",
                    enabled="true",
                    matchtype="REQ_HEADER",
                    matchregex="false",
                    matchstring="Cookie",
                    replacement=cookie_str,
                )
                logger.info("Replacer cookie rule added: %s", cookie_str[:60])
            except Exception as e:
                logger.warning("Replacer cookie lỗi: %s", e)
        else:
            logger.info("Không có cookie auth để truyền vào ZAP")

        if session.headers:
            for hdr_name, hdr_value in session.headers.items():
                try:
                    self._zap.replacer.add_rule(
                        description=f"auth-{hdr_name}",
                        enabled="true",
                        matchtype="REQ_HEADER",
                        matchregex="false",
                        matchstring=hdr_name,
                        replacement=hdr_value,
                    )
                except Exception as e:
                    logger.warning("Không set được header %s trong ZAP: %s", hdr_name, e)

        logger.info("ZAP context '%s' (id=%s) đã tạo cho %s", context_name, ctx_id, target)
        return ctx_id

    def _setup_zap_auth(self, context_name: str, context_id: str,
                        auth_config) -> str | None:
        """Cấu hình BROWSER-BASED authentication + user + forced-user trong ZAP.

        ZAP lái Firefox headless đi qua form login thật → tự xử lý anti-CSRF
        token và JavaScript, auto-detect field username/password. Tổng quát cho
        app bất kỳ, không cần biết trước cấu trúc form. Spider sau đó crawl với
        session đã đăng nhập (scan_as_user / forced-user). Trả user_id, raise nếu lỗi."""
        browser_id = "firefox-headless"
        # Giây chờ sau khi submit form để login hoàn tất. 5s quá ngắn → ZAP verify
        # trước khi browser login xong → báo auth failure sai. 8s ổn định với DVWA.
        login_wait = 8

        # 1. Phương thức browser-based authentication
        config_params = urlencode({
            "loginPageUrl": auth_config.login_url,
            "browserId": browser_id,
            "loginPageWait": str(login_wait),
        })
        self._zap.authentication.set_authentication_method(
            context_id, "browserBasedAuthentication", config_params)
        logger.info("ZAP browser-based auth: loginPageUrl=%s browser=%s wait=%ss",
                    auth_config.login_url, browser_id, login_wait)

        # Session management = COOKIE-based: DVWA và đa số web app PHP/Java dùng
        # cookie (PHPSESSID) cho session. Mặc định browser-auth của ZAP nhận diện
        # session qua bearer token (header/JSON) → KHÔNG khớp cookie → báo auth
        # failure. Ép cookie-based để ZAP mang session đã đăng nhập đi crawl.
        try:
            self._zap.sessionManagement.set_session_management_method(
                context_id, "cookieBasedSessionManagement")
            logger.info("ZAP session management: cookieBasedSessionManagement")
        except Exception as e:
            logger.warning("set cookie session management lỗi: %s", e)

        # 2. Logged-in indicator → ZAP biết còn session, tự re-login khi mất
        if auth_config.logged_in_indicator:
            self._zap.authentication.set_logged_in_indicator(
                context_id, f"(?i){auth_config.logged_in_indicator}")

        # 3. Tạo user + credentials (browser-auth tự điền vào field login)
        user_id = self._zap.users.new_user(context_id, "webproof-user")
        cred = urlencode({
            "username": auth_config.username,
            "password": auth_config.password,
        })
        self._zap.users.set_authentication_credentials(context_id, user_id, cred)
        self._zap.users.set_user_enabled(context_id, user_id, "true")

        # 4. Forced-user mode: mọi request ZAP (gồm Spider) đi với tư cách user này
        self._zap.forcedUser.set_forced_user(context_id, user_id)
        self._zap.forcedUser.set_forced_user_mode_enabled("true")
        logger.info("ZAP forced-user BẬT (browser-auth): context=%s user=%s",
                    context_id, user_id)
        return str(user_id)

    # ---- crawl ----------------------------------------------------------------

    def crawl(
        self,
        target: str,
        session: Session,
        *,
        max_duration: int = 300,
        poll_interval: int = 5,
        context_name: str = "webproof",
        progress_fn: Callable | None = None,
    ) -> list[InjectionPoint]:
        """
        Chạy ZAP Spider + Client Spider, trả danh sách InjectionPoint.
        max_duration: giây tối đa chờ mỗi spider.
        """
        _progress = progress_fn or (lambda phase, detail, **kw: None)
        if self._scope_guard is not None and not self._scope_guard.is_in_scope(target):
            from webproof.http_client import OutOfScopeError
            raise OutOfScopeError(target)

        # --- Seed site tree: truy cập target + các path DVWA phổ biến ---
        # TODO: sau này bỏ DVWA-specific paths, dùng config hoặc Spider thuần
        seed_urls = [target]
        for suffix in [
            "/", "/index.php", "/vulnerabilities/", "/setup.php",
            "/vulnerabilities/sqli/", "/vulnerabilities/xss_r/",
            "/vulnerabilities/xss_s/", "/vulnerabilities/exec/",
            "/vulnerabilities/fi/", "/vulnerabilities/brute/",
            "/vulnerabilities/sqli_blind/",
        ]:
            candidate = target.rstrip("/") + suffix
            if candidate not in seed_urls:
                seed_urls.append(candidate)
        for seed in seed_urls:
            try:
                self._zap.core.access_url(url=seed, followredirects="true")
            except Exception:
                pass
        logger.info("ZAP seed %d URLs xong", len(seed_urls))

        # --- Loại logout khỏi Spider (giữ session suốt crawl) ---
        for regex in SPIDER_EXCLUDE_REGEXES:
            try:
                self._zap.spider.exclude_from_scan(regex)
            except Exception as e:
                logger.warning("Spider exclude '%s' lỗi: %s", regex, e)
        logger.info("Spider exclude: %d regex (logout/logoff/signout)", len(SPIDER_EXCLUDE_REGEXES))

        # --- Spider thường (ưu tiên crawl CÓ xác thực qua forced-user) ---
        _progress("spider", "ZAP Traditional Spider bắt đầu...")
        logger.info("ZAP Spider bắt đầu: %s (forced_user=%s)",
                    target, self._forced_user_id)
        scan_id = None
        if self._forced_user_id is not None and self._context_id is not None:
            try:
                scan_id = self._zap.spider.scan_as_user(
                    contextid=self._context_id, userid=self._forced_user_id,
                    url=target)
                if str(scan_id).isdigit():
                    logger.info("Spider scan_as_user bắt đầu (id=%s)", scan_id)
                else:
                    logger.warning("scan_as_user trả: %s — fallback scan thường", scan_id)
                    scan_id = None
            except Exception as e:
                logger.warning("scan_as_user lỗi: %s — fallback scan thường", e)
                scan_id = None
        if scan_id is None:
            scan_id = self._zap.spider.scan(url=target, contextname=context_name)
        if not str(scan_id).isdigit():
            logger.warning("Spider.scan trả lỗi context: %s, thử không context", scan_id)
            _progress("spider", "Thử quét không context...")
            scan_id = self._zap.spider.scan(url=target)
        if not str(scan_id).isdigit():
            raise RuntimeError(f"ZAP Spider không khởi động được: {scan_id}")
        self._wait_spider(scan_id, max_duration, poll_interval, _progress)
        spider_urls = self._zap.spider.results(scan_id) or []
        _progress("spider", f"Traditional Spider xong: {len(spider_urls)} URL")
        logger.info("ZAP Spider xong: %d URL", len(spider_urls))

        # --- Seed thêm: truy cập từng URL Spider tìm được qua ZAP proxy ---
        seeded = 0
        for url in spider_urls:
            if self._scope_guard is not None and not self._scope_guard.is_in_scope(url):
                continue
            try:
                self._zap.core.access_url(url=url, followredirects="true")
                seeded += 1
            except Exception:
                pass
        if seeded:
            logger.info("Đã seed %d/%d Spider URLs vào ZAP proxy", seeded, len(spider_urls))

        # --- Client Spider (cần Selenium) ---
        try:
            _progress("spider", "ZAP Client Spider bắt đầu...")
            logger.info("ZAP Client Spider bắt đầu: %s", target)
            cs_id = self._zap.clientSpider.scan(url=target, contextname=context_name)
            if str(cs_id).isdigit():
                self._wait_client_spider(cs_id, max_duration, poll_interval, _progress)
                _progress("spider", "Client Spider xong")
                logger.info("ZAP Client Spider xong")
            else:
                cs_id = self._zap.clientSpider.scan(url=target)
                if str(cs_id).isdigit():
                    self._wait_client_spider(cs_id, max_duration, poll_interval, _progress)
                    _progress("spider", "Client Spider xong (không context)")
                else:
                    _progress("spider", f"Client Spider bỏ qua: {cs_id}")
        except Exception as e:
            _progress("spider", f"Client Spider bỏ qua: {e}")
            logger.warning("Client Spider không chạy được: %s", e)

        # --- Lưu spider URLs để dùng lại sau re-login ---
        self._last_spider_urls = list(spider_urls)

        # --- Lấy site tree + spider URLs → InjectionPoint ---
        points = self._extract_injection_points(target, extra_urls=spider_urls,
                                                 session=session)
        logger.info("Tổng injection point: %d", len(points))
        return points

    def extract_points(self, target: str, session: Session,
                       spider_urls: list[str] | None = None) -> list[InjectionPoint]:
        """Public method để gọi riêng extraction với session mới (sau re-login)."""
        return self._extract_injection_points(target, extra_urls=spider_urls,
                                               session=session)

    def _wait_spider(self, scan_id, max_duration: int, poll_interval: int,
                     progress_fn: Callable | None = None) -> None:
        _progress = progress_fn or (lambda phase, detail, **kw: None)
        deadline = time.monotonic() + max_duration
        while time.monotonic() < deadline:
            raw = self._zap.spider.status(scan_id)
            try:
                progress = int(raw)
            except (ValueError, TypeError):
                logger.warning("Spider status không hợp lệ: %s", raw)
                return
            _progress("spider_progress", f"Spider: {progress}%", progress=progress)
            if progress >= 100:
                return
            time.sleep(poll_interval)
        logger.warning("Spider timeout sau %ds", max_duration)
        self._zap.spider.stop(scan_id)

    def _wait_client_spider(self, scan_id, max_duration: int, poll_interval: int,
                            progress_fn: Callable | None = None) -> None:
        _progress = progress_fn or (lambda phase, detail, **kw: None)
        deadline = time.monotonic() + max_duration
        while time.monotonic() < deadline:
            try:
                status = self._zap.clientSpider.status(scan_id)
                _progress("spider_progress", f"Client Spider: {status}%", progress=int(status) if str(status).isdigit() else 0)
                if str(status).lower() in ("stopped", "finished", "complete") or str(status) == "100":
                    return
            except Exception:
                pass
            time.sleep(poll_interval)
        logger.warning("Client Spider timeout sau %ds", max_duration)

    def _extract_injection_points(self, target: str, *,
                                   extra_urls: list[str] | None = None,
                                   session: Session | None = None) -> list[InjectionPoint]:
        """Lấy tham số từ direct HTTP scraping + ZAP params API."""
        points: list[InjectionPoint] = []
        seen: set[tuple] = set()

        # --- Gom tất cả URL từ site tree + spider ---
        urls: list[str] = []
        try:
            urls = self._zap.core.urls(baseurl=target) or []
            if not urls:
                from urllib.parse import urlparse
                p = urlparse(target)
                alt_base = f"{p.scheme}://{p.hostname}"
                urls = self._zap.core.urls(baseurl=alt_base) or []
        except Exception:
            pass
        if extra_urls:
            url_set = set(urls)
            for u in extra_urls:
                if u not in url_set:
                    urls.append(u)
                    url_set.add(u)
        logger.info("Site tree + spider: %d URL tổng", len(urls))

        # --- Bước 1: Direct HTTP scraping (ScopeGuard + session cookies) ---
        if self._scope_guard is not None and session is not None:
            direct_points = self._direct_scrape_forms(urls, session)
            for dp in direct_points:
                key = (dp.url, dp.method, dp.param)
                if key not in seen:
                    seen.add(key)
                    points.append(dp)
            logger.info("Direct scraping: %d URLs → %d injection points", len(urls), len(direct_points))
        else:
            form_points = self._scrape_forms_from_urls(urls)
            for fp in form_points:
                key = (fp.url, fp.method, fp.param)
                if key not in seen:
                    seen.add(key)
                    points.append(fp)
            logger.info("ZAP form scraping: %d URLs → %d points", len(urls), len(form_points))

        # --- Bước 2: ZAP params API (bổ sung thêm nếu chưa có) ---
        raw_params = self._fetch_zap_params(target)
        if raw_params:
            zap_points = self._params_to_injection_points(raw_params, target)
            added = 0
            for zp in zap_points:
                key = (zp.url, zp.method, zp.param)
                if key not in seen:
                    seen.add(key)
                    points.append(zp)
                    added += 1
            logger.info("ZAP params → %d thêm (%d trùng bỏ qua)", added, len(zap_points) - added)

        return points

    def _fetch_zap_params(self, target: str) -> list[dict]:
        """Lấy và chuẩn hóa ZAP params API response thành list of param dicts."""
        from urllib.parse import urlparse
        parsed_target = urlparse(target)
        site_without_proto = f"{parsed_target.hostname}:{parsed_target.port or 80}"

        for site_key in [target, target.rstrip("/"), target + "/", site_without_proto]:
            try:
                result = self._zap.params.params(site=site_key)
                flat = self._normalize_zap_params(result)
                if flat:
                    logger.info("ZAP params tìm thấy %d tham số (site=%s)", len(flat), site_key)
                    return flat
            except Exception as e:
                logger.debug("ZAP params lỗi cho site=%s: %s", site_key, e)
                continue
        return []

    @staticmethod
    def _normalize_zap_params(result) -> list[dict]:
        """Chuẩn hóa response từ ZAP params API thành flat list of param dicts.

        ZAP có thể trả:
        - {'Parameter': [{site, name, type}, {Flags}, {Values}, ...]}
        - [{'Parameter': [...]}]
        - list of param dicts trực tiếp
        """
        raw_list = []
        if isinstance(result, dict):
            raw_list = result.get("Parameter", result.get("Parameters", []))
        elif isinstance(result, list):
            if len(result) == 1 and isinstance(result[0], dict) and "Parameter" in result[0]:
                raw_list = result[0]["Parameter"]
            else:
                raw_list = result
        if not isinstance(raw_list, list):
            return []
        # Lọc chỉ các dict có cả 'site' và 'name' (bỏ Flags, Values dicts)
        return [p for p in raw_list if isinstance(p, dict) and "name" in p and "site" in p]

    def _params_to_injection_points(self, params: list[dict], target: str) -> list[InjectionPoint]:
        """Chuyển ZAP params thành InjectionPoint, kết hợp site tree URLs để lấy URL thực."""
        from urllib.parse import urlparse
        points: list[InjectionPoint] = []
        seen: set[tuple] = set()
        skip_types = {"cookie", "header"}
        skip_names = {"user_token", "csrf_token", "_token", "login", "submit"}

        target_parsed = urlparse(target)
        root_paths = {"", "/", "/index.php", "/index.html"}

        page_urls = self._get_site_tree_urls(target)
        form_map = self._build_form_param_map(page_urls)

        skipped_root = 0
        for p in params:
            param_type = p.get("type", "").lower()
            if param_type in skip_types:
                continue
            site = p.get("site", "")
            param_name = p.get("name", "")
            if not param_name or param_name.lower() in skip_names:
                continue
            actual_url = form_map.get(param_name, "")
            from_form_map = bool(actual_url)
            if not actual_url:
                if site.startswith("http"):
                    actual_url = site
                else:
                    actual_url = f"http://{site}"
            if not from_form_map:
                parsed = urlparse(actual_url)
                if (parsed.hostname == target_parsed.hostname
                        and parsed.path.rstrip("/") in {p.rstrip("/") for p in root_paths}
                        and not parsed.query):
                    skipped_root += 1
                    continue
            method = "POST" if param_type in ("form", "postdata") else "GET"
            if self._scope_guard is not None and not self._scope_guard.is_in_scope(actual_url):
                continue
            key = (actual_url, method, param_name)
            if key in seen:
                continue
            seen.add(key)
            points.append(InjectionPoint(
                url=actual_url, method=method, param=param_name,
                params={param_name: ""}, source="zap-params",
            ))
            logger.info("  Injection point: %s %s param=%s type=%s", method, actual_url, param_name, param_type)
        if skipped_root:
            logger.info("ZAP params: bỏ %d param trỏ về root URL (giảm FP)", skipped_root)
        return points

    def _get_site_tree_urls(self, target: str) -> list[str]:
        """Lấy tất cả URLs từ ZAP site tree."""
        try:
            urls = self._zap.core.urls(baseurl=target) or []
            if not urls:
                from urllib.parse import urlparse
                p = urlparse(target)
                alt_base = f"{p.scheme}://{p.hostname}"
                urls = self._zap.core.urls(baseurl=alt_base) or []
            logger.info("Site tree: %d URLs", len(urls))
            return urls
        except Exception as e:
            logger.warning("Lỗi lấy site tree: %s", e)
            return [target]

    def _build_form_param_map(self, urls: list[str]) -> dict[str, str]:
        """Scan HTML forms từ site tree URLs, trả {param_name: page_url}."""
        import re
        param_map: dict[str, str] = {}
        for url in urls:
            try:
                messages = self._zap.core.messages(baseurl=url, start="0", count="1")
                if not messages or not isinstance(messages, list):
                    continue
                msg = messages[0]
                body = msg.get("responseBody", "") if isinstance(msg, dict) else ""
                if not body:
                    continue
                # Tìm form inputs
                inputs = re.findall(
                    r'<input\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']',
                    body, re.I,
                )
                selects = re.findall(
                    r'<select\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']',
                    body, re.I,
                )
                textareas = re.findall(
                    r'<textarea\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']',
                    body, re.I,
                )
                # Tìm URL params
                if "?" in url:
                    from urllib.parse import parse_qsl
                    qs = url.split("?", 1)[1]
                    for name, _ in parse_qsl(qs, keep_blank_values=True):
                        param_map.setdefault(name, url.split("?")[0])
                for name in inputs + selects + textareas:
                    param_map.setdefault(name, url)
            except Exception:
                continue
        logger.info("Form param map: %d params mapped to URLs", len(param_map))
        return param_map

    def _scrape_forms_from_urls(self, urls: list[str]) -> list[InjectionPoint]:
        """Lấy HTML của mỗi URL qua ZAP message view, trích form/input thành injection points."""
        import re
        from urllib.parse import urljoin
        points: list[InjectionPoint] = []
        seen: set[tuple] = set()
        for url in urls:
            try:
                messages = self._zap.core.messages(baseurl=url, start="0", count="1")
                if not messages or not isinstance(messages, list):
                    continue
                msg = messages[0]
                body = msg.get("responseBody", "") if isinstance(msg, dict) else ""
                if not body or "<form" not in body.lower():
                    continue
                forms = re.findall(
                    r'<form\b([^>]*)>(.*?)</form>', body, re.I | re.S,
                )
                for form_attrs, form_body in forms:
                    action_m = re.search(r'action\s*=\s*["\']([^"\']*)["\']', form_attrs, re.I)
                    action = action_m.group(1) if action_m else url
                    if not action or action.startswith("#"):
                        action = url
                    elif not action.startswith("http"):
                        action = urljoin(url, action)
                    if self._scope_guard and not self._scope_guard.is_in_scope(action):
                        continue
                    method_m = re.search(r'method\s*=\s*["\'](\w+)["\']', form_attrs, re.I)
                    method = method_m.group(1).upper() if method_m else "GET"
                    inputs = re.findall(
                        r'<input\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']'
                        r'(?:[^>]*\bvalue\s*=\s*["\']([^"\']*)["\'])?',
                        form_body, re.I,
                    )
                    selects = re.findall(
                        r'<select\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']',
                        form_body, re.I,
                    )
                    textareas = re.findall(
                        r'<textarea\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']',
                        form_body, re.I,
                    )
                    skip_names = {"submit", "user_token", "csrf_token", "_token",
                                  "login", "Login", "btnsubmit"}
                    all_params: dict[str, str] = {}
                    for name, value in inputs:
                        if name.lower() in skip_names:
                            continue
                        all_params[name] = value or ""
                    for name in selects:
                        all_params[name] = ""
                    for name in textareas:
                        all_params[name] = ""
                    for param_name in all_params:
                        key = (action, method, param_name)
                        if key in seen:
                            continue
                        seen.add(key)
                        points.append(InjectionPoint(
                            url=action, method=method, param=param_name,
                            params=dict(all_params), source="form-scrape",
                        ))
                logger.debug("Scraped %d form points từ %s", len(points), url)
            except Exception as e:
                logger.debug("Lỗi scrape form từ %s: %s", url, e)
                continue
        return points

    def _direct_scrape_forms(self, urls: list[str], session: Session) -> list[InjectionPoint]:
        """Fetch HTML trực tiếp bằng ScopeGuard + session cookies, trích form → injection points."""
        import re
        from urllib.parse import urljoin
        points: list[InjectionPoint] = []
        seen: set[tuple] = set()
        skip_names = {"submit", "user_token", "csrf_token", "_token",
                      "login", "Login", "btnsubmit"}

        logger.info("Direct scrape: session cookies=%s", list(session.cookies.keys()))
        for url in urls:
            try:
                resp = self._scope_guard.request(
                    "GET", url, cookies=session.cookies, headers=session.headers,
                )
                final_url = str(resp.url) if hasattr(resp, "url") else url
                logger.info("  Fetch %s → %d (final: %s)", url[:60], resp.status_code, final_url[:60])
                if resp.status_code != 200:
                    continue
                body = resp.text
                # Nếu bị redirect về login thì bỏ qua (auth không hoạt động cho URL này)
                if "login.php" in final_url and "login.php" not in url:
                    logger.warning("  → Bị redirect về login, bỏ qua %s", url[:60])
                    continue
                if not body or "<form" not in body.lower():
                    continue
                forms = re.findall(
                    r'<form\b([^>]*)>(.*?)</form>', body, re.I | re.S,
                )
                page_url = final_url if final_url.startswith("http") else url
                for form_attrs, form_body in forms:
                    action_m = re.search(r'action\s*=\s*["\']([^"\']*)["\']', form_attrs, re.I)
                    action = action_m.group(1) if action_m else page_url
                    if not action or action.startswith("#"):
                        action = page_url
                    elif not action.startswith("http"):
                        action = urljoin(page_url, action)
                    if self._scope_guard and not self._scope_guard.is_in_scope(action):
                        continue
                    method_m = re.search(r'method\s*=\s*["\'](\w+)["\']', form_attrs, re.I)
                    method = method_m.group(1).upper() if method_m else "GET"
                    selects = re.findall(
                        r'<select\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']',
                        form_body, re.I,
                    )
                    textareas = re.findall(
                        r'<textarea\b[^>]*\bname\s*=\s*["\']([^"\']+)["\']',
                        form_body, re.I,
                    )
                    # send_params = mọi field GỬI kèm mỗi request (gồm nút submit +
                    # hidden/token) để qua isset($_POST['Submit']); fuzz_names = tập
                    # field THỰC SỰ fuzz (bỏ nút bấm và token).
                    send_params: dict[str, str] = {}
                    fuzz_names: list[str] = []
                    submit_button = None
                    for tag in re.findall(r'<input\b[^>]*>', form_body, re.I):
                        nm = re.search(r'\bname\s*=\s*["\']([^"\']+)["\']', tag, re.I)
                        if not nm:
                            continue
                        name = nm.group(1)
                        vm = re.search(r'\bvalue\s*=\s*["\']([^"\']*)["\']', tag, re.I)
                        value = vm.group(1) if vm else ""
                        tm = re.search(r'\btype\s*=\s*["\']([^"\']+)["\']', tag, re.I)
                        itype = (tm.group(1) if tm else "text").lower()
                        if itype in ("submit", "image", "button", "reset"):
                            # Nút bấm: CẦN gửi (nút đầu tiên) nhưng KHÔNG fuzz.
                            if itype == "submit" and submit_button is None:
                                submit_button = (name, value or name)
                            continue
                        send_params[name] = value or ""
                        if name.lower() not in skip_names:
                            fuzz_names.append(name)
                    for name in selects:
                        send_params[name] = ""
                        fuzz_names.append(name)
                    for name in textareas:
                        send_params[name] = ""
                        fuzz_names.append(name)
                    if submit_button:
                        send_params[submit_button[0]] = submit_button[1]
                    for param_name in fuzz_names:
                        key = (action, method, param_name)
                        if key in seen:
                            continue
                        seen.add(key)
                        points.append(InjectionPoint(
                            url=action, method=method, param=param_name,
                            params=dict(send_params), source="direct-scrape",
                        ))
                        logger.info("  Direct: %s %s param=%s (gửi kèm %d field)",
                                    method, action, param_name, len(send_params))
            except Exception as e:
                logger.debug("Direct scrape lỗi %s: %s", url[:60], e)
                continue
        return points

    # ---- surface alert --------------------------------------------------------

    def surface_alerts(self, target: str) -> list[Finding]:
        """Lấy alert bề mặt từ ZAP (header thiếu, version lộ, v.v.)."""
        findings: list[Finding] = []
        try:
            alerts = self._zap.core.alerts(baseurl=target)
        except Exception:
            alerts = []

        for a in alerts:
            if not isinstance(a, dict):
                continue
            if self._scope_guard is not None and not self._scope_guard.is_in_scope(a.get("url", target)):
                logger.warning("Bỏ qua alert ngoài scope: %s", a.get("url"))
                continue
            risk = a.get("risk", "Informational")

            findings.append(Finding(
                vuln_type=a.get("name", "Unknown"),
                subtype="surface",
                check_id="zap-surface",
                url=a.get("url", target),
                method=a.get("method", "GET"),
                param=a.get("param", ""),
                payload="",
                status="observed",
                severity=_map_risk(risk),
                evidence=a.get("evidence", ""),
                source="zap-alert",
                detected_at=datetime.now(timezone.utc).isoformat(),
            ))
        return findings


def _escape_regex(url: str) -> str:
    """Escape đặc biệt cho regex ZAP context include."""
    for ch in r"\.[](){}*+?^$|":
        url = url.replace(ch, f"\\{ch}")
    return url


def _scope_host_regex(entry: str) -> str:
    """Tạo regex chặt cho ZAP context include từ scope_hosts entry (host hoặc host:port)."""
    entry = entry.strip()
    if ":" in entry and not entry.startswith("["):
        host, port = entry.rsplit(":", 1)
    elif entry.startswith("[") and "]:" in entry:
        host, port = entry.rsplit(":", 1)
    else:
        host = entry
        port = None
    escaped_host = _escape_regex(host)
    # Port mặc định (80 http / 443 https) thường bị chuẩn hoá MẤT trong URL ZAP
    # thu được (http://dvwa thay vì http://dvwa:80) → regex đòi :80 sẽ trượt mọi
    # URL → spider coi out-of-scope → chỉ ra 1 URL. Cho port mặc định là optional.
    # Dùng (/.*)? (không phải .*) để tránh rò sang host khác (dvwa vs dvwadmin)
    # hay port khác (dvwa:80 vs dvwa:8080) do full-match của ZAP context regex.
    if port in ("80", "443"):
        return f"https?://{escaped_host}(:{port})?(/.*)?"
    if port:
        return f"https?://{escaped_host}:{port}(/.*)?"
    return f"https?://{escaped_host}(:\\d+)?(/.*)?"


def _map_risk(risk: str) -> str:
    return {"High": "High", "Medium": "Medium", "Low": "Low"}.get(risk, "Info")
