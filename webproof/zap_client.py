"""
Tích hợp OWASP ZAP: điều khiển Spider + Client Spider, lấy site tree
thành InjectionPoint[], lấy surface alert.
ZAP daemon phải đang chạy (Docker) và kết nối qua API.
"""

from __future__ import annotations

import functools
import logging
import re
import time
from datetime import datetime, timezone
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlsplit

from webproof.models import Finding, InjectionPoint, Session
from webproof.url_discovery import (
    SITE_WIDE_SOURCE, ShapeLimiter, body_injection_variants, is_index_sort_param,
    PASSWORD_CHANGE_PARAM, is_static, is_unsafe_link, parse_page, parse_xhr_bodies, path_shape,
    site_wide_signatures, url_shape,
)

logger = logging.getLogger("webproof.zap")

# Timeout cứng (giây) cho MỌI lời gọi tới ZAP API → không thao tác nào treo vô hạn.
ZAP_API_TIMEOUT = 60

# Rule ID các mục mà WebProof tự làm sâu — tắt để ZAP không quét trùng
SQLI_RULES = [40018, 40019, 40020, 40021, 40022, 40024]
XSS_RULES = [40012, 40014, 40016, 40017]

_SAME_SHAPE_POINTS = 3   # số trang đại diện được quét cho mỗi dạng trang
_MAX_QUERY_VARIANTS = 30  # số biến thể query tối đa cho cùng (đường dẫn, tham số)
_LOGIN_PATH_RE = re.compile(r'(?:^|/)(?:log-?in|sign-?in)(?:[/.]|$)', re.I)

# Regex URL mà Spider KHÔNG được ghé: logout huỷ session giữa crawl →
# phần còn lại thành unauthenticated → mất URL. Loại để spider giữ session.
# Link xoá: chỉ cần GET là có thể mất dữ liệu trên web thật.
SPIDER_EXCLUDE_REGEXES = [
    r"(?i)https?://[^/]+/(.*[/?&=.-])?(delete|remove|destroy|purge|unsubscribe).*",
    r".*[/.]logout.*",
    r".*[/.]logoff.*",
    r".*[/.]signout.*",
    r".*[/.]sign-out.*",
    rf"(?i).*{PASSWORD_CHANGE_PARAM}.*",
    # Client Spider (trình duyệt) không có tuỳ chọn tắt gửi form → không cho vào trang này.
    r"(?i)https?://[^/]+/[^?]*(change[_-]?(password|pwd)|(password|pwd)[_-]?change).*",
    # Cụm 2-3 đoạn đường dẫn lặp liền nhau (/assets/public/assets/public/...): SPA trả trang
    # chủ cho mọi đường dẫn lạ nên link tương đối đẻ URL vô tận, làm web đích hết bộ nhớ.
    r"https?://[^/]+/(?:[^?#]*/)?([^/?#]+(?:/[^/?#]+){1,2})/\1(?:[/?#].*)?",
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
            # Ép timeout mặc định cho session requests của zapv2 → mọi call ZAP có
            # trần thời gian, không bao giờ treo vô hạn (dù ZAP phía server kẹt).
            _sess = getattr(self._zap, "session", None)
            if _sess is not None and hasattr(_sess, "request"):
                _orig_request = _sess.request

                @functools.wraps(_orig_request)
                def _request_with_timeout(*args, **kwargs):
                    kwargs.setdefault("timeout", ZAP_API_TIMEOUT)
                    return _orig_request(*args, **kwargs)

                _sess.request = _request_with_timeout
        self._api_url = api_url
        self._api_key = api_key
        self._scope_guard = scope_guard
        self._scope_hosts = scope_hosts or []
        self._last_spider_urls: list[str] = []
        # Set khi ZAP form-auth + forced-user cấu hình thành công →
        # Spider crawl có xác thực (scan_as_user) thay vì dán cookie.
        self._context_id: str | None = None
        self._forced_user_id: str | None = None

    # ---- phiên ZAP riêng cho mỗi lần quét --------------------------------------

    def new_session(self, target: str) -> bool:
        """Mở phiên ZAP mới, có tên theo host + giờ. Phiên cũ vẫn nằm trên đĩa của ZAP.

        ZAP nhớ trang đã thấy: dùng lại phiên cũ thì Client Spider dừng ngay sau trang chủ
        (mất điểm chèn) và cảnh báo của lần quét trước lẫn vào báo cáo.
        """
        host = re.sub(r"[^\w.]+", "-", urlsplit(target).netloc)
        name = f"webproof-{host}-{datetime.now():%Y%m%d-%H%M%S}"
        try:
            result = self._zap.core.new_session(name=name, overwrite="false")
        except Exception as e:
            result = e
        if result != "OK":
            logger.warning("Không mở được phiên ZAP mới (%s), kết quả có thể lẫn lần quét trước",
                           result)
            return False
        logger.info("Phiên ZAP mới: %s", name)
        return True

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

        # --- Auth cho ZAP: KHÔNG để ZAP tự đăng nhập ---
        # ZAP browser-based auth (firefox) treo trên app có CSRF/JS và dễ timeout
        # vô hạn. WebProof.auth là nơi đăng nhập DUY NHẤT (đã xử lý CSRF/JSON/JWT/
        # basic/oauth và verify logged_in_indicator). Ở đây chỉ TIÊM session đã có
        # (cookie + header) vào mọi request ZAP gửi qua proxy → spider crawl có xác
        # thực, tổng quát cho mọi app, không phụ thuộc firefox, không bao giờ treo.
        self._context_id = str(ctx_id)
        self._forced_user_id = None  # không dùng forced-user/browser-auth

        # Cookie-based session management (web PHP/Java cổ điển dùng PHPSESSID…)
        try:
            self._zap.sessionManagement.set_session_management_method(
                str(ctx_id), "cookieBasedSessionManagement")
        except Exception as e:
            logger.warning("set cookie session management lỗi: %s", e)
        # Logged-in indicator: giúp ZAP/log nhận biết khi session bị mất giữa crawl
        if auth_config is not None and getattr(auth_config, "logged_in_indicator", ""):
            try:
                self._zap.authentication.set_logged_in_indicator(
                    str(ctx_id), f"(?i){auth_config.logged_in_indicator}")
            except Exception as e:
                logger.warning("set logged_in_indicator lỗi: %s", e)

        self._inject_session(target, session)

        logger.info("ZAP context '%s' (id=%s) đã tạo cho %s", context_name, ctx_id, target)
        return ctx_id

    def _inject_session(self, target: str, session: Session) -> None:
        """Tiêm cookie + header của session WebProof vào ZAP (httpsessions + replacer).
        Gọi lại sau re-login để làm mới session cho ZAP (xem refresh_session)."""
        # Làm mới: xoá rule cookie cũ trước khi thêm (tránh cộng dồn session cũ).
        try:
            self._zap.replacer.remove_rule("webproof-auth-cookies")
        except Exception:
            pass

        if session.cookies:
            logger.info("Tiêm %d cookie(s) vào ZAP", len(session.cookies))
            for name, value in session.cookies.items():
                try:
                    self._zap.httpsessions.add_session_token(target, name)
                except Exception as e:
                    logger.warning("  add_session_token(%s) lỗi: %s", name, e)
                try:
                    self._zap.httpsessions.set_session_token_value(
                        target, "webproof-session", name, value)
                except Exception as e:
                    logger.warning("  set_session_token_value(%s) lỗi: %s", name, e)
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
                logger.info("Replacer cookie rule: %s", cookie_str[:60])
            except Exception as e:
                logger.warning("Replacer cookie lỗi: %s", e)
        else:
            logger.info("Session không có cookie để tiêm vào ZAP")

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

    def refresh_session(self, target: str, session: Session) -> None:
        """Làm mới session cho ZAP sau khi WebProof re-login (cookie mới)."""
        self._inject_session(target, session)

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
        recon_seed_urls: list[str] | None = None,
        defer_extraction: bool = False,
    ) -> list[InjectionPoint]:
        """
        Chạy ZAP Spider + Client Spider, trả danh sách InjectionPoint.
        max_duration: giây tối đa chờ mỗi spider.
        defer_extraction: nếu True, CHỈ chạy spider và lưu spider URLs, KHÔNG trích
            injection point ở đây. Dùng khi có auth: Spider hay ghé logout làm mất
            session → trích lúc này là công toi (engine re-login rồi extract_points lại,
            points bị ghi đè hoàn toàn) + đẻ hàng loạt WARNING "redirect về login" gây
            hiểu lầm. Engine truyền True khi cfg.auth khác None.
        """
        _progress = progress_fn or (lambda phase, detail, **kw: None)
        if self._scope_guard is not None and not self._scope_guard.is_in_scope(target):
            from webproof.http_client import OutOfScopeError
            raise OutOfScopeError(target)

        # --- Seed site tree: target + Recon paths (nếu có) ---
        seed_urls = [target]
        base = target.rstrip("/")
        if recon_seed_urls:
            for url in recon_seed_urls:
                if url not in seed_urls:
                    seed_urls.append(url)
            logger.info("Recon cung cấp %d seed URLs cho Spider", len(recon_seed_urls))
        # Fallback: thêm root path nếu chưa có
        root = base + "/"
        if root not in seed_urls:
            seed_urls.append(root)
        # Không theo redirect: ZAP sẽ đi thẳng ra host ngoài scope, kèm cookie của phiên.
        for seed in seed_urls:
            try:
                self._zap.core.access_url(url=seed, followredirects="false")
            except Exception:
                pass
        logger.info("ZAP seed %d URLs xong", len(seed_urls))

        # --- Loại logout khỏi Spider (giữ session suốt crawl) ---
        for regex in SPIDER_EXCLUDE_REGEXES:
            try:
                self._zap.spider.exclude_from_scan(regex)
            except Exception as e:
                logger.warning("Spider exclude '%s' lỗi: %s", regex, e)
        logger.info("Spider exclude: %d regex (logout/xoá/đổi mật khẩu/lặp đường dẫn)", len(SPIDER_EXCLUDE_REGEXES))

        # Spider tự điền "ZAP" vào mọi form rồi gửi: đổi mật khẩu tài khoản đang quét, tạo
        # user rác. Form đã được WebProof tự đọc (_direct_scrape_forms) nên không mất điểm chèn.
        try:
            self._zap.spider.set_option_process_form("false")
        except Exception as e:
            logger.warning("Không tắt được gửi form của Spider — có thể đổi mật khẩu "
                           "tài khoản quét: %s", e)

        # --- Spider thường (ưu tiên crawl CÓ xác thực qua forced-user) ---
        _progress("spider", "ZAP Traditional Spider bắt đầu...")
        logger.info("ZAP Spider bắt đầu: %s (auth qua cookie injection)", target)
        # Spider thường đi qua ZAP proxy → replacer tiêm Cookie/header → crawl có xác
        # thực mà không cần forced-user/firefox (đã bỏ để tránh treo).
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
            if is_unsafe_link(url):
                continue
            if self._scope_guard is not None and not self._scope_guard.is_in_scope(url):
                continue
            try:
                self._zap.core.access_url(url=url, followredirects="false")
                seeded += 1
            except Exception:
                pass
        if seeded:
            logger.info("Đã seed %d/%d Spider URLs vào ZAP proxy", seeded, len(spider_urls))

        # --- Client Spider (cần Selenium) ---
        try:
            _progress("spider", "ZAP Client Spider bắt đầu...")
            # Mặc định "Flexible" để trình duyệt mở link ra ngoài. Không đặt được thì bỏ qua hẳn.
            if (r := self._zap.clientSpider.set_option_scope_check("Strict")) != "OK":
                raise RuntimeError(f"không khoá được scope cho Client Spider: {r}")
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

        # Có auth: hoãn trích điểm chèn (engine sẽ extract_points sau re-login). Tránh
        # direct-scrape với session đã bị Spider làm mất → 0 công, chỉ sinh WARNING.
        if defer_extraction:
            logger.info("Hoãn trích injection point (có auth) — sẽ trích sau re-login")
            return []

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
            points.extend(direct_points)   # đã tự khử trùng
            seen.update((dp.url, dp.method, dp.param) for dp in direct_points)
            logger.info("Direct scraping: %d URLs → %d injection points", len(urls), len(direct_points))
        else:
            form_points = self._scrape_forms_from_urls(urls)
            for fp in form_points:
                key = (fp.url, fp.method, fp.param)
                if key not in seen:
                    seen.add(key)
                    points.append(fp)
            logger.info("ZAP form scraping: %d URLs → %d points", len(urls), len(form_points))

        # --- Bước 1b: Thân JSON từ request thật ZAP đã ghi (API SPA/REST) ---
        # Nguồn này bắt bề mặt mà form-scrape/JS-literal bỏ sót: thân JSON dựng động.
        # Đăng ký vào seen (3-phần tử) để bước 2 không thêm lại field đó dạng param yếu.
        for jp in self._scrape_json_bodies_from_messages(target):
            key = (jp.url, jp.method, jp.param)
            if key not in seen:
                seen.add(key)
                points.append(jp)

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

    @staticmethod
    def _parse_zap_request_message(msg: dict) -> tuple[str, str, str, str] | None:
        """Từ một message ZAP ghi được, lấy (method, url, content_type, body).

        AJAX/Client Spider chạy app SPA (Angular/React) rồi gửi XHR/fetch thật; thân
        JSON dựng động bằng JSON.stringify — parser JS-literal không thấy, nhưng ZAP
        ghi lại request thật ở `requestHeader`+`requestBody`. Đây mới là nguồn thân
        JSON cho API thật (vd OWASP Juice Shop)."""
        if not isinstance(msg, dict):
            return None
        header = msg.get("requestHeader", "") or ""
        body = msg.get("requestBody", "") or ""
        if not header or not body.strip():
            return None
        lines = header.split("\r\n")
        first = lines[0].split()
        if len(first) < 2:
            return None
        method, raw_url = first[0].upper(), first[1]
        content_type = ""
        host = ""
        for line in lines[1:]:
            low = line.lower()
            if low.startswith("content-type:"):
                content_type = line.split(":", 1)[1].strip()
            elif low.startswith("host:"):
                host = line.split(":", 1)[1].strip()
        if raw_url.startswith("/") and host:
            raw_url = f"http://{host}{raw_url}"   # dòng request dạng origin-form
        return method, raw_url, content_type, body

    def _scrape_json_bodies_from_messages(self, target: str) -> list[InjectionPoint]:
        """Trích điểm chèn THÂN JSON từ request thật mà ZAP đã ghi trong lúc crawl.

        Chỉ lấy method ghi dữ liệu (POST/PUT/PATCH) có thân JSON hợp lệ. Mỗi giá trị
        chuỗi trong JSON thành một điểm chèn (qua body_injection_variants)."""
        import json
        points: list[InjectionPoint] = []
        seen: set[tuple] = set()
        try:
            messages = self._zap.core.messages(baseurl=target, start="0", count="5000")
        except Exception as e:
            logger.debug("Không đọc được ZAP messages: %s", e)
            return points
        if not isinstance(messages, list):
            return points
        for msg in messages:
            parsed = self._parse_zap_request_message(msg)
            if not parsed:
                continue
            method, url, content_type, body = parsed
            if method not in ("POST", "PUT", "PATCH"):
                continue
            ct = content_type.lower()
            if "json" not in ct and not body.lstrip().startswith(("{", "[")):
                continue
            try:
                json.loads(body)          # chỉ nhận JSON hợp lệ
            except Exception:
                continue
            if self._scope_guard is not None and not self._scope_guard.is_in_scope(url):
                continue
            for pname, tmpl in body_injection_variants(body, content_type or "application/json"):
                key = (url, method, pname, "zap-request")
                if key in seen:
                    continue
                seen.add(key)
                points.append(InjectionPoint(
                    url=url, method=method, param=pname, params={},
                    source="zap-request", body=tmpl,
                    content_type=content_type or "application/json"))
                logger.info("  ZAP-request JSON: %s %s param=%s", method, url, pname)
        if points:
            logger.info("Thân JSON từ ZAP messages: %d điểm chèn", len(points))
        return points

    def _direct_scrape_forms(self, urls: list[str], session: Session) -> list[InjectionPoint]:
        """Fetch HTML trực tiếp bằng ScopeGuard + session cookies, trích form và tham số
        query → injection points."""
        points: list[InjectionPoint] = []
        seen: set[tuple] = set()
        # Trang cùng dạng (/product/1, /product/2...) dùng chung một đoạn code phía
        # server: vài trang đại diện là đủ, quét cả nghìn trang chỉ tốn thời gian.
        point_shapes = ShapeLimiter(_SAME_SHAPE_POINTS)
        variants = ShapeLimiter(_MAX_QUERY_VARIANTS)
        fetch_shapes = ShapeLimiter(_SAME_SHAPE_POINTS)
        skip_names = {"submit", "user_token", "csrf_token", "_token", "login", "btnsubmit"}

        def _add(url: str, method: str, params: dict[str, str], names: list[str], source: str):
            page_path = urlsplit(url).path
            for name in names:
                if is_index_sort_param(page_path, name, params.get(name, "")):
                    continue
                # index.php?page=news&id=1 và ?page=user&id=1 là hai trang khác nhau:
                # phân biệt theo giá trị chữ của các tham số còn lại.
                others = url_shape("/?" + urlencode(
                    {k: v for k, v in params.items() if k != name}))[1] \
                    if source == "url-query" else ()
                key = (url, method, name, others)
                if name.lower() in skip_names or key in seen:
                    continue
                if not point_shapes.allow((path_shape(url), method, name, others)):
                    continue
                if not variants.allow((url, method, name)):
                    continue
                seen.add(key)
                points.append(InjectionPoint(url=url, method=method, param=name,
                                             params=dict(params), source=source))
                logger.info("  Direct: %s %s param=%s (gửi kèm %d field)",
                            method, url, name, len(params))

        logger.info("Direct scrape: session cookies=%s", list(session.cookies.keys()))
        skipped = 0
        page_forms: dict[str, list] = {}
        for url in urls:
            if not self._scope_guard.is_in_scope(url):
                continue
            # Link đăng xuất sẽ huỷ phiên của phần còn lại; link xoá thì ghi dữ liệu.
            if is_unsafe_link(url):
                logger.info("  Bỏ qua link đăng xuất/xoá: %s", url[:80])
                continue
            # Tham số ngay trên URL: lấy theo TỪNG trang. ZAP params API chỉ cho tên
            # tham số của cả site nên 10 trang cùng có "id" sẽ gộp thành một.
            query = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
            if query:
                _add(url.split("?", 1)[0], "GET", query, list(query), "url-query")
            if is_static(url):
                continue
            if not fetch_shapes.allow(url_shape(url)):
                skipped += 1
                continue
            try:
                resp = self._scope_guard.request(
                    "GET", url, cookies=session.cookies, headers=session.headers,
                )
                final_url = str(resp.url) if hasattr(resp, "url") else url
                logger.info("  Fetch %s → %d (final: %s)", url[:60], resp.status_code, final_url[:60])
                if resp.status_code != 200:
                    continue
                # Nếu bị redirect về login thì bỏ qua (auth không hoạt động cho URL này)
                if _LOGIN_PATH_RE.search(urlsplit(final_url).path) \
                        and not _LOGIN_PATH_RE.search(urlsplit(url).path):
                    logger.warning("  → Bị redirect về login, bỏ qua %s", url[:60])
                    continue
                page_url = final_url if final_url.startswith("http") else url
                if page_url not in page_forms:
                    page = parse_page(resp.text, page_url)
                    page_forms[page_url] = page.forms
                    # Tham số GET nằm trong link trên chính trang (vd <a href=?message=test>)
                    # chứ không phải form: ZAP spider không phải lúc nào cũng ghi lại URL
                    # kèm query, nên trích thẳng ở đây để không bỏ sót điểm chèn GET.
                    for link in page.links:
                        if is_unsafe_link(link) or not self._scope_guard.is_in_scope(link):
                            continue
                        link_query = dict(parse_qsl(urlsplit(link).query, keep_blank_values=True))
                        if link_query:
                            _add(link.split("?", 1)[0], "GET", link_query,
                                 list(link_query), "link-query")
                    # Request thân có cấu trúc gửi qua JS (XHR/fetch): form scraper
                    # bỏ sót vì không phải form HTML. Vd bWAPP xxe-1.php gửi XML tới
                    # xxe-2.php → điểm chèn thân cho XXE/NoSQL.
                    for call in parse_xhr_bodies(resp.text, page_url):
                        if is_unsafe_link(call.url) or not self._scope_guard.is_in_scope(call.url):
                            continue
                        for pname, tmpl in body_injection_variants(call.body, call.content_type):
                            key = (call.url, call.method, pname, "js-xhr")
                            if key in seen:
                                continue
                            seen.add(key)
                            points.append(InjectionPoint(
                                url=call.url, method=call.method, param=pname,
                                params={}, source="js-xhr",
                                body=tmpl, content_type=call.content_type))
                            logger.info("  JS-XHR: %s %s param=%s (thân %s)",
                                        call.method, call.url, pname,
                                        call.content_type or "?")
            except Exception as e:
                logger.debug("Direct scrape lỗi %s: %s", url[:60], e)
                continue
        # Phải đọc hết các trang mới biết form nào thuộc khung chung của web.
        shared = site_wide_signatures(page_forms)
        shared_limit = ShapeLimiter(_SAME_SHAPE_POINTS)
        shared_skipped = 0
        for forms in page_forms.values():
            for form in forms:
                if not self._scope_guard.is_in_scope(form.action):
                    continue
                is_shared = form.signature in shared
                if is_shared and not shared_limit.allow(form.signature):
                    shared_skipped += 1
                    continue
                # Form có mặt trên gần như mọi trang = menu điều hướng. Vẫn quét, nhưng
                # đánh dấu để các check dựa trên "đổi giá trị thì trang đổi" bỏ qua.
                _add(form.action, form.method, form.fields, form.fuzzable,
                     "site-wide-form" if is_shared else "direct-scrape")
        if shared_skipped:
            logger.info("Direct scrape: %d form dùng chung toàn web, chỉ quét %d trang đại diện "
                        "mỗi form (bỏ %d lần lặp)", len(shared), _SAME_SHAPE_POINTS, shared_skipped)
        if skipped:
            logger.info("Direct scrape: bỏ %d trang cùng dạng với trang đã đọc", skipped)
        return _dedupe_across_sources(points)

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


def _dedupe_across_sources(points: list[InjectionPoint]) -> list[InjectionPoint]:
    """Bỏ điểm mà nguồn KHÁC đã tìm ra, giữ bản có nhiều field đi kèm nhất.

    Ba nguồn (url-query, link-query, direct-scrape) cùng đọc một trang nên hay trả ra
    cùng một (url, method, param). Khoá chống trùng cũ chỉ so trong từng nguồn → lần quét
    24/12/2026 có 22/161 điểm trùng, tốn ~14% thời gian và báo cáo hiện 12 phát hiện lặp.

    Chỉ gộp khi KHÁC nguồn. Nhiều điểm cùng một nguồn được giữ nguyên: đó là biến thể
    query thật (index.php?page=news&id=1 và ?page=user&id=1 là hai trang khác nhau).
    """
    groups: dict[tuple, list[int]] = {}
    for i, p in enumerate(points):
        # is_body_point trong khoá: điểm chèn THÂN (XML/JSON) và điểm form cùng
        # (url, method, param) vẫn là hai bề mặt khác nhau, không được gộp —
        # nếu gộp, điểm thân (params rỗng) sẽ thua và bị bỏ.
        groups.setdefault((p.url, p.method, p.param, p.is_body_point), []).append(i)

    keep: set[int] = set()
    dropped = 0
    for idxs in groups.values():
        if len({points[i].source for i in idxs}) == 1:
            keep.update(idxs)                       # cùng nguồn → biến thể thật
            continue
        # Khác nguồn → cùng một chỗ tiêm. Giữ bản gửi kèm nhiều field nhất (dễ được
        # ứng dụng chấp nhận nhất); hoà thì giữ bản tìm thấy trước.
        best = max(idxs, key=lambda i: (len(points[i].params), -i))
        keep.add(best)
        dropped += len(idxs) - 1
    if dropped:
        logger.info("Direct scrape: bỏ %d điểm trùng do nhiều nguồn cùng tìm ra", dropped)
    return [p for i, p in enumerate(points) if i in keep]
