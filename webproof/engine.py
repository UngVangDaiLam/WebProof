"""Điều phối pipeline Config → Auth → ZAP → Detector → Verifier."""

from __future__ import annotations

import logging
import json
import os
import threading
import time

import httpx
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin

from webproof.auth import login
from webproof.consent import confirm_scan
from webproof.http_client import POINT_ERRORS, EmergencyStopError, ScopeGuard
from webproof.models import Finding, ScanConfig, ScanResult, Session
from webproof.partial import (PARTIAL, PENDING, SCANNED, PartialLog,
                              build_coverage)
from webproof.scanner import Detector
from webproof.url_discovery import is_unsafe_link
from webproof.verifier import Verifier
from webproof.zap_client import ZapClient
from webproof.recon import discover_authenticated_urls, recon as run_recon

from webproof.oob_listener import OOBListener

logger = logging.getLogger("webproof.engine")

_MODE_FLAGS = {
    "passive": {
        "traffic_sim": False, "deep_recon": False, "evasion": False,
        "fuzzer": False, "llm_detect": False, "oob": False,
        "time_based": False, "passive_only": True,
        "evasion_depth": 5, "fuzzer_depth": 3,
        "time_delay": 2.0, "time_reps": 2, "boolean_reps": 2,
    },
    "safe": {
        "traffic_sim": False, "deep_recon": False, "evasion": False,
        "fuzzer": False, "llm_detect": False, "oob": False,
        "time_based": False, "passive_only": False,
        "evasion_depth": 5, "fuzzer_depth": 3,
        "time_delay": 2.0, "time_reps": 2, "boolean_reps": 2,
    },
    "moderate": {
        "traffic_sim": False, "deep_recon": False, "evasion": True,
        "fuzzer": False, "llm_detect": False, "oob": False,
        "time_based": False, "passive_only": False,
        "evasion_depth": 5, "fuzzer_depth": 3,
        "time_delay": 2.0, "time_reps": 2, "boolean_reps": 2,
    },
    "full": {
        "traffic_sim": True, "deep_recon": True, "evasion": True,
        "fuzzer": True, "llm_detect": True, "oob": True,
        "time_based": True, "passive_only": False,
        "evasion_depth": 5, "fuzzer_depth": 3,
        "time_delay": 2.0, "time_reps": 2, "boolean_reps": 2,
    },
    "aggressive": {
        "traffic_sim": True, "deep_recon": True, "evasion": True,
        "fuzzer": True, "llm_detect": True, "oob": True,
        "time_based": True, "passive_only": False,
        "evasion_depth": 10, "fuzzer_depth": 5,
        "time_delay": 3.0, "time_reps": 3, "boolean_reps": 3,
    },
}


# Ngân sách probe cho mỗi check theo mode — chặn bùng nổ request (mỗi điểm không-dính
# gửi hết danh sách). Các probe mạnh nhất nằm đầu list nên vẫn giữ được độ phát hiện.
_MODE_MAX_PROBES = {
    "passive": 30, "safe": 40, "moderate": 25, "full": 60, "aggressive": 120,
}

# Mặc định khi config không nói gì — xem ScanConfig.detect_concurrency.
_DETECT_CONCURRENCY = 4
# Lịch sử (đọc kỹ trước khi nâng lại):
# - 10 → 4: bWAPP (Apache/PHP, trang chạy ping/bcrypt/SQL nặng) không chịu nổi 10 request
#   đồng thời → xếp hàng phía server → ReadTimeout hàng loạt, quét CÀNG CHẬM.
# - 4 → 8 (23/12/2026): dựa trên phép đo "bWAPP trả lời 1,9 ms và chỉ dùng 0,09% CPU".
# - 8 → 4 (24/12/2026): phép đo trên SAI ngữ cảnh. Lúc đó nút thắt là chính scanner
#   (2,3 req/s vì so trang từng ký tự — xem #14), nên target nhàn là đương nhiên. Sau khi
#   scanner nhanh lên (~30 req/s thật) thì bWAPP mới là nút thắt: 127 ReadTimeout, emergency
#   stop cắt lần quét ở 26/171 điểm.
#
# Thêm luồng CHỈ giúp trong lúc chờ mạng (Python chỉ cho một luồng tính toán mỗi lúc), nên
# con số đúng phụ thuộc sức của TARGET, không phải số nhân CPU. Đo ngày 24/12/2026 với
# server giả: 1 luồng 28 req/s, 8 luồng 50 req/s — nhiều luồng vẫn tăng thông lượng, nhưng
# chỉ có ích nếu target theo kịp. Vì vậy để config quyết định (ScanConfig.detect_concurrency).


class ConsentRequiredError(RuntimeError):
    """Quét bị dừng vì chưa nhận xác nhận rõ ràng từ người dùng."""


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def _build_recon_seeds(target: str, recon_result) -> list[str]:
    """Xây danh sách seed URL từ Recon để feed cho ZAP Spider."""
    base = target.rstrip("/")
    seeds: list[str] = []
    seen: set[str] = set()

    for path_result in recon_result.discovered_paths:
        if path_result.status in (200, 301, 302, 307, 308, 401, 403):
            # Recon dò từ gốc web (urljoin), nên phải ghép lại đúng kiểu đó: target
            # có thư mục con (http://host/app) mà cộng chuỗi sẽ ra URL không có thật.
            url = urljoin(base + "/", path_result.path)
            if url not in seen:
                seen.add(url)
                seeds.append(url)

    for sitemap_url in recon_result.sitemap_urls:
        if sitemap_url not in seen:
            seen.add(sitemap_url)
            seeds.append(sitemap_url)

    for robots_path in recon_result.robots_paths:
        # "/*?sort=" hay "/x$" là mẫu so khớp, không phải đường dẫn
        if robots_path.startswith("/") and not any(c in robots_path for c in "*$"):
            url = urljoin(base + "/", robots_path)
            if url not in seen:
                seen.add(url)
                seeds.append(url)

    return [url for url in seeds if not is_unsafe_link(url)]


_SENSITIVE_PORTS = {
    3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle",
    6379: "Redis", 27017: "MongoDB", 11211: "Memcached", 9200: "Elasticsearch",
    5900: "VNC", 22: "SSH", 23: "Telnet", 445: "SMB", 135: "MSRPC",
}


_COVERAGE_MIN_URLS = 5
_COVERAGE_MIN_POINTS = 5


def _zap_info(zap) -> dict:
    """Thông tin về ZAP để báo cáo nói rõ công cụ nào đã tham gia.

    Mọi truy vấn bọc try: ZAP có thể không có (chế độ test dùng mock) hoặc API
    đổi giữa các phiên bản — thiếu thông tin thì để trống, không làm hỏng quét.
    """
    info: dict = {"used": zap is not None, "version": ""}
    inner = getattr(zap, "_zap", None)
    if inner is None:
        return info
    try:
        version = inner.core.version
        info["version"] = version if isinstance(version, str) else str(version)
    except Exception:
        pass
    return info


def _recon_path_count(recon_summary: dict | None) -> int:
    """Số đường dẫn recon tìm được.

    recon_summary["discovered_paths"] nay là DANH SÁCH để báo cáo in ra được
    từng đường dẫn, nhưng báo cáo cũ lưu số nguyên. Chịu được cả hai dạng.
    """
    value = (recon_summary or {}).get("discovered_paths", 0)
    if isinstance(value, int):
        return value
    try:
        return len(value)
    except TypeError:
        return 0


def _coverage_warning(urls_crawled: int, injection_points: int,
                      recon_summary: dict | None, blocked: bool) -> str | None:
    """Cảnh báo khi độ phủ crawl thấp bất thường → tránh im lặng kết luận 'sạch' sai."""
    recon_paths = _recon_path_count(recon_summary)
    if injection_points == 0:
        return ("Không tìm thấy điểm tiêm (injection point) nào — crawler có thể chưa "
                "truy cập được chức năng ứng dụng (ẩn sau form/menu/JS hoặc cần quyền). "
                "KHÔNG đủ cơ sở kết luận 'sạch'; nên seed URL thủ công hoặc kiểm tra auth.")
    msgs = []
    if urls_crawled < _COVERAGE_MIN_URLS:
        msgs.append(f"chỉ crawl được {urls_crawled} URL")
    if injection_points < _COVERAGE_MIN_POINTS:
        msgs.append(f"chỉ có {injection_points} điểm tiêm")
    if recon_paths and urls_crawled and recon_paths > urls_crawled * 3:
        msgs.append(f"Recon thấy ~{recon_paths} path nhưng crawl chỉ phủ {urls_crawled}")
    if blocked:
        msgs.append("target nghi bị chặn giữa chừng")
    if msgs:
        return ("Độ phủ có thể THẤP (" + "; ".join(msgs) + "). Kết quả có thể chưa đầy đủ "
                "— cân nhắc seed thêm URL hoặc kiểm tra lại auth/crawler.")
    return None


def _findings_from_recon(recon_summary: dict, target: str) -> list[Finding]:
    """Tạo Finding trực tiếp từ dữ liệu Recon (TLS, ports, cookies, HSTS)."""
    findings: list[Finding] = []
    now = _timestamp()

    tls = recon_summary.get("tls")
    if tls and tls.get("issues"):
        for issue in tls["issues"]:
            findings.append(Finding(
                url=target, vuln_type="tls-misconfiguration",
                subtype=issue.split(":")[0], check_id="tls-misconfiguration",
                method="GET", param="", payload="", evidence=issue,
                status="observed", severity="medium", source="recon",
                detected_at=now,
            ))

    for port_info in recon_summary.get("open_ports", []):
        port = port_info["port"]
        service = port_info.get("service", "")
        if port in _SENSITIVE_PORTS:
            findings.append(Finding(
                url=target, vuln_type="exposed-service",
                subtype=_SENSITIVE_PORTS[port].lower(), check_id="exposed-service",
                method="TCP", param="", payload="",
                evidence=f"Port {port} ({_SENSITIVE_PORTS[port]}/{service}) exposed to network",
                status="observed", severity="medium", source="recon",
                detected_at=now,
            ))

    hsts = recon_summary.get("hsts")
    if hsts and hsts.get("issues"):
        for issue in hsts["issues"]:
            findings.append(Finding(
                url=target, vuln_type="security-headers",
                subtype="hsts", check_id="hsts-misconfiguration",
                method="GET", param="", payload="", evidence=issue,
                status="observed", severity="low", source="recon",
                detected_at=now,
            ))

    for cookie in recon_summary.get("cookies", []):
        issues = []
        if not cookie.get("secure"):
            issues.append("missing Secure flag")
        if not cookie.get("httponly"):
            issues.append("missing HttpOnly flag")
        if issues:
            findings.append(Finding(
                url=target, vuln_type="insecure-cookie",
                subtype="cookie-flags", check_id="insecure-cookie",
                method="GET", param=cookie["name"], payload="",
                evidence=f"Cookie '{cookie['name']}': {', '.join(issues)}",
                status="observed", severity="low", source="recon",
                detected_at=now,
            ))

    return findings


class Engine:
    def __init__(
        self,
        cfg: ScanConfig,
        *,
        guard: ScopeGuard | None = None,
        zap_client=None,
        detector_factory=Detector,
        verifier_factory=Verifier,
        login_fn=login,
        consent_fn=confirm_scan,
        checkpoint_path: str | Path | None = None,
        partial_path: str | Path | None = None,
        # Thư mục chứa ảnh chụp. None = không chụp — mặc định tắt để test và
        # lần chạy không có trình duyệt không bị kéo Chromium vào.
        screenshot_dir: str | Path | None = None,
        progress_fn: Callable | None = None,
    ):
        self.cfg = cfg
        self.guard = guard
        self.zap_client = zap_client
        self.detector_factory = detector_factory
        self.verifier_factory = verifier_factory
        self.login_fn = login_fn
        self.consent_fn = consent_fn
        self.checkpoint_path = Path(checkpoint_path) if checkpoint_path else None
        self.partial_path = Path(partial_path) if partial_path else None
        self.screenshot_dir = Path(screenshot_dir) if screenshot_dir else None
        self._progress = progress_fn or (lambda phase, detail, **kw: None)
        # Người dùng bấm "Dừng". Khác với guard.halted (target chặn ta, hoặc
        # target quá tải) — đây là ý muốn của người, không phải sự cố.
        self._stop_event = threading.Event()


    def request_stop(self) -> None:
        """Yêu cầu dừng quét từ bên ngoài (người dùng bấm Dừng trên dashboard).

        Không giết luồng: mỗi luồng đang xử lý một điểm chèn sẽ làm nốt điểm
        đó rồi thôi, các điểm còn lại bị bỏ qua. Nhờ vậy báo cáo vẫn được dựng
        từ những gì đã tìm được thay vì mất trắng công sức hàng giờ.

        An toàn khi gọi nhiều lần, và khi gọi lúc chưa chạy.
        """
        self._stop_event.set()

    @property
    def stop_requested(self) -> bool:
        return self._stop_event.is_set()

    def run(self) -> ScanResult:
        if not self.consent_fn(self.cfg):
            raise ConsentRequiredError("Chưa nhận xác nhận 'yes', đã hủy scan")

        started_at = _timestamp()
        started_clock = time.monotonic()
        owns_guard = self.guard is None
        mf = _MODE_FLAGS.get(self.cfg.scan_mode, _MODE_FLAGS["safe"])
        use_traffic_sim = self.cfg.simulate_traffic or mf["traffic_sim"]
        guard = self.guard or ScopeGuard(
            self.cfg.scope_hosts, self.cfg.rate_limit,
            simulate_traffic=use_traffic_sim,
            # Truyền thẳng thay vì tin vào giá trị mặc định của ScopeGuard: trước đây
            # cả hai cùng là 4 nên trùng nhau một cách tình cờ. Nếu lệch, semaphore của
            # guard sẽ bóp số luồng thật xuống mà không có dấu hiệu nào trong log.
            max_concurrency=self.cfg.detect_concurrency,
        )
        oob = None
        recon_summary: dict = {}
        recon_seed_urls: list[str] = []
        try:
            try:
                self._progress("recon", "Trinh sát mục tiêu...")
                recon_result = run_recon(
                    self.cfg.target, timeout=5.0, deep=mf["deep_recon"],
                    guard=guard,
                )
                logger.info("Recon: %d IPs, %d open ports, %d web services",
                            len(recon_result.ip_addresses), len(recon_result.ports),
                            len(recon_result.web_services))
                self._progress("recon_done",
                    f"Recon xong: {len(recon_result.ip_addresses)} IP, "
                    f"{len(recon_result.ports)} port, "
                    f"{len(recon_result.technologies)} công nghệ")
                recon_summary = {
                    "ip_addresses": recon_result.ip_addresses,
                    "open_ports": [
                        {"port": p.port, "service": p.service}
                        for p in recon_result.ports
                    ],
                    "web_services": [
                        {"url": w.url, "server": w.server, "title": w.title}
                        for w in recon_result.web_services
                    ],
                    "technologies": recon_result.technologies,
                    "tls": {
                        "subject": recon_result.tls.subject,
                        "issuer": recon_result.tls.issuer,
                        "protocol": recon_result.tls.protocol,
                        "days_remaining": recon_result.tls.days_remaining,
                        "issues": recon_result.tls.issues,
                    } if recon_result.tls else None,
                    # Lưu danh sách đầy đủ, không phải con số: báo cáo phải nói
                    # RÕ đã tìm thấy đường dẫn nào, chứ "8 đường dẫn" thì người
                    # đọc không kiểm chứng lại được. Báo cáo cũ lưu số nguyên nên
                    # template vẫn phải chịu được cả hai dạng.
                    "discovered_paths": [
                        {"path": p.path, "status": p.status,
                         "content_length": p.content_length, "redirect": p.redirect}
                        for p in recon_result.discovered_paths
                    ],
                    "robots_paths": list(recon_result.robots_paths),
                    "sitemap_urls": list(recon_result.sitemap_urls),
                    "cookies": [
                        {"name": c.name, "secure": c.secure, "httponly": c.httponly}
                        for c in recon_result.cookies
                    ],
                    "performance": recon_result.performance.to_dict() if recon_result.performance else None,
                    "hsts": recon_result.hsts,
                }
                recon_seed_urls = _build_recon_seeds(self.cfg.target, recon_result)
            except Exception as exc:
                logger.warning("Recon failed; continuing with crawl: %s", exc)
                self._progress("recon_done", "Recon bỏ qua (lỗi kết nối)")
            self._progress("auth", "Xác thực...")
            session = self._login(guard)
            self._progress("auth_done",
                "Đã đăng nhập" if session.cookies else "Không cần xác thực")

            # Khám phá URL trên app ĐÃ đăng nhập (link + form điều hướng ẩn sau
            # dropdown/menu) → seed thêm cho ZAP, để chạm tới trang chức năng thật.
            try:
                self._progress("recon", "Khám phá URL sau đăng nhập...")
                extra_urls = discover_authenticated_urls(
                    [self.cfg.target, *recon_seed_urls], guard)
                new_urls = [u for u in extra_urls if u not in recon_seed_urls]
                if new_urls:
                    recon_seed_urls = recon_seed_urls + new_urls
                    logger.info("Auth crawl: +%d URL seed (tổng %d)",
                                len(new_urls), len(recon_seed_urls))
                    self._progress("recon_done",
                        f"Khám phá sau đăng nhập: +{len(new_urls)} URL")
            except EmergencyStopError:
                raise
            except Exception as e:
                logger.warning("Auth crawl discovery lỗi: %s", e)

            zap = self._zap(guard)
            zap_info = _zap_info(zap)
            # Trước setup_context: context nằm trong phiên, mở phiên sau là mất context.
            if hasattr(zap, "new_session"):
                zap.new_session(self.cfg.target)
            if hasattr(zap, "disable_rules"):
                disable_rules = self.cfg.zap.get("disable_rules")
                if disable_rules is None:
                    zap.disable_rules()
                else:
                    zap.disable_rules(disable_rules)
            if hasattr(zap, "setup_context"):
                zap.setup_context(self.cfg.target, session,
                                  auth_config=self.cfg.auth)

            self._progress("spider", "ZAP Spider đang quét...")
            # Có auth → hoãn trích điểm chèn: Spider hay làm mất session, trích lúc này
            # là công toi (bị ghi đè sau re-login) + đẻ WARNING "redirect về login".
            points = zap.crawl(self.cfg.target, session, progress_fn=self._progress,
                               recon_seed_urls=recon_seed_urls,
                               defer_extraction=self.cfg.auth is not None)
            self._progress("spider_done", f"Spider xong: {len(points)} injection points")
            # Re-login sau Spider vì ZAP có thể đã invalidate session
            if self.cfg.auth is not None:
                try:
                    self._progress("auth", "Xác thực lại sau Spider...")
                    guard.clear_cookies()
                    session = self._login(guard)
                    logger.info("Re-login sau Spider: %d cookies", len(session.cookies))
                    if hasattr(zap, "refresh_session"):
                        try:
                            zap.refresh_session(self.cfg.target, session)
                        except Exception as e:
                            logger.warning("refresh_session ZAP lỗi: %s", e)
                    if session.cookies:
                        self._progress("auth_done",
                            f"Đã xác thực lại: {len(session.cookies)} cookie(s)")
                        # Re-extract với session mới (forms cần auth mới thấy)
                        self._progress("spider", "Trích xuất injection points với session mới...")
                        spider_urls = zap._last_spider_urls or []
                        if not spider_urls:
                            try:
                                spider_urls = zap._zap.core.urls(baseurl=self.cfg.target) or []
                            except Exception:
                                pass
                        logger.info("Re-extract với %d spider URLs", len(spider_urls))
                        points = zap.extract_points(self.cfg.target, session,
                                                     spider_urls=spider_urls)
                        self._progress("spider_done",
                            f"Injection points (sau re-login): {len(points)}")
                    else:
                        self._progress("auth_done", "Re-login: 0 cookies, giữ session cũ")
                except Exception as e:
                    logger.error("Re-login thất bại sau Spider: %s", e)
                    self._progress("auth_error",
                        f"⚠ Re-login thất bại: {e} — session có thể đã hết hạn, "
                        "kết quả detect có thể thiếu. Kiểm tra cấu hình auth.")

            # An toàn: đã hoãn trích (defer_extraction) mà re-login không trích được
            # (0 cookie hoặc lỗi) → points vẫn rỗng. Trích với session hiện có để không
            # quét rỗng (dù session có thể đã yếu).
            if self.cfg.auth is not None and not points:
                spider_urls = zap._last_spider_urls or []
                logger.info("Fallback extract (re-login không trích được): %d spider URLs",
                            len(spider_urls))
                points = zap.extract_points(self.cfg.target, session, spider_urls=spider_urls)
                self._progress("spider_done", f"Injection points (fallback): {len(points)}")

            # Lọc bỏ injection point khớp exclude_url_patterns (endpoint chậm/nguy hiểm)
            patterns = [p.lower() for p in (self.cfg.exclude_url_patterns or [])]
            if patterns:
                before = len(points)
                points = [pt for pt in points
                          if not any(pat in pt.url.lower() for pat in patterns)]
                skipped = before - len(points)
                if skipped:
                    logger.info("Loại %d injection point khớp exclude_url_patterns=%s",
                                skipped, self.cfg.exclude_url_patterns)
                    self._progress("spider", f"Bỏ qua {skipped} điểm theo exclude list")

            logger.info("=== INJECTION POINTS: %d ===", len(points))
            for i, pt in enumerate(points[:10]):
                logger.info("  [%d] %s %s param=%s source=%s", i, pt.method, pt.url[:80], pt.param, pt.source)
            if len(points) > 10:
                logger.info("  ... và %d points nữa", len(points) - 10)
            llm_for_detector = None
            if self.cfg.use_llm and mf["llm_detect"]:
                from webproof.llm_interface import create_adapter
                llm_for_detector = create_adapter({
                    "use_llm": True,
                    "llm_model": self.cfg.llm_model,
                    "llm_url": self.cfg.llm_url,
                    "llm_timeout": self.cfg.llm_timeout,
                    "llm_lang": self.cfg.llm_lang,
                })
            detector = self.detector_factory(
                guard, self.cfg.enabled_checks, session=session,
                use_evasion=mf["evasion"], use_fuzzer=mf["fuzzer"],
                llm=llm_for_detector, passive_only=mf["passive_only"],
                evasion_depth=mf["evasion_depth"], fuzzer_depth=mf["fuzzer_depth"],
                recon_summary=recon_summary,
                max_probes_per_check=_MODE_MAX_PROBES.get(self.cfg.scan_mode, 50),
            )
            if mf["oob"]:
                try:
                    oob = OOBListener(
                        port=9999,
                        advertise_host=os.environ.get("WEBPROOF_OOB_HOST") or None,
                    )
                    oob.start()
                except OSError as e:
                    logger.warning("OOB listener không khởi động được: %s — bỏ qua OOB", e)
                    oob = None
            verifier = self.verifier_factory(
                guard,
                session=session,
                enable_time_based=mf["time_based"],
                time_delay=mf["time_delay"],
                time_repetitions=mf["time_reps"],
                boolean_repetitions=mf["boolean_reps"],
                oob_listener=oob,
            )
            findings: list[Finding] = []
            refuted: list[dict] = []

            total_points = len(points)
            point_status = [PENDING] * total_points
            try:
                spider_urls = sorted(set(getattr(zap, "_last_spider_urls", None) or []))
            except TypeError:
                spider_urls = []
            coverage = build_coverage(points, point_status, spider_urls)
            zap_info["spider_urls_found"] = len(spider_urls)
            # Điểm chèn đến từ đâu: "zap-spider"/"zap-client" là công của ZAP,
            # "script" là của crawler nội bộ. Không ghi thì con số là con số mù.
            zap_info["points_by_source"] = coverage["points_by_source"]
            # Phần metadata đã biết trước khi detect, dùng chung cho báo cáo và
            # file lưu dần (dựng lại báo cáo nếu bị ngắt đột ngột).
            base_meta = {
                "scan_mode": self.cfg.scan_mode,
                # Ngôn ngữ của lần quét: reporter dùng để dịch evidence cho
                # khớp với phần LLM đã viết, không phải đổi chữ ký hàm.
                "llm_lang": self.cfg.llm_lang,
                "enabled_checks": list(self.cfg.enabled_checks),
                "total_checks_available": 22,
                "features": {
                    "evasion": mf["evasion"],
                    "fuzzer": mf["fuzzer"],
                    "deep_recon": mf["deep_recon"],
                    "llm_detect": mf["llm_detect"] and self.cfg.use_llm,
                    "oob_listener": mf["oob"],
                    "traffic_simulation": mf["traffic_sim"],
                    "time_based_blind": mf["time_based"],
                    "passive_only": mf["passive_only"],
                },
                "evasion_depth": mf["evasion_depth"],
                "fuzzer_depth": mf["fuzzer_depth"],
                "time_delay": mf["time_delay"],
            }
            partial_log = PartialLog(self.partial_path)
            partial_log.start(result=ScanResult(
                target=self.cfg.target, started_at=started_at, finished_at=_timestamp(),
                duration_sec=0.0, urls_crawled=len(coverage["crawled_urls"]),
                injection_points=total_points, requests_sent=guard.requests_sent,
                findings=(_findings_from_recon(recon_summary, self.cfg.target)
                          if recon_summary else []),
                scan_metadata={**base_meta, "coverage": coverage, "zap": zap_info},
                recon_summary=recon_summary or {},
            ))
            workers = max(1, min(self.cfg.detect_concurrency, total_points))
            logger.info("=== DETECT PHASE: %d points, %d luồng song song, checks=%s, passive_only=%s ===",
                        total_points, workers, list(self.cfg.enabled_checks), mf["passive_only"])
            self._progress("detect", f"Kiểm tra {total_points} injection points ({workers} luồng)...")

            # Mỗi injection point xử lý trong 1 luồng riêng (detect + verify nội bộ vẫn
            # tuần tự → giữ early-exit). ScopeGuard điều phối rate cap + emergency stop chung.
            result_lock = threading.Lock()
            progress_state = {"done": 0}

            def _process_point(item):
                index, point = item
                status = SCANNED
                # Hai lý do bỏ điểm chèn này: target đang chặn/quá tải
                # (guard.halted), hoặc người dùng bấm Dừng (_stop_event).
                # Trả về êm thay vì ném: pool.map chạy hết danh sách rồi kết
                # thúc bình thường, nên phần sau vẫn dựng được báo cáo từ
                # những gì đã tìm được — dừng giữa chừng không mất trắng.
                if guard.halted or self._stop_event.is_set():
                    return
                try:
                    candidates = detector.find_candidates(point)
                except EmergencyStopError:
                    point_status[index] = PARTIAL
                    return
                except POINT_ERRORS as e:
                    logger.warning("  %s param=%s → bỏ qua (lỗi HTTP: %s)",
                                   point.url[:60], point.param, type(e).__name__)
                    candidates = []
                    status = PARTIAL
                local_findings: list[Finding] = []
                local_refuted: list[dict] = []
                for candidate in candidates:
                    try:
                        verdict = verifier.verify(candidate, point)
                    except EmergencyStopError:
                        status = PARTIAL
                        break
                    except POINT_ERRORS as e:
                        logger.warning("    Verify bỏ qua %s tại %s param=%s (lỗi HTTP: %s)",
                                       candidate.vuln_type, candidate.url[:50],
                                       candidate.param, type(e).__name__)
                        status = PARTIAL
                        continue
                    if verdict == "refuted":
                        local_refuted.append({
                            "vuln_type": candidate.vuln_type,
                            "param": candidate.param,
                            "url": candidate.url,
                            "reason": candidate.evidence,
                        })
                    else:
                        local_findings.append(candidate)
                # Ghi đĩa ngoài result_lock: fsync không được bắt các luồng khác chờ.
                partial_log.point(index, status, local_findings, local_refuted,
                                  guard.requests_sent)
                with result_lock:
                    point_status[index] = status
                    findings.extend(local_findings)
                    refuted.extend(local_refuted)
                    for candidate in local_findings:
                        self._progress("finding_new",
                            f"Phát hiện: {candidate.vuln_type} tại {candidate.url[:40]}",
                            finding=candidate)
                    progress_state["done"] += 1
                    done = progress_state["done"]
                    self._progress("detect_progress",
                        f"Điểm {done}/{total_points}: {point.url[:60]}",
                        completed=done, total=total_points)
                    self._write_checkpoint(done, total_points, guard.requests_sent)

            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(_process_point, enumerate(points)))

            if hasattr(zap, "surface_alerts"):
                surface = zap.surface_alerts(self.cfg.target)
                for f in surface:
                    self._progress("finding_new",
                        f"ZAP alert: {f.vuln_type}", finding=f)
                findings.extend(surface)

            if recon_summary:
                recon_findings = _findings_from_recon(recon_summary, self.cfg.target)
                for f in recon_findings:
                    self._progress("finding_new",
                        f"Recon: {f.vuln_type} — {f.evidence[:60]}", finding=f)
                findings.extend(recon_findings)
                logger.info("Recon findings: %d (TLS, ports, cookies, HSTS)", len(recon_findings))

            # Ảnh chụp cho phát hiện đã chứng minh. Đặt sau khi findings đã đủ
            # (gồm cả alert ZAP và recon) nhưng trước khi dựng báo cáo.
            # Chromium tự mở kết nối, KHÔNG qua ScopeGuard — nên truyền guard
            # vào để kiểm phạm vi, và chỉ chạy khi có thư mục đích.
            if self.screenshot_dir is not None:
                try:
                    from webproof.screenshot import capture_verified
                    self._progress("screenshot", "Chụp ảnh phát hiện đã xác minh...")
                    taken = capture_verified(
                        findings, self.screenshot_dir, guard=guard,
                        cookies=dict(session.cookies) if session.cookies else None)
                    if taken:
                        self._progress("screenshot_done", f"Đã chụp {taken} ảnh")
                except Exception as e:
                    logger.warning("Chụp ảnh lỗi (bỏ qua, không ảnh hưởng kết quả): %s", e)

            if guard.waf_detected:
                self._progress("waf_detected",
                    f"Phát hiện WAF: {guard.waf_detected} — đã tự động giảm tốc gửi request")
            # Dừng-CỨNG vì bị ban: CODE đã quyết định dừng; ở đây sinh THÔNG BÁO CỤ THỂ
            # (hybrid: facts deterministic + LLM diễn giải nếu có). Phân biệt với cảnh báo mềm.
            block_notification = None
            if guard.halted and guard.halt_blocked:
                block_notification = self._build_block_notification(guard, llm_for_detector)
                self._progress("target_blocked",
                    f"⛔ ĐÃ DỪNG: {block_notification['reason']}",
                    notification=block_notification)
                logger.error("Target CHẶN — dừng quét: %s", block_notification["reason"])
            elif guard.blocked:
                self._progress("blocked_warning",
                    f"Cảnh báo: {guard.blocked_reason}")
                logger.warning("Target nghi bị chặn: %s", guard.blocked_reason)

            zap_info["alerts_surfaced"] = sum(
                1 for f in findings if f.source == "zap-alert")
            coverage = build_coverage(points, point_status, spider_urls)
            urls_crawled = len(coverage["crawled_urls"])
            coverage_warning = _coverage_warning(
                urls_crawled, len(points), recon_summary, bool(guard.blocked))
            if coverage_warning:
                self._progress("coverage_warning", f"⚠ {coverage_warning}")
                logger.warning("Độ phủ thấp: %s", coverage_warning)

            self._progress("report", "Tạo báo cáo...")
            finished_at = _timestamp()
            return ScanResult(
                target=self.cfg.target,
                started_at=started_at,
                finished_at=finished_at,
                duration_sec=time.monotonic() - started_clock,
                urls_crawled=urls_crawled,
                injection_points=len(points),
                requests_sent=guard.requests_sent,
                findings=findings,
                refuted=refuted,
                scan_metadata={
                    **base_meta,
                    "waf_detected": guard.waf_detected,
                    "blocked": guard.blocked,
                    "blocked_reason": guard.blocked_reason,
                    "halted": guard.halted,
                    "halt_reason": guard.halt_reason,
                    "stopped_by_block": guard.halt_blocked,
                    # Người dùng bấm Dừng. Báo cáo phải nói rõ nó chưa chạy
                    # hết, nếu không người đọc sẽ tưởng độ phủ này là đầy đủ.
                    "stopped_by_user": self._stop_event.is_set(),
                    "block_notification": block_notification,
                    "coverage_warning": coverage_warning,
                    # Độ phủ dạng DANH SÁCH, không chỉ con số: báo cáo phải nói rõ
                    # đã chạm tới URL nào và tiêm vào tham số nào, nếu không người
                    # đọc không kiểm chứng được phạm vi quét.
                    "coverage": coverage,
                    "zap": zap_info,
                },
                recon_summary=recon_summary,
            )
        finally:
            if oob:
                oob.stop()
            if owns_guard:
                guard.close()

    def _build_block_notification(self, guard: ScopeGuard, llm_adapter) -> dict:
        """Thông báo cụ thể khi bị target chặn (hybrid).

        CODE dựng facts + khuyến nghị deterministic (LUÔN có). LLM chỉ ENRICH phần
        diễn giải nếu bật — và chỉ nhận telemetry của ta, không nhận body target.
        """
        facts = {
            "reason": guard.halt_reason,
            "block_rate": round(guard.block_rate, 3),
            "waf": guard.waf_detected,
            "requests_sent": guard.requests_sent,
        }
        recommendations = [
            "Dừng quét từ IP hiện tại — target đang chặn chủ động, gửi thêm dễ bị ban cứng.",
            "Nếu được phép: quét từ IP trong allowlist, hoặc test thẳng origin sau WAF.",
            "Giảm rate_limit/concurrency rồi thử lại SAU khi hết thời gian ban.",
            "Kiểm tra lại auth: token/session có thể đã bị target vô hiệu hoá.",
        ]
        note = {
            "reason": facts["reason"],
            "facts": facts,
            "recommendations": recommendations,
            "llm_explanation": None,
        }
        # Hybrid: LLM diễn giải (tùy chọn). Tạo adapter nếu bật use_llm mà chưa có.
        if self.cfg.use_llm:
            adapter = llm_adapter
            try:
                if adapter is None:
                    from webproof.llm_interface import create_adapter
                    adapter = create_adapter({
                        "use_llm": True,
                        "llm_model": self.cfg.llm_model,
                        "llm_url": self.cfg.llm_url,
                        "llm_timeout": self.cfg.llm_timeout,
                        "llm_lang": self.cfg.llm_lang,
                    })
                from webproof.llm_interface import explain_block
                note["llm_explanation"] = explain_block(adapter, facts)
            except Exception as e:
                logger.warning("LLM diễn giải block lỗi (dùng thông báo deterministic): %s", e)
        return note

    def _login(self, guard: ScopeGuard) -> Session:
        if self.cfg.auth is None:
            return Session()
        return self.login_fn(self.cfg.auth, guard)

    def _write_checkpoint(self, completed: int, total: int, requests_sent: int) -> None:
        if self.checkpoint_path is None:
            return
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "target": self.cfg.target,
            "completed_injection_points": completed,
            "total_injection_points": total,
            "requests_sent": requests_sent,
            "updated_at": _timestamp(),
        }
        # Ghi ra file tạm rồi đổi tên: dashboard đọc file này liên tục, ghi thẳng thì
        # có lúc nó đọc trúng file rỗng.
        tmp = self.checkpoint_path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
            os.replace(tmp, self.checkpoint_path)
        except OSError as e:   # chỉ là số tiến độ, không đáng làm hỏng lần quét
            logger.warning("Không ghi được checkpoint: %s", e)

    def _zap(self, guard: ScopeGuard):
        if self.zap_client is not None:
            return self.zap_client
        api_url = self.cfg.zap.get("api_url")
        api_key = self.cfg.zap.get("api_key")
        if not api_url or not api_key:
            raise ValueError("config.zap cần api_url và api_key để chạy Engine")
        return ZapClient(
            api_url, api_key, scope_guard=guard,
            scope_hosts=self.cfg.scope_hosts,
        )


def run(cfg: ScanConfig, **kwargs) -> ScanResult:
    return Engine(cfg, **kwargs).run()

