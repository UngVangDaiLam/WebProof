"""Điều phối pipeline Config → Auth → ZAP → Detector → Verifier."""

from __future__ import annotations

import logging
import json
import time

import httpx
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from webproof.auth import login
from webproof.consent import confirm_scan
from webproof.http_client import ScopeGuard
from webproof.models import Finding, ScanConfig, ScanResult, Session
from webproof.scanner import Detector
from webproof.verifier import Verifier
from webproof.zap_client import ZapClient
from webproof.recon import recon as run_recon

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
            url = base + path_result.path
            if url not in seen:
                seen.add(url)
                seeds.append(url)

    for sitemap_url in recon_result.sitemap_urls:
        if sitemap_url not in seen:
            seen.add(sitemap_url)
            seeds.append(sitemap_url)

    for robots_path in recon_result.robots_paths:
        if robots_path.startswith("/"):
            url = base + robots_path
            if url not in seen:
                seen.add(url)
                seeds.append(url)

    return seeds


_SENSITIVE_PORTS = {
    3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle",
    6379: "Redis", 27017: "MongoDB", 11211: "Memcached", 9200: "Elasticsearch",
    5900: "VNC", 22: "SSH", 23: "Telnet", 445: "SMB", 135: "MSRPC",
}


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
        self._progress = progress_fn or (lambda phase, detail, **kw: None)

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
                    "discovered_paths": len(recon_result.discovered_paths),
                    "robots_paths": len(recon_result.robots_paths),
                    "sitemap_urls": len(recon_result.sitemap_urls),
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
            zap = self._zap(guard)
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
            points = zap.crawl(self.cfg.target, session, progress_fn=self._progress,
                               recon_seed_urls=recon_seed_urls)
            self._progress("spider_done", f"Spider xong: {len(points)} injection points")
            # Re-login sau Spider vì ZAP có thể đã invalidate session
            if self.cfg.auth is not None:
                try:
                    self._progress("auth", "Xác thực lại sau Spider...")
                    guard.clear_cookies()
                    session = self._login(guard)
                    logger.info("Re-login sau Spider: %d cookies", len(session.cookies))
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
                })
            detector = self.detector_factory(
                guard, self.cfg.enabled_checks, session=session,
                use_evasion=mf["evasion"], use_fuzzer=mf["fuzzer"],
                llm=llm_for_detector, passive_only=mf["passive_only"],
                evasion_depth=mf["evasion_depth"], fuzzer_depth=mf["fuzzer_depth"],
                recon_summary=recon_summary,
            )
            if mf["oob"]:
                try:
                    import os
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
            logger.info("=== DETECT PHASE: %d points, checks=%s, passive_only=%s ===",
                        total_points, list(self.cfg.enabled_checks)[:5], mf["passive_only"])
            self._progress("detect", f"Kiểm tra {total_points} injection points...")
            for index, point in enumerate(points):
                self._progress("detect_progress",
                    f"Điểm {index+1}/{total_points}: {point.url[:60]}",
                    completed=index+1, total=total_points)
                try:
                    candidates = detector.find_candidates(point)
                except httpx.HTTPError as e:
                    logger.warning("  Point %d/%d: %s param=%s → bỏ qua (lỗi HTTP: %s)",
                                   index+1, total_points, point.url[:60], point.param,
                                   type(e).__name__)
                    self._write_checkpoint(index + 1, total_points, guard.requests_sent)
                    continue
                logger.info("  Point %d/%d: %s param=%s → %d candidates",
                            index+1, total_points, point.url[:60], point.param, len(candidates))
                for candidate in candidates:
                    try:
                        verdict = verifier.verify(candidate, point)
                    except httpx.HTTPError as e:
                        logger.warning("    Verify bỏ qua %s tại %s param=%s (lỗi HTTP: %s)",
                                       candidate.vuln_type, candidate.url[:50],
                                       candidate.param, type(e).__name__)
                        continue
                    if verdict == "refuted":
                        refuted.append({
                            "vuln_type": candidate.vuln_type,
                            "param": candidate.param,
                            "url": candidate.url,
                            "reason": candidate.evidence,
                        })
                    else:
                        findings.append(candidate)
                        self._progress("finding_new",
                            f"Phát hiện: {candidate.vuln_type} tại {candidate.url[:40]}",
                            finding=candidate)
                self._write_checkpoint(index + 1, total_points, guard.requests_sent)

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

            self._progress("report", "Tạo báo cáo...")
            finished_at = _timestamp()
            return ScanResult(
                target=self.cfg.target,
                started_at=started_at,
                finished_at=finished_at,
                duration_sec=time.monotonic() - started_clock,
                urls_crawled=len({point.url for point in points}),
                injection_points=len(points),
                requests_sent=guard.requests_sent,
                findings=findings,
                refuted=refuted,
                scan_metadata={
                    "scan_mode": self.cfg.scan_mode,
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
                },
                recon_summary=recon_summary,
            )
        finally:
            if oob:
                oob.stop()
            if owns_guard:
                guard.close()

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
        self.checkpoint_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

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

