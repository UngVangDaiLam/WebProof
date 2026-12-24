"""Recon sâu: port scan concurrent, fingerprint, tech detect, path discovery, SSL, DNS, cookies."""

from __future__ import annotations

import logging
import re
import secrets
import socket
import ssl
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Iterable
from urllib.parse import urljoin, urlparse

import httpx

from webproof.url_discovery import (
    ShapeLimiter, is_static, is_unsafe_link, js_endpoints, parse_page, url_shape,
)

if TYPE_CHECKING:
    from webproof.http_client import ScopeGuard

logger = logging.getLogger("webproof.recon")


def _guarded_get(
    url: str,
    guard: ScopeGuard | None,
    *,
    timeout: float = 5.0,
    follow_redirects: bool = False,
) -> httpx.Response:
    """GET qua ScopeGuard nếu có, fallback httpx.get nếu không."""
    if guard is not None:
        return guard.request("GET", url)
    return httpx.get(url, timeout=timeout, follow_redirects=follow_redirects, verify=False)

TAKEOVER_FINGERPRINTS = {
    "github.io": "There isn't a GitHub Pages site here",
    "herokuapp.com": "No such app",
    "s3.amazonaws.com": "NoSuchBucket",
    "azurewebsites.net": "404 Web Site not found",
    "cloudfront.net": "The request could not be satisfied",
    "pantheon.io": "404 error unknown site",
    "shopify.com": "shop is currently unavailable",
    "fastly.net": "unknown domain",
    "ghost.io": "no longer here",
    "surge.sh": "project not found",
    "bitbucket.io": "Repository not found",
}


def check_subdomain_takeover(cname_targets: list[str], guard: ScopeGuard | None = None) -> list[dict]:
    """Check known CNAME fingerprints using read-only HTTP requests."""
    results = []
    for target in cname_targets:
        fingerprint = next((value for service, value in TAKEOVER_FINGERPRINTS.items() if service in target), None)
        if not fingerprint:
            continue
        url = f"http://{target}"
        if guard is not None and not guard.is_in_scope(url):
            logger.debug("Subdomain takeover check skipped (out of scope): %s", target)
            continue
        try:
            response = _guarded_get(url, guard, timeout=5, follow_redirects=True)
            if fingerprint.lower() in response.text.lower():
                results.append({"cname": target, "service": next(service for service in TAKEOVER_FINGERPRINTS if service in target), "fingerprint": fingerprint, "status": "vulnerable"})
        except Exception:
            continue
    return results

# --- Port lists -----------------------------------------------------------

TOP_100_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 1723, 2082, 2083, 2086, 2087, 2095, 2096, 3000, 3306, 3389,
    4443, 5000, 5432, 5900, 5985, 5986, 6379, 6443, 7001, 7002, 8000, 8008,
    8009, 8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090,
    8180, 8181, 8443, 8444, 8800, 8880, 8888, 8899, 9000, 9001, 9002, 9043,
    9060, 9080, 9090, 9091, 9200, 9300, 9443, 9999, 10000, 10443, 11211,
    15672, 27017, 28017,
)

WEB_PORTS = frozenset({
    80, 443, 2082, 2083, 2086, 2087, 2095, 2096, 3000, 4443, 5000,
    6443, 7001, 7002, 8000, 8008, 8080, 8081, 8082, 8083, 8084, 8085,
    8086, 8087, 8088, 8089, 8090, 8180, 8181, 8443, 8444, 8800, 8880,
    8888, 8899, 9000, 9001, 9002, 9043, 9060, 9080, 9090, 9091, 9443,
    9999, 10000, 10443,
})

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/favicon.ico",
    "/admin", "/admin/", "/administrator/", "/login", "/login/",
    "/wp-admin/", "/wp-login.php", "/wp-content/",
    "/api/", "/api/v1/", "/api/v2/", "/swagger/", "/swagger-ui.html",
    "/phpmyadmin/", "/phpinfo.php", "/info.php",
    "/console/", "/manager/", "/manager/html",
    "/.env", "/.git/HEAD", "/.svn/entries", "/.DS_Store",
    "/server-status", "/server-info",
    "/actuator", "/actuator/health", "/actuator/env",
    "/elmah.axd", "/trace.axd",
    "/debug/", "/test/", "/backup/",
    "/config.php", "/config.yml", "/config.json",
    "/cgi-bin/", "/cgi-bin/printenv",
    "/.well-known/security.txt", "/security.txt",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/graphql", "/graphiql",
    "/status", "/health", "/healthcheck", "/ping",
]

DEEP_PATHS = COMMON_PATHS + [
    "/dashboard/", "/panel/", "/portal/",
    "/api/v3/", "/api/docs/", "/api/swagger.json", "/api/openapi.json",
    "/docs/", "/documentation/",
    "/old/", "/new/", "/dev/", "/staging/", "/beta/",
    "/uploads/", "/upload/", "/files/", "/media/", "/assets/",
    "/tmp/", "/temp/", "/cache/", "/log/", "/logs/",
    "/db/", "/database/", "/sql/", "/dump/",
    "/.htaccess", "/.htpasswd", "/web.config",
    "/.github/", "/.gitlab-ci.yml", "/Dockerfile", "/docker-compose.yml",
    "/package.json", "/composer.json", "/Gemfile", "/requirements.txt",
    "/wp-config.php.bak", "/wp-config.php.old", "/wp-config.php~",
    "/.env.bak", "/.env.local", "/.env.production",
    "/error_log", "/access_log", "/debug.log",
    "/adminer.php", "/adminer/",
    "/jenkins/", "/hudson/", "/bamboo/",
    "/solr/", "/elasticsearch/", "/kibana/",
    "/prometheus/", "/grafana/",
    "/jmx-console/", "/web-console/",
    "/invoke/", "/jolokia/",
    "/.well-known/openid-configuration",
    "/oauth/", "/oauth2/", "/auth/", "/sso/",
    "/reset-password", "/forgot-password", "/register",
    "/xmlrpc.php", "/wp-cron.php",
    "/readme.html", "/README.md", "/CHANGELOG.md", "/LICENSE",
    "/info", "/about", "/version",
    "/metrics", "/monitoring", "/trace",
    "/internal/", "/private/", "/secret/",
]

_TECH_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("cms", "WordPress", re.compile(r'wp-content|wp-includes|/wp-json', re.I)),
    ("cms", "Joomla", re.compile(r'/media/jui/|/components/com_', re.I)),
    ("cms", "Drupal", re.compile(r'Drupal\.settings|/sites/default/', re.I)),
    ("framework", "Laravel", re.compile(r'laravel_session|XSRF-TOKEN.*laravel', re.I)),
    ("framework", "Django", re.compile(r'csrfmiddlewaretoken|__admin__', re.I)),
    ("framework", "Rails", re.compile(r'csrf-token.*authenticity|_rails_', re.I)),
    ("framework", "ASP.NET", re.compile(r'__VIEWSTATE|__EVENTVALIDATION|asp\.net', re.I)),
    ("framework", "Spring", re.compile(r'/actuator|spring\.', re.I)),
    ("framework", "Express", re.compile(r'X-Powered-By:\s*Express', re.I)),
    ("frontend", "React", re.compile(r'react\.production|_react|data-reactroot', re.I)),
    ("frontend", "Angular", re.compile(r'ng-version|ng-app|angular\.min\.js', re.I)),
    ("frontend", "Vue", re.compile(r'vue\.min\.js|data-v-[a-f0-9]', re.I)),
    ("frontend", "jQuery", re.compile(r'jquery[\.-][\d]', re.I)),
    ("server", "PHP", re.compile(r'\.php[?\s"\'/>]|PHPSESSID', re.I)),
    ("server", "Java/JSP", re.compile(r'\.jsp[?\s"\'/>]|JSESSIONID', re.I)),
    ("server", "Node.js", re.compile(r'X-Powered-By:\s*Express|connect\.sid', re.I)),
]


# --- Data model ------------------------------------------------------------

@dataclass
class PortInfo:
    port: int
    state: str  # "open" | "closed" | "filtered"
    service: str = ""  # "http", "https", "ssh", "mysql", ...


@dataclass
class WebService:
    url: str
    status_code: int = 0
    server: str = ""
    powered_by: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    title: str = ""


@dataclass
class TLSInfo:
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    protocol: str = ""
    san: list[str] = field(default_factory=list)
    cipher: str = ""
    cipher_bits: int = 0
    key_size: int = 0
    days_remaining: int = -1
    self_signed: bool = False
    issues: list[str] = field(default_factory=list)


@dataclass
class CookieInfo:
    name: str
    secure: bool = False
    httponly: bool = False
    samesite: str = ""


@dataclass
class PathResult:
    path: str
    status: int
    content_length: int = 0
    redirect: str = ""


@dataclass
class PerformanceMetrics:
    """Kế thừa Eq. 4 (T_response) và Eq. 5 (S_relative) của bài báo."""
    response_time_ms: float = 0.0
    data_size_bytes: int = 0
    request_count: int = 0
    error_rate: float = 0.0
    connection_latency_ms: float = 0.0
    download_speed_kbps: float = 0.0
    times: list[float] = field(default_factory=list)

    @property
    def avg_response_ms(self) -> float:
        return sum(self.times) / len(self.times) if self.times else 0.0

    @property
    def min_response_ms(self) -> float:
        return min(self.times) if self.times else 0.0

    @property
    def max_response_ms(self) -> float:
        return max(self.times) if self.times else 0.0

    @property
    def p95_response_ms(self) -> float:
        if not self.times:
            return 0.0
        s = sorted(self.times)
        idx = int(len(s) * 0.95)
        return s[min(idx, len(s) - 1)]

    def speed_relative(self, reference_ms: float) -> float:
        """Eq. 5: S_relative = T_reference / T_response × 100."""
        avg = self.avg_response_ms
        if avg <= 0:
            return 0.0
        return (reference_ms / avg) * 100.0

    def to_dict(self) -> dict:
        return {
            "response_time_ms": round(self.response_time_ms, 2),
            "avg_response_ms": round(self.avg_response_ms, 2),
            "min_response_ms": round(self.min_response_ms, 2),
            "max_response_ms": round(self.max_response_ms, 2),
            "p95_response_ms": round(self.p95_response_ms, 2),
            "data_size_bytes": self.data_size_bytes,
            "request_count": self.request_count,
            "error_rate": round(self.error_rate, 4),
            "connection_latency_ms": round(self.connection_latency_ms, 2),
            "download_speed_kbps": round(self.download_speed_kbps, 2),
            "sample_count": len(self.times),
        }


@dataclass
class ReconResult:
    target: str
    ip_addresses: list[str] = field(default_factory=list)
    ports: list[PortInfo] = field(default_factory=list)
    web_services: list[WebService] = field(default_factory=list)
    tls: TLSInfo | None = None
    technologies: dict[str, list[str]] = field(default_factory=dict)
    cookies: list[CookieInfo] = field(default_factory=list)
    discovered_paths: list[PathResult] = field(default_factory=list)
    robots_paths: list[str] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    performance: PerformanceMetrics | None = None
    hsts: dict[str, object] | None = None

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "ip_addresses": self.ip_addresses,
            "ports": [{"port": p.port, "state": p.state, "service": p.service} for p in self.ports],
            "web_services": [
                {"url": w.url, "status_code": w.status_code, "server": w.server, "powered_by": w.powered_by, "title": w.title}
                for w in self.web_services
            ],
            "tls": {
                "subject": self.tls.subject, "issuer": self.tls.issuer,
                "not_before": self.tls.not_before, "not_after": self.tls.not_after,
                "protocol": self.tls.protocol, "san": self.tls.san,
                "cipher": self.tls.cipher, "cipher_bits": self.tls.cipher_bits,
                "days_remaining": self.tls.days_remaining,
                "self_signed": self.tls.self_signed,
                "issues": self.tls.issues,
            } if self.tls else None,
            "technologies": self.technologies,
            "cookies": [
                {"name": c.name, "secure": c.secure, "httponly": c.httponly, "samesite": c.samesite}
                for c in self.cookies
            ],
            "discovered_paths": [
                {"path": p.path, "status": p.status, "content_length": p.content_length, "redirect": p.redirect}
                for p in self.discovered_paths
            ],
            "robots_paths": self.robots_paths,
            "sitemap_urls": self.sitemap_urls,
            "urls": self.urls,
            "performance": self.performance.to_dict() if self.performance else None,
            "hsts": self.hsts,
        }


# --- Performance measurement (Eq. 4, 5) -----------------------------------

def measure_performance(
    url: str,
    sample_count: int = 5,
    timeout: float = 10.0,
    guard: ScopeGuard | None = None,
) -> PerformanceMetrics:
    """Đo hiệu năng trang web — kế thừa Eq. 4 (T_response) và Eq. 5 (S_relative).

    Gửi sample_count GET request và tính thống kê response time.
    """
    import time as _time

    metrics = PerformanceMetrics()
    errors = 0

    for _ in range(sample_count):
        try:
            t0 = _time.perf_counter()
            resp = _guarded_get(url, guard, timeout=timeout, follow_redirects=True)
            elapsed_ms = (_time.perf_counter() - t0) * 1000
            metrics.times.append(elapsed_ms)
            metrics.data_size_bytes += len(resp.content)
            metrics.request_count += 1
            if resp.status_code >= 400:
                errors += 1
        except Exception:
            errors += 1
            metrics.request_count += 1

    if metrics.times:
        metrics.response_time_ms = metrics.avg_response_ms
        avg_sec = metrics.avg_response_ms / 1000.0
        if avg_sec > 0 and metrics.data_size_bytes > 0:
            avg_bytes = metrics.data_size_bytes / len(metrics.times)
            metrics.download_speed_kbps = (avg_bytes / 1024.0) / avg_sec

    if metrics.request_count > 0:
        metrics.error_rate = errors / metrics.request_count

    t0_conn = _time.perf_counter()
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            metrics.connection_latency_ms = (_time.perf_counter() - t0_conn) * 1000
    except Exception:
        pass

    logger.info(
        "Performance %s: avg=%.1fms p95=%.1fms speed=%.1f KB/s errors=%.1f%%",
        url, metrics.avg_response_ms, metrics.p95_response_ms,
        metrics.download_speed_kbps, metrics.error_rate * 100,
    )
    return metrics


# --- Low-level functions ---------------------------------------------------

def tcp_check(host: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def scan_ports(
    host: str,
    ports: Iterable[int] = TOP_100_PORTS,
    timeout: float = 1.5,
    max_workers: int = 30,
) -> list[PortInfo]:
    port_list = list(ports)
    results: list[PortInfo] = []

    def _check(p: int) -> PortInfo:
        if tcp_check(host, p, timeout):
            svc = _guess_service(p)
            logger.info("Port %d open on %s (%s)", p, host, svc)
            return PortInfo(port=p, state="open", service=svc)
        return PortInfo(port=p, state="closed")

    with ThreadPoolExecutor(max_workers=min(max_workers, len(port_list))) as pool:
        futures = {pool.submit(_check, p): p for p in port_list}
        for future in as_completed(futures):
            info = future.result()
            if info.state == "open":
                results.append(info)

    results.sort(key=lambda p: p.port)
    return results


def _guess_service(port: int) -> str:
    services = {
        21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
        80: "http", 110: "pop3", 111: "rpc", 135: "msrpc", 139: "netbios",
        143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s",
        1433: "mssql", 1521: "oracle", 1723: "pptp", 3306: "mysql",
        3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
        9200: "elasticsearch", 11211: "memcached", 15672: "rabbitmq",
        27017: "mongodb",
    }
    if port in services:
        return services[port]
    if port in WEB_PORTS:
        return "http"
    return "unknown"


def detect_http(host: str, port: int, timeout: float = 5.0, guard: ScopeGuard | None = None) -> WebService | None:
    schemes = ["https", "http"] if port in (443, 8443, 4443, 6443, 9443, 10443) else ["http", "https"]
    for scheme in schemes:
        url = f"{scheme}://{host}:{port}/" if port not in (80, 443) else f"{scheme}://{host}/"
        try:
            resp = _guarded_get(url, guard, timeout=timeout, follow_redirects=True)
            if resp.status_code < 600:
                headers = dict(resp.headers)
                title = ""
                m = re.search(r'<title[^>]*>(.*?)</title>', resp.text[:8192], re.I | re.S)
                if m:
                    title = m.group(1).strip()[:200]
                return WebService(
                    url=url,
                    status_code=resp.status_code,
                    server=headers.get("server", ""),
                    powered_by=headers.get("x-powered-by", ""),
                    headers=headers,
                    title=title,
                )
        except Exception:
            continue
    return None


# --- DNS -------------------------------------------------------------------

def resolve_dns(host: str) -> list[str]:
    try:
        results = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = sorted(set(r[4][0] for r in results))
        for ip in ips:
            logger.info("DNS %s → %s", host, ip)
        return ips
    except socket.gaierror:
        logger.warning("DNS resolution failed for %s", host)
        return []


# --- TLS -------------------------------------------------------------------

_WEAK_CIPHERS = re.compile(
    r"RC4|DES(?!-CBC3)|3DES|NULL|EXPORT|anon|MD5|RC2|IDEA|SEED",
    re.IGNORECASE,
)
_WEAK_TLS_VERSIONS = frozenset({"TLSv1", "TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"})


def _parse_cert_date(date_str: str):
    """Parse SSL cert date string → datetime. Returns None on failure."""
    from datetime import datetime as _dt
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return _dt.strptime(date_str, fmt)
        except ValueError:
            continue
    return None


def get_tls_info(host: str, port: int = 443, timeout: float = 5.0) -> TLSInfo | None:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cipher_info = ssock.cipher()
                cipher_name = cipher_info[0] if cipher_info else ""
                cipher_bits = cipher_info[2] if cipher_info else 0
                tls_version = ssock.version() or ""

                cert = ssock.getpeercert(binary_form=False)
                if not cert:
                    raw = ssock.getpeercert(binary_form=True)
                    if raw:
                        info = TLSInfo(protocol=tls_version, cipher=cipher_name, cipher_bits=cipher_bits)
                        _evaluate_tls_issues(info)
                        return info
                    return None

                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                san = []
                for type_, value in cert.get("subjectAltName", ()):
                    if type_ == "DNS":
                        san.append(value)

                not_before = cert.get("notBefore", "")
                not_after = cert.get("notAfter", "")
                days_remaining = -1
                after_dt = _parse_cert_date(not_after)
                if after_dt:
                    from datetime import datetime as _dt, timezone as _tz
                    days_remaining = (after_dt.replace(tzinfo=_tz.utc) - _dt.now(_tz.utc)).days

                subject_cn = subject.get("commonName", "")
                issuer_cn = issuer.get("organizationName", issuer.get("commonName", ""))
                self_signed = subject_cn == issuer_cn and not san

                info = TLSInfo(
                    subject=subject_cn,
                    issuer=issuer_cn,
                    not_before=not_before,
                    not_after=not_after,
                    protocol=tls_version,
                    san=san,
                    cipher=cipher_name,
                    cipher_bits=cipher_bits,
                    days_remaining=days_remaining,
                    self_signed=self_signed,
                )
                _evaluate_tls_issues(info)
                return info
    except Exception as exc:
        logger.debug("TLS info failed for %s:%d: %s", host, port, exc)
        return None


def _evaluate_tls_issues(info: TLSInfo) -> None:
    """Đánh giá các vấn đề bảo mật TLS/SSL — kế thừa Eq. 7 bài báo."""
    if info.protocol in _WEAK_TLS_VERSIONS:
        info.issues.append(f"weak_protocol:{info.protocol}")
    if info.cipher and _WEAK_CIPHERS.search(info.cipher):
        info.issues.append(f"weak_cipher:{info.cipher}")
    if info.cipher_bits > 0 and info.cipher_bits < 128:
        info.issues.append(f"short_key_length:{info.cipher_bits}bit")
    if info.days_remaining == 0:
        info.issues.append("cert_expired")
    elif 0 < info.days_remaining <= 30:
        info.issues.append(f"cert_expiring_soon:{info.days_remaining}d")
    if info.self_signed:
        info.issues.append("self_signed_cert")


def check_hsts(headers: dict[str, str]) -> dict[str, object]:
    """Kiểm tra HSTS header — kế thừa encrypted channel validation."""
    hsts = headers.get("strict-transport-security", "")
    result: dict[str, object] = {"present": bool(hsts), "header": hsts}
    if not hsts:
        result["issues"] = ["hsts_missing"]
        return result
    issues = []
    hsts_lower = hsts.lower()
    if "max-age=0" in hsts_lower:
        issues.append("hsts_max_age_zero")
    elif "max-age=" in hsts_lower:
        import re as _re
        m = _re.search(r"max-age=(\d+)", hsts_lower)
        if m and int(m.group(1)) < 15_768_000:
            issues.append(f"hsts_short_max_age:{m.group(1)}")
    if "includesubdomains" not in hsts_lower:
        issues.append("hsts_no_includesubdomains")
    result["issues"] = issues
    return result


# --- Technology detection --------------------------------------------------

def detect_technologies(body: str, headers: dict[str, str]) -> dict[str, list[str]]:
    combined = body[:50_000]
    for k, v in headers.items():
        combined += f"\n{k}: {v}"

    techs: dict[str, list[str]] = {}
    for category, name, pattern in _TECH_PATTERNS:
        if pattern.search(combined):
            techs.setdefault(category, [])
            if name not in techs[category]:
                techs[category].append(name)

    server = headers.get("server", "")
    if server:
        techs.setdefault("server", [])
        if server not in techs["server"]:
            techs["server"].insert(0, server)

    powered = headers.get("x-powered-by", "")
    if powered:
        techs.setdefault("server", [])
        if powered not in techs["server"]:
            techs["server"].append(powered)

    return techs


# --- Cookie analysis -------------------------------------------------------

def analyze_cookies(headers: dict[str, str]) -> list[CookieInfo]:
    cookies: list[CookieInfo] = []
    for key in ("set-cookie",):
        raw = headers.get(key, "")
        if not raw:
            continue
        for part in raw.split("\n"):
            if "=" not in part:
                continue
            name = part.split("=", 1)[0].strip()
            lower = part.lower()
            cookies.append(CookieInfo(
                name=name,
                secure="secure" in lower,
                httponly="httponly" in lower,
                samesite=_extract_samesite(lower),
            ))
    return cookies


def _extract_samesite(cookie_lower: str) -> str:
    m = re.search(r'samesite\s*=\s*(\w+)', cookie_lower)
    if not m:
        return ""
    val = m.group(1)
    return val.capitalize()


# --- Path discovery --------------------------------------------------------

def discover_paths(
    base_url: str,
    paths: list[str] = COMMON_PATHS,
    timeout: float = 5.0,
    max_workers: int = 10,
    delay: float = 0.05,
    guard: ScopeGuard | None = None,
) -> list[PathResult]:
    results: list[PathResult] = []

    def _probe(path: str) -> PathResult | None:
        import time as _t
        if delay > 0 and guard is None:
            _t.sleep(delay)
        url = urljoin(base_url, path)
        try:
            resp = _guarded_get(url, guard, timeout=timeout)
            if resp.status_code in (200, 201, 301, 302, 307, 308, 401, 403):
                redirect = ""
                if resp.status_code in (301, 302, 307, 308):
                    redirect = resp.headers.get("location", "")
                cl = int(resp.headers.get("content-length", len(resp.content)))
                logger.info("Path %s → %d (%d bytes)", path, resp.status_code, cl)
                return PathResult(path=path, status=resp.status_code, content_length=cl, redirect=redirect)
        except Exception:
            pass
        return None

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_probe, p): p for p in paths}
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                results.append(result)

    results.sort(key=lambda p: p.path)
    return results


_LINK_HREF_RE = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\'#?][^"\']*)', re.I)
_BACKUP_EXTS = (".bak", ".old", ".orig", ".save", ".swp", "~", ".tmp", ".copy")


def discover_paths_deep(
    base_url: str,
    paths: list[str] | None = None,
    timeout: float = 5.0,
    max_workers: int = 10,
    max_depth: int = 2,
    max_total: int = 500,
    delay: float = 0.05,
    guard: ScopeGuard | None = None,
) -> list[PathResult]:
    """Deep path analysis — kế thừa đề xuất bài báo (Section 5).

    So với discover_paths: dùng wordlist lớn hơn (DEEP_PATHS), trích link từ
    response HTML để khám phá thêm, và tự thêm biến thể backup (.bak, .old).
    """
    wordlist = paths if paths is not None else DEEP_PATHS
    visited: set[str] = set()
    results: list[PathResult] = []
    queue: list[str] = list(wordlist)

    parsed_base = urlparse(base_url)

    def _probe(path: str) -> tuple[PathResult | None, list[str]]:
        if path in visited or len(visited) >= max_total:
            return None, []
        visited.add(path)
        import time as _t
        if delay > 0 and guard is None:
            _t.sleep(delay)
        url = urljoin(base_url, path)
        try:
            resp = _guarded_get(url, guard, timeout=timeout)
        except Exception:
            return None, []
        if resp.status_code not in (200, 201, 301, 302, 307, 308, 401, 403):
            return None, []
        redirect = ""
        if resp.status_code in (301, 302, 307, 308):
            redirect = resp.headers.get("location", "")
        cl = int(resp.headers.get("content-length", len(resp.content)))
        logger.info("Deep path %s → %d (%d bytes)", path, resp.status_code, cl)
        result = PathResult(path=path, status=resp.status_code, content_length=cl, redirect=redirect)

        discovered: list[str] = []
        if resp.status_code == 200 and "text/html" in resp.headers.get("content-type", ""):
            for m in _LINK_HREF_RE.finditer(resp.text[:100_000]):
                href = m.group(1).strip()
                if href.startswith(("http://", "https://")):
                    href_parsed = urlparse(href)
                    if href_parsed.hostname != parsed_base.hostname:
                        continue
                    href = href_parsed.path
                if href.startswith("/") and href not in visited:
                    discovered.append(href)
        return result, discovered

    for depth in range(max_depth):
        batch = [p for p in queue if p not in visited]
        if not batch:
            break
        queue = []
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(_probe, p): p for p in batch}
            for future in as_completed(futures):
                result, new_paths = future.result()
                if result is not None:
                    results.append(result)
                    if result.path.endswith("/") and depth < max_depth - 1:
                        for ext in _BACKUP_EXTS:
                            candidate = result.path.rstrip("/") + ext
                            if candidate not in visited:
                                queue.append(candidate)
                queue.extend(new_paths)
        if len(visited) >= max_total:
            break

    results.sort(key=lambda p: p.path)
    return results


# --- robots.txt / sitemap.xml parser --------------------------------------

def parse_robots(base_url: str, timeout: float = 5.0, guard: ScopeGuard | None = None) -> list[str]:
    url = urljoin(base_url, "/robots.txt")
    try:
        resp = _guarded_get(url, guard, timeout=timeout)
        if resp.status_code != 200:
            return []
        paths: list[str] = []
        for line in resp.text.splitlines():
            line = line.strip()
            if line.lower().startswith(("disallow:", "allow:", "sitemap:")):
                _, _, value = line.partition(":")
                value = value.strip()
                if value and value != "/":
                    paths.append(value)
        logger.info("robots.txt: %d paths found", len(paths))
        return paths
    except Exception:
        return []


def parse_sitemap(base_url: str, timeout: float = 5.0, guard: ScopeGuard | None = None,
                  robots_paths: Iterable[str] = (), max_files: int = 20) -> list[str]:
    """Đọc sitemap, kể cả sitemap khai trong robots.txt và sitemap index (chỉ mục
    trỏ tới nhiều sitemap con, kiểu thường gặp ở web lớn)."""
    queue = deque([urljoin(base_url, "/sitemap.xml")])
    queue.extend(p for p in robots_paths if p.startswith(("http://", "https://")))
    visited: set[str] = set()
    urls: list[str] = []
    while queue and len(visited) < max_files:
        sitemap = queue.popleft()
        if sitemap in visited:
            continue
        visited.add(sitemap)
        try:
            resp = _guarded_get(sitemap, guard, timeout=timeout)
            if resp.status_code != 200:
                continue
            root = ET.fromstring(resp.text[:5_000_000])
        except Exception as e:
            logger.debug("Sitemap %s lỗi: %s", sitemap, e)
            continue
        locs = [el.text.strip() for el in root.iter()
                if el.tag.rsplit("}", 1)[-1] == "loc" and el.text]
        if root.tag.rsplit("}", 1)[-1] == "sitemapindex":
            queue.extend(locs)
        else:
            urls.extend(locs)
    logger.info("Sitemap: %d URL từ %d file", len(urls), len(visited))
    return urls[:2000]


def drop_catch_all(base_url: str, results: list[PathResult], timeout: float = 5.0,
                   guard: ScopeGuard | None = None) -> list[PathResult]:
    """Bỏ đường dẫn đoán mò trên web trả 200/redirect cho MỌI URL (soft-404, SPA).

    Hỏi thử một đường dẫn chắc chắn không có; kết quả nào giống hệt câu trả lời đó
    thì không phải trang thật."""
    try:
        resp = _guarded_get(urljoin(base_url, f"/wp-{secrets.token_hex(8)}"), guard, timeout=timeout)
        status = int(resp.status_code)
        location = resp.headers.get("location", "") if 300 <= status < 400 else ""
        length = int(resp.headers.get("content-length", len(resp.content)))
    except Exception:
        return results
    if status == 404 or status >= 500:
        return results
    tolerance = max(32, length // 50)
    kept = [r for r in results if r.path == "/" or r.status != status or r.redirect != location
            or abs(r.content_length - length) > tolerance]
    if len(kept) < len(results):
        logger.info("Web trả %d cho cả đường dẫn không tồn tại: bỏ %d kết quả đoán mò",
                    status, len(results) - len(kept))
    return kept


# --- Main recon function ---------------------------------------------------

def recon(
    target: str,
    ports: Iterable[int] = TOP_100_PORTS,
    timeout: float = 5.0,
    max_port_workers: int = 30,
    max_path_workers: int = 10,
    deep: bool = False,
    guard: ScopeGuard | None = None,
) -> ReconResult:
    """Recon sâu: từ URL hoặc domain → thông tin đầy đủ về target."""

    result = ReconResult(target=target)

    # Parse host từ URL nếu cần
    if target.startswith("http://") or target.startswith("https://"):
        parsed = urlparse(target)
        host = parsed.hostname or ""
        base_url = f"{parsed.scheme}://{parsed.netloc}"
    else:
        host = target.strip()
        base_url = ""

    if not host:
        return result

    # 1. DNS resolve
    result.ip_addresses = resolve_dns(host)

    # 2. Port scan (concurrent)
    result.ports = scan_ports(host, ports, timeout=min(timeout, 1.5), max_workers=max_port_workers)
    open_ports = [p.port for p in result.ports]

    # 3. Web service detection + fingerprint
    web_ports_open = [p for p in open_ports if p in WEB_PORTS]
    if base_url:
        ws = detect_http(host, urlparse(target).port or (443 if "https" in target else 80), timeout, guard=guard)
        if ws:
            ws.url = base_url + "/"
            result.web_services.append(ws)
            result.urls.append(ws.url)
    for port in web_ports_open:
        already = any(str(port) in w.url for w in result.web_services)
        if not already:
            ws = detect_http(host, port, timeout, guard=guard)
            if ws:
                result.web_services.append(ws)
                result.urls.append(ws.url)

    # 4. TLS info (cho HTTPS ports)
    ssl_ports = [p for p in open_ports if p in (443, 8443, 4443, 6443, 9443, 10443)]
    if ssl_ports:
        result.tls = get_tls_info(host, ssl_ports[0], timeout)
    elif base_url.startswith("https://"):
        port = urlparse(target).port or 443
        result.tls = get_tls_info(host, port, timeout)

    # 5. Technology detection + cookies (từ web service đầu tiên)
    if result.web_services:
        primary = result.web_services[0]
        body = ""
        try:
            resp = _guarded_get(primary.url, guard, timeout=timeout)
            body = resp.text[:50_000]
            all_headers = dict(resp.headers)
            result.cookies = analyze_cookies(all_headers)
        except Exception:
            all_headers = primary.headers
        result.technologies = detect_technologies(body, all_headers)

    # 6. robots.txt + sitemap.xml
    scan_base = base_url or (result.urls[0] if result.urls else "")
    if scan_base:
        result.robots_paths = parse_robots(scan_base, timeout, guard=guard)
        result.sitemap_urls = parse_sitemap(
            scan_base, timeout, guard=guard, robots_paths=result.robots_paths)

    # 7. Path discovery (concurrent) — deep mode dùng wordlist lớn + link extraction
    if scan_base:
        if deep:
            result.discovered_paths = discover_paths_deep(
                scan_base, timeout=timeout, max_workers=max_path_workers, guard=guard,
            )
        else:
            result.discovered_paths = discover_paths(
                scan_base, COMMON_PATHS, timeout, max_workers=max_path_workers, guard=guard,
            )

        result.discovered_paths = drop_catch_all(
            scan_base, result.discovered_paths, timeout, guard=guard)

    # 8. Performance measurement (Eq. 4, 5)
    if scan_base:
        result.performance = measure_performance(scan_base, sample_count=3, timeout=timeout, guard=guard)

    # 9. HSTS check (encrypted channel validation)
    if result.web_services:
        primary_headers = result.web_services[0].headers
        result.hsts = check_hsts(primary_headers)

    logger.info(
        "Recon done: %d IPs, %d open ports, %d web services, %d techs, %d paths, %d robots, %d sitemap, perf=%.1fms",
        len(result.ip_addresses), len(result.ports), len(result.web_services),
        sum(len(v) for v in result.technologies.values()),
        len(result.discovered_paths), len(result.robots_paths), len(result.sitemap_urls),
        result.performance.avg_response_ms if result.performance else 0,
    )
    return result


# --- Khám phá URL trên app đã đăng nhập (link + form điều hướng) --------------

_SAME_SHAPE_LIMIT = 5   # số URL đại diện cho mỗi dạng trang
_MAX_SCRIPTS = 40       # số file JS tối đa được tải để tìm đường dẫn
_FORM_BLOCK_RE = re.compile(r'<form\b([^>]*)>(.*?)</form>', re.I | re.S)
_INPUT_TAG_RE = re.compile(r'<input\b[^>]*>', re.I)
_BUTTON_TAG_RE = re.compile(r'<button\b[^>]*>', re.I)
_SELECT_BLOCK_RE = re.compile(r'<select\b([^>]*)>(.*?)</select>', re.I | re.S)
_OPTION_VALUE_RE = re.compile(r'<option\b[^>]*\bvalue\s*=\s*["\']([^"\']*)["\']', re.I)
_ATTR_NAME_RE = re.compile(r'\bname\s*=\s*["\']([^"\']*)["\']', re.I)
_ATTR_TYPE_RE = re.compile(r'\btype\s*=\s*["\']([^"\']*)["\']', re.I)
_ATTR_VALUE_RE = re.compile(r'\bvalue\s*=\s*["\']([^"\']*)["\']', re.I)
_ATTR_ACTION_RE = re.compile(r'\baction\s*=\s*["\']([^"\']*)["\']', re.I)
_ATTR_METHOD_RE = re.compile(r'\bmethod\s*=\s*["\']([^"\']*)["\']', re.I)

# Ô input coi là "nhập dữ liệu" → form có bất kỳ ô này thì KHÔNG tự submit (tránh ghi/xoá)
_DATA_INPUT_TYPES = {
    "text", "password", "email", "search", "url", "tel", "number", "file",
    "date", "datetime-local", "month", "week", "time", "color", "range", "image",
}
# Gợi ý thao tác ghi/xoá trong action hoặc tên form → bỏ qua cho an toàn
_MUTATION_HINT_RE = re.compile(
    r'delete|remove|create|update|save|upload|destroy|drop|logout|logoff|signout', re.I)
# Select điều khiển CẤU HÌNH (security level, ngôn ngữ, theme…) → không tự đổi
_CONFIG_SELECT_RE = re.compile(r'secur|level|lang|locale|theme|config|setting', re.I)


def _attr(tag: str, pattern: re.Pattern[str], default: str = "") -> str:
    m = pattern.search(tag)
    return m.group(1) if m else default


def _nav_form_submissions(form_attrs: str, form_body: str, page_url: str):
    """Nếu form là 'điều hướng' (chỉ có <select>/nút, không ô nhập dữ liệu, không
    gợi ý ghi/xoá) → sinh danh sách (method, action_url, data) để submit từng option.
    Trả [] nếu form không an toàn để tự submit."""
    action = _attr(form_attrs, _ATTR_ACTION_RE) or page_url
    action_url = urljoin(page_url, action)
    method = (_attr(form_attrs, _ATTR_METHOD_RE, "get") or "get").upper()

    if _MUTATION_HINT_RE.search(form_attrs) or _MUTATION_HINT_RE.search(action_url):
        return []

    # Có ô nhập dữ liệu → không phải form điều hướng → bỏ (tránh gửi dữ liệu bịa)
    for tag in _INPUT_TAG_RE.findall(form_body):
        itype = (_attr(tag, _ATTR_TYPE_RE, "text") or "text").lower()
        if itype in _DATA_INPUT_TYPES:
            return []

    selects = _SELECT_BLOCK_RE.findall(form_body)
    if not selects:
        return []  # không có select để liệt kê → giá trị thấp, bỏ

    # Field cố định: hidden input + <button name=value> (nút submit bWAPP là <button>)
    base_data: dict[str, str] = {}
    for tag in _INPUT_TAG_RE.findall(form_body):
        name = _attr(tag, _ATTR_NAME_RE)
        if name:
            base_data[name] = _attr(tag, _ATTR_VALUE_RE)
    for tag in _BUTTON_TAG_RE.findall(form_body):
        name = _attr(tag, _ATTR_NAME_RE)
        if name:
            base_data[name] = _attr(tag, _ATTR_VALUE_RE, "submit")

    # Chỉ liệt kê select ĐẦU TIÊN để tránh bùng nổ tổ hợp
    sel_attrs, sel_body = selects[0]
    sel_name = _attr(sel_attrs, _ATTR_NAME_RE)
    if not sel_name or _CONFIG_SELECT_RE.search(sel_name):
        return []  # không có tên, hoặc là select cấu hình → không tự đổi
    option_values = _OPTION_VALUE_RE.findall(sel_body)
    subs = []
    for val in option_values:
        data = dict(base_data)
        data[sel_name] = val
        subs.append((method, action_url, data))
    return subs


def discover_authenticated_urls(
    seed_urls: list[str],
    guard: "ScopeGuard",
    *,
    max_pages: int = 400,
    max_submits: int = 400,
    max_options_per_select: int = 300,
) -> list[str]:
    """Khám phá URL trên app ĐÃ đăng nhập để seed cho ZAP.

    - Trích link thật từ trang (BFS, in-scope), kể cả iframe và đường dẫn trong JS.
    - Không ghé link đăng xuất/xoá. Trang cùng dạng (/product/1, /product/2...) chỉ
      lấy vài trang đại diện, để ngân sách dành cho các dạng trang khác.
    - Submit 'form điều hướng' (chỉ có <select>/nút, KHÔNG ô nhập dữ liệu, không
      gợi ý ghi/xoá) với từng option rồi theo redirect → tìm trang chức năng ẩn
      sau dropdown/menu (vd bWAPP: chọn bug → sqli_1.php).
    An toàn (không gửi form ghi/xoá), đi qua ScopeGuard, có giới hạn. Trả URL in-scope.
    """
    if guard is None:
        return []
    discovered: set[str] = set()
    visited: set[str] = set()
    queue: deque[str] = deque()
    for u in seed_urls:
        if u and u not in queue:
            queue.append(u)
    submits = 0
    shapes = ShapeLimiter(_SAME_SHAPE_LIMIT)
    scripts_seen: set[str] = set()
    unsafe: set[str] = set()
    # Menu đã biết là điều hướng thường lặp lại trên MỌI trang (bWAPP: 159 mục);
    # gửi lại chỉ tốn ngân sách submit mà không ra trang mới.
    seen_menus: set[tuple] = set()

    def _record(url: str) -> None:
        if not url or not guard.is_in_scope(url) or url in discovered:
            return
        if is_unsafe_link(url):
            unsafe.add(url)
            return
        if not shapes.allow(url_shape(url)):
            return
        discovered.add(url)
        if url not in visited and not is_static(url):
            queue.append(url)

    while queue and len(visited) < max_pages:
        url = queue.popleft()
        if url in visited or not guard.is_in_scope(url) or is_unsafe_link(url):
            continue
        visited.add(url)
        try:
            resp = guard.request("GET", url)
        except Exception as e:
            logger.debug("Auth crawl GET %s lỗi: %s", url, e)
            continue
        final_url = str(getattr(resp, "url", url))
        if guard.is_in_scope(final_url):
            discovered.add(final_url)
        html = resp.text or ""

        page = parse_page(html, final_url)
        for link in page.links:
            _record(link)
        for link in js_endpoints("\n".join(page.inline_js), final_url):
            _record(link)
        for script in page.scripts:
            if script in scripts_seen or len(scripts_seen) >= _MAX_SCRIPTS \
                    or not guard.is_in_scope(script):
                continue
            scripts_seen.add(script)
            try:
                source = guard.request("GET", script).text or ""
            except Exception as e:
                logger.debug("Auth crawl script %s lỗi: %s", script, e)
                continue
            for link in js_endpoints(source, final_url):
                _record(link)

        for form_attrs, form_body in _FORM_BLOCK_RE.findall(html):
            if submits >= max_submits:
                break
            submissions = _nav_form_submissions(form_attrs, form_body, final_url)
            menu = tuple(tuple(sorted(data.items())) for _, _, data in submissions)
            if menu in seen_menus:
                continue
            if len(submissions) > max_options_per_select:
                logger.warning("Auth crawl: menu có %d mục, chỉ thử %d mục đầu",
                               len(submissions), max_options_per_select)
            for method, action_url, data in submissions[:max_options_per_select]:
                if submits >= max_submits:
                    break
                if not guard.is_in_scope(action_url):
                    continue
                submits += 1
                try:
                    r = guard.request(method, action_url, data=data) if method == "POST" \
                        else guard.request(method, action_url, params=data)
                    tgt = str(getattr(r, "url", action_url))
                    if guard.is_in_scope(tgt):
                        _record(tgt)
                        if urlparse(tgt).path != urlparse(action_url).path:
                            seen_menus.add(menu)
                except Exception as e:
                    logger.debug("Auth crawl submit %s lỗi: %s", action_url, e)

    if submits >= max_submits:
        logger.warning("Auth crawl: chạm trần %d form-submit, có thể còn trang chưa tìm thấy",
                       max_submits)
    if queue:
        logger.warning("Auth crawl: chạm trần %d trang, còn %d URL chưa mở (vẫn chuyển cho ZAP)",
                       max_pages, len(queue))
    if unsafe:
        logger.info("Auth crawl: không ghé %d link đăng xuất/xoá, vd %s", len(unsafe), min(unsafe))
    logger.info("Auth crawl: %d trang thăm, %d form-submit, %d URL khám phá",
                len(visited), submits, len(discovered))
    return sorted(discovered)
