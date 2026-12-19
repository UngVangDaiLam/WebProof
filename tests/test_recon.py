"""Tests cho recon module — port scan, fingerprint, tech detect, paths, TLS, DNS, cookies."""

import sys
from unittest.mock import patch, MagicMock, PropertyMock

import pytest

sys.path.insert(0, ".")

from webproof.recon import (
    tcp_check, scan_ports, detect_http, resolve_dns, get_tls_info,
    detect_technologies, analyze_cookies, discover_paths, parse_robots,
    parse_sitemap, recon, PortInfo, WebService, ReconResult,
)


# --- tcp_check / scan_ports ------------------------------------------------

class TestTcpCheck:
    def test_port_open(self):
        with patch("webproof.recon.socket.create_connection") as mock_conn:
            mock_conn.return_value.__enter__ = MagicMock()
            mock_conn.return_value.__exit__ = MagicMock()
            assert tcp_check("127.0.0.1", 80) is True

    def test_port_closed(self):
        with patch("webproof.recon.socket.create_connection", side_effect=OSError):
            assert tcp_check("127.0.0.1", 99999) is False


class TestScanPorts:
    def test_concurrent_scan_returns_open(self):
        def mock_connect(addr, timeout=1.5):
            if addr[1] in (80, 443, 3306):
                cm = MagicMock()
                cm.__enter__ = MagicMock()
                cm.__exit__ = MagicMock()
                return cm
            raise OSError("refused")

        with patch("webproof.recon.socket.create_connection", side_effect=mock_connect):
            result = scan_ports("127.0.0.1", ports=[80, 443, 3306, 9999], max_workers=4)
        ports = [p.port for p in result]
        assert 80 in ports
        assert 443 in ports
        assert 3306 in ports
        assert 9999 not in ports

    def test_service_names(self):
        def mock_connect(addr, timeout=1.5):
            cm = MagicMock()
            cm.__enter__ = MagicMock()
            cm.__exit__ = MagicMock()
            return cm

        with patch("webproof.recon.socket.create_connection", side_effect=mock_connect):
            result = scan_ports("127.0.0.1", ports=[22, 3306, 6379])
        services = {p.port: p.service for p in result}
        assert services[22] == "ssh"
        assert services[3306] == "mysql"
        assert services[6379] == "redis"


# --- detect_http -----------------------------------------------------------

class TestDetectHttp:
    def test_detects_web_service_with_title(self):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.headers = {"server": "nginx/1.24", "x-powered-by": "PHP/8.2"}
        mock_resp.text = "<html><title>DVWA Login</title></html>"
        mock_resp.content = b""
        with patch("webproof.recon.httpx.get", return_value=mock_resp):
            ws = detect_http("127.0.0.1", 8080)
        assert ws is not None
        assert ws.server == "nginx/1.24"
        assert ws.powered_by == "PHP/8.2"
        assert ws.title == "DVWA Login"

    def test_no_service_returns_none(self):
        with patch("webproof.recon.httpx.get", side_effect=Exception("refused")):
            ws = detect_http("127.0.0.1", 9999)
        assert ws is None


# --- DNS -------------------------------------------------------------------

class TestResolveDns:
    def test_resolves_host(self):
        fake = [(2, 1, 6, '', ('1.2.3.4', 80)), (10, 1, 6, '', ('::1', 80, 0, 0))]
        with patch("webproof.recon.socket.getaddrinfo", return_value=fake):
            ips = resolve_dns("test.local")
        assert "1.2.3.4" in ips
        assert "::1" in ips

    def test_failed_dns_returns_empty(self):
        import socket
        with patch("webproof.recon.socket.getaddrinfo", side_effect=socket.gaierror):
            assert resolve_dns("nonexistent.invalid") == []


# --- TLS -------------------------------------------------------------------

class TestGetTlsInfo:
    def test_extracts_cert_info(self):
        mock_cert = {
            "subject": ((("commonName", "test.local"),),),
            "issuer": ((("organizationName", "Let's Encrypt"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Apr  1 00:00:00 2026 GMT",
            "subjectAltName": (("DNS", "test.local"), ("DNS", "*.test.local")),
        }
        mock_ssock = MagicMock()
        mock_ssock.getpeercert.return_value = mock_cert
        mock_ssock.version.return_value = "TLSv1.3"
        mock_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_ssock.__enter__ = MagicMock(return_value=mock_ssock)
        mock_ssock.__exit__ = MagicMock()

        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock()

        with patch("webproof.recon.socket.create_connection", return_value=mock_sock):
            with patch("webproof.recon.ssl.create_default_context") as mock_ctx:
                mock_ctx.return_value.wrap_socket.return_value = mock_ssock
                tls = get_tls_info("test.local", 443)

        assert tls is not None
        assert tls.subject == "test.local"
        assert tls.issuer == "Let's Encrypt"
        assert tls.protocol == "TLSv1.3"
        assert "*.test.local" in tls.san
        assert tls.cipher == "TLS_AES_256_GCM_SHA384"
        assert tls.cipher_bits == 256
        assert not tls.self_signed
        assert tls.issues == []

    def test_detects_weak_tls_version(self):
        mock_cert = {
            "subject": ((("commonName", "weak.local"),),),
            "issuer": ((("organizationName", "CA"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Dec 31 00:00:00 2026 GMT",
            "subjectAltName": (("DNS", "weak.local"),),
        }
        mock_ssock = MagicMock()
        mock_ssock.getpeercert.return_value = mock_cert
        mock_ssock.version.return_value = "TLSv1"
        mock_ssock.cipher.return_value = ("RC4-SHA", "TLSv1", 128)
        mock_ssock.__enter__ = MagicMock(return_value=mock_ssock)
        mock_ssock.__exit__ = MagicMock()

        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock()

        with patch("webproof.recon.socket.create_connection", return_value=mock_sock):
            with patch("webproof.recon.ssl.create_default_context") as mock_ctx:
                mock_ctx.return_value.wrap_socket.return_value = mock_ssock
                tls = get_tls_info("weak.local", 443)

        assert tls is not None
        assert "weak_protocol:TLSv1" in tls.issues
        assert any("weak_cipher" in i for i in tls.issues)

    def test_detects_self_signed(self):
        mock_cert = {
            "subject": ((("commonName", "self.local"),),),
            "issuer": ((("commonName", "self.local"),),),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Dec 31 00:00:00 2026 GMT",
            "subjectAltName": (),
        }
        mock_ssock = MagicMock()
        mock_ssock.getpeercert.return_value = mock_cert
        mock_ssock.version.return_value = "TLSv1.2"
        mock_ssock.cipher.return_value = ("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256)
        mock_ssock.__enter__ = MagicMock(return_value=mock_ssock)
        mock_ssock.__exit__ = MagicMock()

        mock_sock = MagicMock()
        mock_sock.__enter__ = MagicMock(return_value=mock_sock)
        mock_sock.__exit__ = MagicMock()

        with patch("webproof.recon.socket.create_connection", return_value=mock_sock):
            with patch("webproof.recon.ssl.create_default_context") as mock_ctx:
                mock_ctx.return_value.wrap_socket.return_value = mock_ssock
                tls = get_tls_info("self.local", 443)

        assert tls is not None
        assert tls.self_signed is True
        assert "self_signed_cert" in tls.issues


class TestCheckHsts:
    def test_missing_hsts(self):
        from webproof.recon import check_hsts
        result = check_hsts({})
        assert result["present"] is False
        assert "hsts_missing" in result["issues"]

    def test_valid_hsts(self):
        from webproof.recon import check_hsts
        result = check_hsts({"strict-transport-security": "max-age=31536000; includeSubDomains"})
        assert result["present"] is True
        assert result["issues"] == []

    def test_short_max_age(self):
        from webproof.recon import check_hsts
        result = check_hsts({"strict-transport-security": "max-age=3600"})
        assert result["present"] is True
        assert any("hsts_short_max_age" in i for i in result["issues"])
        assert any("hsts_no_includesubdomains" in i for i in result["issues"])


# --- Technology detection --------------------------------------------------

class TestDetectTechnologies:
    def test_detects_wordpress(self):
        body = '<link href="/wp-content/themes/theme/style.css">'
        techs = detect_technologies(body, {})
        assert "WordPress" in techs.get("cms", [])

    def test_detects_server_header(self):
        techs = detect_technologies("", {"server": "Apache/2.4.52", "x-powered-by": "PHP/8.1"})
        assert "Apache/2.4.52" in techs.get("server", [])
        assert "PHP/8.1" in techs.get("server", [])

    def test_detects_react(self):
        body = '<div data-reactroot="" id="app"></div>'
        techs = detect_technologies(body, {})
        assert "React" in techs.get("frontend", [])

    def test_detects_django(self):
        body = '<input type="hidden" name="csrfmiddlewaretoken" value="abc123">'
        techs = detect_technologies(body, {})
        assert "Django" in techs.get("framework", [])

    def test_no_match_returns_empty(self):
        techs = detect_technologies("<html><body>Hello</body></html>", {})
        assert techs == {}


# --- Cookie analysis -------------------------------------------------------

class TestAnalyzeCookies:
    def test_parses_cookie_flags(self):
        headers = {"set-cookie": "sid=abc123; Secure; HttpOnly; SameSite=Strict"}
        cookies = analyze_cookies(headers)
        assert len(cookies) == 1
        assert cookies[0].name == "sid"
        assert cookies[0].secure is True
        assert cookies[0].httponly is True
        assert cookies[0].samesite == "Strict"

    def test_insecure_cookie(self):
        headers = {"set-cookie": "token=xyz; Path=/"}
        cookies = analyze_cookies(headers)
        assert len(cookies) == 1
        assert cookies[0].secure is False
        assert cookies[0].httponly is False


# --- Path discovery --------------------------------------------------------

class TestDiscoverPaths:
    def test_finds_existing_paths(self):
        def mock_get(url, **kw):
            resp = MagicMock()
            if "/robots.txt" in url or "/admin" in url:
                resp.status_code = 200
                resp.headers = {"content-length": "100"}
                resp.content = b"x" * 100
            else:
                resp.status_code = 404
                resp.headers = {}
                resp.content = b""
            return resp

        with patch("webproof.recon.httpx.get", side_effect=mock_get):
            results = discover_paths("http://test.local", ["/robots.txt", "/admin", "/nonexist"])
        found = [r.path for r in results]
        assert "/robots.txt" in found
        assert "/admin" in found
        assert "/nonexist" not in found

    def test_records_redirect(self):
        resp = MagicMock()
        resp.status_code = 301
        resp.headers = {"location": "/admin/login", "content-length": "0"}
        resp.content = b""
        with patch("webproof.recon.httpx.get", return_value=resp):
            results = discover_paths("http://test.local", ["/admin"])
        assert results[0].redirect == "/admin/login"


# --- robots.txt / sitemap.xml ---------------------------------------------

class TestParseRobots:
    def test_extracts_paths(self):
        resp = MagicMock()
        resp.status_code = 200
        resp.text = "User-agent: *\nDisallow: /admin/\nDisallow: /private/\nAllow: /public/\n"
        with patch("webproof.recon.httpx.get", return_value=resp):
            paths = parse_robots("http://test.local")
        assert "/admin/" in paths
        assert "/private/" in paths
        assert "/public/" in paths

    def test_404_returns_empty(self):
        resp = MagicMock()
        resp.status_code = 404
        with patch("webproof.recon.httpx.get", return_value=resp):
            assert parse_robots("http://test.local") == []


class TestParseSitemap:
    def test_extracts_urls(self):
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
          <url><loc>http://test.local/page1</loc></url>
          <url><loc>http://test.local/page2</loc></url>
        </urlset>"""
        resp = MagicMock()
        resp.status_code = 200
        resp.text = xml
        with patch("webproof.recon.httpx.get", return_value=resp):
            urls = parse_sitemap("http://test.local")
        assert "http://test.local/page1" in urls
        assert "http://test.local/page2" in urls


# --- Main recon function --------------------------------------------------

class TestRecon:
    def test_url_input_does_full_recon(self):
        with patch("webproof.recon.resolve_dns", return_value=["127.0.0.1"]):
            with patch("webproof.recon.scan_ports", return_value=[PortInfo(80, "open", "http")]):
                with patch("webproof.recon.detect_http", return_value=WebService(url="http://test.local/", status_code=200, server="nginx")):
                    with patch("webproof.recon.httpx.get") as mock_get:
                        mock_resp = MagicMock()
                        mock_resp.text = "<html><head><title>Test</title></head></html>"
                        mock_resp.headers = {"server": "nginx"}
                        mock_get.return_value = mock_resp
                        with patch("webproof.recon.parse_robots", return_value=["/secret/"]):
                            with patch("webproof.recon.parse_sitemap", return_value=["http://test.local/page1"]):
                                with patch("webproof.recon.discover_paths", return_value=[]):
                                    result = recon("http://test.local", ports=[80])
        assert result.target == "http://test.local"
        assert "127.0.0.1" in result.ip_addresses
        assert result.robots_paths == ["/secret/"]
        assert result.sitemap_urls == ["http://test.local/page1"]

    def test_recon_result_to_dict(self):
        r = ReconResult(target="http://test.local", ip_addresses=["1.2.3.4"])
        d = r.to_dict()
        assert d["target"] == "http://test.local"
        assert d["ip_addresses"] == ["1.2.3.4"]
        assert d["tls"] is None
