"""Chặn các lớp false positive đo được từ lần quét 24/12/2026 (chế độ full, 161 điểm).

Ba lỗi: oracle chỉ tìm nonce trong body nên trang phản chiếu payload bị báo nhầm;
IDOR coi "đổi giá trị thì trang đổi" là lỗ hổng; điểm chèn trùng giữa các nguồn.
"""

import html
from urllib.parse import quote

import pytest

from webproof.models import InjectionPoint
from webproof.scan_helpers import marker_beyond_echo
from webproof.url_discovery import SITE_WIDE_SOURCE, is_object_reference
from webproof.verifier import Verifier
from webproof.zap_client import _dedupe_across_sources

NONCE = "WPUNION_abc123"
UNION = "' UNION SELECT '%s'-- " % NONCE
RFI = "data://text/plain,WPRFI_xy"


APACHE_404 = ("<p>The requested URL /' UNION SELECT '%s' was not found "
              "on this server.</p>" % NONCE)


@pytest.mark.parametrize("body,expected", [
    (APACHE_404, False),                                   # trang 404 in lại đường dẫn
    ("<p>Không tìm thấy: %s</p>" % UNION, False),          # đội payload nguyên văn
    ("<p>%s</p>" % html.escape(UNION), False),             # đội payload đã escape
    ('<a href="/x?q=%s">' % quote(UNION), False),          # payload nằm trong href
    ("<td>%s</td>" % NONCE, True),                         # DB thật trả về ô dữ liệu
    ("<p>%s</p><td>%s</td>" % (UNION, NONCE), True),       # vừa phản chiếu vừa tiêm thật
])
def test_marker_beyond_echo(body, expected):
    assert marker_beyond_echo(body, NONCE, UNION) is expected


def test_rfi_reflection_is_not_inclusion():
    assert marker_beyond_echo("<p>%s</p>" % RFI, "WPRFI_xy", RFI) is False
    assert marker_beyond_echo("<p>WPRFI_xy</p>", "WPRFI_xy", RFI) is True


@pytest.mark.parametrize("value,hit", [
    ("7", True), ("0", True), ("99999", True), ("250", True),
    ("550e8400-e29b-41d4-a716-446655440000", True),
    ("5f4dcc3b5aa765d61d8327deb882cf99", True), ("ORD-1234", True),
    ("", False), ("ZAP", False), ("sci-fi", False), ("test", False), ("en", False),
    ("documents", False), ("Date()", False), ("portal.php", False),
    ("http://itsecgames.blogspot.com", False), ("documents/bWAPP_intro.pdf", False),
])
def test_is_object_reference(value, hit):
    """57/74 phát hiện IDOR của lần quét đó có giá trị gốc không phải mã định danh."""
    assert is_object_reference(value) is hit


class _Detector:
    """Chỉ đủ để chạy _detect_idor mà không cần mạng."""

    from webproof.scanner import Detector as _D
    _detect_idor = _D._detect_idor

    def __init__(self):
        self.session = object()
        self.idor_probes = ["1", "0", "99999"]
        self.called = False

    def _baseline(self, ip):
        self.called = True
        raise AssertionError("không được gửi request cho điểm bị loại")


def test_idor_skips_values_that_are_not_object_references():
    d = _Detector()
    ip = InjectionPoint("http://t/x.php", "GET", "title", {"title": "ZAP"}, "url-query")
    assert d._detect_idor(ip) == []
    assert d.called is False


def test_idor_skips_site_wide_navigation_params():
    d = _Detector()
    ip = InjectionPoint("http://t/x.php", "GET", "bug", {"bug": "0"}, SITE_WIDE_SOURCE)
    assert d._detect_idor(ip) == []
    assert d.called is False


def test_dedupe_keeps_richest_point_across_sources():
    points = [
        InjectionPoint("http://a/x", "GET", "q", {"q": "1", "r": "2"}, "url-query"),
        InjectionPoint("http://a/x", "GET", "q", {"q": "1"}, "direct-scrape"),
    ]
    out = _dedupe_across_sources(points)
    assert len(out) == 1
    assert out[0].source == "url-query" and len(out[0].params) == 2


def test_dedupe_keeps_real_query_variants_from_one_source():
    """index.php?page=news&id=1 và ?page=user&id=1 là hai trang khác nhau."""
    points = [
        InjectionPoint("http://a/i", "GET", "id", {"page": "news", "id": "1"}, "url-query"),
        InjectionPoint("http://a/i", "GET", "id", {"page": "user", "id": "1"}, "url-query"),
    ]
    assert len(_dedupe_across_sources(points)) == 2


def test_report_drops_duplicate_findings():
    from webproof.reporter import _dedupe_findings

    class F:
        def __init__(self, shot):
            self.url, self.method, self.param = "http://a/x", "GET", "q"
            self.check_id, self.payload, self.status = "sqli", "'", "verified"
            self.screenshot = shot

    out = _dedupe_findings([F(None), F("shot.png")])
    assert len(out) == 1 and out[0].screenshot == "shot.png"


def test_union_marker_from_error_page_is_not_sqli():
    """Trang chuyển hướng → verifier đi theo → 404 của Apache in lại đường dẫn.

    Tái hiện ngày 24/12/2026 trên unvalidated_redir_fwd_1.php: 3/28 phát hiện
    "đã xác minh" dựa trên trang lỗi này. Trang 404 cắt phần sau dấu '#' nên cách so
    nguyên chuỗi payload bị trượt — phải so theo ngữ cảnh đứng trước marker.
    """
    assert marker_beyond_echo(APACHE_404, NONCE, UNION) is False


def test_union_oracle_requires_status_200():
    """Marker trong trang 4xx là do web server in lại, không phải kết quả truy vấn."""
    import httpx

    from webproof.http_client import ScopeGuard
    from webproof.models import Finding

    def handler(request):
        value = request.url.params.get("id", "")
        if "UNION SELECT" in value:
            # Trang lỗi có chứa marker, nhưng ở vị trí không phải payload in lại.
            return httpx.Response(404, text="<td>%s</td>" % NONCE.split("_")[0])
        return httpx.Response(200, text="ordinary")

    guard = ScopeGuard(["t.test"], rate_limit=1000,
                       transport=httpx.MockTransport(handler), sleep=lambda _: None)
    finding = Finding(vuln_type="SQL Injection", subtype="error-based", check_id="sqli",
                      url="http://t.test/item", method="GET", param="id", payload="'",
                      status="suspected", severity="", evidence="signal", source="webproof-detector",
                      detected_at="2026-12-24T00:00:00+00:00")
    ip = InjectionPoint("http://t.test/item", "GET", "id", {"id": "1"}, "url-query")
    assert Verifier(guard, max_union_columns=1).verify(finding, ip) == "unconfirmed"
    guard.close()


def test_union_marker_in_sql_error_page_http200_is_not_sqli():
    """bWAPP trả HTTP 200 kèm lỗi cú pháp SQL inline, câu lỗi chứa nonce ở vị trí KHÁC
    chỗ payload in lại → marker_beyond_echo=True nhưng KHÔNG phải UNION chạy.

    Tái hiện 7 ca SQLi 'verified' sai trên bWAPP (26/12). Chỉ bộ lọc _SQL_ERROR_RE mới
    chặn được ca này (status vẫn 200, marker vẫn beyond-echo).
    """
    import re as _re
    import httpx

    from webproof.http_client import ScopeGuard
    from webproof.models import Finding

    def handler(request):
        value = request.url.params.get("id", "")
        m = _re.search(r"WPUNION_[0-9a-f]+", value)
        if m:
            nonce = m.group(0)
            # Nonce đứng sau "near '" — ngữ cảnh khác chỗ echo ("SELECT '") → beyond-echo.
            return httpx.Response(200, text=(
                "Error: You have an error in your SQL syntax; check the manual that "
                "corresponds to your MariaDB server version for the right syntax to use "
                "near '%s'-- ' at line 1" % nonce))
        return httpx.Response(200, text="ordinary page")

    guard = ScopeGuard(["t.test"], rate_limit=1000,
                       transport=httpx.MockTransport(handler), sleep=lambda _: None)
    finding = Finding(vuln_type="SQL Injection", subtype="union-based", check_id="sqli",
                      url="http://t.test/item", method="GET", param="id", payload="'",
                      status="suspected", severity="", evidence="signal", source="webproof-detector",
                      detected_at="2026-12-26T00:00:00+00:00")
    ip = InjectionPoint("http://t.test/item", "GET", "id", {"id": "1"}, "url-query")
    assert Verifier(guard, max_union_columns=1).verify(finding, ip) == "unconfirmed"
    guard.close()


def test_ssrf_signature_inside_the_probe_is_not_ssrf():
    """'instance-id' là MỘT PHẦN của probe metadata AWS, nên trang in lại là đủ khớp.

    Lần quét 24/12/2026 báo 30 ca SSRF trên các ô text (firstname, title, movie...).
    """
    probe = "http://169.254.169.254/latest/meta-data/instance-id"
    echoed = "<p>%s??? Sorry, we don't have it</p>" % probe
    mysql_error = "near '://169.254.169.254/latest/meta-data/instance-id' at line 1"
    real = '{"instance-id": "i-0abc123"}'

    assert marker_beyond_echo(echoed, "instance-id", probe) is False
    assert marker_beyond_echo(mysql_error, "instance-id", probe) is False
    assert marker_beyond_echo(real, "instance-id", probe) is True


def test_nosqli_not_reported_when_backend_is_sql():
    """param[$ne]= biến giá trị thành mảng trong PHP: mọi app PHP đều đổi phản hồi."""
    from webproof.scanner import Detector

    assert Detector._SQL_ENGINE_RE.search("You have an error in your SQL syntax")
    assert Detector._SQL_ENGINE_RE.search("MySQL server version for the right syntax")
    assert not Detector._SQL_ENGINE_RE.search("MongoDB operator error")


def test_site_wide_config_issue_is_one_finding():
    """Thiếu x-content-type-options là MỘT việc phải sửa ở máy chủ, không phải 79 việc."""
    from webproof.reporter import _collapse_site_wide

    class F:
        def __init__(self, url, check_id="security-headers"):
            self.url, self.check_id = url, check_id
            self.subtype, self.payload = "missing-header", "x-content-type-options"
            self.evidence = "missing security header: x-content-type-options"

    pages = [F("http://t/p%d.php" % i) for i in range(79)]
    real = F("http://t/x.php", check_id="sqli")
    out = _collapse_site_wide(pages + [real])

    assert len(out) == 2                       # 1 mục cấu hình + 1 lỗi thật
    assert "ảnh hưởng 79 trang" in out[0].evidence
    assert out[1] is real                      # check khác không bị gộp


def test_rfi_uses_base64_so_reflection_cannot_pass():
    """Trang lưu-rồi-hiển-thị in lại y nguyên dữ liệu; base64 mới phân biệt được."""
    import base64 as _b64

    import httpx

    from webproof.http_client import ScopeGuard
    from webproof.models import Finding

    seen = {}

    def reflect(request):
        value = request.url.params.get("id", "")
        seen["payload"] = value
        # Phản chiếu y nguyên, kể cả render HTML không escape.
        return httpx.Response(200, text="<td>%s</td>" % value)

    guard = ScopeGuard(["t.test"], rate_limit=1000,
                       transport=httpx.MockTransport(reflect), sleep=lambda _: None)
    finding = Finding(vuln_type="Remote File Inclusion", subtype="remote", check_id="rfi",
                      url="http://t.test/p", method="GET", param="id", payload="http://x",
                      status="suspected", severity="", evidence="s", source="webproof-detector",
                      detected_at="2026-12-24T00:00:00+00:00")
    ip = InjectionPoint("http://t.test/p", "GET", "id", {"id": "1"}, "url-query")
    assert Verifier(guard).verify(finding, ip) == "unconfirmed"
    assert ";base64," in seen["payload"]          # payload mã hoá, không để nonce trần
    assert "WPRFI_" not in seen["payload"]
    guard.close()


def test_rfi_verified_when_server_decodes_the_data_uri():
    """Server nạp data URI thật thì nonce dạng chữ mới hiện ra."""
    import base64 as _b64

    import httpx

    from webproof.http_client import ScopeGuard
    from webproof.models import Finding

    def include(request):
        value = request.url.params.get("id", "")
        if ";base64," in value:
            decoded = _b64.b64decode(value.split(";base64,", 1)[1]).decode()
            return httpx.Response(200, text="<p>%s</p>" % decoded)
        return httpx.Response(200, text="ordinary")

    guard = ScopeGuard(["t.test"], rate_limit=1000,
                       transport=httpx.MockTransport(include), sleep=lambda _: None)
    finding = Finding(vuln_type="Remote File Inclusion", subtype="remote", check_id="rfi",
                      url="http://t.test/p", method="GET", param="id", payload="http://x",
                      status="suspected", severity="", evidence="s", source="webproof-detector",
                      detected_at="2026-12-24T00:00:00+00:00")
    ip = InjectionPoint("http://t.test/p", "GET", "id", {"id": "1"}, "url-query")
    assert Verifier(guard).verify(finding, ip) == "verified"
    guard.close()
