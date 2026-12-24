import httpx
from urllib.parse import unquote

from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint
from webproof.verifier import Verifier


def _point(method="GET"):
    return InjectionPoint(
        url="http://127.0.0.1:8080/item",
        method=method,
        param="id",
        params={"id": "1", "view": "full"},
        source="webproof-detector",
    )


def _finding(check_id):
    return Finding(
        vuln_type="SQL Injection" if check_id == "sqli" else "Cross-Site Scripting",
        subtype="error-based" if check_id == "sqli" else "reflected",
        check_id=check_id,
        url="http://127.0.0.1:8080/item",
        method="GET",
        param="id",
        payload="'",
        status="suspected",
        severity="",
        evidence="signal",
        source="webproof-detector",
        detected_at="2026-12-17T00:00:00+00:00",
    )


def _guard(handler):
    return ScopeGuard(
        ["127.0.0.1:8080"],
        rate_limit=1000,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )


def _union_cell(value: str) -> str | None:
    """Mô phỏng DB thật: UNION chạy xong thì trang chứa GIÁ TRỊ cột, không chứa payload."""
    if "UNION SELECT" not in value:
        return None
    cols = value.split("SELECT", 1)[1].split("--")[0].split("#")[0].strip()
    for col in (c.strip().strip("'") for c in cols.split(",")):
        if col.startswith("WPUNION_"):
            return col
    return None


def test_sqli_union_marker_is_verified():
    def handler(request):
        cell = _union_cell(request.url.params.get("id", ""))
        if cell:
            return httpx.Response(200, text="<td>%s</td>" % cell)
        return httpx.Response(200, text="ordinary")

    finding = _finding("sqli")
    result = Verifier(_guard(handler), max_union_columns=1).verify(finding, _point())
    assert result == "verified"
    assert finding.status == "verified"
    assert finding.verification["oracle"] == "unique-marker-in-response"


def test_sqli_union_marker_at_second_column():
    """Union oracle tìm thấy marker ở cột thứ 2 khi cột 1 bị ép kiểu."""
    def handler(request):
        value = request.url.params.get("id", "")
        if "UNION" in value and "SELECT" in value:
            parts = value.split("SELECT", 1)[1].split("--")[0].split("#")[0].strip()
            cols = [c.strip().strip("'") for c in parts.split(",")]
            if len(cols) >= 2 and cols[0] == "NULL" and "WPUNION_" in cols[1]:
                return httpx.Response(200, text=cols[1])
        return httpx.Response(200, text="ordinary")

    finding = _finding("sqli")
    result = Verifier(_guard(handler), max_union_columns=3).verify(finding, _point())
    assert result == "verified"
    assert finding.verification["marker_position"] == 1
    assert finding.verification["columns"] == 2


def test_sqli_union_hash_comment_template():
    """Union oracle sử dụng template với # comment (MySQL)."""
    def handler(request):
        value = request.url.params.get("id", "")
        cell = _union_cell(value) if value.rstrip().endswith("#") else None
        if cell:
            return httpx.Response(200, text="<td>%s</td>" % cell)
        return httpx.Response(200, text="ordinary")

    finding = _finding("sqli")
    result = Verifier(_guard(handler), max_union_columns=1).verify(finding, _point())
    assert result == "verified"
    assert "#" in finding.verification["template"]


def test_sqli_boolean_difference_is_verified_after_union_fails():
    def handler(request):
        value = request.url.params.get("id", "")
        if "1=1" in value:
            return httpx.Response(200, text="item exists")
        if "1=2" in value:
            return httpx.Response(200, text="item missing")
        return httpx.Response(200, text="ordinary")

    finding = _finding("sqli")
    result = Verifier(_guard(handler), max_union_columns=1).verify(finding, _point())
    assert result == "verified"
    assert finding.verification["method"] == "boolean-differential"


def test_sqli_without_oracle_is_unconfirmed():
    finding = _finding("sqli")
    result = Verifier(
        _guard(lambda request: httpx.Response(200, text="same")),
        max_union_columns=1,
        boolean_repetitions=1,
    ).verify(finding, _point())
    assert result == "unconfirmed"


class _FakeDriver:
    def __init__(self, observed):
        self.observed = observed
        self.loaded = None
        self.closed = False

    def get(self, url):
        self.loaded = url

    def execute_script(self, script):
        return self.observed

    def quit(self):
        self.closed = True


class _FakeField:
    def clear(self):
        pass

    def send_keys(self, value):
        self.value = value

    def submit(self):
        pass


def test_xss_requires_browser_execution():
    driver = _FakeDriver(None)
    finding = _finding("xss")
    result = Verifier(_guard(lambda request: httpx.Response(200)), browser_factory=lambda: driver).verify(
        finding, _point()
    )
    assert result == "unconfirmed"
    assert driver.closed
    assert "WPXSS_" in unquote(driver.loaded)


def test_xss_browser_nonce_is_verified():
    holder = {}

    class Driver(_FakeDriver):
        def execute_script(self, script):
            decoded = unquote(self.loaded)
            nonce = decoded.split("window.__webproof_xss_nonce='")[1].split("'")[0]
            holder["nonce"] = nonce
            return nonce

    driver = Driver(None)
    finding = _finding("xss")
    result = Verifier(_guard(lambda request: httpx.Response(200)), browser_factory=lambda: driver).verify(
        finding, _point()
    )
    assert result == "verified"
    assert finding.verification["oracle"] == "window-nonce-equals"


def test_xss_post_uses_form_field():
    class PostDriver(_FakeDriver):
        def find_element(self, by, value):
            assert by == "name" and value == "id"
            return _FakeField()

        def execute_script(self, script):
            return "never"

    finding = _finding("xss")
    result = Verifier(
        _guard(lambda request: httpx.Response(200)),
        browser_factory=lambda: PostDriver(None),
    ).verify(finding, _point("POST"))
    assert result == "unconfirmed"


def test_xss_post_select_field_not_fillable():
    # Field POST dạng <select> không nhận payload script → bỏ qua gọn (không crash).
    class SelectField:
        tag_name = "select"

    class SelectDriver(_FakeDriver):
        def find_element(self, by, value):
            return SelectField()

    finding = _finding("xss")
    result = Verifier(
        _guard(lambda request: httpx.Response(200)),
        browser_factory=lambda: SelectDriver(None),
    ).verify(finding, _point("POST"))
    assert result == "unconfirmed"
    assert finding.verification["oracle"] == "field-not-fillable"


def test_xss_post_hidden_field_js_fallback_verified():
    # Field hidden/readonly → send_keys ném InvalidElementStateException → fallback JS
    # set value + submit; nonce vẫn chạy → verified.
    holder = {}

    class HiddenField:
        tag_name = "input"

        def clear(self):
            pass

        def send_keys(self, value):
            raise Exception("invalid element state: element not interactable")

        def submit(self):
            pass

    class JsDriver(_FakeDriver):
        def find_element(self, by, value):
            return HiddenField()

        def execute_script(self, script, *args):
            if args:  # lần set value: trích nonce từ payload
                payload = args[1]
                holder["nonce"] = payload.split("window.__webproof_xss_nonce=")[1].split("</script>")[0].strip("'")
                return None
            return holder.get("nonce")  # lần đọc window

    finding = _finding("xss")
    result = Verifier(
        _guard(lambda request: httpx.Response(200)),
        browser_factory=lambda: JsDriver(None),
    ).verify(finding, _point("POST"))
    assert result == "verified"


def test_sqli_union_echo_only_is_not_verified():
    """Trang chỉ in lại tham số KHÔNG phải SQLi: nonce nằm sẵn trong payload.

    Lần quét 24/12/2026 báo nhầm SQLi trên các trang chuyển hướng vì lý do này.
    """
    def handler(request):
        value = request.url.params.get("id", "")
        return httpx.Response(200, text="<p>Khong tim thay: %s</p>" % value)

    finding = _finding("sqli")
    result = Verifier(_guard(handler), max_union_columns=1).verify(finding, _point())
    assert result == "unconfirmed"
    assert finding.status == "unconfirmed"


def test_rfi_echo_only_is_not_verified():
    """data:// URI bị in lại không phải là file được include."""
    def handler(request):
        return httpx.Response(200, text="<p>%s</p>" % request.url.params.get("id", ""))

    finding = _finding("sqli")
    finding.check_id = "rfi"
    assert Verifier(_guard(handler)).verify(finding, _point()) == "unconfirmed"
