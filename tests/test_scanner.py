import httpx

from webproof.http_client import ScopeGuard
from webproof.models import InjectionPoint
from webproof.scanner import Detector


def _guard(handler):
    return ScopeGuard(
        ["127.0.0.1:8080"],
        rate_limit=1000,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
    )


def _point(method="GET"):
    return InjectionPoint(
        url="http://127.0.0.1:8080/search",
        method=method,
        param="q",
        params={"q": "hello", "page": "1"},
        source="zap-spider",
    )


def test_sqli_detector_creates_suspected_on_db_error():
    def handler(request):
        value = request.url.params.get("q", "")
        if value == "hello":
            return httpx.Response(200, text="normal result")
        return httpx.Response(500, text="You have an error in your SQL syntax")

    guard = _guard(handler)
    findings = Detector(guard, ["sqli"]).find_candidates(_point())

    assert len(findings) == 1
    assert findings[0].check_id == "sqli"
    assert findings[0].status == "suspected"
    assert findings[0].source == "webproof-detector"
    assert guard.requests_sent >= 2  # baseline + first probe (+ heuristic)


def test_xss_detector_only_reports_reflected_marker():
    def handler(request):
        value = request.url.params.get("q", "")
        return httpx.Response(200, text=f"echo: {value}")

    guard = _guard(handler)
    findings = Detector(guard, ["xss"]).find_candidates(_point())

    assert len(findings) == 1
    assert findings[0].check_id == "xss"
    assert findings[0].status == "suspected"
    assert findings[0].payload.startswith("WPXSS_")


def test_xss_detector_does_not_report_escaped_or_missing_marker():
    def handler(request):
        return httpx.Response(200, text="no user input reflected")

    guard = _guard(handler)
    assert Detector(guard, ["xss"]).find_candidates(_point()) == []


def test_post_detector_uses_form_data():
    def handler(request):
        body = request.content.decode()
        if "q=hello" in body:
            return httpx.Response(200, text="normal")
        return httpx.Response(200, text="You have an error in your SQL syntax")

    guard = _guard(handler)
    findings = Detector(guard, ["sqli"]).find_candidates(_point("POST"))
    assert findings and findings[0].status == "suspected"


def test_detector_does_not_bypass_scope_guard():
    ip = InjectionPoint(
        url="http://evil.test/search",
        method="GET",
        param="q",
        params={"q": "hello"},
        source="webproof-detector",
    )
    guard = _guard(lambda request: httpx.Response(200, text="never"))

    from webproof.http_client import OutOfScopeError

    try:
        Detector(guard, ["xss"]).find_candidates(ip)
    except OutOfScopeError:
        pass
    else:
        raise AssertionError("detector must propagate ScopeGuard rejection")
    assert guard.requests_sent == 0


def test_detector_uses_only_filtered_payload_file(tmp_path):
    (tmp_path / "sqli.txt").write_text("safe-probe\nDROP TABLE users\n", encoding="utf-8")
    guard = _guard(lambda request: httpx.Response(200, text="same"))
    detector = Detector(guard, ["sqli"], payload_root=str(tmp_path))
    assert "safe-probe" in detector.sql_probes
    assert all("DROP" not in probe for probe in detector.sql_probes)


def test_evasion_extends_probe_lists():
    guard = _guard(lambda request: httpx.Response(200, text="ok"))
    normal = Detector(guard, ["sqli"], use_evasion=False)
    evasion = Detector(guard, ["sqli"], use_evasion=True)
    assert len(evasion.sql_probes) > len(normal.sql_probes)


def test_fuzzer_extends_probe_lists():
    guard = _guard(lambda request: httpx.Response(200, text="ok"))
    normal = Detector(guard, ["sqli"], use_fuzzer=False)
    fuzzed = Detector(guard, ["sqli"], use_fuzzer=True)
    assert len(fuzzed.sql_probes) > len(normal.sql_probes)


# --- Oracle boolean-blind (fallback khi error-based bị chặn / lỗi bị ẩn) ---

_NORMAL_PAGE = "<html><body>" + ("<tr><td>movie row</td></tr>" * 40) + "</body></html>"
_FALSE_PAGE = "<html><body>no match</body></html>"


def test_sqli_boolean_blind_detected_when_errors_suppressed():
    """Param numeric injectable nhưng KHÔNG lộ lỗi SQL: error-based thất bại,
    oracle boolean-pair phải bắt được qua chênh lệch TRUE/FALSE ổn định."""
    def handler(request):
        v = request.url.params.get("q", "").lower()
        # Chỉ điều kiện luôn-sai (của oracle, neo theo base_val="hello") đổi kết quả.
        if "hello and 1=2" in v or 'hello\' and \'1\'=\'2' in v:
            return httpx.Response(200, text=_FALSE_PAGE)
        # baseline, mọi error-probe ('/"/)) và điều kiện luôn-đúng → trang bình thường
        return httpx.Response(200, text=_NORMAL_PAGE)

    guard = _guard(handler)
    findings = Detector(guard, ["sqli"]).find_candidates(_point())

    assert len(findings) == 1
    assert findings[0].check_id == "sqli"
    assert findings[0].subtype == "boolean-based"
    assert findings[0].status == "suspected"


def test_sqli_boolean_blind_no_false_positive_on_stable_page():
    """Param KHÔNG injectable: TRUE và FALSE cho cùng kết quả → không được báo."""
    def handler(request):
        return httpx.Response(200, text=_NORMAL_PAGE)  # mọi input như nhau

    guard = _guard(handler)
    findings = Detector(guard, ["sqli"]).find_candidates(_point())
    assert findings == []


def test_find_candidates_isolates_per_check_http_error():
    """Lỗi HTTP dai dẳng ở một check (vd xxe) KHÔNG được vứt finding của check khác."""
    def handler(request):
        body = request.content.decode(errors="ignore") if request.content else ""
        if "<!DOCTYPE" in body or "<!ENTITY" in body or "<?xml" in body:
            raise httpx.RemoteProtocolError("server disconnected")  # xxe probe luôn hỏng
        value = request.url.params.get("q", "")
        if value == "'":
            return httpx.Response(200, text="You have an error in your SQL syntax")
        return httpx.Response(200, text="normal result")

    guard = _guard(handler)
    findings = Detector(guard, ["sqli", "xxe"]).find_candidates(_point())
    # xxe ném RemoteProtocolError nhưng finding sqli vẫn phải còn
    assert any(f.check_id == "sqli" for f in findings)


def test_heuristic_detects_error_disclosure():
    def handler(request):
        return httpx.Response(200, text="<html>Fatal error: Uncaught Exception in /var/www/app.php:42</html>")

    guard = _guard(handler)
    findings = Detector(guard, ["sqli"]).find_candidates(_point())
    heuristics = [f for f in findings if f.check_id == "heuristic"]
    assert len(heuristics) >= 1
    assert any("error" in f.subtype or "path" in f.subtype for f in heuristics)


def test_heuristic_runs_once_per_url():
    def handler(request):
        return httpx.Response(200, text="<html>Fatal error in /var/www/x.php:1</html>")

    guard = _guard(handler)
    det = Detector(guard, ["sqli"])
    r1 = det.find_candidates(_point())
    h1 = [f for f in r1 if f.check_id == "heuristic"]
    r2 = det.find_candidates(_point())
    h2 = [f for f in r2 if f.check_id == "heuristic"]
    assert len(h1) >= 1
    assert len(h2) == 0  # heuristic not re-run for same URL


def test_passive_only_skips_active_probes():
    """passive_only=True: chỉ chạy heuristic, không gửi payload."""
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text="<html>Server: Apache/2.4.41</html>")

    guard = _guard(handler)
    det = Detector(guard, ["sqli", "xss"], passive_only=True)
    findings = det.find_candidates(_point())
    # Chỉ có heuristic findings, không có sqli/xss
    assert all(f.check_id == "heuristic" for f in findings)
    # Chỉ 1 request baseline cho heuristic, không có probe request
    assert len(calls) == 1


def test_passive_only_false_sends_probes():
    """passive_only=False (default): gửi payload bình thường."""
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text="normal")

    guard = _guard(handler)
    det = Detector(guard, ["sqli"], passive_only=False)
    det.find_candidates(_point())
    # Phải gửi nhiều hơn 1 request (baseline + probes)
    assert len(calls) > 1



# --- Điểm chèn THÂN (XML qua JS): detector XXE chèn vào khuôn thật -------------
from webproof.models import BODY_MARKER

_XXE_TMPL = f"<reset><login>{BODY_MARKER}</login><secret>s</secret></reset>"


def _xxe_body_point():
    return InjectionPoint(
        url="http://127.0.0.1:8080/xxe-2.php", method="POST", param="login",
        params={}, source="js-xhr", body=_XXE_TMPL, content_type="text/xml",
    )


def test_xxe_detector_tren_diem_than_chen_vao_khuon_that():
    """Detector XXE trên điểm chèn thân phải chèn entity vào <login> của khuôn
    thật và bắt được nội dung file khi bWAPP phản chiếu <login>."""
    def bwapp(request):
        body = request.content.decode("utf-8", "replace")
        import re
        has_passwd = re.search(r'ENTITY\s+\w+\s+SYSTEM\s+"file://[^"]*passwd"', body)
        body = re.sub(r"&\w+;", "root:x:0:0:root:/root:/bin/bash" if has_passwd else "", body)
        login = re.search(r"<login>(.*?)</login>", body, re.S)
        return httpx.Response(200, text=f"{login.group(1) if login else ''} reset!")

    findings = Detector(_guard(bwapp), ["xxe"]).find_candidates(_xxe_body_point())
    assert len(findings) == 1
    assert findings[0].check_id == "xxe"
    assert "<!DOCTYPE reset" in findings[0].payload   # dùng gốc thật, không phải <foo>
    assert BODY_MARKER not in findings[0].payload


def test_detector_theo_param_bi_chan_tren_diem_than():
    """sqli/xss (reflect param) không được chạy trên điểm chèn thân — tránh FP."""
    def echo(request):
        # phản chiếu mọi thứ: nếu sqli/xss CHẠY trên body point sẽ dễ ra FP
        return httpx.Response(200, text=request.content.decode("utf-8", "replace"))
    findings = Detector(_guard(echo), ["sqli", "xss", "cmdi"]).find_candidates(_xxe_body_point())
    assert findings == []   # không check theo-param nào chạy trên điểm thân


def _nosql_body_point():
    return InjectionPoint(
        url="http://127.0.0.1:8080/api/login", method="POST", param="user",
        params={}, source="js-xhr",
        body=f'{{"user":"{BODY_MARKER}","pass":"x"}}', content_type="application/json",
    )


def test_nosqli_detector_tren_than_json_chen_toan_tu_hop_le():
    """Detector NoSQL trên điểm chèn thân JSON phải chèn toán tử thành JSON HỢP LỆ
    (thay cả token có nháy) và nhận ra khác biệt khi backend Mongo đổi phản hồi."""
    import json

    def mongo(request):
        try:
            q = json.loads(request.content.decode("utf-8"))
        except Exception:
            return httpx.Response(400, text="invalid json")
        u = q.get("user")
        matched = 5 if isinstance(u, dict) and any(
            k in u for k in ("$ne", "$gt", "$regex", "$in", "$exists")) else (1 if u == "" else 0)
        return httpx.Response(200, text="row\n" * matched)

    findings = Detector(_guard(mongo), ["nosqli"]).find_candidates(_nosql_body_point())
    assert len(findings) == 1
    assert findings[0].check_id == "nosqli"
    # payload phải là JSON hợp lệ với toán tử ở giá trị field (không kẹt trong nháy)
    import json as _j
    parsed = _j.loads(findings[0].payload)
    assert isinstance(parsed["user"], dict) and parsed["user"]  # {"$ne":...} chẳng hạn


def test_nosqli_detector_bo_qua_than_khong_phai_json():
    """Điểm chèn thân XML (không phải JSON) → detector NoSQL không đụng."""
    xml_point = InjectionPoint(
        url="http://127.0.0.1:8080/x", method="POST", param="a", params={},
        source="js-xhr", body=f"<a>{BODY_MARKER}</a>", content_type="text/xml")
    findings = Detector(_guard(lambda r: httpx.Response(200, text="ok")), ["nosqli"]).find_candidates(xml_point)
    assert findings == []


# --- host-header: cô lập lỗi per-probe + lọc giá trị CR/LF không gửi được ---

def test_host_header_isolates_poison_probe_and_still_finds_reflection():
    """Một giá trị Host làm server đóng kết nối (RemoteProtocolError) chỉ bỏ probe
    ĐÓ, không bỏ cả check: probe sạch phía sau vẫn phát hiện được phản chiếu.

    RED trên code cũ (không try/except per-probe): lỗi probe 'evil.com' nổi lên,
    dispatcher bắt POINT_ERRORS → bỏ nguyên check → không có finding host-header.
    """
    def handler(request):
        values = [request.headers.get(h, "") for h in
                  ("host", "x-forwarded-host", "x-host", "x-forwarded-server")]
        if "evil.com" in values:                       # probe đầu → server drop
            raise httpx.RemoteProtocolError("server disconnected")
        if "attacker.com" in values:                   # probe sau → phản chiếu
            return httpx.Response(200, text="welcome to attacker.com portal")
        return httpx.Response(200, text="normal page")

    guard = _guard(handler)
    findings = Detector(guard, ["host-header"]).find_candidates(_point())
    assert any(f.check_id == "host-header" for f in findings)


def test_host_header_loc_bo_gia_tri_crlf(tmp_path):
    """Giá trị Host chứa CR/LF (thật hoặc escape literal \\r\\n) bị loại khỏi
    host_header_probes — không gửi được thô + làm server strict đóng kết nối."""
    (tmp_path / "host-header.txt").write_text(
        "evil.com\n"
        "evil.com\\r\\nHost: target.com\n"      # escape literal → phải loại
        "attacker.com\n",
        encoding="utf-8")
    guard = _guard(lambda request: httpx.Response(200, text="ok"))
    det = Detector(guard, ["host-header"], payload_root=str(tmp_path))
    assert "evil.com" in det.host_header_probes
    assert "attacker.com" in det.host_header_probes
    assert all("\\r" not in p and "\r" not in p and "\n" not in p
               for p in det.host_header_probes)
