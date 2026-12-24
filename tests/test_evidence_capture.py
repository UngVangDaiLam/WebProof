"""Bằng chứng request/response: phải đúng, phải che bí mật, phải không làm vỡ quét.

Trước đây báo cáo chỉ có một câu "response differs from baseline" và `_poc()`
trả headers={} / body=None, nên không ai kiểm lại được. Ba thứ dễ sai nhất khi
thêm phần này, và đều được khoá ở đây:

1. Gắn NHẦM response (5 detector không gọi `_request` ngay trước khi dựng
   Finding — "lấy request gần nhất" cho kết quả sai).
2. Lọt session cookie vào file báo cáo đem đi nộp.
3. Nội dung của mục tiêu chạy được script ngay trong trang báo cáo.
"""

from __future__ import annotations

import httpx
import pytest

from dashboard import app as dash
from webproof import evidence_capture as cap


def _response(body: bytes = b"hello", status: int = 200, headers=None,
              req_headers=None, method: str = "GET",
              url: str = "http://bwapp/x.php?id=1") -> httpx.Response:
    request = httpx.Request(method, url, headers=req_headers or {})
    return httpx.Response(status, content=body, headers=headers or {}, request=request)


# --- chụp cơ bản ------------------------------------------------------------

def test_no_response_means_no_evidence():
    """None phải là None, không phải dict rỗng trông như đã ghi."""
    assert cap.capture(None) is None


def test_captures_request_and_response():
    ex = cap.capture(_response(b"<html>ok</html>", 200,
                               {"content-type": "text/html"}))
    assert ex["request"]["method"] == "GET"
    assert ex["request"]["url"] == "http://bwapp/x.php?id=1"
    assert ex["response"]["status"] == 200
    assert ex["response"]["body"] == "<html>ok</html>"
    assert ex["response"]["size"] == 15


def test_capture_never_breaks_the_scan():
    """Chụp bằng chứng hỏng thì mất bằng chứng, không được ném lên làm hỏng quét."""
    class Exploding:
        @property
        def status_code(self):
            raise RuntimeError("bùm")
    assert cap.capture(Exploding()) is None


# --- che bí mật -------------------------------------------------------------

# httpx chuẩn hoá tên header về chữ thường (HTTP header vốn không phân biệt
# hoa thường, HTTP/2 bắt buộc chữ thường) — báo cáo hiện đúng như đã gửi.
@pytest.mark.parametrize("header", ["Cookie", "Authorization", "X-Api-Key"])
def test_secret_request_headers_are_redacted(header):
    ex = cap.capture(_response(req_headers={header: "PHPSESSID=abc123secret"}))
    value = ex["request"]["headers"][header.lower()]
    assert "abc123secret" not in value
    assert "đã ẩn" in value


def test_set_cookie_in_response_is_redacted():
    ex = cap.capture(_response(headers={"set-cookie": "PHPSESSID=deadbeef; Path=/"}))
    assert "deadbeef" not in str(ex["response"]["headers"])


def test_header_names_are_kept():
    """Ẩn giá trị nhưng giữ tên: người đọc vẫn biết request có gửi cookie hay không."""
    ex = cap.capture(_response(req_headers={"Cookie": "a=b"}))
    assert "cookie" in ex["request"]["headers"]


def test_ordinary_headers_are_untouched():
    ex = cap.capture(_response(req_headers={"User-Agent": "webproof/1"}))
    assert ex["request"]["headers"]["user-agent"] == "webproof/1"


# --- kích thước và kiểu nội dung -------------------------------------------

def test_large_body_is_clipped_and_says_so():
    big = b"A" * (cap.MAX_BODY_BYTES + 5000)
    ex = cap.capture(_response(big, headers={"content-type": "text/html"}))
    assert ex["response"]["body_clipped"] is True
    assert len(ex["response"]["body"]) == cap.MAX_BODY_BYTES
    assert ex["response"]["size"] == len(big)   # kích thước THẬT, không phải sau cắt


def test_small_body_is_not_marked_clipped():
    ex = cap.capture(_response(b"short", headers={"content-type": "text/html"}))
    assert ex["response"]["body_clipped"] is False


def test_binary_body_is_described_not_mangled():
    ex = cap.capture(_response(b"\x89PNG\r\n\x1a\n\x00\x01",
                               headers={"content-type": "image/png"}))
    assert "nhị phân" in ex["response"]["body"]


# --- so sánh baseline -------------------------------------------------------

def test_baseline_comparison_is_recorded():
    base = _response(b"aaaa bbbb", 200, {"content-type": "text/html"})
    hit = _response(b"aaaa bbbb cccc", 500, {"content-type": "text/html"})
    ex = cap.capture(hit, base)
    assert ex["baseline"]["status"] == 200
    assert ex["baseline"]["size"] == 9
    assert 0.0 < ex["baseline"]["similarity"] < 1.0


def test_no_baseline_means_no_comparison_block():
    assert "baseline" not in cap.capture(_response())


def test_same_object_is_not_compared_with_itself():
    """Check header dùng chính baseline làm bằng chứng; so nó với nó là vô nghĩa."""
    r = _response()
    assert "baseline" not in cap.capture(r, r)


# --- curl -------------------------------------------------------------------

def test_curl_reproduces_the_request():
    ex = cap.capture(_response(req_headers={"User-Agent": "webproof/1"}))
    line = cap.curl(ex)
    assert line.startswith("curl -i -X GET")
    assert "'http://bwapp/x.php?id=1'" in line
    assert "'user-agent: webproof/1'" in line


def test_curl_leaves_a_placeholder_for_secrets():
    ex = cap.capture(_response(req_headers={"Cookie": "PHPSESSID=abc"}))
    line = cap.curl(ex)
    assert "abc" not in line
    assert "ĐIỀN GIÁ TRỊ THẬT" in line


def test_curl_quotes_single_quotes_safely():
    """URL chứa nháy đơn mà không thoát là thoát ra khỏi chuỗi shell."""
    ex = cap.capture(_response(url="http://bwapp/x.php?q=O'Brien"))
    assert "'\\''" in cap.curl(ex)


def test_curl_skips_headers_curl_computes_itself():
    ex = cap.capture(_response(req_headers={"Host": "bwapp", "Content-Length": "0"}))
    line = cap.curl(ex)
    assert "host:" not in line.lower() and "content-length:" not in line.lower()


def test_curl_on_nothing_is_empty():
    assert cap.curl(None) == ""


# --- trích đoạn trong trang chi tiết ----------------------------------------

def test_snippet_highlights_the_marker():
    ex = {"marker": "WPUNION_x", "response": {"body": "a" * 500 + "WPUNION_x" + "b" * 500}}
    out = str(dash.evidence_snippet(ex))
    assert "<mark>WPUNION_x</mark>" in out
    assert len(out) < 600          # cắt quanh chỗ khớp, không in cả trang
    assert out.startswith("…") and out.endswith("…")


def test_snippet_escapes_target_content():
    """Body là dữ liệu của mục tiêu — không tin cậy. Escape trước, tô sau."""
    ex = {"marker": "X", "response": {"body": "<script>alert(1)</script> X"}}
    out = str(dash.evidence_snippet(ex))
    assert "<script>" not in out
    assert "&lt;script&gt;" in out


def test_snippet_without_marker_shows_the_head():
    out = str(dash.evidence_snippet({"response": {"body": "xyz"}}))
    assert out == "xyz"


def test_snippet_of_nothing_is_empty():
    assert str(dash.evidence_snippet(None)) == ""
    assert str(dash.evidence_snippet({"response": {}})) == ""


def test_marker_not_present_falls_back_to_head():
    """Dấu hiệu không có trong body (ví dụ chỉ khác baseline) — vẫn hiện đầu trang."""
    out = str(dash.evidence_snippet({"marker": "zzz", "response": {"body": "abc"}}))
    assert out == "abc"


@pytest.mark.parametrize("raw,want", [
    (0, "0 B"), (900, "900 B"), (14238, "13.9 KB"), (3 * 1024 * 1024, "3.0 MB"),
    (None, "0 B"), ("x", "—"),
])
def test_size_text(raw, want):
    assert dash.size_text(raw) == want


# --- đầu-cuối: detector gắn ĐÚNG response, không phải request gần nhất ------

def _detector(handler, checks):
    from webproof.http_client import ScopeGuard
    from webproof.scanner import Detector
    guard = ScopeGuard(["bwapp:80"], rate_limit=1000,
                       transport=httpx.MockTransport(handler), sleep=lambda _: None)
    return Detector(guard, checks), guard


def test_detector_attaches_the_deciding_response():
    """Response gắn kèm phải là lần probe đã khớp dấu hiệu, không phải baseline."""
    from webproof.models import InjectionPoint
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("id", "")
        seen.append(value)
        if "etc/passwd" in value:
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash",
                                  headers={"content-type": "text/html"})
        return httpx.Response(200, text="bình thường",
                              headers={"content-type": "text/html"})

    det, guard = _detector(handler, ["path-traversal"])
    try:
        point = InjectionPoint("http://bwapp:80/p.php", "GET", "id", {"id": "1"}, "script")
        found = [f for f in det.find_candidates(point) if f.check_id == "path-traversal"]
        assert found, "detector phải tìm ra path traversal"
        ex = found[0].exchange
        assert ex is not None, "phải ghi lại bằng chứng"
        # Response gắn kèm là response CÓ dấu hiệu, không phải trang bình thường.
        assert "root:x:0:0" in ex["response"]["body"]
        # URL gắn kèm là URL đã tiêm payload, không phải URL gốc.
        assert "etc" in ex["request"]["url"] or "passwd" in ex["request"]["url"]
        # Baseline là trang bình thường, và được so sánh.
        assert ex["baseline"]["size"] != ex["response"]["size"]
    finally:
        guard.close()


def test_detector_records_the_marker_it_matched():
    from webproof.models import InjectionPoint

    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("id", "")
        body = "root:x:0:0:x" if "etc/passwd" in value else "bình thường"
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    det, guard = _detector(handler, ["path-traversal"])
    try:
        point = InjectionPoint("http://bwapp:80/p.php", "GET", "id", {"id": "1"}, "script")
        found = [f for f in det.find_candidates(point) if f.check_id == "path-traversal"]
        assert found[0].exchange["marker"] == "root:x:0:0:"
    finally:
        guard.close()


def test_every_detector_passes_a_response_or_none_deliberately():
    """Khoá lại bằng AST: không được thêm điểm dựng Finding mà quên bằng chứng.

    Năm detector không gọi `_request` ngay trước khi dựng Finding, nên nếu ai đó
    sau này thêm một điểm dựng mới và bỏ trống, "lấy request gần nhất" sẽ lặng
    lẽ gắn response của check khác vào.
    """
    import ast
    import pathlib
    src = pathlib.Path("webproof/scanner.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    cls = next(n for n in ast.walk(tree)
               if isinstance(n, ast.ClassDef) and n.name == "Detector")
    missing = []
    for fn in cls.body:
        if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith("_detect_"):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                keywords = {k.arg for k in node.keywords}
                if getattr(node.func, "attr", "") == "_finding" and "response" not in keywords:
                    missing.append(f"{fn.name}:{node.lineno} _finding")
                if getattr(node.func, "id", "") == "Finding" and "exchange" not in keywords:
                    missing.append(f"{fn.name}:{node.lineno} Finding()")
    assert not missing, "thiếu bằng chứng tại: " + ", ".join(missing)


def test_reporter_emits_exchange_and_curl():
    from webproof.models import Finding
    from webproof.reporter import finding_to_dict
    ex = cap.capture(_response(b"ok", req_headers={"Cookie": "PHPSESSID=zzz"}))
    f = Finding(vuln_type="SQL Injection", subtype="error-based", check_id="sqli",
                url="http://bwapp/x.php", method="GET", param="id", payload="'",
                status="suspected", severity="", evidence="x", source="webproof-detector",
                detected_at="2026-12-23T00:00:00+00:00", exchange=ex)
    out = finding_to_dict(f)
    assert out["exchange"]["response"]["status"] == 200
    assert out["poc"]["curl"].startswith("curl -i")
    assert out["poc"]["headers"], "poc phải mang header thật, không còn {} rỗng"
    assert "zzz" not in str(out), "session cookie không được lọt vào báo cáo"


def test_reporter_handles_findings_without_exchange():
    """Báo cáo cũ và check không đi qua response cụ thể vẫn phải xuất được."""
    from webproof.models import Finding
    from webproof.reporter import finding_to_dict
    f = Finding(vuln_type="CORS Misconfiguration", subtype="x", check_id="cors",
                url="http://bwapp/x.php", method="GET", param="", payload="",
                status="observed", severity="", evidence="x", source="webproof-detector",
                detected_at="2026-12-23T00:00:00+00:00")
    out = finding_to_dict(f)
    assert out["exchange"] is None
    assert out["poc"]["curl"] == ""
    assert out["poc"]["url"] == "http://bwapp/x.php"
