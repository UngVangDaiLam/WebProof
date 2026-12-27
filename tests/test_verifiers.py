import base64
import re

import httpx

from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint, Session
from webproof.verifier import Verifier


def _point(method="GET"):
    return InjectionPoint(
        url="http://127.0.0.1:8080/test", method=method, param="value",
        params={"value": "5"}, source="webproof-detector",
    )


def _finding(check_id, status="suspected"):
    return Finding(
        vuln_type="Test", subtype="test", check_id=check_id,
        url="http://127.0.0.1:8080/test", method="GET", param="value",
        payload="probe", status=status, severity="", evidence="", source="webproof-detector",
        detected_at="2026-12-17T00:00:00+00:00",
    )


def _verify(check_id, handler, *, method="GET", session=None):
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(handler), sleep=lambda _: None,
    )
    finding = _finding(check_id)
    try:
        return Verifier(guard, session=session).verify(finding, _point(method)), finding
    finally:
        guard.close()


def test_verify_cmdi_positive_and_negative():
    def positive(request):
        value = request.url.params.get("value", "")
        if "echo WPCMD_" in value:
            return httpx.Response(200, text=value.split("echo ", 1)[1].strip())
        return httpx.Response(200, text="normal")
    result, finding = _verify("cmdi", positive)
    assert result == "verified" and finding.verification["method"] == "echo-marker"
    result, _ = _verify("cmdi", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_ssti_positive_and_negative():
    def positive(request):
        value = request.url.params.get("value", "")
        match = re.search(r"(\d+)\*(\d+)", value)
        return httpx.Response(200, text=str(int(match.group(1)) * int(match.group(2))) if match else "normal")
    result, finding = _verify("ssti", positive)
    assert result == "verified" and finding.verification["method"] == "unique-computation"
    result, _ = _verify("ssti", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_path_traversal_positive_and_negative():
    positive = lambda request: httpx.Response(200, text="root:x:0:0:root") if "etc/passwd" in request.url.params.get("value", "") else httpx.Response(200, text="normal")
    result, finding = _verify("path-traversal", positive)
    assert result == "verified" and finding.verification["method"] == "known-file-read"
    result, _ = _verify("path-traversal", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_lfi_positive_and_negative():
    encoded = base64.b64encode(b"root:x:0:0:root" * 8).decode()
    positive = lambda request: httpx.Response(200, text=encoded) if "php://filter" in request.url.params.get("value", "") else httpx.Response(200, text="normal")
    result, finding = _verify("lfi", positive)
    assert result == "verified" and finding.verification["method"] == "php-filter-base64"
    result, _ = _verify("lfi", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_xxe_positive_and_negative():
    def positive(request):
        if request.method == "POST" and b"WPXXE_" in request.content:
            nonce = re.search(rb"WPXXE_[A-Za-z0-9]+", request.content).group(0)
            return httpx.Response(200, content=nonce + b"\nhostname")
        return httpx.Response(200, text="normal")
    result, finding = _verify("xxe", positive, method="POST")
    assert result == "verified" and finding.verification["method"] == "entity-expansion"
    result, _ = _verify("xxe", lambda request: httpx.Response(200, text="normal"), method="POST")
    assert result == "unconfirmed"


def test_verify_rfi_positive_and_negative():
    def positive(request):
        """Server NẠP data URI thật: giải mã base64 rồi in nội dung ra.

        Mock cũ chỉ trả lại phần sau dấu phẩy — đó là phản chiếu, không phải include,
        và oracle mới (xem #26) loại đúng trường hợp đó.
        """
        value = request.url.params.get("value", "")
        if ";base64," in value:
            return httpx.Response(
                200, text=base64.b64decode(value.split(";base64,", 1)[1]).decode())
        return httpx.Response(200, text="normal")
    result, finding = _verify("rfi", positive)
    assert result == "verified" and finding.verification["method"] == "data-uri-marker"
    result, _ = _verify("rfi", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_open_redirect_positive_and_negative():
    def positive(request):
        match = re.search(r"(wptest-[a-f0-9]+\.example\.com)", request.url.params.get("value", ""))
        return httpx.Response(302, headers={"location": f"https://{match.group(1)}/"}) if match else httpx.Response(200)
    result, finding = _verify("open-redirect", positive)
    assert result == "verified" and finding.verification["method"] == "redirect-check"
    result, _ = _verify("open-redirect", lambda request: httpx.Response(200, text="normal"))
    assert result == "unconfirmed"


def test_verify_idor_positive_and_negative():
    """Đổi id ra object khác thì CHỈ là dấu hiệu, không phải bằng chứng (lỗi #57).

    Handler "positive" ở đây trả `object-1` cho id=1 và `object-x` cho id=x — đúng
    hành vi BÌNH THƯỜNG của mọi endpoint tài nguyên, không nói gì về phân quyền. Trước
    đây test này kỳ vọng `verified`, tức nó mã hoá chính cái báo động giả: đo 27/12 trên
    bWAPP có 5 ca `idor verified` đều sai. Muốn `verified` phải có hai tài khoản."""
    session = Session(cookies={"sid": "user"})
    def positive(request):
        return httpx.Response(200, text=f"object-{request.url.params.get('value')}")
    result, finding = _verify("idor", positive, session=session)
    assert result == "suspected" and finding.verification["method"] == "id-swap"
    assert finding.verification["can_hai_tai_khoan"] is True
    result, _ = _verify("idor", lambda request: httpx.Response(200, text="same"), session=session)
    assert result == "unconfirmed"


def test_verify_xxe_ssrf_via_entity():
    """Stage 2: SSRF via XXE — entity resolves internal URL."""
    def handler(request):
        if request.method == "POST" and b"WPXXE_" in request.content:
            nonce = re.search(rb"WPXXE_[A-Za-z0-9]+", request.content).group(0)
            if b"169.254.169.254" in request.content:
                return httpx.Response(200, content=nonce + b"\nami-id: i-12345")
        return httpx.Response(200, text="normal")
    result, finding = _verify("xxe", handler, method="POST")
    assert result == "verified"
    assert finding.verification["method"] == "xxe-ssrf"
    assert "169.254.169.254" in finding.verification["ssrf_target"]


def test_verify_xxe_blind_oob():
    """Stage 3: Blind XXE via OOB general entity callback."""
    class FakeOOB:
        def __init__(self):
            self._tokens = set()
        def generate_callback_url(self, token):
            self._tokens.add(token)
            return f"http://oob.test/{token}"
        def has_token(self, token):
            return token in self._tokens

    oob = FakeOOB()
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="normal")),
        sleep=lambda _: None,
    )
    finding = _finding("xxe")
    ip = _point("POST")
    v = Verifier(guard, oob_listener=oob, session=None)
    result = v.verify(finding, ip)
    guard.close()
    assert result == "verified"
    assert finding.verification["method"] == "xxe-blind-oob"


def test_verify_xxe_param_entity_oob():
    """Stage 4: Blind XXE via parameter entity + OOB."""
    class FakeOOB:
        def __init__(self):
            self._tokens = set()
            self._call_count = 0
        def generate_callback_url(self, token):
            self._call_count += 1
            if self._call_count == 1:
                return f"http://oob.test/{token}"
            self._tokens.add(token)
            return f"http://oob.test/{token}"
        def has_token(self, token):
            return token in self._tokens

    oob = FakeOOB()
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="normal")),
        sleep=lambda _: None,
    )
    finding = _finding("xxe")
    ip = _point("POST")
    v = Verifier(guard, oob_listener=oob, session=None)
    result = v.verify(finding, ip)
    guard.close()
    assert result == "verified"
    assert finding.verification["method"] == "xxe-blind-param-entity"


def test_detector_only_checks_keep_status():
    for check_id in ("csrf", "session-fixation"):
        result, finding = _verify(check_id, lambda request: httpx.Response(200, text="normal"))
        assert result == "suspected"
        assert finding.verification["method"] == "detector-only"



def test_verified_finding_mang_bang_chung_cua_oracle():
    """Exchange hiển thị phải là request mà oracle dùng để kết luận.

    Trước đây finding giữ nguyên exchange lúc *dò*: với LFI đó là một request
    trả về trang bình thường, không chứng minh gì. Người đọc mở trang chi tiết
    thấy request vô hại nên tưởng false positive, dù oracle đã giải mã được
    nội dung file. cURL trong báo cáo cũng tái lập nhầm request đó.
    """
    encoded = base64.b64encode(b"root:x:0:0:root" * 8).decode()

    def positive(request):
        if "php://filter" in request.url.params.get("value", ""):
            return httpx.Response(200, text=encoded)
        return httpx.Response(200, text="trang binh thuong")

    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(positive), sleep=lambda _: None,
    )
    finding = _finding("lfi")
    # Exchange lúc dò: vô hại, không chứa bằng chứng nào.
    finding.exchange = {"request": {"url": "http://127.0.0.1:8080/test?value=5"},
                        "response": {"status": 200, "body": "trang binh thuong"}}
    try:
        verdict = Verifier(guard).verify(finding, _point())
    finally:
        guard.close()

    assert verdict == "verified"
    assert finding.exchange is not None, "verified mà không kèm bằng chứng nào"
    # Đã thay bằng request của oracle, không còn là exchange lúc dò.
    from urllib.parse import unquote
    assert "php://filter" in unquote(finding.exchange["request"]["url"])
    assert encoded in finding.exchange["response"]["body"]


def test_unconfirmed_khong_bi_gan_bang_chung_cua_oracle():
    """Oracle không kết luận được thì giữ nguyên exchange lúc dò."""
    goc = {"request": {"url": "http://127.0.0.1:8080/test?value=5"},
           "response": {"status": 200, "body": "trang binh thuong"}}
    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=1000,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="normal")),
        sleep=lambda _: None,
    )
    finding = _finding("lfi")
    finding.exchange = dict(goc)
    try:
        verdict = Verifier(guard).verify(finding, _point())
    finally:
        guard.close()

    assert verdict == "unconfirmed"
    assert finding.exchange == goc


def test_bang_chung_khong_lan_giua_cac_luong():
    """Một Verifier dùng chung cho nhiều luồng không được trộn bằng chứng.

    Engine tạo MỘT Verifier rồi đưa vào ThreadPoolExecutor. Khi biến "response
    cuối cùng" để ở self, luồng này ghi đè luồng kia và finding nhận exchange
    của một điểm chèn khác (đo 24/12/2026: ca host-header mang đúng response
    UNION SELECT của phpi.php). Bằng chứng gắn nhầm còn tệ hơn không có.

    Chặn cả 4 luồng NGAY SAU khi ghi response và TRƯỚC khi chụp bằng chứng,
    nên nếu biến dùng chung thì cả 4 chắc chắn chụp nhầm response cuối cùng.
    """
    import threading
    from concurrent.futures import ThreadPoolExecutor

    encoded = base64.b64encode(b"root:x:0:0:root" * 8).decode()
    SO_LUONG = 4

    def handler(request):
        if "php://filter" in request.url.params.get("value", ""):
            return httpx.Response(200, text=encoded)
        return httpx.Response(200, text="trang binh thuong")

    cong = threading.Barrier(SO_LUONG, timeout=10)

    class VerifierDongBo(Verifier):
        """Ép mọi luồng ghi xong response rồi mới cho đi chụp bằng chứng."""
        def _request(self, ip, value):
            response = super()._request(ip, value)
            if "php://filter" in value:
                cong.wait()
            return response

    guard = ScopeGuard(
        ["127.0.0.1:8080"], rate_limit=10000,
        transport=httpx.MockTransport(handler), sleep=lambda _: None,
    )
    verifier = VerifierDongBo(guard)          # MỘT instance, dùng chung

    def chay(i):
        point = InjectionPoint(
            url=f"http://127.0.0.1:8080/diem{i}", method="GET", param="value",
            params={"value": "5"}, source="webproof-detector",
        )
        finding = _finding("lfi")
        finding.url = point.url
        verifier.verify(finding, point)
        return i, finding

    try:
        with ThreadPoolExecutor(max_workers=SO_LUONG) as pool:
            ket_qua = list(pool.map(chay, range(SO_LUONG)))
    finally:
        guard.close()

    for i, finding in ket_qua:
        assert finding.status == "verified"
        assert finding.exchange is not None, f"diem{i}: verified ma mat bang chung"
        url_bang_chung = finding.exchange["request"]["url"]
        assert f"/diem{i}" in url_bang_chung, (
            f"finding cua diem{i} mang bang chung cua diem khac: {url_bang_chung}")


# --- XXE trên điểm chèn THÂN: chèn vào khuôn thật, không dùng <foo> chung -----
# bWAPP xxe-2.php CHỈ phản chiếu phần tử <login>; payload <foo> chung không được
# phản chiếu nên oracle trượt (đo 25/12/2026). Mock dưới mô phỏng đúng hành vi đó.

from webproof.models import BODY_MARKER

_XXE_TEMPLATE = f"<reset><login>{BODY_MARKER}</login><secret>Any bugs?</secret></reset>"


def _xxe_body_point():
    return InjectionPoint(
        url="http://127.0.0.1:8080/xxe-2.php", method="POST", param="login",
        params={}, source="js-xhr",
        body=_XXE_TEMPLATE, content_type="text/xml; charset=UTF-8",
    )


def _bwapp_xxe(request):
    """Mô phỏng bWAPP xxe-2.php: bung external entity (như libxml), rồi CHỈ phản
    chiếu nội dung phần tử <login>. <foo> không bao giờ được phản chiếu."""
    body = request.content.decode("utf-8", "replace")
    m = re.search(r'<!ENTITY\s+\w+\s+SYSTEM\s+"file://([^"]+)"', body)
    expanded = ""
    if m:
        fname = m.group(1)
        if "passwd" in fname:
            expanded = "root:x:0:0:root:/root:/bin/bash"
        elif "hostname" in fname:
            expanded = "bwapp-container"
    body = re.sub(r"&\w+;", expanded, body)          # bung entity
    login = re.search(r"<login>(.*?)</login>", body, re.S)
    reflected = login.group(1) if login else ""      # chỉ phản chiếu <login>
    return httpx.Response(200, text=f"{reflected}'s secret has been reset!")


def test_verify_xxe_diem_chen_than_dung_khuon_that_thi_verified():
    """Điểm chèn thân: entity chèn vào <login> của khuôn thật → được phản chiếu
    → oracle xác nhận. Đây là ca mà Mức 2 mở khoá."""
    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(_bwapp_xxe), sleep=lambda _: None)
    finding = _finding("xxe")
    finding.url = "http://127.0.0.1:8080/xxe-2.php"
    try:
        verdict = Verifier(guard).verify(finding, _xxe_body_point())
    finally:
        guard.close()
    assert verdict == "verified", "điểm chèn thân phải xác nhận được XXE trên bWAPP"
    assert finding.verification["method"] == "entity-expansion"
    assert finding.verification["target_file"] in ("/etc/hostname", "/etc/passwd")


def test_verify_xxe_payload_foo_chung_truot_tren_bwapp():
    """Chứng minh VÌ SAO cần Mức 2: với cùng server bWAPP (chỉ phản chiếu <login>),
    điểm chèn KHÔNG-thân dùng <foo> chung không được phản chiếu → không xác nhận.
    Test này phải ĐỎ nếu ai đó lỡ bỏ nhánh khuôn-thật, quay về <foo> cho mọi ca."""
    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(_bwapp_xxe), sleep=lambda _: None)
    finding = _finding("xxe")
    finding.url = "http://127.0.0.1:8080/xxe-2.php"
    try:
        # điểm POST thường (không có body) → verifier dùng <foo>{nonce}&xxe;</foo>
        plain = InjectionPoint(url="http://127.0.0.1:8080/xxe-2.php", method="POST",
                               param="value", params={"value": ""}, source="webproof-detector")
        verdict = Verifier(guard).verify(finding, plain)
    finally:
        guard.close()
    assert verdict == "unconfirmed"


# --- NoSQL trên điểm chèn THÂN JSON: chèn toán tử thành JSON HỢP LỆ --------------
# bWAPP không có MongoDB → nhánh này cho target khác. Mock dưới mô phỏng một
# endpoint Mongo: parse JSON, đếm "bản ghi" khớp theo toán tử; thay-marker ngây thơ
# (toán tử kẹt trong nháy) sẽ làm JSON vỡ → 400 → không xác nhận (bằng chứng đỏ).

import json as _json

_NOSQL_TMPL = f'{{"user":"{BODY_MARKER}","pass":"x"}}'


def _nosql_body_point():
    return InjectionPoint(
        url="http://127.0.0.1:8080/api/login", method="POST", param="user",
        params={}, source="js-xhr",
        body=_NOSQL_TMPL, content_type="application/json",
    )


def _mock_mongo(request):
    """Endpoint kiểu Mongo: trả số 'bản ghi' theo field user. Chuỗi thường khớp
    đúng 1 nếu == 'bee'; object toán tử ($ne/$gt/$regex/$where) khớp 'gần hết'."""
    try:
        q = _json.loads(request.content.decode("utf-8"))
    except Exception:
        return httpx.Response(400, text="invalid json")   # JSON vỡ → tiêm hỏng
    u = q.get("user")
    # $where ở gốc truy vấn
    where = q.get("$where", "")
    if isinstance(where, str) and where:
        matched = 5 if "true" in where else 0
    elif isinstance(u, dict):
        if "$eq" in u:
            matched = 1 if u["$eq"] == "bee" else 0
        elif any(k in u for k in ("$ne", "$gt", "$gte", "$regex", "$in", "$exists", "$nin", "$lt", "$lte")):
            matched = 5
        else:
            matched = 0
    elif isinstance(u, str):
        matched = 1 if u == "bee" else 0
    else:
        matched = 0
    return httpx.Response(200, text="".join(f"record-row-{i:04d}\n" for i in range(matched)))


def test_verify_nosqli_than_json_toan_tu_hop_le_thi_verified():
    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(_mock_mongo), sleep=lambda _: None)
    finding = _finding("nosqli")
    finding.url = "http://127.0.0.1:8080/api/login"
    try:
        verdict = Verifier(guard).verify(finding, _nosql_body_point())
    finally:
        guard.close()
    assert verdict == "verified"
    assert finding.verification["oracle"].startswith("boolean-differential")


def test_verify_nosqli_than_json_thay_marker_ngay_tho_thi_truot():
    """Chứng minh VÌ SAO cần helper tách nháy: nếu chèn toán tử NGÂY THƠ vào trong
    nháy ({"user":"{...}"}) thì JSON vỡ → mock trả 400 → không xác nhận. Test này
    phải ĐỎ nếu ai bỏ json_operator_body, quay về thay marker trong nháy."""
    from webproof.models import BODY_MARKER as _M
    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(_mock_mongo), sleep=lambda _: None)
    # mô phỏng thân tiêm ngây thơ: toán tử nằm TRONG nháy
    naive_true = _NOSQL_TMPL.replace(_M, '{"$ne":"x"}')   # -> {"user":"{"$ne":"x"}","pass":"x"} vỡ
    r = guard.request("POST", "http://127.0.0.1:8080/api/login",
                      content=naive_true.encode(), headers={"Content-Type": "application/json"})
    guard.close()
    assert r.status_code == 400   # JSON vỡ => backend từ chối => oracle không thể xác nhận


def _mock_mongo_no_where(request):
    """Như _mock_mongo nhưng KHÔNG hỗ trợ $where — chỉ toán tử field-level mới
    xác nhận được. Khoá riêng đường field-level (json_operator_body) để nó không
    bị oracle $where che mất khi hồi quy."""
    try:
        q = _json.loads(request.content.decode("utf-8"))
    except Exception:
        return httpx.Response(400, text="invalid json")
    u = q.get("user")
    if isinstance(u, dict):
        if "$eq" in u:
            matched = 1 if u["$eq"] == "bee" else 0
        elif any(k in u for k in ("$ne", "$gt", "$gte", "$regex", "$in", "$exists")):
            matched = 5
        else:
            matched = 0
    elif isinstance(u, str):
        matched = 1 if u == "bee" else 0
    else:
        matched = 0
    return httpx.Response(200, text="".join(f"record-row-{i:04d}\n" for i in range(matched)))


def test_verify_nosqli_field_level_khong_can_where():
    """Backend không có $where: chỉ cặp $ne/$eq field-level (qua json_operator_body)
    mới xác nhận. Nếu ai bỏ helper (thay marker trong nháy) → JSON vỡ → unconfirmed."""
    guard = ScopeGuard(["127.0.0.1:8080"], rate_limit=1000,
                       transport=httpx.MockTransport(_mock_mongo_no_where), sleep=lambda _: None)
    finding = _finding("nosqli")
    finding.url = "http://127.0.0.1:8080/api/login"
    try:
        verdict = Verifier(guard).verify(finding, _nosql_body_point())
    finally:
        guard.close()
    assert verdict == "verified"
    assert finding.verification["oracle"] == "boolean-differential:field-ne-eq"
