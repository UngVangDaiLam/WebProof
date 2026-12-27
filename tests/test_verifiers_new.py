"""Offline oracle coverage for expanded verifiers."""
import httpx
import pytest

from webproof.http_client import ScopeGuard
from webproof.models import Finding, InjectionPoint
from webproof.verifier import Verifier


IP = InjectionPoint("http://test.local/api", "GET", "value", {"value": "x"}, "test")


def finding(check, payload="probe", status="suspected"):
    return Finding(check, "test", check, IP.url, "GET", IP.param, payload, status, "", "evidence", "test", "2026-01-01T00:00:00Z")


def run(check, handler, payload="probe", monkeypatch=None, **verifier_kwargs):
    guard = ScopeGuard(["test.local"], 1000, transport=httpx.MockTransport(handler), sleep=lambda _: None)
    if monkeypatch:
        monkeypatch.setattr("webproof.verifier.secrets.token_hex", lambda *_: "fixed")
    try:
        f = finding(check, payload)
        return Verifier(guard, browser_factory=lambda: None, **verifier_kwargs).verify(f, IP), f
    finally:
        guard.close()


def _nosqli_verified_handler():
    """App NoSQL thật: [$ne] (match-all) trả trang rộng, [$eq]=nonce (match-none) rỗng,
    ổn định, không có chữ ký SQL/PHP."""
    def handler(request):
        val = request.url.params.get("value", "")
        if "$ne" in val:
            return httpx.Response(200, text="RECORD " * 60)      # match-all: rộng
        if "$eq" in val:
            return httpx.Response(200, text="none")              # match-none: rỗng
        return httpx.Response(200, text="one record")            # giá trị thường
    return handler


@pytest.mark.parametrize("check,handler,expected", [
    ("cors", lambda r: httpx.Response(200, headers={"access-control-allow-origin": "http://proof-of-concept.evil.example"}), "verified"),
    ("crlf", lambda r: httpx.Response(200, headers={"x-wp-fixed": "verified"}), "verified"),
    # Marker phải nằm trong một URL thì mới là bằng chứng (lỗi #58) — ở đây là
    # địa chỉ trong WSDL, đúng ca thật đã gặp trên bWAPP ws_soap.php?wsdl.
    ("host-header", lambda r: httpx.Response(
        200, text='<soap:address location="http://wp-verify-fixed.example/bWAPP/ws_soap.php"/>'),
     "verified"),
    ("jwt", lambda r: httpx.Response(200) if "invalid" not in str(r.url) else httpx.Response(401), "verified"),
    ("nosqli", _nosqli_verified_handler(), "verified"),
    ("deserialization", lambda r: httpx.Response(200), "unconfirmed"),
    ("http-smuggling", lambda r: httpx.Response(200), "unconfirmed"),
    ("websocket", lambda r: httpx.Response(200), "unconfirmed"),
])
def test_expanded_verifier_safe_oracle(check, handler, expected, monkeypatch):
    verdict, finding_obj = run(check, handler, monkeypatch=monkeypatch)
    assert verdict == expected
    assert finding_obj.verification is not None or verdict == "unconfirmed"


@pytest.mark.parametrize("check", ["ssrf", "cors", "crlf", "host-header", "jwt", "nosqli", "deserialization", "http-smuggling", "websocket"])
def test_expanded_verifier_unconfirmed(check):
    verdict, _ = run(check, lambda request: httpx.Response(200, text="clean"))
    assert verdict in {"unconfirmed", "observed"}


def test_websocket_observed_state_is_not_promoted():
    guard = ScopeGuard(["test.local"], 1000, transport=httpx.MockTransport(lambda request: httpx.Response(200)), sleep=lambda _: None)
    try:
        f = finding("websocket", status="observed")
        assert Verifier(guard).verify(f, IP) == "observed"
    finally:
        guard.close()


def test_unknown_check_is_unconfirmed():
    guard = ScopeGuard(["test.local"], 1000, transport=httpx.MockTransport(lambda request: httpx.Response(200)), sleep=lambda _: None)
    try:
        f = finding("unknown")
        assert Verifier(guard).verify(f, IP) == "unconfirmed"
    finally:
        guard.close()


def test_deserialization_oob_verifies(monkeypatch):
    monkeypatch.setattr("webproof.verifier.time.sleep", lambda _: None)
    class Listener:
        def generate_callback_url(self, token):
            self.token = token
            return "http://listener.local/callback/" + token
        def has_token(self, token):
            return True
    verdict, finding_obj = run("deserialization", lambda request: httpx.Response(200), oob_listener=Listener())
    assert verdict == "verified"
    assert finding_obj.verification["oracle"] == "oob-callback"


# --- SSRF: bỏ oracle "status >= 500"; chỉ verified khi OOB hoặc tái lập chữ ký nội bộ ---

def test_ssrf_500_alone_khong_con_verified():
    """RED trên code cũ: 500 trơ → 'verified'. Sau sửa: 500 không kèm chữ ký nội bộ
    → 'unconfirmed' (mọi app đều có thể trả 500 khi gặp input lạ)."""
    verdict, _ = run("ssrf", lambda request: httpx.Response(500))
    assert verdict == "unconfirmed"


def test_ssrf_oob_callback_verifies(monkeypatch):
    monkeypatch.setattr("webproof.verifier.time.sleep", lambda _: None)
    class Listener:
        def generate_callback_url(self, token):
            self.token = token
            return "http://listener.local/callback/" + token
        def has_token(self, token):
            return True
    verdict, finding_obj = run("ssrf", lambda request: httpx.Response(500), oob_listener=Listener())
    assert verdict == "verified"
    assert finding_obj.verification["oracle"] == "oob-callback"


def test_ssrf_tai_lap_chu_ky_noi_bo_verifies():
    """Probe làm lộ chữ ký dịch vụ nội bộ (ngoài echo, không có trong baseline, lặp
    ổn định) → verified, không cần OOB."""
    def handler(request):
        if request.url.params.get("value", "") == "probe":
            return httpx.Response(200, text='{"instance-id": "i-0abc123"}')
        return httpx.Response(200, text="trang binh thuong")   # baseline sạch
    verdict, finding_obj = run("ssrf", handler)
    assert verdict == "verified"
    assert finding_obj.verification["oracle"] == "internal-signature-reproduced"


def test_ssrf_chu_ky_khong_on_dinh_thi_khong_verified():
    """Chữ ký chỉ xuất hiện 1 lần (không tái lập) → unconfirmed, tránh nhiễu ngẫu nhiên."""
    calls = {"n": 0}
    def handler(request):
        if request.url.params.get("value", "") == "probe":
            calls["n"] += 1
            if calls["n"] == 1:
                return httpx.Response(200, text='{"instance-id": "i-0abc123"}')
            return httpx.Response(200, text="trang binh thuong")
        return httpx.Response(200, text="trang binh thuong")
    verdict, _ = run("ssrf", handler)
    assert verdict == "unconfirmed"


def _smuggling_verdict(monkeypatch, probe_seconds, control_seconds):
    """Chạy oracle http-smuggling với đồng hồ giả: probe framing mơ hồ tốn
    `probe_seconds`, POST thường tốn `control_seconds`.

    Thay `guard.request` hẳn thay vì đếm mốc đồng hồ, vì patch `time.monotonic`
    tác động lên cả module `time` dùng chung (ScopeGuard cũng gọi nó cho rate-limit)
    nên đếm mốc không còn tất định."""
    now = {"t": 0.0}
    monkeypatch.setattr("webproof.verifier.time.monotonic", lambda: now["t"])
    guard = ScopeGuard(["test.local"], 1000,
                       transport=httpx.MockTransport(lambda r: httpx.Response(200)),
                       sleep=lambda _: None)

    def fake_request(method, url, **kw):
        headers = {k.lower() for k in (kw.get("headers") or {})}
        ambiguous = "transfer-encoding" in headers and "content-length" in headers
        now["t"] += probe_seconds if ambiguous else control_seconds
        return httpx.Response(200)

    monkeypatch.setattr(guard, "request", fake_request)
    f = finding("http-smuggling")
    try:
        return Verifier(guard, browser_factory=lambda: None).verify(f, IP), f
    finally:
        guard.close()


def test_http_smuggling_chi_probe_cham_thi_verified(monkeypatch):
    # Probe mất 6s NHƯNG POST thường ngay cạnh chỉ 0.01s → máy chủ giữ riêng
    # request framing mơ hồ → đúng là dấu hiệu smuggling.
    verdict, finding_obj = _smuggling_verdict(monkeypatch, probe_seconds=6.0,
                                              control_seconds=0.01)
    assert verdict == "verified"
    assert finding_obj.verification["oracle"] == "timing-differential-vs-paired-control"


def test_http_smuggling_ca_server_cham_thi_khong_verified(monkeypatch):
    """RED: MỌI request đều chậm 6s, kể cả POST thường → không phải smuggling.

    Hai nguồn đã gặp thật: cả máy chủ đang khựng vì 4 luồng quét dùng chung một
    PHPSESSID (lỗi #50), và chính ta ngủ chờ retry tới 12 giây (#49) nằm trong cửa
    sổ đo (lỗi #51). Bản cũ đếm "2/3 lần chậm" nên gán verified oan cả hai ca."""
    verdict, _ = _smuggling_verdict(monkeypatch, probe_seconds=6.0, control_seconds=6.0)
    assert verdict == "unconfirmed"


# --- time-based SQLi: min(payload) vs max(baseline) + chặn trên, thay vì trung bình ---

def _time_verifier(monkeypatch, delay_fn):
    """Verifier mà mỗi lần `_request(value)` làm đồng hồ nhích đúng `delay_fn(value)` giây.

    Cố ý buộc thời gian theo PAYLOAD chứ không theo một danh sách mốc cố định: oracle
    time-based nay thử nhiều họ payload (nháy + số, xem #59), nên một danh sách mốc tính
    tay cho đúng 2 payload sẽ vỡ ngay khi thêm biến thể. `delay_fn` nhận chuỗi payload và
    có thể mang trạng thái riêng (đếm lần gọi) để mô phỏng server khựng dần."""
    clock = {"t": 0.0}
    monkeypatch.setattr("webproof.verifier.time.monotonic", lambda: clock["t"])
    guard = ScopeGuard(["test.local"], 1000,
                       transport=httpx.MockTransport(lambda r: httpx.Response(200, text="ok")),
                       sleep=lambda _: None)

    def fake_request(ip, value):
        clock["t"] += delay_fn(value)
        return httpx.Response(200, text="ok")

    v = Verifier(guard, browser_factory=lambda: None,
                 enable_time_based=True, time_delay=2.0, time_repetitions=2)
    monkeypatch.setattr(v, "_request", fake_request)
    return v, guard


def _is_sleep(value: str) -> bool:
    return "SLEEP" in value.upper()


def test_sqli_time_on_dinh_trong_bien_thi_verified(monkeypatch):
    # baseline/kẹp vô hại ~0.1s; mọi payload SLEEP ~2.5s (trong biên [1.2, 4.0]).
    # Vòng xác nhận: mẫu kẹp vô hại NHANH còn payload vẫn chậm → verified.
    v, guard = _time_verifier(monkeypatch, lambda val: 2.5 if _is_sleep(val) else 0.1)
    try:
        res = v._verify_sqli_time(IP)
        assert res is not None
        assert res["oracle"] == "stable-delay-beyond-paired-control"
    finally:
        guard.close()


def test_sqli_time_ca_server_khung_thi_khong_verified(monkeypatch):
    """RED: độ trễ KHÔNG do payload mà do cả server đang khựng.

    Quét song song 4 luồng dùng chung một PHPSESSID; PHP khoá file session theo
    từng request, nên một luồng khác đang chạy SLEEP(2) thật làm MỌI request còn
    lại đứng ~2 giây. Đo thật trên DVWA 27/12: `POST /security.php` (chỉ đặt
    cookie, không có SQL) chậm 2007ms 344 lần → oracle cũ gán verified oan cho
    `/vulnerabilities/csp/?include`.

    Mô phỏng: 2 lần đo baseline đầu còn rảnh (0.1s), sau đó server khựng nên MỌI
    request — kể cả mẫu kẹp vô hại — đều chậm 2.0s. Vòng xác nhận bắt được điều đó."""
    calls = {"n": 0}

    def delay(_val):
        calls["n"] += 1
        return 0.1 if calls["n"] <= 2 else 2.0   # baseline rảnh, rồi khựng hẳn

    v, guard = _time_verifier(monkeypatch, delay)
    try:
        assert v._verify_sqli_time(IP) is None
    finally:
        guard.close()


def test_sqli_time_outlier_98s_khong_verified(monkeypatch):
    # payload = [0.09s, 98s]: trung bình (code cũ) = 49s → verified SAI.
    # min = 0.09s → không trễ hơn baseline → KHÔNG verified (đúng).
    reps = {"n": 0}

    def delay(val):
        if not _is_sleep(val):
            return 0.1
        reps["n"] += 1
        return 0.09 if reps["n"] % 2 == 1 else 98.0

    v, guard = _time_verifier(monkeypatch, delay)
    try:
        assert v._verify_sqli_time(IP) is None
    finally:
        guard.close()


def test_sqli_time_stall_vuot_tran_khong_verified(monkeypatch):
    # Mọi mẫu đều ~97s khi chỉ tiêm SLEEP(2): là server stall, vượt trần 4.0s → loại.
    v, guard = _time_verifier(monkeypatch, lambda val: 97.5 if _is_sleep(val) else 0.1)
    try:
        assert v._verify_sqli_time(IP) is None
    finally:
        guard.close()


# --- NoSQL theo-param: loại backend SQL/PHP + đòi toán tử được diễn giải ổn định ---

def _nosqli_param_handler(ne_text, eq_text="none", normal_text="one record"):
    def handler(request):
        val = request.url.params.get("value", "")
        if "$ne" in val:
            return httpx.Response(200, text=ne_text() if callable(ne_text) else ne_text)
        if "$eq" in val:
            return httpx.Response(200, text=eq_text)
        return httpx.Response(200, text=normal_text)
    return handler


def test_nosqli_param_backend_sql_khong_verified():
    """DVWA/MySQL: [$ne] (param thành mảng PHP) cho trang DÀI hơn [$eq] → oracle cũ
    'verified' chỉ nhờ chênh độ dài. Có chữ ký lỗi SQL → oracle mới loại."""
    ne = "You have an error in your SQL syntax; " + ("x" * 300)
    verdict, _ = run("nosqli", _nosqli_param_handler(ne))
    assert verdict == "unconfirmed"


def test_nosqli_param_backend_php_array_khong_verified():
    """[$ne] gây cảnh báo PHP 'Array to string conversion' → không phải toán tử NoSQL."""
    ne = "Warning: Array to string conversion in /var/www/x.php " + ("y" * 300)
    verdict, _ = run("nosqli", _nosqli_param_handler(ne))
    assert verdict == "unconfirmed"


def test_nosqli_param_khong_on_dinh_khong_verified():
    """[$ne] lúc dài lúc ngắn → không ổn định → unconfirmed."""
    calls = {"n": 0}
    def ne_text():
        calls["n"] += 1
        return "RECORD " * 60 if calls["n"] % 2 == 1 else "x"
    verdict, _ = run("nosqli", _nosqli_param_handler(ne_text))
    assert verdict == "unconfirmed"


def test_nosqli_param_mongo_that_verified():
    """App Mongo thật: [$ne] rộng & sạch, [$eq]=nonce rỗng, ổn định → verified."""
    verdict, finding_obj = run("nosqli", _nosqli_param_handler("RECORD " * 60))
    assert verdict == "verified"
    assert finding_obj.verification["oracle"] == "operator-differential:ne-vs-eq"


# --- CORS: tách nhãn wildcard '*' khỏi reflected-origin ---

def test_cors_reflected_origin_dung_nhan():
    def handler(request):
        return httpx.Response(200, headers={"access-control-allow-origin": "http://proof-of-concept.evil.example",
                                            "access-control-allow-credentials": "true"})
    verdict, f = run("cors", handler)
    assert verdict == "verified"
    assert f.verification["oracle"] == "origin-reflection"
    assert f.verification["allow_credentials"] is True


def test_cors_wildcard_khong_phai_reflected_origin():
    """'*' phải mang nhãn 'wildcard-acao' (lỗi #41) VÀ chỉ được là 'observed' (lỗi #56).

    '*' không dội theo Origin, và trình duyệt CHẶN HẲN '*' kèm credentials, nên nó
    không chứng minh đọc được dữ liệu có phiên của ai. Trong đề tài này 'verified' có
    nghĩa hẹp là "đã chứng minh, có PoC", nên đây chỉ là quan sát cấu hình.
    Đo thật 27/12: toàn bộ 6/6 phát hiện 'verified' của Juice Shop đều chỉ là header
    '*' trên một API công khai — đọc báo cáo sẽ tưởng tìm ra 6 lỗ hổng đã chứng minh."""
    def handler(request):
        return httpx.Response(200, headers={"access-control-allow-origin": "*"})
    verdict, f = run("cors", handler)
    assert verdict == "observed"
    assert f.verification["oracle"] == "wildcard-acao"
    assert f.verification["acao"] == "*"


def test_cors_wildcard_kem_credentials_van_chi_la_observed():
    """Ranh giới: '*' + Allow-Credentials: true là cấu hình sai thật, nhưng trình duyệt
    từ chối hẳn tổ hợp đó nên vẫn KHÔNG khai thác được → vẫn chỉ 'observed', có ghi lại
    allow_credentials để người đọc báo cáo tự đánh giá."""
    def handler(request):
        return httpx.Response(200, headers={"access-control-allow-origin": "*",
                                            "access-control-allow-credentials": "true"})
    verdict, f = run("cors", handler)
    assert verdict == "observed"
    assert f.verification["allow_credentials"] is True


def test_cors_phan_chieu_origin_khong_credentials_van_verified():
    """Ranh giới ngược lại: phản chiếu Origin TÙY Ý là khai thác được thật (đọc dữ liệu
    công khai theo ngữ cảnh trang khác, và mở đường khi sau này bật credentials) → giữ
    'verified' kể cả khi chưa có Allow-Credentials."""
    def handler(request):
        return httpx.Response(200, headers={
            "access-control-allow-origin": "http://proof-of-concept.evil.example"})
    verdict, f = run("cors", handler)
    assert verdict == "verified"
    assert f.verification["oracle"] == "origin-reflection"
    assert f.verification["allow_credentials"] is False


def test_cors_khong_co_acao_unconfirmed():
    verdict, _ = run("cors", lambda r: httpx.Response(200))
    assert verdict == "unconfirmed"


# --- CRLF: đòi marker là TÊN header (header mới bị tách), không phải chuỗi con trong value ---

def test_crlf_header_moi_bi_tach_thi_verified(monkeypatch):
    monkeypatch.setattr("webproof.verifier.secrets.token_hex", lambda *_: "fixed")
    # CRLF splitting thật: header mới tên X-WP-fixed xuất hiện.
    verdict, f = run("crlf", lambda r: httpx.Response(200, headers={"x-wp-fixed": "verified"}))
    assert verdict == "verified"
    assert f.verification["oracle"] == "header-injection"


def test_crlf_marker_chi_trong_value_khong_verified(monkeypatch):
    """RED trên code cũ: marker chỉ là chuỗi con trong GIÁ TRỊ một header (server phản
    chiếu value, không tách header) vẫn 'verified'. Sau sửa: unconfirmed."""
    monkeypatch.setattr("webproof.verifier.secrets.token_hex", lambda *_: "fixed")
    def handler(request):
        # marker nằm trong VALUE của header phản chiếu, KHÔNG phải tên header mới.
        return httpx.Response(200, headers={"x-reflected-genre": "rock X-WP-fixed:verified"})
    verdict, _ = run("crlf", handler)
    assert verdict == "unconfirmed"


# --- SSRF: chữ ký nằm trong payload không chứng minh được fetch (bWAPP 3 FP redirect 27/12) ---

def test_ssrf_chu_ky_nam_trong_payload_khong_verified():
    """RED: 'instance-id' nằm sẵn trong URL payload .../meta-data/instance-id. Server chỉ
    nhắc lại tên đó (không fetch metadata) → KHÔNG được verified."""
    probe = "http://169.254.169.254/latest/meta-data/instance-id"
    def handler(request):
        if request.url.params.get("value", "") == probe:
            return httpx.Response(200, text="<h1>instance-id lookup failed</h1>")
        return httpx.Response(200, text="trang binh thuong")
    verdict, _ = run("ssrf", handler, payload=probe)
    assert verdict == "unconfirmed"


def test_ssrf_scheme_file_doc_duoc_passwd_van_khong_phai_ssrf():
    """RED: payload 'file:///etc/passwd' đọc được /etc/passwd THẬT (body có 'root:x:0:0').
    Đây là bằng chứng LFI/Path Traversal, KHÔNG phải SSRF: scheme file:// không khiến máy
    chủ gửi request nào ra mạng. Oracle lfi + path-traversal đã verified đúng nhãn trên
    cùng param đó, nên verified ở đây chỉ là bản sao sai nhãn.
    (bWAPP 27/12: directory_traversal_1.php?page và rlfi.php?language.)"""
    probe = "file:///etc/passwd"
    def handler(request):
        if request.url.params.get("value", "") == probe:
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
        return httpx.Response(200, text="trang binh thuong")
    verdict, finding_obj = run("ssrf", handler, payload=probe)
    assert verdict == "unconfirmed"
    assert finding_obj.verification["oracle"] == "local-scheme-not-a-network-request"


def test_ssrf_scheme_mang_tra_ve_passwd_van_verified():
    """Ranh giới của bản sửa trên: cùng chữ ký 'root:' nhưng probe là scheme MẠNG
    (gopher:// tới cổng nội bộ) → máy chủ thật sự gửi request ra mạng → vẫn verified.
    Test này chứng minh bản sửa chỉ loại scheme cục bộ, không làm thịt cả oracle."""
    probe = "gopher://127.0.0.1:6379/_INFO"
    def handler(request):
        if request.url.params.get("value", "") == probe:
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
        return httpx.Response(200, text="trang binh thuong")
    verdict, finding_obj = run("ssrf", handler, payload=probe)
    assert verdict == "verified"
    assert finding_obj.verification["signature"] == "root:"


# --- NoSQL: PHP array-hoá mọi khóa ngoặc như nhau → cần probe đối chứng (DVWA 7 FP 27/12) ---

def test_nosqli_param_php_array_moi_khoa_ngoac_khong_verified():
    """RED: DVWA/PHP không bật display_errors. [$ne], [$eq]=nonce và khóa-ngoặc-bịa [wpzz]
    đều bị PHP array-hoá: [$ne] dài hơn [$eq]=nonce NHƯNG ~ [wpzz]. Oracle cũ verified chỉ
    nhờ ne>eq; oracle mới đòi ne>ctl (toán tử thật sự được diễn giải) → loại."""
    long_array = "Array output " + ("z" * 400)
    def handler(request):
        val = request.url.params.get("value", "")
        if "$eq" in val:
            return httpx.Response(200, text="none")          # match-none, ngắn
        if "$ne" in val or "[" in val:                        # [$ne]= và [wpzz]= đều array
            return httpx.Response(200, text=long_array)
        return httpx.Response(200, text="one record")
    verdict, _ = run("nosqli", handler)
    assert verdict == "unconfirmed"


# --- IDOR: "id khác → object khác" KHÔNG phải bằng chứng phân quyền (#57) -----

def _idor_handler():
    """App bình thường: mỗi id trả một object KHÁC HẲN, ổn định. Không có lỗ hổng nào.

    Nội dung phải khác nhau rõ rệt (không chỉ khác mỗi con số), nếu không
    `_similarity(body, baseline) >= 0.95` sẽ cho bỏ qua probe trước khi tới nhánh
    cần kiểm."""
    kho = {
        "x": "Ao thun mau trang, size M, con hang. " * 12,
        "1": "May khoan cam tay 750W kem 2 pin du phong. " * 12,
        "0": "Ban phim co switch xanh, ke tay go. " * 12,
        "99999": "Ghe cong thai hoc luoi, tua dau chinh duoc. " * 12,
    }
    def handler(request):
        val = request.url.params.get("value", "")
        return httpx.Response(200, text=kho.get(val, "Khong co san pham. " * 12))
    return handler


def test_idor_doi_id_ra_object_khac_khong_duoc_verified():
    """RED: oracle cũ gán 'verified' cho hành vi BÌNH THƯỜNG của mọi API tài nguyên.

    /product?id=1 so với ?id=2 ra hai object khác nhau, hợp lệ, ổn định — đúng như
    oracle cũ đòi hỏi, nhưng không nói gì về phân quyền. IDOR thật đòi object thuộc
    về NGƯỜI KHÁC và phiên hiện tại lẽ ra không được xem; muốn chứng minh phải có
    HAI tài khoản. Đo 27/12 trên bWAPP: cả 5 ca 'idor verified' đều sai, tham số
    thậm chí không phải mã định danh (title = ô tìm kiếm, bug = ô chọn mức khó)."""
    from webproof.models import Session
    verdict, f = run("idor", _idor_handler(), session=Session())
    assert verdict == "suspected", "chưa chứng minh được thì không được nâng cấp"
    assert "khong-phai-bang-chung-phan-quyen" in f.verification["oracle"]
    assert f.verification["can_hai_tai_khoan"] is True


def test_idor_tach_hai_con_so_do_giong():
    """Trường 'similarity' cũ lưu NHẦM: nó là độ giống giữa HAI lần gửi cùng probe
    (độ lặp lại) nên luôn 1.0, khiến bằng chứng đọc như thể 'giống hệt baseline'.
    Nay tách hẳn: similarity_vs_baseline và repeatability."""
    from webproof.models import Session
    _verdict, f = run("idor", _idor_handler(), session=Session())
    v = f.verification
    assert "similarity" not in v, "trường gây hiểu nhầm phải bị bỏ hẳn"
    assert v["similarity_vs_baseline"] < 0.95
    assert v["repeatability"] >= 0.90


def test_idor_khong_co_session_van_unconfirmed():
    verdict, f = run("idor", _idor_handler())
    assert verdict == "unconfirmed"
    assert f.verification["oracle"] == "session-required"


# --- host-header: marker phải nằm trong URL mới là bằng chứng (#58) ----------

def test_host_header_trong_url_thi_verified(monkeypatch):
    """Ca thật trên bWAPP ws_soap.php?wsdl: địa chỉ SOAP dựng từ Host ta gửi, nên
    client sẽ bị chỉ sang máy chủ của kẻ tấn công → khai thác được."""
    def handler(request):
        return httpx.Response(200, text=(
            '<definitions><service><port>'
            '<soap:address location="http://wp-verify-fixed.example/bWAPP/ws_soap.php"/>'
            '</port></service></definitions>'))
    verdict, f = run("host-header", handler, monkeypatch=monkeypatch)
    assert verdict == "verified"
    assert f.verification["where"] == "url-in-body"
    # Bằng chứng phải lưu kèm, để người đọc báo cáo kiểm được mà không phải quét lại:
    # phát hiện host-header 'verified' ngày 27/12 có response_body rỗng.
    assert "wp-verify-fixed.example" in f.verification["snippet"]


def test_host_header_trong_location_thi_verified(monkeypatch):
    def handler(request):
        return httpx.Response(302, headers={
            "location": "http://wp-verify-fixed.example/reset?token=abc"})
    verdict, f = run("host-header", handler, monkeypatch=monkeypatch)
    assert verdict == "verified"
    assert f.verification["where"] == "location"


def test_host_header_in_ra_ngoai_url_chi_la_observed(monkeypatch):
    """RED: bản cũ chấp nhận marker ở BẤT KỲ ĐÂU trong body.

    Một trang chẩn đoán in 'Host: <marker>' thì không đầu độc được link hay cache —
    đúng cái bẫy 'marker chỉ là chuỗi con' đã phải sửa cho CRLF và SSRF."""
    def handler(request):
        return httpx.Response(200, text=(
            "<pre>Chan doan may chu\nHost: wp-verify-fixed.example\nUptime: 3 ngay</pre>"))
    verdict, f = run("host-header", handler, monkeypatch=monkeypatch)
    assert verdict == "observed"
    assert f.verification["oracle"] == "host-echoed-outside-url"


def test_host_header_khong_phan_chieu_unconfirmed(monkeypatch):
    verdict, _ = run("host-header", lambda r: httpx.Response(200, text="trang binh thuong"),
                     monkeypatch=monkeypatch)
    assert verdict == "unconfirmed"


# --- #59: điểm tiêm DẠNG SỐ (không nháy) cũng phải xác minh được -------------

def test_sqli_time_dang_so_khong_nhay_van_verified(monkeypatch):
    """RED: trước #59 oracle time-based chỉ có biến thể mở đầu bằng dấu nháy.

    Đo 27/12 trên chính DVWA mức medium: `1' AND SLEEP(2)-- ` không trễ (medium
    thoát dấu nháy) nhưng `1 AND SLEEP(2)` trễ đúng 2s → SQLi THẬT bị bỏ sót.
    Ở đây chỉ payload DẠNG SỐ mới chậm; payload có dấu nháy thì nhanh như thường."""
    def delay(val):
        # Chỉ payload số (có SLEEP nhưng KHÔNG có dấu nháy) mới trễ.
        if _is_sleep(val) and "'" not in val:
            return 2.5
        return 0.1
    v, guard = _time_verifier(monkeypatch, delay)
    try:
        res = v._verify_sqli_time(IP)
        assert res is not None, "payload dạng số phải xác minh được SQLi"
        assert res["oracle"] == "stable-delay-beyond-paired-control"
    finally:
        guard.close()


def test_sqli_boolean_dang_so_khong_nhay_van_verified():
    """Boolean blind dạng số: `1 AND 1=1` ra bản ghi, `1 AND 1=2` ra rỗng. Payload
    có dấu nháy không ăn (medium thoát nháy) nên chỉ biến thể số mới phân biệt được."""
    def handler(request):
        val = request.url.params.get("value", "")
        if "'" in val:                       # medium thoát dấu nháy → câu lệnh vỡ,
            return httpx.Response(200, text="trang loi giong nhau " * 20)  # mọi payload nháy ra cùng một trang
        if "1=1" in val:
            return httpx.Response(200, text="First name: admin Surname: admin " * 20)
        if "1=2" in val:
            return httpx.Response(200, text="khong co ket qua")
        return httpx.Response(200, text="trang nen mac dinh " * 20)
    verdict, f = run("sqli", handler)
    assert verdict == "verified"
    assert f.verification["method"] == "boolean-differential"
    assert "'" not in f.verification["true_payload"], "phải là biến thể dạng số"


# --- #60: biến thể SỐ cần toán hạng trái HỢP LỆ khi benign rỗng -------------

def test_sqli_boolean_benign_rong_van_seed_duoc_so_hop_le():
    """RED trên code #59: giá trị gốc của tham số thường RỖNG trên form (DVWA gửi
    id=), nên `{benign} AND 1=1` thành ` AND 1=1` → `WHERE id =  AND 1=1` → lỗi cú
    pháp, không bao giờ phân biệt true/false. #60 seed `1` làm toán hạng trái.

    Handler mô phỏng đúng hành vi đó: chỉ khi vế trái là SỐ hợp lệ (`1 AND 1=1`)
    thì true/false mới khác nhau; payload mở đầu bằng khoảng trắng (` AND ...`) hay
    bằng dấu nháy đều trả cùng một trang lỗi."""
    import re as _re

    def handler(request):
        val = request.url.params.get("value", "")
        if "'" in val:                       # nháy: medium thoát → trang lỗi cố định
            return httpx.Response(200, text="trang loi " * 30)
        m = _re.match(r"\s*(\d+)\s+AND\s+1=([12])", val)
        if not m:                            # vế trái rỗng/không hợp lệ → lỗi cú pháp
            return httpx.Response(200, text="trang loi " * 30)
        if m.group(2) == "1":
            return httpx.Response(200, text="First name: admin Surname: admin " * 20)
        return httpx.Response(200, text="khong co ket qua")

    guard = ScopeGuard(["test.local"], 1000,
                       transport=httpx.MockTransport(handler), sleep=lambda _: None)
    ip_rong = InjectionPoint("http://test.local/api", "GET", "value", {"value": ""}, "test")
    try:
        f = Finding("sqli", "test", "sqli", ip_rong.url, "GET", "value", "'", "suspected",
                    "", "evidence", "test", "2026-01-01T00:00:00Z")
        verdict = Verifier(guard, browser_factory=lambda: None).verify(f, ip_rong)
        assert verdict == "verified", "benign rỗng phải được seed '1' để tiêm số hợp lệ"
        assert f.verification["method"] == "boolean-differential"
    finally:
        guard.close()


# --- #61: probe time-based NỐI TIẾP giữa các luồng (không chồng lấn) ---------

def test_sqli_time_noi_tiep_giua_cac_luong():
    """4 luồng verify dùng chung một PHPSESSID. Nếu hai luồng cùng chạy probe SLEEP
    song song thì mẫu kẹp đối chứng của nhau bị khựng → vòng xác nhận (#50) loại
    oan cả SQLi thật. _TIME_BASED_LOCK bảo đảm KHÔNG quá MỘT probe chạy cùng lúc.

    Đo thật đã chứng tỏ ích lợi: bWAPP xác minh thêm 2 SQLi thật qua time-based
    (sqli_2.php, sqli_13.php) mà lượt quét không khoá bỏ sót. Test này chốt bất biến
    'nối tiếp': đếm số probe chạy đồng thời phải luôn = 1 (bỏ khoá thì chạm 2)."""
    import threading as _th
    import time as _time

    guard = ScopeGuard(["test.local"], 1000,
                       transport=httpx.MockTransport(lambda r: httpx.Response(200, text="ok")),
                       sleep=lambda _: None)
    v = Verifier(guard, browser_factory=lambda: None,
                 enable_time_based=True, time_delay=2.0, time_repetitions=2)

    dang_chay = {"n": 0}
    cao_nhat = {"n": 0}
    khoa_dem = _th.Lock()

    def fake_request(ip, value):
        with khoa_dem:
            dang_chay["n"] += 1
            cao_nhat["n"] = max(cao_nhat["n"], dang_chay["n"])
        _time.sleep(0.01)          # giữ cửa sổ mở đủ lâu để luồng kia chen vào nếu có thể
        with khoa_dem:
            dang_chay["n"] -= 1
        return httpx.Response(200, text="ok")

    v._request = fake_request
    threads = [_th.Thread(target=lambda: v._verify_sqli_time(IP)) for _ in range(4)]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        assert cao_nhat["n"] == 1, f"probe time-based bị chồng lấn ({cao_nhat['n']} luồng cùng lúc)"
    finally:
        guard.close()
