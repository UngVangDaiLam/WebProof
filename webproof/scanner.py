"""Detector cho SQL injection và reflected XSS.

Module này chỉ tạo ứng viên ``suspected``. Việc kết luận phải do Verifier
thực hiện bằng oracle tương ứng.
"""

from __future__ import annotations

import logging
import re
import secrets
import base64
import json
from datetime import datetime, timezone
from typing import Iterable

import httpx

from webproof.evidence_capture import capture as _capture
from webproof.http_client import POINT_ERRORS, ScopeGuard
from webproof.text_compare import less_similar_than, similarity
from webproof.url_discovery import SITE_WIDE_SOURCE, is_object_reference
from webproof.models import Finding, InjectionPoint, Session
from webproof.payloads import load as load_payloads, safety_filter
from webproof.scan_helpers import (body as _body, decode_response, json_operator_body,
                                   marker_beyond_echo, request_kwargs as _request_kwargs,
                                   xxe_body_payload)
from webproof.anomaly import ResponseProfile, detect_heuristic_issues

logger = logging.getLogger("webproof.scanner")

# Các dấu hiệu lỗi phổ biến chỉ dùng để tạo ứng viên. Chúng không phải oracle.
_SQL_ERROR_SIGNATURES = (
    "sql syntax",
    "mysql",
    "mariadb",
    "postgresql",
    "pg_query",
    "sqlite error",
    "ora-00",
    "odbc sql",
    "jdbc sql",
    "unclosed quotation mark",
    "unterminated quoted string",
    "quoted string not properly terminated",
)

_SQL_PROBES = ("'", '"', ")")

# Cặp (TRUE, FALSE) song song về cú pháp cho oracle boolean-blind: khi error-based
# bị chặn (addslashes/mysqli_real_escape/trang ẩn lỗi), ta vẫn phân biệt được SQLi
# qua chênh lệch giữa điều kiện luôn-đúng và luôn-sai. Dựng nội bộ, read-only
# (không ';', không ghi/xoá/sleep). {v} = giá trị gốc của tham số để neo ngữ cảnh.
_SQL_BOOLEAN_PAIRS = (
    ("{v} AND 1=1", "{v} AND 1=2"),              # numeric: WHERE id = {v}
    ("{v}' AND '1'='1", "{v}' AND '1'='2"),      # chuỗi nháy đơn
    ('{v}" AND "1"="1', '{v}" AND "1"="2'),      # chuỗi nháy kép
    ("{v}') AND ('1'='1", "{v}') AND ('1'='2"),  # nháy đơn trong ngoặc
    ("{v}%' AND '1'='1", "{v}%' AND '1'='2"),    # ngữ cảnh LIKE '%{v}%'
)

# Các danh sách probe bị áp ngân sách max_probes_per_check (những loại có nhiều payload).
_PROBE_ATTRS = (
    "sql_probes", "cmdi_probes", "ssti_probes", "path_traversal_probes",
    "lfi_probes", "xxe_probes", "rfi_probes", "open_redirect_probes",
    "session_fixation_probes", "idor_probes", "ssrf_probes", "nosqli_probes",
    "deserialization_probes", "cors_probes", "crlf_probes", "host_header_probes",
    "jwt_probes", "smuggling_probes", "websocket_probes",
)

_FILE_SIGNATURES = ("root:x:0:0:", "root:*:", "[extensions]", "[fonts]")

# Điểm chèn THÂN (XML/JSON) chỉ chạy các check biết chèn vào thân có cấu trúc.
# Các check theo-param (sqli/xss/… reflect param URL/form) chạy trên thân sẽ chỉ
# tạo nhiễu và FP, nên bỏ qua. XXE (XML) và NoSQL (JSON) là bề mặt thân.
_BODY_AWARE_CHECKS = frozenset({"xxe", "nosqli"})

# Toán tử Mongo chèn vào GIÁ TRỊ một field: {"$ne":…}, {"$regex":…}… ($where KHÔNG
# hợp lệ ở mức field-value — nó là toán tử truy vấn gốc → xếp vào nhóm toàn-thân).
_NOSQL_VALUE_OP_RE = re.compile(
    r'^\{\s*"\$(ne|gt|gte|lt|lte|regex|in|nin|exists|not)"\s*:', re.I)

# Giá trị Host/X-Forwarded-Host KHÔNG an toàn để gửi thô: chứa CR/LF thật, hoặc
# lưu dưới dạng escape literal "\r"/"\n" (các payload "double Host"/CRLF trong
# host-header.txt). Qua client httpx an toàn chúng vô dụng — h11 từ chối CR/LF
# thật (LocalProtocolError), còn backslash literal không server nào phản chiếu mà
# server strict (Apache của bWAPP) lại ĐÓNG kết nối → RemoteProtocolError làm
# retry 3 lần vô ích rồi bỏ nguyên check. Kỹ thuật CRLF-trên-Host cần raw socket,
# điều client an toàn này cố ý không làm. Lọc để không phí request + không spam log.
_HOST_HEADER_UNSAFE_RE = re.compile(r"[\r\n]|\\[rn]")
_CMD_SIGNATURES = ("uid=", "gid=", "groups=")
_CMD_SIGNATURES_PING = ("bytes from", "icmp_seq=", "ttl=", "reply from", "packets transmitted")
_CMD_SIGNATURES_EXTRA = ("windows ip configuration", "inet ", "volume serial number", "directory of ")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _reflection_context(body: str, marker: str) -> str:
    """Ghi nhận context thô để Verifier chọn payload phù hợp."""
    if re.search(r"<script[^>]*>[^<]*" + re.escape(marker), body, re.I | re.S):
        return "script"
    if re.search(r"<(?:a|img|form)\b[^>]*\b(?:href|src|action)\s*=\s*['\"][^'\"]*" + re.escape(marker), body, re.I):
        return "attribute-url"
    if re.search(r"\b(?:href|src|value|action)\s*=\s*['\"][^'\"]*" + re.escape(marker), body, re.I):
        return "attribute"
    # KHÔNG kết luận "html-escaped" ở đây: marker chỉ gồm chữ và số nên bản escape
    # của nó bằng chính nó → điều kiện cũ luôn đúng, mọi phản chiếu đều bị dán nhãn
    # html-escaped, kể cả trang không hề mã hoá đầu ra (đo 24/12/2026). Việc trang có
    # mã hoá hay không do _escaping_report kiểm bằng ký tự thật.
    return "html-body"


def _body_similarity(a: str, b: str) -> float:
    """Tỉ lệ giống nhau giữa 2 body (0..1). Dùng cho oracle boolean-blind."""
    if a == b:
        return 1.0
    if not a and not b:
        return 1.0
    return similarity(a, b)


def _response_changed(baseline: httpx.Response, candidate: httpx.Response) -> bool:
    """Dynamic query analysis — kế thừa đề xuất bài báo (Section 5).

    Phân tích đa tầng thay vì chỉ so sánh text:
    1. Status code khác → chắc chắn thay đổi
    2. Content-Length chênh lệch lớn → tín hiệu mạnh
    3. Header quan trọng khác → tín hiệu phụ
    4. Body similarity ratio → tín hiệu chi tiết
    5. HTML structure diff (tag-only) → phát hiện thay đổi cấu trúc
    """
    if baseline.status_code != candidate.status_code:
        return True

    before = _body(baseline)
    after = _body(candidate)
    if before == after:
        return False

    len_before = len(before)
    len_after = len(after)
    if len_before > 0:
        length_ratio = abs(len_after - len_before) / max(len_before, 1)
        if length_ratio > 0.5:
            return True

    ct_before = baseline.headers.get("content-type", "")
    ct_after = candidate.headers.get("content-type", "")
    if ct_before != ct_after:
        return True

    if less_similar_than(before, after, 0.85):
        return True

    tags_before = _extract_tag_skeleton(before)
    tags_after = _extract_tag_skeleton(after)
    return tags_before != tags_after and less_similar_than(tags_before, tags_after, 0.90)


_TAG_RE = re.compile(r'<(/?\w+)[^>]*>')


def _extract_tag_skeleton(html_body: str) -> str:
    """Trích chuỗi tag HTML (bỏ nội dung text) để so sánh cấu trúc DOM."""
    return " ".join(m.group(1).lower() for m in _TAG_RE.finditer(html_body[:50_000]))


class Detector:
    """Sinh finding nghi ngờ từ một ``InjectionPoint``."""

    def __init__(
        self,
        guard: ScopeGuard,
        enabled_checks: Iterable[str] = ("sqli", "xss"),
        *,
        xss_marker_factory=secrets.token_hex,
        session: Session | None = None,
        payload_root: str = "payloads",
        use_evasion: bool = False,
        use_fuzzer: bool = False,
        llm=None,
        passive_only: bool = False,
        evasion_depth: int = 5,
        fuzzer_depth: int = 3,
        recon_summary: dict | None = None,
        max_probes_per_check: int | None = None,
    ):
        self.guard = guard
        self.enabled_checks = {str(check).lower() for check in enabled_checks}
        self._xss_marker_factory = xss_marker_factory
        self.session = session
        self.payload_root = payload_root
        self._use_evasion = use_evasion
        self._use_fuzzer = use_fuzzer
        self._llm = llm
        self._passive_only = passive_only
        self._evasion_depth = evasion_depth
        self._fuzzer_depth = fuzzer_depth
        self._recon_summary = recon_summary or {}
        self._heuristic_cache: set[str] = set()
        self._security_headers_cache: set[str] = set()
        # Các check mức-endpoint (không phụ thuộc giá trị param) chỉ cần chạy 1 lần cho
        # mỗi (check, method, url): một URL có N param sinh N điểm chèn, nhưng host-header/
        # cors/csrf/... cho cùng kết quả → chạy lại N lần là lãng phí + sinh finding trùng.
        self._endpoint_check_cache: set[tuple[str, str, str]] = set()
        self._profiles: dict[str, ResponseProfile] = {}
        self._baseline_cache: dict[tuple[str, str, str], httpx.Response] = {}
        self.sql_probes = self._clean_probes((*_SQL_PROBES, *load_payloads("sqli", payload_root)))
        self.cmdi_probes = self._clean_probes(load_payloads("cmdi", payload_root))
        self.ssti_probes = self._clean_probes(load_payloads("ssti", payload_root))
        self.path_traversal_probes = self._clean_probes(load_payloads("path-traversal", payload_root))
        self.lfi_probes = self._clean_probes(load_payloads("lfi", payload_root))
        self.xxe_probes = self._clean_probes(load_payloads("xxe", payload_root), allow_xml=True)
        self.rfi_probes = self._clean_probes(load_payloads("rfi", payload_root))
        self.open_redirect_probes = self._clean_probes(load_payloads("open-redirect", payload_root))
        self.csrf_tokens = self._clean_probes(load_payloads("csrf", payload_root))
        self.session_fixation_probes = self._clean_probes(load_payloads("session-fixation", payload_root))
        self.idor_probes = self._clean_probes(load_payloads("idor", payload_root))
        self.ssrf_probes = self._clean_probes(safety_filter(load_payloads("ssrf", payload_root)))
        self.nosqli_probes = self._clean_probes(safety_filter(load_payloads("nosqli", payload_root)))
        # Chia probe NoSQL cho bề mặt THÂN JSON: field-level (toán tử thay giá trị 1
        # field) và whole-body (object đủ field / $where — gửi làm cả thân).
        self.nosqli_value_ops = [p for p in self.nosqli_probes if _NOSQL_VALUE_OP_RE.match(p)]
        self.nosqli_whole_body = [
            p for p in self.nosqli_probes
            if p.lstrip().startswith("{") and not _NOSQL_VALUE_OP_RE.match(p) and "$" in p]
        self.deserialization_probes = self._clean_probes(safety_filter(load_payloads("deserialization", payload_root)))
        self.cors_probes = self._clean_probes(load_payloads("cors", payload_root))
        self.crlf_probes = self._clean_probes(load_payloads("crlf", payload_root))
        self.host_header_probes = [
            p for p in self._clean_probes(load_payloads("host-header", payload_root))
            if not _HOST_HEADER_UNSAFE_RE.search(p)]
        self.jwt_probes = self._clean_probes(load_payloads("jwt", payload_root))
        self.smuggling_probes = self._clean_probes(load_payloads("http-smuggling", payload_root))
        self.websocket_probes = self._clean_probes(load_payloads("websocket", payload_root))
        # Giới hạn ngân sách probe cho mỗi check: tránh bùng nổ request (mỗi điểm
        # không-dính sẽ gửi HẾT danh sách). Cắt TRƯỚC evasion/fuzzer để biến thể vẫn
        # được sinh từ các probe mạnh nhất ở đầu. None = không giới hạn (mặc định, cho test).
        self.max_probes_per_check = max_probes_per_check
        if max_probes_per_check:
            for attr in _PROBE_ATTRS:
                lst = getattr(self, attr, None)
                if isinstance(lst, list) and len(lst) > max_probes_per_check:
                    setattr(self, attr, lst[:max_probes_per_check])
        if use_evasion:
            self._apply_evasion()
        if use_fuzzer:
            self._apply_fuzzer()

    @staticmethod
    def _clean_probes(probes: Iterable[str], **_kw: object) -> list[str]:
        """Loại trùng lặp. Comment/blank đã lọc bởi payloads.load()."""
        seen: set[str] = set()
        cleaned: list[str] = []
        for probe in probes:
            value = probe.strip()
            if not value or value in seen:
                continue
            seen.add(value)
            cleaned.append(value)
        return cleaned

    def _apply_evasion(self) -> None:
        """Mở rộng probe list bằng evasion variants (cải tiến #7)."""
        from webproof.evasion import obfuscate
        probe_attrs = [
            "sql_probes", "cmdi_probes", "ssti_probes",
            "path_traversal_probes", "lfi_probes", "ssrf_probes",
            "nosqli_probes", "crlf_probes",
        ]
        depth = self._evasion_depth
        variants_per = 3 if depth <= 5 else 5
        for attr in probe_attrs:
            original = getattr(self, attr, [])
            if not original:
                continue
            extended = list(original)
            seen = set(original)
            for probe in original[:depth]:
                for variant in obfuscate(probe)[:variants_per]:
                    if variant not in seen:
                        seen.add(variant)
                        extended.append(variant)
            setattr(self, attr, extended)

    def _apply_fuzzer(self) -> None:
        """Mở rộng probe list bằng mutation variants (cải tiến #9)."""
        from webproof.fuzzer import mutate
        probe_attrs = [
            "sql_probes", "cmdi_probes", "ssti_probes",
            "path_traversal_probes", "lfi_probes",
        ]
        depth = self._fuzzer_depth
        mutations_per = 2 if depth <= 3 else 4
        for attr in probe_attrs:
            original = getattr(self, attr, [])
            if not original:
                continue
            extended = list(original)
            seen = set(original)
            for probe in original[:depth]:
                for variant in mutate(probe, mutations_per):
                    if variant not in seen:
                        seen.add(variant)
                        extended.append(variant)
            setattr(self, attr, extended)

    def _request(self, ip: InjectionPoint, value: str) -> httpx.Response:
        kwargs = _request_kwargs(ip, value)
        if self.session:
            if self.session.cookies:
                kwargs["cookies"] = self.session.cookies
            if self.session.headers:
                # Gộp, KHÔNG ghi đè: điểm chèn thân đã đặt Content-Type, phải giữ.
                kwargs["headers"] = {**self.session.headers, **kwargs.get("headers", {})}
        try:
            return self.guard.request(ip.method, ip.url, **kwargs)
        except httpx.TransportError:
            logger.debug("TransportError cho %s %s — trả response giả", ip.method, ip.url[:60])
            return httpx.Response(status_code=0, request=httpx.Request(ip.method, ip.url))

    # Check chỉ phụ thuộc (method, url) + header/cookie, KHÔNG phụ thuộc giá trị param
    # → chạy 1 lần/endpoint thay vì lặp theo từng param. (security-headers tự cache riêng
    # theo url; idor/ssrf/crlf/sqli/... bơm vào param nên vẫn chạy per-param.)
    _ENDPOINT_LEVEL_CHECKS = frozenset({
        "csrf", "session-fixation", "cors", "host-header", "http-smuggling", "websocket",
    })

    def find_candidates(self, ip: InjectionPoint) -> list[Finding]:
        """Chạy các detector được bật cho một điểm chèn."""
        findings: list[Finding] = []
        if ip.url not in self._heuristic_cache:
            self._heuristic_cache.add(ip.url)
            findings.extend(self._detect_heuristics(ip))
        if self._passive_only:
            return findings
        if not ip.param:
            logger.info("Bỏ qua active scan cho %s — không có param", ip.url[:60])
            return findings
        # Mỗi check tự cô lập lỗi HTTP: một request hỏng (vd RemoteProtocolError dai
        # dẳng sau khi đã retry) chỉ làm bỏ check đó, KHÔNG vứt các candidate đã tìm
        # được ở những check trước (trước đây lỗi ở xxe làm mất cả finding sqli).
        # EmergencyStopError / OutOfScopeError không phải httpx.HTTPError → vẫn nổi lên.
        for check, method in (
            ("sqli", self._detect_sqli), ("xss", self._detect_xss),
            ("cmdi", self._detect_cmdi), ("ssti", self._detect_ssti),
            ("path-traversal", self._detect_path_traversal), ("lfi", self._detect_lfi),
            ("xxe", self._detect_xxe), ("rfi", self._detect_rfi),
            ("open-redirect", self._detect_open_redirect), ("csrf", self._detect_csrf),
            ("session-fixation", self._detect_session_fixation),
            ("security-headers", self._detect_security_headers), ("idor", self._detect_idor),
            ("ssrf", self._detect_ssrf), ("cors", self._detect_cors),
            ("crlf", self._detect_crlf), ("host-header", self._detect_host_header),
            ("jwt", self._detect_jwt), ("nosqli", self._detect_nosqli),
            ("deserialization", self._detect_deserialization),
            ("http-smuggling", self._detect_http_smuggling),
            ("websocket", self._detect_websocket),
        ):
            if check not in self.enabled_checks:
                continue
            # Điểm chèn thân: chỉ chạy check hiểu thân có cấu trúc (xxe). Check
            # theo-param chạy trên thân chỉ sinh nhiễu/FP.
            if ip.is_body_point and check not in _BODY_AWARE_CHECKS:
                continue
            # Check mức-endpoint: bỏ qua nếu đã chạy cho (check, method, url) này rồi.
            if check in self._ENDPOINT_LEVEL_CHECKS:
                key = (check, ip.method.upper(), ip.url)
                if key in self._endpoint_check_cache:
                    continue
                self._endpoint_check_cache.add(key)
            try:
                findings.extend(method(ip))
            except POINT_ERRORS as e:
                # Ghi CẢ nội dung lỗi, không chỉ tên loại. Lỗi #46 phải truy mất nhiều
                # giờ chỉ vì dòng log này giấu mất thông điệp: 12 check bị bỏ mà không
                # biết URL nào làm httpx ném InvalidURL. Một dòng log thiếu thông tin
                # đắt hơn nhiều so với một dòng log dài.
                logger.warning("  check %s tại %s param=%s → bỏ qua check (lỗi HTTP: %s: %s)",
                               check, ip.url[:50], ip.param, type(e).__name__, str(e)[:200])
        # Anomaly detection — khi đủ baseline stats, tìm bất thường về size/status
        # (bỏ qua điểm chèn thân: baseline/LLM theo-param không hợp với thân XML/JSON)
        profile = None if ip.is_body_point else self._profiles.get(ip.url)
        if profile and profile.sample_count >= 5:
            baseline_resp = self._baseline(ip)
            resp_size = len(_body(baseline_resp))
            anomalies = profile.detect_anomalies(0, resp_size, baseline_resp.status_code)
            if anomalies:
                for anomaly in anomalies:
                    findings.append(self._finding(
                        ip, "anomaly", "Anomaly Detection", anomaly.split(":")[0],
                        "", f"Statistical anomaly: {anomaly}", status="observed",
                    ))
        # LLM suggest_payloads — khi không tìm thấy gì bằng standard probes
        if not findings and self._llm and not ip.is_body_point:
            findings.extend(self._detect_with_llm(ip))
        return findings

    def _finding(self, ip: InjectionPoint, check_id: str, vuln_type: str, subtype: str,
                 payload: str, evidence: str, *, status: str = "suspected",
                 response=None, baseline=None, marker: str = "") -> Finding:
        """Dựng một Finding.

        `response` phải là ĐÚNG response đã dẫn tới kết luận này. Không truyền
        thì `exchange` để None — thà không có bằng chứng còn hơn gắn nhầm
        response của check khác. (Năm detector không gọi `_request` ngay trước
        khi dựng Finding, nên "lấy request gần nhất" cho kết quả sai.)
        """
        return Finding(
            vuln_type=vuln_type, subtype=subtype, check_id=check_id,
            url=ip.url, method=ip.method.upper(), param=ip.param, payload=payload,
            status=status, severity="", evidence=evidence, source="webproof-detector", detected_at=_now(),
            exchange=_capture(response, baseline, marker=marker),
        )

    def _detect_with_llm(self, ip: InjectionPoint) -> list[Finding]:
        """Thử payload do LLM gợi ý khi standard probes thất bại."""
        try:
            from webproof.llm_interface import suggest_payloads
        except ImportError:
            return []
        for check_id in ("sqli", "xss", "cmdi"):
            if check_id not in self.enabled_checks:
                continue
            context = {
                "check_id": check_id,
                "url": ip.url,
                "param": ip.param,
                "evidence": "",
                "existing_payloads": getattr(self, f"{check_id.replace('-','_')}_probes", [])[:5],
                "technologies": self._recon_summary.get("technologies", {}),
            }
            payloads = suggest_payloads(self._llm, context)
            if not payloads:
                continue
            baseline = self._baseline(ip)
            for payload in payloads[:5]:
                response = self._request(ip, payload)
                if _response_changed(baseline, response):
                    return [self._finding(
                        ip, check_id, f"LLM-detected {check_id}",
                        "llm-suggested", payload,
                        f"LLM-suggested payload changed response (check_id={check_id})",
                    response=response, baseline=baseline)]
        return []

    def _detect_heuristics(self, ip: InjectionPoint) -> list[Finding]:
        """Phát hiện vấn đề bảo mật theo heuristic — không cần payload (cải tiến #5/#6)."""
        try:
            response = self._baseline(ip)
            body_text = _body(response)
            headers = dict(response.headers)
            issues = detect_heuristic_issues(body_text, headers)
        except Exception:
            return []
        findings: list[Finding] = []
        for issue in issues:
            findings.append(self._finding(
                ip, "heuristic", "Information Disclosure",
                issue["type"], "", issue["detail"], status="observed",
            response=response))
        return findings

    def _detect_cmdi(self, ip: InjectionPoint) -> list[Finding]:
        baseline_resp = self._baseline(ip)
        baseline = decode_response(_body(baseline_resp)).lower()
        all_sigs = (*_CMD_SIGNATURES, *_CMD_SIGNATURES_PING, *_CMD_SIGNATURES_EXTRA)
        for probe in self.cmdi_probes:
            response = self._request(ip, probe)
            text = decode_response(_body(response)).lower()
            for signature in all_sigs:
                if signature in text and signature not in baseline:
                    return [self._finding(ip, "cmdi", "Command Injection", "os-command", probe,
                                           f"command output signature='{signature}' found in response",
                                           response=response, baseline=baseline_resp, marker=signature)]
            if probe.lower().startswith("echo wp_safe_"):
                marker = probe.split()[-1].lower()
                if marker in text and marker not in baseline:
                    return [self._finding(ip, "cmdi", "Command Injection", "os-command", probe,
                                           f"echo marker '{marker}' reflected — command executed",
                                           response=response, baseline=baseline_resp, marker=marker)]
        return []

    _SSTI_EXPECT = {"49", "7777777"}

    def _detect_ssti(self, ip: InjectionPoint) -> list[Finding]:
        baseline_resp = self._baseline(ip)
        baseline = _body(baseline_resp)
        for probe in self.ssti_probes:
            if "7*7" not in probe and "7*'7'" not in probe:
                continue
            expected = "7777777" if "7*'7'" in probe else "49"
            if expected in baseline:
                continue
            response = self._request(ip, probe)
            text = _body(response)
            if expected in text:
                return [self._finding(ip, "ssti", "Server-Side Template Injection", "expression", probe,
                                       f"template expression '{probe}' evaluated to '{expected}'",
                                       response=response, baseline=baseline_resp, marker=expected)]
        return []

    def _detect_path_traversal(self, ip: InjectionPoint) -> list[Finding]:
        baseline_resp = self._baseline(ip)
        baseline = decode_response(_body(baseline_resp)).lower()
        for probe in self.path_traversal_probes:
            response = self._request(ip, probe)
            text = decode_response(_body(response)).lower()
            for signature in _FILE_SIGNATURES:
                if signature.lower() in text and signature.lower() not in baseline:
                    return [self._finding(ip, "path-traversal", "Directory Traversal", "file-read", probe,
                                           f"file content signature='{signature}' in response after path traversal",
                                           response=response, baseline=baseline_resp, marker=signature)]
        return []

    def _detect_lfi(self, ip: InjectionPoint) -> list[Finding]:
        baseline_resp = self._baseline(ip)
        raw_baseline = _body(baseline_resp).lower()
        decoded_baseline = decode_response(raw_baseline)
        base64_pattern = re.compile(r"[A-Za-z0-9+/]{50,}={0,2}")
        for probe in self.lfi_probes:
            response = self._request(ip, probe)
            raw_text = _body(response).lower()
            decoded_text = decode_response(raw_text)
            signature = next((s for s in _FILE_SIGNATURES if s.lower() in decoded_text and s.lower() not in decoded_baseline), None)
            if signature:
                detail = f"file signature='{signature}'"
            elif base64_pattern.search(raw_text) and not base64_pattern.search(raw_baseline):
                detail = "base64 file content"
            else:
                continue
            return [self._finding(ip, "lfi", "Local File Inclusion", "file-read", probe,
                                   f"LFI indicator: {detail}",
                                   response=response, baseline=baseline_resp,
                                   marker=signature or "")]
        return []

    def _detect_xxe(self, ip: InjectionPoint) -> list[Finding]:
        if ip.method.upper() not in ("POST", "PUT") or not self.xxe_probes:
            return []
        baseline_response = self._baseline(ip)
        baseline = _body(baseline_response).lower()
        if self.session and self.session.headers:
            session_headers = dict(self.session.headers)
        else:
            session_headers = {}
        cookies = self.session.cookies if self.session else None

        # Điểm chèn THÂN: chèn entity vào KHUÔN thật của trang (vd <reset><login>…),
        # không gửi <foo> chung — <foo> không được phản chiếu nên oracle trượt
        # (đo 25/12/2026 trên bWAPP xxe-2.php). Giữ Content-Type thật của request.
        if ip.is_body_point:
            # Chỉ thân XML mới là bề mặt XXE; thân JSON để _detect_nosqli lo.
            ct = (ip.content_type or "").lower()
            if "xml" not in ct and not ip.body.lstrip().startswith("<"):
                return []
            headers = {"Content-Type": ip.content_type or "application/xml", **session_headers}
            for target_file in ("/etc/passwd", "/etc/hostname"):
                payload = xxe_body_payload(ip.body, f"file://{target_file}")
                response = self.guard.request(ip.method, ip.url, content=payload.encode(),
                                              headers=headers, cookies=cookies)
                text = _body(response).lower()
                signature = next((s for s in _FILE_SIGNATURES
                                  if s.lower() in text and s.lower() not in baseline), None)
                if signature:
                    return [self._finding(ip, "xxe", "XML External Entity", "file-read", payload,
                                          f"XXE response contains '{signature}' indicating file read",
                                          response=response, baseline=baseline_response)]
                if response.status_code >= 400 and response.status_code != baseline_response.status_code:
                    return [self._finding(ip, "xxe", "XML External Entity", "xml-error", payload,
                                          "XXE probe changed the XML parser response",
                                          response=response, baseline=baseline_response)]
            return []

        headers = {"Content-Type": "application/xml", **session_headers}
        for probe in self.xxe_probes:
            response = self.guard.request("POST", ip.url, content=probe.encode(), headers=headers,
                                           cookies=cookies)
            text = _body(response).lower()
            signature = next((s for s in _FILE_SIGNATURES if s.lower() in text and s.lower() not in baseline), None)
            if signature:
                return [self._finding(ip, "xxe", "XML External Entity", "file-read", probe,
                                       f"XXE response contains '{signature}' indicating file read", response=response, baseline=baseline_response)]
            if response.status_code >= 400 and response.status_code != baseline_response.status_code:
                return [self._finding(ip, "xxe", "XML External Entity", "xml-error", probe,
                                       "XXE probe changed the XML parser response", response=response, baseline=baseline_response)]
        return []

    def _detect_rfi(self, ip: InjectionPoint) -> list[Finding]:
        baseline = self._baseline(ip)
        baseline_text = _body(baseline)
        for probe in self.rfi_probes:
            response = self._request(ip, probe)
            text = _body(response)
            if "example domain" in text.lower() or "illustrative examples" in text.lower():
                return [self._finding(ip, "rfi", "Remote File Inclusion", "remote-content", probe,
                                       f"remote content from '{probe}' included in response",
                                  response=response, baseline=baseline, marker=probe)]
            if response.status_code == 200 and _response_changed(baseline, response):
                return [self._finding(ip, "rfi", "Remote File Inclusion", "remote-content", probe,
                                       f"remote content from '{probe}' changed response",
                                  response=response, baseline=baseline, marker=probe)]
        return []

    def _detect_open_redirect(self, ip: InjectionPoint) -> list[Finding]:
        for probe in self.open_redirect_probes:
            response = self._request(ip, probe)
            location = response.headers.get("location", "")
            if 300 <= response.status_code < 400 and "example.com" in location.lower():
                return [self._finding(ip, "open-redirect", "Open Redirect", "external-redirect", probe,
                                       f"redirect to external domain 'example.com' via {ip.method.upper()}",
                                  response=response)]
            if "<meta" in _body(response).lower() and "example.com" in _body(response).lower():
                return [self._finding(ip, "open-redirect", "Open Redirect", "meta-refresh", probe,
                                       "response contains meta refresh to external domain 'example.com'",
                                  response=response)]
        return []

    _CSRF_TOKEN_NAMES = frozenset({
        "csrf_token", "_token", "_csrf", "csrfmiddlewaretoken",
        "__requestverificationtoken", "authenticity_token",
        "xsrf-token", "x-csrf-token", "x-xsrf-token", "_csrf_token",
        "csrf", "token", "nonce", "state", "csrftoken",
    })

    def _detect_csrf(self, ip: InjectionPoint) -> list[Finding]:
        if ip.method.upper() != "POST":
            return []
        response = self._baseline(ip)
        text = _body(response)
        if "<form" not in text.lower():
            return []
        inputs = re.findall(r"<input\b[^>]*\bname\s*=\s*['\"]([^'\"]+)", text, re.I)
        if not any(name.lower() in self._CSRF_TOKEN_NAMES for name in inputs):
            return [self._finding(ip, "csrf", "Cross-Site Request Forgery", "missing-token", "",
                                   f"POST form at {ip.url} has no CSRF token field",
                                  response=response)]
        return []

    def _detect_session_fixation(self, ip: InjectionPoint) -> list[Finding]:
        if not self.session or not self.session_fixation_probes:
            return []
        for name in self.session_fixation_probes:
            if "=" in name:
                name, value = name.split("=", 1)
            else:
                value = "WEBPROOF_FIXATION_TEST"
            response = self.guard.request(ip.method, ip.url, **_request_kwargs(ip, ip.params.get(ip.param, "")),
                                          cookies={name: value})
            set_cookie = response.headers.get("set-cookie", "")
            if f"{name}={value}".lower() in set_cookie.lower():
                return [self._finding(ip, "session-fixation", "Session Fixation", "fixed-session", value,
                                       f"server accepted attacker-supplied session ID '{name}={value}'",
                                  response=response)]
        return []

    def _detect_security_headers(self, ip: InjectionPoint) -> list[Finding]:
        if ip.url in self._security_headers_cache:
            return []
        self._security_headers_cache.add(ip.url)
        response = self._baseline(ip)
        headers = {key.lower() for key in response.headers}
        required = ["x-content-type-options", "content-security-policy"]
        if ip.url.lower().startswith("https://"):
            required.append("strict-transport-security")
        if "x-frame-options" not in headers and "content-security-policy" not in headers:
            required.append("x-frame-options")
        for header in required:
            if header not in headers:
                return [self._finding(ip, "security-headers", "Security Headers", "missing-header", header,
                                       f"missing security header: {header}", status="observed",
                                  response=response, marker=header)]
        return []

    def _detect_idor(self, ip: InjectionPoint) -> list[Finding]:
        if self.session is None:
            return []
        original = ip.params.get(ip.param, "")
        # IDOR nói về THAM CHIẾU tới object. Giá trị gốc không giống mã định danh
        # (ô tìm kiếm 'ZAP', tên 'sci-fi', URL, tên file) thì đổi giá trị đương nhiên
        # đổi nội dung trang — đó không phải bằng chứng gì. Đo trên lần quét
        # 24/12/2026: 57/74 phát hiện IDOR rơi vào nhóm này.
        if not is_object_reference(original):
            return []
        # Menu điều hướng (vd chọn trang/chủ đề): đổi giá trị thì nội dung đổi là THIẾT KẾ,
        # không phải lộ object của người khác. Lần quét 24/12/2026 báo nhầm 2 ca kiểu này.
        if ip.source == SITE_WIDE_SOURCE:
            return []
        baseline = self._baseline(ip)
        for probe in self.idor_probes:
            if probe == original:
                continue
            response = self._request(ip, probe)
            if response.status_code == 200 and _body(response) != _body(baseline):
                return [self._finding(ip, "idor", "Insecure Direct Object Reference", "object-reference", probe,
                                       f"param '{ip.param}' changed from '{original}' to '{probe}' returned different valid response",
                                  response=response, baseline=baseline)]
        return []

    def _detect_ssrf(self, ip: InjectionPoint) -> list[Finding]:
        baseline_resp = self._baseline(ip)
        baseline = _body(baseline_resp)
        signatures = ("ami-id", "instance-id", "iam/security-credentials", "computemetadata", "redis_version", "mongodb", "ssh-2.0", "root:")
        for probe in self.ssrf_probes:
            response = self._request(ip, probe)
            text = _body(response).lower()
            # 'instance-id', 'ami-id', 'iam/security-credentials' là MỘT PHẦN của chính
            # probe (http://169.254.169.254/latest/meta-data/instance-id). Trang in lại
            # tham số — hoặc lỗi MySQL trích lại nó — là đủ để khớp chữ ký, nên lần quét
            # 24/12/2026 báo 30 ca SSRF trên các ô text như firstname/title.
            hit = next((s for s in signatures
                        if s in text and s not in baseline.lower()
                        and marker_beyond_echo(text, s, probe.lower())), None)
            if hit:
                return [self._finding(ip, "ssrf", "Server-Side Request Forgery", "internal-response", probe,
                                       f"SSRF signature '{hit}' returned",
                                       response=response, baseline=baseline_resp, marker=hit)]
        return []

    def _detect_cors(self, ip: InjectionPoint) -> list[Finding]:
        origins = self.cors_probes if self.cors_probes else ["http://webproof-origin.example"]
        for origin in origins:
            headers = {"Origin": origin}
            if self.session:
                headers.update(self.session.headers)
            try:
                response = self.guard.request(ip.method, ip.url, headers=headers, cookies=self.session.cookies if self.session else None)
            except (UnicodeEncodeError, httpx.InvalidURL):
                continue
            acao = response.headers.get("access-control-allow-origin", "")
            if acao == origin or acao == "*":
                return [self._finding(ip, "cors", "CORS Misconfiguration", "reflected-origin", origin, f"ACAO={acao}",
                                  response=response, marker=acao)]
        return []

    _CRLF_SIGNATURES = ("x-injected", "crlftest", "injected-header")

    def _detect_crlf(self, ip: InjectionPoint) -> list[Finding]:
        for probe in self.crlf_probes:
            response = self._request(ip, probe)
            hdrs = str(response.headers).lower()
            if any(sig in hdrs for sig in self._CRLF_SIGNATURES):
                return [self._finding(ip, "crlf", "CRLF Injection", "header-injection", probe, "CRLF injected header reflected",
                                  response=response)]
        marker = f"X-CRLF-{secrets.token_hex(4)}"
        for prefix in ("%0d%0a", "%0a", "%E5%98%8A%E5%98%8D", "%250d%250a"):
            probe = f"{prefix}{marker}:true"
            response = self._request(ip, probe)
            if marker.lower() in str(response.headers).lower():
                return [self._finding(ip, "crlf", "CRLF Injection", "header-injection", probe, f"Injected header {marker} reflected",
                                  response=response)]
        return []

    _HOST_HEADER_NAMES = ("X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "Host")

    def _detect_host_header(self, ip: InjectionPoint) -> list[Finding]:
        baseline = _body(self._baseline(ip))
        marker = f"wp-{secrets.token_hex(4)}.example"

        def _probe(name: str, value: str) -> httpx.Response | None:
            # Cô lập lỗi theo TỪNG probe: một giá trị Host làm server đóng kết nối
            # (RemoteProtocolError sau khi retry) chỉ bỏ probe đó, KHÔNG bỏ cả check
            # host-header cho URL — các probe sạch phía sau vẫn được thử. Cũng bỏ
            # sẵn giá trị không gửi được thô (CR/LF) để không phí request.
            if _HOST_HEADER_UNSAFE_RE.search(value):
                return None
            headers = {name: value}
            if self.session:
                headers.update(self.session.headers)
            try:
                return self.guard.request(ip.method, ip.url, headers=headers,
                                          cookies=self.session.cookies if self.session else None)
            except POINT_ERRORS as e:
                logger.debug("  host-header probe %s=%r tại %s → bỏ probe (%s)",
                             name, value[:40], ip.url[:50], type(e).__name__)
                return None

        for name in self._HOST_HEADER_NAMES:
            response = _probe(name, marker)
            if response is None:
                continue
            body = _body(response)
            location = response.headers.get("location", "")
            if marker in body and marker not in baseline:
                return [self._finding(ip, "host-header", "Host Header Injection", "host-override", marker, f"{name} reflected in body",
                                  response=response, marker=marker)]
            if marker in location:
                return [self._finding(ip, "host-header", "Host Header Injection", "host-override", marker, f"{name} reflected in Location header",
                                  response=response, marker=marker)]
        for host_val in self.host_header_probes:
            for name in ("X-Forwarded-Host", "Host"):
                response = _probe(name, host_val)
                if response is None:
                    continue
                body = _body(response)
                location = response.headers.get("location", "")
                if host_val in body and host_val not in baseline:
                    return [self._finding(ip, "host-header", "Host Header Injection", "host-override", host_val, f"{name}={host_val} reflected in body",
                                  response=response, marker=host_val)]
                if host_val in location and host_val not in baseline:
                    return [self._finding(ip, "host-header", "Host Header Injection", "host-override", host_val, f"{name}={host_val} reflected in Location",
                                  response=response, marker=host_val)]
        return []

    def _detect_jwt(self, ip: InjectionPoint) -> list[Finding]:
        response = self._baseline(ip)
        token_re = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
        token = next(iter(token_re.findall(_body(response) + response.headers.get("set-cookie", ""))), None)
        if not token:
            return []
        parts = token.split(".")
        forged = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." + parts[1] + "."
        candidate = self._request(ip, forged)
        if candidate.status_code < 400:
            return [self._finding(ip, "jwt", "JWT Vulnerability", "none-algorithm", forged, "JWT alg=none accepted", response=candidate, baseline=response)]
        for probe in self.jwt_probes:
            candidate = self._request(ip, probe)
            if candidate.status_code < 400 and _response_changed(response, candidate):
                return [self._finding(ip, "jwt", "JWT Vulnerability", "malformed-token", probe, "malformed JWT accepted", response=candidate, baseline=response)]
        return []

    # Dấu hiệu backend là SQL thật (MySQL/Postgres/…), không phải kho NoSQL.
    _SQL_ENGINE_RE = re.compile(
        r'mysql|mariadb|postgre|sqlite|mssql|sql syntax|sqlstate', re.I)

    def _detect_nosqli(self, ip: InjectionPoint) -> list[Finding]:
        baseline = self._baseline(ip)
        # param[$ne]= biến giá trị thành mảng trong PHP, nên MỌI app PHP đều đổi phản hồi.
        # Trang nào lộ ra là backend SQL thì đó không thể là NoSQL injection — lần quét
        # 24/12/2026 báo 13 ca trên bWAPP (MySQL, không có MongoDB).
        if self._SQL_ENGINE_RE.search(_body(baseline)):
            return []

        # Bề mặt THÂN JSON: chèn toán tử Mongo thành JSON hợp lệ (thay cả token có
        # nháy), không gửi probe theo-param. bWAPP không có MongoDB nên nhánh này
        # dành cho target khác có backend NoSQL + request JSON.
        if ip.is_body_point:
            ct = (ip.content_type or "").lower()
            if "json" not in ct and not ip.body.lstrip().startswith(("{", "[")):
                return []
            cookies = self.session.cookies if self.session else None
            headers = {"Content-Type": ip.content_type or "application/json"}
            if self.session and self.session.headers:
                headers.update(self.session.headers)
            # (A) field-level: thay giá trị field bằng object toán tử
            # (B) whole-body: gửi object đủ field / $where làm cả thân
            attempts = ([("operator-injection", json_operator_body(ip.body, op))
                         for op in self.nosqli_value_ops]
                        + [("whole-body-operator", wb) for wb in self.nosqli_whole_body])
            for subtype, probe_body in attempts:
                response = self.guard.request(ip.method, ip.url, content=probe_body.encode("utf-8"),
                                              headers=headers, cookies=cookies)
                if response.status_code < 400 and _response_changed(baseline, response):
                    if self._SQL_ENGINE_RE.search(_body(response)):
                        continue
                    return [self._finding(ip, "nosqli", "NoSQL Injection", subtype, probe_body,
                                          "NoSQL operator changed response",
                                          response=response, baseline=baseline)]
            return []

        for probe in self.nosqli_probes:
            response = self._request(ip, probe)
            if response.status_code < 400 and _response_changed(baseline, response):
                if self._SQL_ENGINE_RE.search(_body(response)):
                    continue
                return [self._finding(ip, "nosqli", "NoSQL Injection", "operator-injection", probe, "NoSQL operator changed response",
                                  response=response, baseline=baseline)]
        return []

    def _detect_deserialization(self, ip: InjectionPoint) -> list[Finding]:
        baseline_resp = self._baseline(ip)
        baseline = _body(baseline_resp)
        signatures = ("objectinputstream", "unserialize()", "pickle.loads", "classnotfoundexception", "unpicklingerror")
        for probe in self.deserialization_probes:
            response = self._request(ip, probe)
            text = _body(response).lower()
            hit = next((s for s in signatures
                        if s in text and s not in baseline.lower()
                        and marker_beyond_echo(text, s, probe.lower())), None)
            if hit:
                return [self._finding(ip, "deserialization", "Insecure Deserialization", "error-disclosure", probe,
                                       f"deserialization signature '{hit}'",
                                       response=response, baseline=baseline_resp, marker=hit)]
        return []

    def _detect_http_smuggling(self, ip: InjectionPoint) -> list[Finding]:
        cookies = self.session.cookies if self.session else None
        try:
            response = self.guard.request("POST", ip.url, content=b"0\r\n\r\n",
                                           headers={"Content-Length": "0", "Transfer-Encoding": "chunked"}, cookies=cookies)
            if response.status_code >= 500:
                return [self._finding(ip, "http-smuggling", "HTTP Request Smuggling", "parser-differential", "CL.TE probe", "ambiguous framing caused server error",
                                  response=response)]
        except Exception:
            pass
        te_variants = [p for p in self.smuggling_probes if p.lower().startswith("transfer-encoding")]
        for te_val in te_variants:
            te_header = te_val.split(":", 1)[1].strip() if ":" in te_val else te_val
            try:
                response = self.guard.request("POST", ip.url, content=b"0\r\n\r\n",
                                               headers={"Content-Length": "0", "Transfer-Encoding": te_header}, cookies=cookies)
                if response.status_code >= 500:
                    return [self._finding(ip, "http-smuggling", "HTTP Request Smuggling", "te-obfuscation", te_val, f"TE.TE obfuscation '{te_header}' caused server error",
                                  response=response)]
            except Exception:
                continue
        return []

    def _detect_websocket(self, ip: InjectionPoint) -> list[Finding]:
        headers = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": base64.b64encode(secrets.token_bytes(16)).decode()}
        response = self.guard.request("GET", ip.url, headers=headers, cookies=self.session.cookies if self.session else None)
        if response.status_code == 101:
            return [self._finding(ip, "websocket", "WebSocket Vulnerability", "ws-endpoint", "Upgrade: websocket", "WebSocket endpoint detected", status="observed",
                                  response=response)]
        return []

    def _baseline(self, ip: InjectionPoint) -> httpx.Response:
        # Cache baseline theo (method, url, param): nhiều detector gọi _baseline cho
        # cùng một điểm chèn → chỉ gửi 1 request thật, các lần sau dùng lại response.
        key = (ip.method.upper(), ip.url, ip.param)
        cached = self._baseline_cache.get(key)
        if cached is not None:
            resp = cached
        else:
            resp = self._request(ip, ip.params.get(ip.param, ""))
            self._baseline_cache[key] = resp
        profile = self._profiles.get(ip.url)
        if profile is None:
            profile = ResponseProfile()
            self._profiles[ip.url] = profile
        profile.record(0, len(_body(resp)), resp.status_code)
        return resp

    def _detect_sqli(self, ip: InjectionPoint) -> list[Finding]:
        baseline = self._baseline(ip)
        findings: list[Finding] = []

        for probe in self.sql_probes:
            response = self._request(ip, probe)
            text = decode_response(_body(response))
            lowered = text.lower()
            signature = next((s for s in _SQL_ERROR_SIGNATURES if s in lowered), None)
            changed = _response_changed(baseline, response)
            server_error = response.status_code >= 500 and baseline.status_code < 500
            if not (signature or changed or server_error):
                continue

            reasons = []
            if signature:
                reasons.append(f"database error signature={signature!r}")
            if changed:
                reasons.append("response differs from baseline")
            if server_error:
                reasons.append(f"status changed {baseline.status_code}->{response.status_code}")
            findings.append(
                Finding(
                    vuln_type="SQL Injection",
                    subtype="error-based",
                    check_id="sqli",
                    url=ip.url,
                    method=ip.method.upper(),
                    param=ip.param,
                    payload=probe,
                    status="suspected",
                    severity="",
                    evidence="; ".join(reasons),
                    source="webproof-detector",
                    detected_at=_now(),
                    # Dấu hiệu lỗi CSDL là chỗ cần tô trong response; không có
                    # dấu hiệu (chỉ khác baseline) thì để trống, trang chi tiết
                    # vẫn hiện bảng so sánh.
                    exchange=_capture(response, baseline, marker=signature or ""),
                )
            )
            # Một ứng viên cho mỗi điểm là đủ. Verifier sẽ thử oracle theo thứ tự.
            break

        # Error-based/diff không thấy gì → thử oracle boolean-blind (blind SQLi khi
        # lỗi bị chặn: addslashes/real_escape ở security level cao, hoặc trang ẩn lỗi).
        if not findings:
            findings.extend(self._detect_sqli_boolean(ip, baseline))
        return findings

    def _detect_sqli_boolean(
        self, ip: InjectionPoint, baseline: httpx.Response
    ) -> list[Finding]:
        """Oracle boolean-blind: so cặp điều kiện luôn-đúng / luôn-sai.

        Nguyên tắc: nếu tham số injectable, ``... AND 1=1`` giữ trang ~ như bình thường
        còn ``... AND 1=2`` làm kết quả khác đi. Ngưỡng *thích nghi theo nhiễu*: gửi
        TRUE hai lần để đo nhiễu nội tại của trang, chỉ báo khi FALSE lệch khỏi TRUE
        nhiều hơn hẳn mức nhiễu đó → nhạy với khác biệt nhỏ (1 dòng/0 dòng) mà vẫn
        ít dương tính giả.
        """
        if baseline.status_code == 0 or baseline.status_code >= 500:
            return []
        base_val = (ip.params.get(ip.param) or "1").strip() or "1"
        base_body = _body(baseline)

        for true_tpl, false_tpl in _SQL_BOOLEAN_PAIRS:
            true_payload = true_tpl.format(v=base_val)
            false_payload = false_tpl.format(v=base_val)

            rt1 = self._request(ip, true_payload)
            if rt1.status_code == 0 or rt1.status_code >= 500:
                continue
            bt1 = _body(rt1)
            # TRUE (điều kiện luôn-đúng) phải giữ trang gần như baseline; nếu lệch nhiều
            # nghĩa là payload phá cú pháp / sai ngữ cảnh (vd nháy bị escape) → bỏ cặp này.
            sim_true_base = _body_similarity(base_body, bt1)
            if sim_true_base < 0.90:
                continue

            rf1 = self._request(ip, false_payload)
            if rf1.status_code == 0:
                continue
            bf1 = _body(rf1)
            # Lặp lại lần 2 để tách nhiễu khỏi tín hiệu thật.
            bt2 = _body(self._request(ip, true_payload))
            bf2 = _body(self._request(ip, false_payload))

            # Nhiễu nội tại trong từng lớp (2 request giống hệt nhau).
            noise = max(1.0 - _body_similarity(bt1, bt2),
                        1.0 - _body_similarity(bf1, bf2))
            # Khác biệt giữa lớp TRUE và lớp FALSE, đo 2 lần để kiểm tra lặp lại.
            inter1 = 1.0 - _body_similarity(bt1, bf1)
            inter2 = 1.0 - _body_similarity(bt2, bf2)
            inter = (inter1 + inter2) / 2.0
            repeatable = abs(inter1 - inter2) <= max(noise, 0.002)

            # Tín hiệu độ dài: hai lớp tách biệt ổn định về kích thước (bắt tốt
            # trường hợp còn/mất 1 dòng kết quả — chênh lệch nhỏ mà difflib ratio
            # trên trang lớn hay làm "chìm").
            len_t = (len(bt1) + len(bt2)) / 2.0
            len_f = (len(bf1) + len(bf2)) / 2.0
            len_jitter = max(abs(len(bt1) - len(bt2)), abs(len(bf1) - len(bf2)))
            len_signal = abs(len_t - len_f) > max(len_jitter * 2, 20)

            status_differs = rt1.status_code != rf1.status_code
            # Tín hiệu ratio: TRUE/FALSE tách thành 2 cụm ổn định, khác nhau rõ hơn nhiễu.
            ratio_signal = repeatable and inter > noise and inter >= 0.004

            if status_differs or ratio_signal or (len_signal and repeatable):
                evidence = (
                    f"boolean-blind: TRUE≈baseline (sim={sim_true_base:.3f}); "
                    f"TRUE vs FALSE khác biệt lặp lại (inter={inter:.4f}, "
                    f"nhiễu={noise:.4f}, Δlen={abs(len_t - len_f):.0f}B)"
                    + (f"; status {rt1.status_code}->{rf1.status_code}"
                       if status_differs else "")
                )
                return [
                    Finding(
                        vuln_type="SQL Injection",
                        subtype="boolean-based",
                        check_id="sqli",
                        url=ip.url,
                        method=ip.method.upper(),
                        param=ip.param,
                        payload=f"{true_payload}  ‖  {false_payload}",
                        status="suspected",
                        severity="",
                        evidence=evidence,
                        source="webproof-detector",
                        detected_at=_now(),
                        # Oracle boolean so lớp TRUE với lớp FALSE, nên bằng
                        # chứng là cặp đó, không phải baseline vô hại.
                        exchange=_capture(rf1, rt1),
                    )
                ]
        return []

    def _detect_xss(self, ip: InjectionPoint) -> list[Finding]:
        marker = f"WPXSS_{self._xss_marker_factory(8)}"
        response = self._request(ip, marker)
        text = _body(response)
        if marker not in text:
            return []

        return [
            Finding(
                vuln_type="Cross-Site Scripting",
                subtype="reflected",
                check_id="xss",
                url=ip.url,
                method=ip.method.upper(),
                param=ip.param,
                payload=marker,
                status="suspected",
                severity="",
                evidence=(
                    "unique marker phản chiếu trong response; "
                    f"context={_reflection_context(text, marker)}; cần browser-exec verifier"
                ),
                source="webproof-detector",
                detected_at=_now(),
                exchange=_capture(response, marker=marker),
            )
        ]


def find_candidates(
    ip: InjectionPoint,
    guard: ScopeGuard,
    enabled_checks: Iterable[str] = ("sqli", "xss"),
) -> list[Finding]:
    """Hàm tiện ích tương thích với interface ``find_candidates(ip)``."""
    return Detector(guard, enabled_checks).find_candidates(ip)

