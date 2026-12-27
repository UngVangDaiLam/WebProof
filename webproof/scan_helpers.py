"""Hàm dùng chung giữa Detector và Verifier, tránh duplicate."""

from __future__ import annotations

import base64
import re
import urllib.parse

import httpx

from webproof.models import InjectionPoint, BODY_MARKER
import html as _html
from urllib.parse import quote, quote_plus


def body(response: httpx.Response, limit: int = 256_000) -> str:
    """Đọc một phần response để không giữ trang quá lớn trong RAM."""
    return response.content[:limit].decode(response.encoding or "utf-8", errors="replace")


def request_kwargs(ip: InjectionPoint, value: str) -> dict:
    """Tạo kwargs cho httpx request dựa trên method của InjectionPoint.

    Điểm chèn THÂN (XML/JSON): gửi khuôn thân thô với marker thay bằng payload,
    kèm Content-Type. KHÔNG dùng params urlencoded — bề mặt tấn công nằm trong
    thân có cấu trúc, không phải field form.
    """
    if ip.is_body_point:
        marker = BODY_MARKER
        raw = ip.body.replace(marker, value) if marker in ip.body else ip.body
        headers = {"Content-Type": ip.content_type} if ip.content_type else {}
        return {"content": raw.encode("utf-8"), "headers": headers}
    params = dict(ip.params)
    params[ip.param] = value
    method = ip.method.upper()
    if method == "GET":
        return {"params": params}
    if method in ("POST", "PUT"):
        return {"data": params}
    raise ValueError(f"InjectionPoint.method không hỗ trợ: {ip.method!r}")


_URL_ENCODED_RE = re.compile(r"\S*(?:%[0-9A-Fa-f]{2}\S*){2,}")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")
_HEX_ENTITY_RE = re.compile(r"(?:&#x[0-9A-Fa-f]{2};){3,}")


def decode_response(text: str) -> str:
    """Giải mã tự động URL-encoded, base64, hex entity trong response.

    Kế thừa đề xuất bài báo (Section 5) — real-time decoding giúp
    phát hiện payload phản chiếu qua tầng encoding.
    """
    result = text

    def _url_replace(m: re.Match) -> str:
        try:
            return urllib.parse.unquote(m.group())
        except Exception:
            return m.group()

    result = _URL_ENCODED_RE.sub(_url_replace, result)

    def _hex_replace(m: re.Match) -> str:
        try:
            raw = m.group()
            codes = re.findall(r"&#x([0-9A-Fa-f]{2});", raw)
            return "".join(chr(int(c, 16)) for c in codes)
        except Exception:
            return m.group()

    result = _HEX_ENTITY_RE.sub(_hex_replace, result)

    def _b64_replace(m: re.Match) -> str:
        try:
            decoded = base64.b64decode(m.group()).decode("utf-8", errors="replace")
            if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in decoded):
                return decoded
        except Exception:
            pass
        return m.group()

    result = _BASE64_RE.sub(_b64_replace, result)

    return result


# Số ký tự đứng trước marker dùng để nhận ra "đây chỉ là payload bị in lại".
_ECHO_CONTEXT = 8


def marker_beyond_echo(body: str, marker: str, payload: str) -> bool:
    """Marker có nằm NGOÀI chỗ payload bị in lại ra trang không?

    Nhiều trang chỉ in lại tham số (trang XSS/tìm kiếm, trang lỗi 404 của web server).
    Khi đó nonce nằm sẵn trong payload nên "nonce in body" luôn đúng — đó là phản
    chiếu, KHÔNG phải SQL chạy hay file được include. Verifier open-redirect đã tránh
    bẫy này (xem ghi chú ở đó); union-marker và data-uri-marker thì chưa.

    So theo NGỮ CẢNH ĐỨNG TRƯỚC marker, không so cả chuỗi payload: trang 404 của
    Apache cắt mất phần sau dấu '#' nên cách so nguyên chuỗi bị trượt (đo ngày
    24/12/2026 trên unvalidated_redir_fwd_1.php).
    """
    if marker not in body:
        return False
    pos = payload.find(marker)
    if pos < 0:
        return True                      # marker không đến từ payload → chắc chắn thật
    before = payload[max(0, pos - _ECHO_CONTEXT):pos]
    if not before:
        return True

    variants = {before}
    for fn in (lambda s: _html.escape(s), lambda s: _html.escape(s, quote=False),
               quote, quote_plus, lambda s: quote(s, safe="")):
        try:
            variants.add(fn(before))
        except Exception:                # pragma: no cover - mã hoá lạ
            pass

    start = 0
    while True:
        at = body.find(marker, start)
        if at < 0:
            return False                 # mọi lần xuất hiện đều là payload in lại
        head = body[:at]
        if not any(head.endswith(v) for v in variants):
            return True                  # có một chỗ KHÔNG phải in lại → thật
        start = at + 1


_XML_ROOT_RE = re.compile(r'<\s*([A-Za-z_][\w:.-]*)')
_XML_DECL_RE = re.compile(r'^\s*<\?xml[^>]*\?>', re.I)


def xxe_body_payload(template: str, system_uri: str, *,
                     entity: str = "wpxxe", prefix: str = "") -> str:
    """Dựng payload XXE từ KHUÔN THÂN thật thay vì XML chung chung.

    bWAPP xxe-2.php chỉ phản chiếu phần tử <login> trong khuôn <reset>...; gửi
    <foo> chung thì không có gì được phản chiếu (đo 25/12/2026). Nên phải giữ
    đúng khuôn, chỉ: (1) thêm DOCTYPE khai báo external entity với tên gốc khớp
    phần tử gốc, (2) thay marker bằng ``prefix&entity;`` để entity được chèn
    đúng chỗ được phản chiếu.
    """
    root = _XML_ROOT_RE.search(template)
    root_name = root.group(1) if root else "foo"
    doctype = (f'<?xml version="1.0"?><!DOCTYPE {root_name} '
               f'[<!ENTITY {entity} SYSTEM "{system_uri}">]>')
    injected = template.replace(BODY_MARKER, f"{prefix}&{entity};")
    injected = _XML_DECL_RE.sub("", injected).lstrip()   # bỏ <?xml?> cũ, tránh lặp
    return doctype + injected


def json_operator_body(template: str, operator: str) -> str:
    """Chèn một toán tử Mongo vào GIÁ TRỊ một field của khuôn JSON thật.

    body_injection_variants đặt marker *trong* nháy: {"user":"__WP_INJECT__"}.
    Để {"user":{"$ne":""}} hợp lệ thì phải thay CẢ token có nháy, không thay chuỗi
    bên trong (thay ngây thơ sinh {"user":"{"$ne":""}"} → JSON vỡ). Đây là khác biệt
    bản chất so với chèn chuỗi thường."""
    quoted = f'"{BODY_MARKER}"'
    if quoted in template:
        return template.replace(quoted, operator)
    return template.replace(BODY_MARKER, operator)
