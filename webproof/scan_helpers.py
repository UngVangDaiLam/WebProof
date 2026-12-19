"""Hàm dùng chung giữa Detector và Verifier, tránh duplicate."""

from __future__ import annotations

import base64
import re
import urllib.parse

import httpx

from webproof.models import InjectionPoint


def body(response: httpx.Response, limit: int = 256_000) -> str:
    """Đọc một phần response để không giữ trang quá lớn trong RAM."""
    return response.content[:limit].decode(response.encoding or "utf-8", errors="replace")


def request_kwargs(ip: InjectionPoint, value: str) -> dict:
    """Tạo kwargs cho httpx request dựa trên method của InjectionPoint."""
    params = dict(ip.params)
    params[ip.param] = value
    method = ip.method.upper()
    if method == "GET":
        return {"params": params}
    if method == "POST":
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
