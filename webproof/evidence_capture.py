"""Chụp lại request đã gửi và response nhận về, để báo cáo tự kiểm chứng được.

Vì sao cần: trước đây báo cáo chỉ có một câu `evidence` kiểu "response differs
from baseline". Người đọc không có cách nào kiểm lại — không biết đã gửi gì, máy
chủ trả về gì, khác baseline ở chỗ nào. Module này ghi lại đúng cặp request và
response tại thời điểm phát hiện.

Ba nguyên tắc:

1. **Không đoán.** Hàm `capture()` chỉ dựng được từ chính đối tượng response mà
   detector cầm trong tay. Không có response thì trả None, và trang chi tiết nói
   rõ là "không ghi lại được" — khác hẳn với "request rỗng".

2. **Che bí mật.** Cookie phiên và header xác thực bị thay bằng chỉ dấu độ dài.
   Báo cáo là thứ đem đi nộp và chia sẻ; nhét nguyên session cookie vào đó là
   phát tán thông tin đăng nhập của mục tiêu.

3. **Chặn trên kích thước.** Giữ cả trang theo yêu cầu, nhưng cắt ở
   `MAX_BODY_BYTES` và nói rõ đã cắt. Không có chặn trên thì một file tải về
   vài trăm MB đi thẳng vào báo cáo.
"""

from __future__ import annotations

import difflib

# Giữ cả trang HTML (vài chục KB) nhưng chặn file lớn. 256 KB phủ mọi trang web
# thật mà vẫn giữ báo cáo ở mức mở được.
MAX_BODY_BYTES = 256 * 1024

# Header mang bí mật: giữ TÊN để người đọc biết request có gửi gì, bỏ GIÁ TRỊ.
_SECRET_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "proxy-authorization",
    "x-api-key", "x-auth-token", "api-key",
})

# Chỉ những content-type này mới được coi là văn bản và lưu nội dung.
_TEXTUAL = ("text/", "json", "xml", "javascript", "x-www-form-urlencoded", "html")


def _is_textual(content_type: str) -> bool:
    low = (content_type or "").lower()
    if not low:
        return True  # không khai báo: hầu hết là HTML, cứ thử giải mã
    return any(token in low for token in _TEXTUAL)


def _headers(raw) -> dict[str, str]:
    """Header dạng dict, giá trị bí mật thay bằng chỉ dấu độ dài."""
    out: dict[str, str] = {}
    try:
        items = list(raw.items())
    except Exception:
        return out
    for key, value in items:
        if str(key).lower() in _SECRET_HEADERS:
            out[str(key)] = f"<đã ẩn, {len(str(value))} ký tự>"
        else:
            out[str(key)] = str(value)
    return out


def _body_text(raw: bytes, content_type: str) -> tuple[str, bool, int]:
    """Trả (nội dung, đã_cắt, kích_thước_thật)."""
    size = len(raw or b"")
    if not raw:
        return "", False, 0
    if not _is_textual(content_type):
        return f"<nội dung nhị phân, {size} byte>", False, size
    clipped = raw[:MAX_BODY_BYTES]
    try:
        text = clipped.decode("utf-8", errors="replace")
    except Exception:
        return f"<không giải mã được, {size} byte>", False, size
    return text, size > MAX_BODY_BYTES, size


def _elapsed_ms(response) -> float | None:
    try:
        return round(response.elapsed.total_seconds() * 1000, 1)
    except Exception:
        # MockTransport trong test và response dựng tay không có elapsed.
        return None


def _snapshot_request(request) -> dict:
    if request is None:
        return {}
    content_type = ""
    try:
        content_type = request.headers.get("content-type", "")
    except Exception:
        pass
    body = b""
    try:
        body = request.content or b""
    except Exception:
        pass
    text, clipped, size = _body_text(body, content_type)
    return {
        "method": str(getattr(request, "method", "")).upper(),
        "url": str(getattr(request, "url", "")),
        "headers": _headers(getattr(request, "headers", {})),
        "body": text,
        "body_size": size,
        "body_clipped": clipped,
    }


def _snapshot_response(response, *, with_body: bool = True) -> dict:
    content_type = ""
    try:
        content_type = response.headers.get("content-type", "")
    except Exception:
        pass
    raw = b""
    try:
        raw = response.content or b""
    except Exception:
        pass
    text, clipped, size = _body_text(raw, content_type) if with_body else ("", False, len(raw))
    return {
        "status": int(getattr(response, "status_code", 0) or 0),
        "size": size,
        "elapsed_ms": _elapsed_ms(response),
        "headers": _headers(getattr(response, "headers", {})),
        "body": text,
        "body_clipped": clipped,
    }


def _similarity(a: str, b: str) -> float | None:
    if not a and not b:
        return None
    return round(difflib.SequenceMatcher(None, a, b).ratio(), 3)


def capture(response, baseline=None, *, marker: str = "") -> dict | None:
    """Ảnh chụp request/response, kèm so sánh với baseline nếu có.

    `marker` là chuỗi đánh dấu mà detector đi tìm (nonce UNION, dấu hiệu lỗi...).
    Lưu kèm để trang chi tiết tô được đúng chỗ khớp thay vì bắt người đọc dò
    tay trong cả trang HTML.
    """
    if response is None:
        return None
    try:
        snap = _snapshot_response(response)
        out: dict = {
            "request": _snapshot_request(getattr(response, "request", None)),
            "response": snap,
        }
        if marker:
            out["marker"] = marker
        if baseline is not None and baseline is not response:
            base = _snapshot_response(baseline, with_body=False)
            out["baseline"] = {
                "status": base["status"],
                "size": base["size"],
                "elapsed_ms": base["elapsed_ms"],
                "similarity": _similarity(
                    _snapshot_response(baseline)["body"], snap["body"]),
            }
        return out
    except Exception:
        # Chụp bằng chứng hỏng thì mất bằng chứng, KHÔNG được làm hỏng lần quét.
        return None


def curl(exchange: dict | None) -> str:
    """Lệnh curl tái lập request. Header bí mật để dạng chỗ trống phải tự điền."""
    if not exchange:
        return ""
    req = exchange.get("request") or {}
    url = req.get("url")
    if not url:
        return ""
    parts = ["curl", "-i", "-X", req.get("method") or "GET"]
    for key, value in (req.get("headers") or {}).items():
        if str(key).lower() in ("host", "content-length"):
            continue  # curl tự đặt, truyền tay vào là hỏng request
        if str(value).startswith("<đã ẩn"):
            value = "<ĐIỀN GIÁ TRỊ THẬT>"
        parts += ["-H", _q(f"{key}: {value}")]
    if req.get("body"):
        parts += ["--data-raw", _q(req["body"])]
    parts.append(_q(url))
    return " ".join(parts)


def _q(text: str) -> str:
    """Bọc nháy đơn kiểu shell POSIX."""
    return "'" + str(text).replace("'", "'\\''") + "'"
