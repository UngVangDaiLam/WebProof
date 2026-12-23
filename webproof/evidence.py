"""Dịch chuỗi `evidence` sang ngôn ngữ hiển thị.

Vì sao làm ở tầng hiển thị chứ không sửa engine: evidence được sinh ở 56 điểm
rải khắp scanner/verifier/anomaly/engine, và quan trọng hơn — nó đã nằm sẵn
trong các báo cáo cũ dưới dạng chuỗi. Dịch lúc hiển thị giúp báo cáo lưu từ
trước cũng đổi ngôn ngữ theo nút VI/EN, không phải quét lại.

KHÔNG dịch evidence của ZAP (`source="zap-alert"`): đó không phải câu văn mà là
đoạn trích nguyên văn từ response của mục tiêu (`Set-Cookie: PHPSESSID`,
`<title>Index of /vulnerabilities</title>`). Dịch nó là làm sai lệch bằng chứng.

Mỗi mục trong CATALOG là một câu ở cả hai ngôn ngữ. Regex được sinh tự động từ
chính các câu đó, nên dịch được cả hai chiều: chuỗi tiếng Việt lưu trong báo cáo
vẫn hiện ra tiếng Anh khi người dùng bấm EN, và ngược lại.
"""

from __future__ import annotations

import re

LANGUAGES = ("vi", "en")
DEFAULT_LANG = "vi"

# Đặt câu cụ thể lên trước câu tổng quát: regex khớp theo thứ tự.
CATALOG: list[dict[str, str]] = [
    # --- scanner.py: phát hiện theo payload ---
    {"en": "command output signature='{sig}' found in response",
     "vi": "dấu hiệu kết quả lệnh '{sig}' xuất hiện trong response"},
    {"en": "echo marker '{marker}' reflected — command executed",
     "vi": "dấu hiệu echo '{marker}' phản chiếu — lệnh đã được thực thi"},
    {"en": "template expression '{probe}' evaluated to '{expected}'",
     "vi": "biểu thức template '{probe}' được tính ra '{expected}'"},
    {"en": "file content signature='{sig}' in response after path traversal",
     "vi": "dấu hiệu nội dung file '{sig}' trong response sau khi path traversal"},
    {"en": "file signature='{sig}'", "vi": "dấu hiệu file '{sig}'"},
    {"en": "base64 file content", "vi": "nội dung file dạng base64"},
    {"en": "LFI indicator: {detail}", "vi": "dấu hiệu LFI: {detail}"},
    {"en": "XXE response contains '{sig}' indicating file read",
     "vi": "response XXE chứa '{sig}', cho thấy đã đọc được file"},
    {"en": "XXE probe changed the XML parser response",
     "vi": "probe XXE làm thay đổi response của bộ phân tích XML"},
    {"en": "remote content from '{probe}' included in response",
     "vi": "nội dung từ xa '{probe}' được nhúng vào response"},
    {"en": "remote content from '{probe}' changed response",
     "vi": "nội dung từ xa '{probe}' làm thay đổi response"},
    {"en": "redirect to external domain 'example.com' via {method}",
     "vi": "chuyển hướng sang tên miền ngoài 'example.com' qua {method}"},
    {"en": "response contains meta refresh to external domain 'example.com'",
     "vi": "response có meta refresh sang tên miền ngoài 'example.com'"},
    {"en": "POST form at {url} has no CSRF token field",
     "vi": "form POST tại {url} không có trường CSRF token"},
    {"en": "server accepted attacker-supplied session ID '{pair}'",
     "vi": "máy chủ chấp nhận session ID do kẻ tấn công đưa vào '{pair}'"},
    {"en": "missing security header: {header}",
     "vi": "thiếu security header: {header}"},
    {"en": "param '{param}' changed from '{original}' to '{probe}' returned different valid response",
     "vi": "tham số '{param}' đổi từ '{original}' thành '{probe}' trả về response hợp lệ nhưng khác"},
    {"en": "SSRF signature '{hit}' returned", "vi": "trả về dấu hiệu SSRF '{hit}'"},
    {"en": "ACAO={origin}", "vi": "ACAO={origin}"},
    {"en": "CRLF injected header reflected",
     "vi": "header chèn bằng CRLF được phản chiếu"},
    {"en": "Injected header {marker} reflected",
     "vi": "header chèn vào {marker} được phản chiếu"},
    {"en": "{name}={value} reflected in Location",
     "vi": "{name}={value} phản chiếu trong Location"},
    {"en": "{name}={value} reflected in body",
     "vi": "{name}={value} phản chiếu trong body"},
    {"en": "{name} reflected in Location header",
     "vi": "{name} phản chiếu trong header Location"},
    {"en": "{name} reflected in body", "vi": "{name} phản chiếu trong body"},
    {"en": "JWT alg=none accepted", "vi": "JWT với alg=none được chấp nhận"},
    {"en": "malformed JWT accepted", "vi": "JWT sai định dạng vẫn được chấp nhận"},
    {"en": "NoSQL operator changed response",
     "vi": "toán tử NoSQL làm thay đổi response"},
    {"en": "deserialization signature '{hit}'",
     "vi": "dấu hiệu deserialization '{hit}'"},
    {"en": "ambiguous framing caused server error",
     "vi": "framing nhập nhằng gây lỗi phía máy chủ"},
    {"en": "TE.TE obfuscation '{header}' caused server error",
     "vi": "làm rối TE.TE '{header}' gây lỗi phía máy chủ"},
    {"en": "WebSocket endpoint detected", "vi": "phát hiện endpoint WebSocket"},
    {"en": "LLM-suggested payload changed response (check_id={check_id})",
     "vi": "payload do LLM gợi ý làm thay đổi response (check_id={check_id})"},
    {"en": "Statistical anomaly: {anomaly}", "vi": "Bất thường thống kê: {anomaly}"},

    # --- scanner.py: lý do ghép bằng "; " ---
    {"en": "database error signature={sig}", "vi": "dấu hiệu lỗi cơ sở dữ liệu={sig}"},
    {"en": "response differs from baseline", "vi": "response khác với baseline"},
    {"en": "status changed {before}->{after}",
     "vi": "mã trạng thái đổi {before}->{after}"},

    # --- scanner.py: XSS (gốc tiếng Việt) ---
    {"en": "unique marker reflected in response; context={context}; needs browser-exec verifier",
     "vi": "unique marker phản chiếu trong response; context={context}; cần browser-exec verifier"},

    # --- anomaly.py ---
    {"en": "Server header reveals version: '{server}'",
     "vi": "Header Server để lộ phiên bản: '{server}'"},
    {"en": "Header '{name}' reveals: '{value}'",
     "vi": "Header '{name}' để lộ: '{value}'"},
    {"en": "error message pattern found: '{match}'",
     "vi": "tìm thấy mẫu thông báo lỗi: '{match}'"},
    {"en": "server path leaked: '{match}'", "vi": "lộ đường dẫn trên máy chủ: '{match}'"},
    {"en": "software version exposed: '{match}'",
     "vi": "lộ phiên bản phần mềm: '{match}'"},
    {"en": "debug information found: '{match}'",
     "vi": "tìm thấy thông tin debug: '{match}'"},

    # --- engine.py: recon ---
    {"en": "Port {port} ({service}) exposed to network",
     "vi": "Cổng {port} ({service}) mở ra ngoài mạng"},
    {"en": "missing Secure flag", "vi": "thiếu cờ Secure"},
    {"en": "missing HttpOnly flag", "vi": "thiếu cờ HttpOnly"},
    {"en": "Cookie '{name}': {issues}", "vi": "Cookie '{name}': {issues}"},

    # --- recon.py: mã định danh issue của TLS/HSTS, engine đưa thẳng vào evidence ---
    {"en": "HSTS header missing", "vi": "thiếu header HSTS"},
    {"en": "HSTS without includeSubDomains",
     "vi": "HSTS không có includeSubDomains"},
    {"en": "certificate expired", "vi": "chứng chỉ đã hết hạn"},
    {"en": "self-signed certificate", "vi": "chứng chỉ tự ký"},

    # --- Chuỗi của bản cũ: giữ lại để báo cáo lưu trữ vẫn dịch được. ---
    {"en": "Open redirect: server redirect to external domain {domain}",
     "vi": "Open redirect: server redirect đến external domain {domain}"},

    # --- verifier.py (gốc tiếng Việt) ---
    {"en": "Command injection: echo marker appeared intact in response",
     "vi": "Command injection: echo marker xuất hiện nguyên vẹn trong response"},
    {"en": "SSTI: expression {expr} appeared in response",
     "vi": "SSTI: expression {expr} xuất hiện trong response"},
    {"en": "Path traversal: read system file contents via directory traversal",
     "vi": "Path traversal: đọc được nội dung file hệ thống qua directory traversal"},
    {"en": "Path traversal: read win.ini via directory traversal",
     "vi": "Path traversal: đọc được nội dung win.ini qua directory traversal"},
    {"en": "LFI: PHP filter decoded the contents of /etc/passwd",
     "vi": "LFI: PHP filter giải mã được nội dung /etc/passwd"},
    {"en": "LFI: response contains system file contents",
     "vi": "LFI: response chứa nội dung file hệ thống"},
    {"en": "XXE: entity expansion read the contents of {target}",
     "vi": "XXE: entity expansion đọc được nội dung {target}"},
    {"en": "XXE-SSRF: entity expansion reached internal resource {url}",
     "vi": "XXE-SSRF: entity expansion truy cập được internal resource {url}"},
    {"en": "Blind XXE: OOB callback confirms the server parses external entities",
     "vi": "Blind XXE: OOB callback xác nhận server parse external entity"},
    {"en": "Blind XXE: parameter entity OOB callback confirms XXE",
     "vi": "Blind XXE: parameter entity OOB callback xác nhận XXE"},
    {"en": "RFI: data URI content included and displayed in response",
     "vi": "RFI: data URI content included và hiển thị trong response"},
    {"en": "Open redirect: server redirect (HTTP {status}) to external domain {domain}",
     "vi": "Open redirect: server redirect (HTTP {status}) đến external domain {domain}"},
    {"en": "IDOR: changing {param}='{original}' to '{probe}' returned a different valid object",
     "vi": "IDOR: thay {param}='{original}' thành '{probe}' trả về object khác hợp lệ"},
    {"en": "SQLi union marker appeared intact in response",
     "vi": "SQLi union marker xuất hiện nguyên vẹn trong response"},
    {"en": "SQLi boolean produced a stable difference between true and false conditions",
     "vi": "SQLi boolean tạo khác biệt ổn định giữa điều kiện true và false"},
    {"en": "SQLi time-based produced a stable delay matching the payload",
     "vi": "SQLi time-based tạo độ trễ ổn định theo payload"},
    {"en": "JavaScript executed and wrote the correct nonce into window",
     "vi": "JavaScript thực thi và ghi đúng nonce vào window"},
]

_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _compile(template: str) -> re.Pattern:
    """Biến một câu mẫu thành regex, mỗi {tên} thành một nhóm bắt."""
    out, seen = [], set()
    pos = 0
    for m in _PLACEHOLDER.finditer(template):
        out.append(re.escape(template[pos:m.start()]))
        name = m.group(1)
        if name in seen:
            # Cùng một tên xuất hiện hai lần: lần sau phải khớp y hệt lần đầu.
            out.append(f"(?P={name})")
        else:
            seen.add(name)
            out.append(f"(?P<{name}>.*?)")
        pos = m.end()
    out.append(re.escape(template[pos:]))
    return re.compile("^" + "".join(out) + "$", re.S)


_COMPILED: list[tuple[list[re.Pattern], dict[str, str]]] = [
    ([_compile(entry[lang]) for lang in LANGUAGES if entry.get(lang)], entry)
    for entry in CATALOG
]


def _match(text: str):
    for patterns, entry in _COMPILED:
        for rx in patterns:
            m = rx.match(text)
            if m:
                return m, entry
    return None, None


def _join_parts(text: str, sep: str, lang: str, depth: int):
    """Dịch một chuỗi ghép, chỉ khi MỌI phần đều nhận ra được.
    Nếu có phần lạ thì trả None để không cắt nhầm câu văn bình thường."""
    parts = text.split(sep)
    if len(parts) < 2:
        return None
    done = []
    for part in parts:
        m, entry = _match(part.strip())
        if not m:
            return None
        done.append(_fill(m, entry, lang, depth))
    return sep.join(done)


def _fill(m: re.Match, entry: dict, lang: str, depth: int) -> str:
    args = {k: render(v, lang, depth - 1) for k, v in m.groupdict().items()}
    template = entry.get(lang) or entry.get(DEFAULT_LANG) or m.group(0)
    try:
        return template.format(**args)
    except (KeyError, IndexError):
        return m.group(0)


# recon.py phát ra mã định danh trần (ví dụ "hsts_missing") và engine đưa thẳng
# chuỗi đó vào evidence, nên trang hiển thị đúng cái mã. Quy nó về câu tiếng Anh
# trong CATALOG rồi mới dịch.
_TOKENS = {
    "hsts_missing": "HSTS header missing",
    "hsts_no_includesubdomains": "HSTS without includeSubDomains",
    "cert_expired": "certificate expired",
    "self_signed": "self-signed certificate",
    "self_signed_cert": "self-signed certificate",
}


def render(text, lang: str = DEFAULT_LANG, depth: int = 3) -> str:
    """Dịch một chuỗi evidence. Không nhận ra thì trả nguyên văn."""
    if not text or depth <= 0:
        return text
    raw = str(text)
    stripped = _TOKENS.get(raw.strip(), raw.strip())
    if not stripped:
        return raw

    for sep in ("; ", ", "):
        joined = _join_parts(stripped, sep, lang, depth)
        if joined is not None:
            return joined

    m, entry = _match(stripped)
    if m:
        return _fill(m, entry, lang, depth)
    return raw


def is_known(text) -> bool:
    """Catalog có nhận ra chuỗi này không.

    Khác với so sánh render() != text: một số câu có bản vi trùng en
    (ACAO=..., Cookie '...': ...), nhận ra được nhưng dịch xong vẫn y nguyên.
    """
    if not text:
        return False
    stripped = _TOKENS.get(str(text).strip(), str(text).strip())
    if not stripped:
        return False
    if _match(stripped)[0] is not None:
        return True
    for sep in ("; ", ", "):
        parts = stripped.split(sep)
        if len(parts) > 1 and all(_match(p.strip())[0] is not None for p in parts):
            return True
    return False
