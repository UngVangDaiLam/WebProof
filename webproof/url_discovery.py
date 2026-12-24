"""Tìm URL và điểm chèn theo chuẩn HTML/HTTP chung, không dựa vào một web cụ thể.

Dùng html.parser thay cho regex vì web thật có đủ kiểu viết: thuộc tính không có
nháy, `&amp;` trong href, <base href>, form không đóng thẻ, <button name=...>.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

# GET vào các link này làm mất phiên hoặc xoá dữ liệu trên web thật → không tự ghé.
# Không tính dấu "_" là ranh giới để không loại nhầm trang như ba_logout.php.
_UNSAFE_LINK_RE = re.compile(
    r'(?<![a-z0-9_])(?:log-?out|log-?off|sign-?out|delete|remove|destroy|purge|unsubscribe)'
    r'(?![a-z_-]*\.(?:css|js|png|jpe?g|gif|svg)\b)', re.I)

_STATIC_EXT_RE = re.compile(
    r'\.(?:css|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp[34]|webm|avi|mov|'
    r'pdf|zip|gz|rar|7z|docx?|xlsx?|pptx?|map)$', re.I)

# Một đoạn đường dẫn/giá trị CHỈ là số, uuid hoặc hash: cùng một trang, khác bản ghi.
_ID_RE = re.compile(r'^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,})$', re.I)

# Chuỗi trong JS trông như đường dẫn: "/api/x", 'rest/y?z=1', "page.php?id=2"
_JS_PATH_RE = re.compile(
    r'''["'`]((?:/(?!/)|(?:api|rest|graphql|v\d)/)[\w\-./~]{1,150}(?:\?[\w\-.=&%]*)?'''
    r'''|[\w\-/]{1,100}\.(?:php|aspx?|jsp|do|action|cgi)(?:\?[\w\-.=&%]*)?)["'`]''', re.I)


_SITE_WIDE_MIN_PAGES = 10
_SITE_WIDE_MIN_SHARE = 0.3


# Tên ô/nút chỉ thao tác phá huỷ dữ liệu: không gửi, không fuzz (CLAUDE.md: non-destructive).
_DESTRUCTIVE_NAME_RE = re.compile(
    r'(?<![a-z0-9])(?:delete|destroy|purge|remove|drop|truncate|wipe|erase|deactivate'
    r'|unsubscribe|revoke)(?![a-z0-9])', re.I)


def is_destructive_name(*parts: str) -> bool:
    """Tên (hoặc value) của ô form cho thấy nó kích hoạt xoá/huỷ dữ liệu."""
    return any(_DESTRUCTIVE_NAME_RE.search(p or "") for p in parts)


# Trang liệt kê thư mục của Apache/nginx có sẵn link đổi thứ tự cột: ?C=N;O=D.
# Đó là tham số của web server, không phải ô nhập của ứng dụng → quét chỉ tốn request.
_INDEX_SORT = {"C": set("NMSD"), "O": set("AD")}


# Mã định danh object: số, uuid, hash hoặc mã ngắn kiểu A1B2. KHÔNG gồm chuỗi rỗng,
# câu chữ, URL hay đường dẫn file — đổi những thứ đó thì trang đổi là đương nhiên.
_OBJECT_REF_RE = re.compile(
    r'^(?:\d{1,12}'                                  # 7, 42, 100399
    r'|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'   # uuid
    r'|[0-9a-f]{16,64}'                              # hash
    r'|[A-Z]{1,4}[-_]?\d{1,10}'                      # ORD-1234, INV_88
    r')$', re.I)


# Nguồn đánh dấu điểm chèn thuộc form có mặt trên gần như mọi trang (menu điều hướng).
SITE_WIDE_SOURCE = "site-wide-form"


def is_object_reference(value: str) -> bool:
    """Giá trị có trông như một tham chiếu tới object không (dùng cho IDOR)."""
    return bool(value) and bool(_OBJECT_REF_RE.match(value.strip()))


def is_index_sort_param(path: str, name: str, value: str) -> bool:
    """Tham số sắp xếp của trang liệt kê thư mục (chỉ xét URL kết thúc bằng '/')."""
    if not path.endswith("/"):
        return False
    allowed = _INDEX_SORT.get(name)
    return allowed is not None and bool(value) and set(value.upper().split(";")[0]) <= allowed


def is_unsafe_link(url: str) -> bool:
    parts = urlsplit(url)
    return bool(_UNSAFE_LINK_RE.search(f"{parts.path}?{parts.query}"))


def is_static(url: str) -> bool:
    return bool(_STATIC_EXT_RE.search(urlsplit(url).path))


def path_shape(url: str) -> str:
    """/product/12 và /product/99 → cùng dạng. sqli_1.php và sqli_2.php → khác dạng."""
    return "/".join("{id}" if _ID_RE.match(seg) else seg
                    for seg in urlsplit(url).path.split("/"))


def url_shape(url: str) -> tuple:
    """Dạng của URL kể cả query. Giá trị chữ được giữ vì ?page=home và ?page=news
    thường là hai trang khác nhau."""
    query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    return path_shape(url), tuple(sorted(
        (name, "{id}" if _ID_RE.match(value) else value) for name, value in query))


class ShapeLimiter:
    """Chỉ nhận vài URL đầu của mỗi dạng, để 10.000 trang sản phẩm không ăn hết ngân sách."""

    def __init__(self, limit: int):
        self._limit, self._count = limit, Counter()

    def allow(self, shape) -> bool:
        self._count[shape] += 1
        return self._count[shape] <= self._limit


def site_wide_signatures(pages: dict[str, list["Form"]]) -> set[tuple]:
    """Chữ ký của form nằm trong khung chung của web (menu, ô tìm kiếm, nhận tin).

    Phải vừa có trên nhiều trang vừa chiếm tỉ lệ lớn: vài trang khác nhau tình cờ có
    form cùng tên ô (vd hai trang cùng hỏi họ tên) thì vẫn phải quét từng trang."""
    with_forms = [forms for forms in pages.values() if forms]
    count = Counter(sig for forms in with_forms for sig in {f.signature for f in forms})
    needed = max(_SITE_WIDE_MIN_PAGES, len(with_forms) * _SITE_WIDE_MIN_SHARE)
    return {sig for sig, n in count.items() if n >= needed}


# Ô không điền: mật khẩu (tránh đổi/tạo tài khoản thật), file, và ô ẩn/chỉ-đọc.
_NO_FILL_TYPES = {"password", "file", "hidden"}
# Giá trị mồi theo type. Trang thường kiểm tra định dạng, điền sai kiểu thì vẫn bị từ chối.
_FILL_BY_TYPE = {
    "email": "webproof@example.com", "url": "http://example.com/",
    "tel": "0123456789", "number": "1", "range": "1", "color": "#000000",
    "date": "2020-01-01", "month": "2020-01", "week": "2020-W01",
    "time": "12:00", "datetime-local": "2020-01-01T12:00",
}
# Nhiều trang dùng type="text" cho email/số điện thoại → đoán thêm theo tên ô.
_FILL_BY_NAME = (
    (re.compile(r'e?mail', re.I), "webproof@example.com"),
    (re.compile(r'phone|mobile|tel\b', re.I), "0123456789"),
    (re.compile(r'url|website|link|redirect', re.I), "http://example.com/"),
    (re.compile(r'age|qty|quantity|amount|count|year|price|\bnum', re.I), "1"),
    (re.compile(r'date|birth|dob', re.I), "2020-01-01"),
)
_FILL_DEFAULT = "webproof"


def companion_value(kind: str, name: str) -> str:
    """Giá trị mồi cho những ô KHÔNG phải ô đang thử.

    Gửi form với các ô khác để trống thì trang bắt nhập đủ sẽ từ chối ngay, nên ô
    đang thử coi như chưa được kiểm tra (đo 24/12/2026: các trang XSS cơ bản của
    bWAPP không ra phát hiện nào chỉ vì lý do này). Giá trị mồi là dữ liệu vô hại,
    đúng định dạng, để request đi được tới phần xử lý thật.
    """
    kind = kind.lower()
    if kind in _NO_FILL_TYPES:
        return ""
    if kind in _FILL_BY_TYPE:
        return _FILL_BY_TYPE[kind]
    for pattern, value in _FILL_BY_NAME:
        if pattern.search(name):
            return value
    return _FILL_DEFAULT


@dataclass
class Form:
    action: str
    method: str
    fields: dict[str, str] = field(default_factory=dict)   # mọi field gửi kèm
    fuzzable: list[str] = field(default_factory=list)       # field người dùng nhập được
    options: list[str] = field(default_factory=list)        # lựa chọn của mọi <select>

    @property
    def signature(self) -> tuple:
        """Hai form cùng chữ ký là cùng một form đặt trên nhiều trang. Không xét action
        (form hay gửi về chính trang đang mở) và giá trị (token đổi theo từng trang)."""
        return self.method, tuple(self.fields), tuple(self.fuzzable), tuple(self.options)


class _PageParser(HTMLParser):
    def __init__(self, page_url: str):
        super().__init__(convert_charrefs=True)
        self.base = page_url
        self.page_url = page_url
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.inline_js: list[str] = []
        self.forms: list[Form] = []
        self._form: Form | None = None
        self._submit_done = False
        self._select: str | None = None
        self._select_state = ""      # "" | "first" | "selected"
        self._in_script = False

    def _url(self, value: str) -> str:
        try:
            return urldefrag(urljoin(self.base, value.strip()))[0]
        except ValueError:
            return ""

    def _add_link(self, value: str | None) -> None:
        if value and not re.match(r'\s*(?:#|javascript:|mailto:|tel:|data:)', value, re.I):
            url = self._url(value)
            if url.startswith(("http://", "https://")):
                self.links.append(url)

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urljoin(self.page_url, a["href"])
        elif tag in ("a", "area"):
            self._add_link(a.get("href"))
        elif tag in ("iframe", "frame"):
            self._add_link(a.get("src"))
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                self.scripts.append(self._url(a["src"]))
        elif tag == "form":
            action = a.get("action", "")
            url = self.page_url if not action or action.startswith("#") else self._url(action)
            method = (a.get("method") or "GET").upper()
            self._form = Form(url, method if method in ("GET", "POST") else "GET")
            self._submit_done = False
            self.forms.append(self._form)
        elif self._form is not None:
            self._form_field(tag, a)

    def _form_field(self, tag: str, a: dict[str, str]) -> None:
        name = a.get("name", "")
        kind = a.get("type", "").lower()
        if tag == "option" and self._select:
            self._form.options.append(a.get("value", ""))
            state = "selected" if "selected" in a else "first"
            if self._select_state == "" or (state == "selected" and self._select_state == "first"):
                self._form.fields[self._select] = a.get("value", "")
                self._select_state = state
        elif not name:
            if tag == "select":
                self._select = None
        elif tag == "button" or (tag == "input" and kind in ("submit", "image", "button", "reset")):
            # Gửi kèm nút submit đầu tiên (server hay kiểm tra isset), không fuzz.
            # Bỏ qua nút xoá/huỷ: bấm nhầm nó là mất dữ liệu của trang.
            if kind == "submit" or (tag == "button" and not kind):
                if not self._submit_done and not is_destructive_name(name, a.get("value", "")):
                    self._form.fields[name] = a.get("value") or name
                    self._submit_done = True
        elif tag in ("input", "select", "textarea"):
            if is_destructive_name(name, a.get("value", "")):
                return          # ô xoá/huỷ: không gửi, cũng không fuzz
            if tag == "input" and kind == "checkbox":
                # Trình duyệt CHỈ gửi checkbox đã tick. Gửi hết như trước là tự bật
                # những lựa chọn người dùng không chọn (vd ô "xoá hết mục").
                if "checked" in a:
                    self._form.fields[name] = a.get("value") or "on"
            elif tag == "input" and kind == "radio":
                # Radio là chọn-một: giữ cái đang chọn, không có thì lấy cái đầu để
                # form vẫn hợp lệ.
                if name not in self._form.fields or "checked" in a:
                    self._form.fields[name] = a.get("value") or "on"
            elif tag == "select":
                self._form.fields[name] = ""        # <option> điền ngay sau đây
            else:
                raw = a.get("value", "") if tag == "input" else ""
                self._form.fields[name] = raw or companion_value(kind, name)
            if name not in self._form.fuzzable:
                self._form.fuzzable.append(name)
            if tag == "select":
                self._select, self._select_state = name, ""

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline_js.append(data)


def parse_page(html: str, page_url: str) -> _PageParser:
    parser = _PageParser(page_url)
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        pass  # HTML hỏng: giữ phần đã đọc được
    return parser


def js_endpoints(source: str, page_url: str, *, limit: int = 200) -> list[str]:
    """Đường dẫn viết cứng trong JavaScript (web SPA/API không để link trong HTML)."""
    found: dict[str, None] = {}
    for match in _JS_PATH_RE.finditer(source[:2_000_000]):
        raw = match.group(1)
        if raw.strip("/") == "" or ".." in raw:
            continue
        # "api/x" trong JS hầu như luôn tính từ gốc web, không phải từ trang hiện tại
        if re.match(r'(?:api|rest|graphql|v\d)/', raw, re.I):
            raw = "/" + raw
        url = urljoin(page_url, raw)
        if not is_static(url) and not url.endswith(".js"):
            found[url] = None
            if len(found) >= limit:
                break
    return list(found)
