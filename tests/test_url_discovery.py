"""Tìm URL/điểm chèn trên các kiểu web chung, không riêng web lab nào."""

import json
import re
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import httpx
import pytest

from webproof.engine import _build_recon_seeds
from webproof.http_client import ScopeGuard
from webproof.models import Session
from webproof.recon import (PathResult, ReconResult, discover_authenticated_urls,
                            drop_catch_all, parse_sitemap)
from webproof.url_discovery import (companion_value, is_destructive_name,
                                    is_index_sort_param, is_unsafe_link, js_endpoints,
                                    parse_page, url_shape)
from webproof.zap_client import SPIDER_EXCLUDE_REGEXES, ZapClient

BASE = "http://shop.test"


def _guard(pages, hits=None, default=404):
    def handler(request):
        if hits is not None:
            hits.append(str(request.url))
        body = pages.get(request.url.raw_path.decode(), pages.get(request.url.path))
        return httpx.Response(default if body is None else 200, html=body or "none")
    return ScopeGuard(["shop.test"], 100000, transport=httpx.MockTransport(handler),
                      sleep=lambda _: None)


def _points(pages, urls):
    zap = MagicMock()
    zap.core.urls.return_value = []
    zap.params.params.return_value = {}
    client = ZapClient("http://z", "k", zap_instance=zap, scope_guard=_guard(pages))
    return client.extract_points(BASE, Session(), spider_urls=[BASE + u for u in urls])


def test_parser_handles_real_world_html():
    page = parse_page(
        "<base href='/app/'><a href=cart>x</a><a href='n?id=1&amp;lang=vi#top'>y</a>"
        "<a href='javascript:void(0)'>z</a><iframe src=frame></iframe>"
        "<form method=post action=save><input name=q value=1><select name=s><option value=a>"
        "<option value=b selected></select><button name=go value=ok>Go</button>", BASE + "/x/")
    assert page.links == [BASE + "/app/cart", BASE + "/app/n?id=1&lang=vi", BASE + "/app/frame"]
    form = page.forms[0]
    assert (form.action, form.method) == (BASE + "/app/save", "POST")
    assert form.fields == {"q": "1", "s": "b", "go": "ok"}
    assert form.fuzzable == ["q", "s"]


@pytest.mark.parametrize("url,unsafe", [
    ("/logout", True), ("/user/sign-out", True), ("/item/delete?id=3", True),
    ("/?action=deleteUser", True), ("/api/remove/3", True),
    ("/ba_logout.php", False), ("/products", False), ("/undeleted", False),
    # Form đổi mật khẩu gửi bằng GET: mở lại URL là đổi mật khẩu thật (docs/14 #31).
    ("/csrf_1.php?action=change&password_conf=ZAP&password_new=ZAP", True),
    ("/account?newPassword=x", True), ("/account?confirm_pwd=x", True),
    ("/csrf_1.php", False), ("/password_change.php", False),
    ("/login?user=a&password=b", False), ("/list?new=1&page=2", False),
])
def test_unsafe_links(url, unsafe):
    assert is_unsafe_link(BASE + url) is unsafe


def test_shape_groups_records_but_not_distinct_pages():
    assert url_shape(BASE + "/p/1?v=2") == url_shape(BASE + "/p/99?v=7")
    assert url_shape(BASE + "/sqli_1.php") != url_shape(BASE + "/sqli_2.php")
    assert url_shape(BASE + "/?page=home") != url_shape(BASE + "/?page=news")


def test_js_endpoints():
    js = """fetch('/api/orders?status=new'); get("rest/user/1"); a='//cdn.x/y'; b='/logo.png'"""
    assert js_endpoints(js, BASE + "/a/b") == [
        BASE + "/api/orders?status=new", BASE + "/rest/user/1"]


def test_crawl_is_not_starved_by_record_pages_and_stays_safe():
    hits = []
    pages = {"/": "".join(f"<a href='/product/{i}'>p</a>" for i in range(500))
                  + "<a href='/logout'>o</a><a href='/item/delete?id=1'>d</a><a href='/about'>a</a>"
                  + "<script src='/app.js'></script>",
             "/about": "<a href='/last'>l</a>", "/last": "end",
             "/app.js": "fetch('/api/orders')"}
    urls = discover_authenticated_urls([BASE + "/"], _guard(pages, hits))
    paths = {urlsplit(u).path for u in urls}
    assert {"/about", "/last", "/api/orders"} <= paths
    assert sum(p.startswith("/product/") for p in paths) == 5
    assert not any("logout" in h or "delete" in h for h in hits)


def test_same_param_name_on_different_pages_gives_separate_points():
    """Trước đây 'id' ở nhiều trang bị gộp thành một điểm chèn."""
    points = _points({}, ["/news?id=1", "/user?id=2", "/order?id=3&tab=a"])
    assert {(urlsplit(p.url).path, p.param) for p in points} == {
        ("/news", "id"), ("/user", "id"), ("/order", "id"), ("/order", "tab")}
    assert next(p for p in points if p.param == "tab").params == {"id": "3", "tab": "a"}


def test_front_controller_pages_are_scanned_separately():
    points = _points({}, ["/index.php?page=news&id=1", "/index.php?page=user&id=1",
                          "/index.php?page=user&id=2"])
    assert sorted(p.params["page"] for p in points if p.param == "id") == ["news", "user"]


def test_record_pages_are_sampled():
    pages = {f"/product/{i}": "<form method=post><input name=review></form>" for i in range(50)}
    assert len(_points(pages, list(pages))) == 3


def test_soft_404_results_are_dropped_and_real_ones_kept():
    guard = _guard({"/admin": "A" * 5000}, default=200)
    results = [PathResult("/admin", 200, 5000), PathResult("/.env", 200, 4)]
    assert [r.path for r in drop_catch_all(BASE, results, guard=guard)] == ["/admin"]


def test_normal_404_site_keeps_all_results():
    results = [PathResult("/a", 200, 4), PathResult("/b", 403, 4)]
    assert drop_catch_all(BASE, results, guard=_guard({})) == results


def test_sitemap_index_and_robots_sitemap():
    pages = {"/maps/i.xml": "<sitemapindex><sitemap><loc>http://shop.test/maps/a.xml</loc>"
                            "</sitemap></sitemapindex>",
             "/maps/a.xml": "<urlset><url><loc>http://shop.test/deep</loc></url></urlset>"}
    assert parse_sitemap(BASE, guard=_guard(pages),
                         robots_paths=["/x", BASE + "/maps/i.xml"]) == [BASE + "/deep"]


def test_seeds_with_subdirectory_target_and_robots_patterns():
    result = ReconResult(target=BASE + "/app")
    result.discovered_paths = [PathResult("/admin/", 200, 10), PathResult("/logout", 200, 10)]
    result.robots_paths = ["/app/hidden", "/*?sort=", "/x$"]
    assert _build_recon_seeds(BASE + "/app", result) == [
        BASE + "/admin/", BASE + "/app/hidden"]


@pytest.mark.parametrize("url,excluded", [
    ("http://shop.test/item/delete?id=3", True), ("http://shop.test/delete/3", True),
    ("http://shop.test/?do=remove", True), ("http://remove.shop.test/about", False),
    ("http://shop.test/products", False),
    ("http://shop.test/csrf_1.php?password_new=ZAP&password_conf=ZAP&action=change", True),
    ("http://shop.test/csrf_1.php", False),
    ("http://shop.test/password_change.php", True),
    ("http://shop.test/account/change-password", True),
    ("http://shop.test/2fa/assets/public/assets/public/main.js", True),
    ("http://shop.test/assets/public/main.js", False),
    ("http://shop.test/api/1/1", False),
    ("http://shop.test/a/b?next=/x/y/x/y", False),
    ("http://shop.test/passwords.php", False),
])
def test_zap_spider_exclude_looks_at_path_not_hostname(url, excluded):
    assert any(re.fullmatch(rx, url) for rx in SPIDER_EXCLUDE_REGEXES) is excluded


MENU = ("<form method=post><select name=bug><option value=1><option value=2></select>"
        "<button name=go value=1>x</button></form>")


def test_site_wide_form_is_sampled_but_page_forms_are_all_kept():
    pages = {f"/p{chr(97 + i)}.php": MENU + (
        "<form><input name=title></form>" if i < 8 else "") for i in range(26)}
    points = _points(pages, list(pages))
    assert sum(p.param == "bug" for p in points) == 3
    # 8 trang có form cùng tên ô nhưng không phải khung chung → vẫn quét đủ
    assert sum(p.param == "title" for p in points) == 8


def test_small_site_keeps_every_form():
    pages = {f"/p{chr(97 + i)}.php": MENU for i in range(6)}
    assert len(_points(pages, list(pages))) == 6


def test_get_param_in_page_link_becomes_injection_point():
    """Tham số GET chỉ xuất hiện trong link trên trang (không phải form, ZAP chưa ghi
    kèm query) vẫn phải thành điểm chèn."""
    pages = {"/view.php": "<p><a href='view.php?message=test&id=2'>reflect</a></p>",
             "/logout.php": "ignored"}
    zap = MagicMock()
    zap.core.urls.return_value = []
    zap.params.params.return_value = {}
    guard = _guard(pages)
    client = ZapClient("http://z", "k", zap_instance=zap, scope_guard=guard)
    points = client.extract_points(BASE, Session(), spider_urls=[BASE + "/view.php"])
    got = {(p.method, urlsplit(p.url).path, p.param) for p in points}
    assert ("GET", "/view.php", "message") in got
    assert ("GET", "/view.php", "id") in got


@pytest.mark.parametrize("kind,name,expected", [
    ("password", "pw", ""),            # không đụng vào mật khẩu
    ("file", "upload", ""),
    ("hidden", "token", ""),
    ("email", "x", "webproof@example.com"),
    ("text", "user_email", "webproof@example.com"),   # đoán theo tên ô
    ("text", "phone", "0123456789"),
    ("number", "qty", "1"),
    ("text", "quantity", "1"),
    ("date", "d", "2020-01-01"),
    ("text", "firstname", "webproof"),
])
def test_companion_value(kind, name, expected):
    assert companion_value(kind, name) == expected


def test_other_fields_are_filled_so_the_form_is_accepted():
    """Form nhiều ô bắt buộc: các ô không phải ô đang thử phải có giá trị hợp lệ."""
    form = parse_page(
        "<form method=post><input type=text name=firstname><input type=text name=lastname>"
        "<input type=email name=mail><input type=password name=pw>"
        "<textarea name=note></textarea><input type=hidden name=csrf value=keepme>"
        "<button type=submit name=form value=submit>Go</button></form>", BASE).forms[0]
    assert form.fields["firstname"] and form.fields["lastname"]
    assert form.fields["mail"] == "webproof@example.com"
    assert form.fields["pw"] == ""            # mật khẩu vẫn để trống
    assert form.fields["csrf"] == "keepme"    # hidden giữ nguyên giá trị thật
    assert form.fields["note"]
    # Ô ẩn vẫn được thử (hay bị tin tưởng ở phía server), chỉ là không bị ghi đè giá trị.
    assert set(form.fuzzable) == {"firstname", "lastname", "mail", "pw", "note", "csrf"}


def test_injection_point_carries_filled_companions():
    pages = {"/two.php": "<form method=post><input type=text name=a>"
                         "<input type=text name=b><input type=submit name=go value=1></form>"}
    point = next(p for p in _points(pages, list(pages)) if p.param == "a")
    assert point.params["b"] == "webproof"


def test_select_keeps_its_real_option_not_filler():
    form = parse_page("<form><select name=s><option value=real></select></form>", BASE).forms[0]
    assert form.fields["s"] == "real"


def test_unticked_checkbox_is_not_sent():
    """Trình duyệt chỉ gửi checkbox đã tick; gửi hết là tự bật lựa chọn của người dùng."""
    form = parse_page(
        "<form method=post><input type=checkbox name=newsletter>"
        "<input type=checkbox name=terms checked><input type=text name=q></form>", BASE).forms[0]
    assert "newsletter" not in form.fields
    assert form.fields["terms"] == "on"


def test_destructive_fields_are_never_sent_or_fuzzed():
    """Ô/nút xoá dữ liệu: không gửi, không fuzz (CLAUDE.md: non-destructive)."""
    form = parse_page(
        "<form method=post><textarea name=entry></textarea>"
        "<input type=checkbox name=entry_delete checked>"
        "<input type=checkbox name=purge_all checked>"
        "<button type=submit name=blog value=post>Post</button></form>", BASE).forms[0]
    assert "entry_delete" not in form.fields and "entry_delete" not in form.fuzzable
    assert "purge_all" not in form.fields
    assert form.fields == {"entry": "webproof", "blog": "post"}
    assert form.fuzzable == ["entry"]


def test_destructive_submit_button_is_not_pressed():
    form = parse_page(
        "<form method=post><input type=text name=q>"
        "<button type=submit name=delete_all value=yes>Delete</button>"
        "<button type=submit name=search value=go>Search</button></form>", BASE).forms[0]
    assert "delete_all" not in form.fields
    assert form.fields["search"] == "go"


@pytest.mark.parametrize("name,hit", [
    ("entry_delete", True), ("purge", True), ("deactivate_user", True), ("revoke", True),
    ("undeleted", False), ("completed", False), ("address", False), ("entry", False),
])
def test_is_destructive_name(name, hit):
    assert is_destructive_name(name) is hit


@pytest.mark.parametrize("path,name,value,hit", [
    ("/passwords/", "C", "N;O=D", True), ("/passwords/", "O", "A", True),
    ("/passwords/", "C", "M", True),
    ("/passwords/", "id", "N", False),      # tham số thật trên trang thư mục
    ("/passwords/", "C", "hello", False),   # giá trị không phải cột sắp xếp
    ("/view.php", "C", "N", False),         # không phải trang liệt kê thư mục
])
def test_is_index_sort_param(path, name, value, hit):
    assert is_index_sort_param(path, name, value) is hit


def test_directory_listing_sort_links_are_not_injection_points():
    """Link đổi thứ tự cột của Apache là tham số web server, không phải ô nhập app."""
    points = _points({}, ["/passwords/?C=N;O=D", "/passwords/?O=A", "/view.php?C=N"])
    assert {(urlsplit(p.url).path, p.param) for p in points} == {("/view.php", "C")}


# --- Điểm chèn thân có cấu trúc (XML/JSON qua JS) --------------------------

from webproof.url_discovery import parse_xhr_bodies, body_injection_variants
from webproof.models import BODY_MARKER


_XXE_PAGE = '''
<script>
function ResetSecret() {
  var xmlHttp = new XMLHttpRequest();
  xmlHttp.open("POST","xxe-2.php",true);
  xmlHttp.setRequestHeader("Content-type","text/xml; charset=UTF-8");
  xmlHttp.send("<reset><login>bee</login><secret>Any bugs?</secret></reset>");
}
</script>'''


def test_xhr_bat_duoc_request_xml_gui_qua_js():
    """Form scraper bỏ sót XML gửi qua XHR; parser này phải bắt được."""
    calls = parse_xhr_bodies(_XXE_PAGE, "http://bwapp/xxe-1.php")
    assert len(calls) == 1
    c = calls[0]
    assert c.method == "POST"
    assert c.url == "http://bwapp/xxe-2.php"       # URL tương đối → tuyệt đối
    assert "text/xml" in c.content_type
    assert c.body == "<reset><login>bee</login><secret>Any bugs?</secret></reset>"


def test_xhr_get_khong_than_bi_bo():
    assert parse_xhr_bodies('x.open("GET","/p.php"); x.send();', "http://b/") == []


def test_fetch_json_duoc_bat():
    html = ('fetch("/api/q", { method:"POST", '
            'headers:{"Content-Type":"application/json"}, body:"{x:1}" })')
    calls = parse_xhr_bodies(html, "http://b/page")
    assert len(calls) == 1
    assert calls[0].method == "POST" and calls[0].url == "http://b/api/q"
    assert "json" in calls[0].content_type.lower()


def test_bien_the_chen_xml_dat_marker_dung_cho():
    body = "<reset><login>bee</login><secret>Any bugs?</secret></reset>"
    vs = body_injection_variants(body, "text/xml")
    assert [name for name, _ in vs] == ["login", "secret"]
    # marker thay đúng nội dung lá, giữ nguyên phần còn lại
    d = dict(vs)
    assert d["login"] == f"<reset><login>{BODY_MARKER}</login><secret>Any bugs?</secret></reset>"
    assert d["secret"] == f"<reset><login>bee</login><secret>{BODY_MARKER}</secret></reset>"


def test_bien_the_chen_json():
    vs = body_injection_variants('{"user":"bee","role":"admin"}', "application/json")
    names = [n for n, _ in vs]
    assert names == ["user", "role"]
    assert all(BODY_MARKER in tmpl for _, tmpl in vs)


def test_bien_the_khong_lon_qua_gioi_han():
    body = "".join(f"<f{i}>v{i}</f{i}>" for i in range(20))
    vs = body_injection_variants(f"<root>{body}</root>", "text/xml", limit=4)
    assert len(vs) == 4


def test_link_trong_json_khong_giu_dau_escape():
    r"""API trả JSON chứa HTML: href=\"https://x\" từng thành /api/\"https:/x (#32)."""
    body = json.dumps({"description": (
        '<a href="https://example.org/p?id=1">x</a> <a href="/ftp/legal.md">y</a>'
        '<a href="javascript:alert(1)">z</a> <iframe src="/player/?url=a"></iframe>')})
    for text in (body, body.replace("/", r"\/")):   # PHP json_encode đổi / thành \/
        page = parse_page(text, "http://t/api/Challenges")
        assert page.links == ["https://example.org/p?id=1", "http://t/ftp/legal.md",
                              "http://t/player/?url=a"]


def test_link_html_thuong_khong_bi_doi():
    page = parse_page('''<a href="/a?q='x'">1</a><a href='/b"c'>2</a>''', "http://t/")
    assert page.links == ["http://t/a?q='x'", 'http://t/b"c']
