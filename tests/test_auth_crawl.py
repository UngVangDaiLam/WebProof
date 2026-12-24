"""Test discover_authenticated_urls — crawler tổng quát sau đăng nhập."""

from webproof.recon import discover_authenticated_urls


class _Resp:
    def __init__(self, url, text=""):
        self.url = url
        self.text = text


PORTAL_HTML = """
<html><body>
  <a href="/credits.php">Credits</a>
  <a href="http://evil.test/x">out of scope</a>
  <!-- form điều hướng: select + <button name=form> → AN TOÀN để submit -->
  <form name="bugform" method="POST" action="/portal.php">
    <select name="bug" size="9" id="select_portal">
      <option value='0'>choose</option>
      <option value='1'>SQL Injection</option>
      <option value='2'>XSS</option>
    </select>
    <button type="submit" name="form" value="submit">Hack</button>
  </form>
  <!-- form đổi CẤU HÌNH (security level) → KHÔNG được tự đổi -->
  <form method="POST" action="/portal.php">
    <select name="security_level"><option value='0'>low</option><option value='2'>high</option></select>
    <button type="submit" name="form_security_level" value="submit">Set</button>
  </form>
  <!-- form nhập dữ liệu: có ô text → KHÔNG được tự submit -->
  <form name="newuser" method="POST" action="/user_new.php">
    <input type="text" name="login">
    <input type="password" name="password">
    <input type="submit" name="form" value="submit">
  </form>
</body></html>
"""


class _FakeGuard:
    """Guard giả: map (method,path)->trang; ghi lại mọi request."""

    def __init__(self):
        self.calls = []

    def is_in_scope(self, url):
        return "bwapp" in url  # chỉ host bwapp trong scope

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs.get("data") or kwargs.get("params")))
        if url.endswith("/portal.php") and method == "GET":
            return _Resp("http://bwapp/portal.php", PORTAL_HTML)
        if url.endswith("/portal.php") and method == "POST":
            data = kwargs.get("data") or {}
            # bWAPP chỉ điều hướng khi có form=submit (nút <button name=form>)
            if data.get("form") != "submit":
                return _Resp("http://bwapp/portal.php", "<html>no nav</html>")
            bug = data.get("bug")
            mapping = {"1": "http://bwapp/sqli_1.php", "2": "http://bwapp/xss_get.php"}
            return _Resp(mapping.get(bug, "http://bwapp/portal.php"), "<html>bug page</html>")
        return _Resp(url, "<html></html>")


def test_discovers_anchor_and_nav_form_targets():
    guard = _FakeGuard()
    urls = discover_authenticated_urls(["http://bwapp/portal.php"], guard,
                                       max_pages=10, max_submits=20)
    # anchor in-scope
    assert "http://bwapp/credits.php" in urls
    # trang ẩn sau dropdown (submit form điều hướng → redirect)
    assert "http://bwapp/sqli_1.php" in urls
    assert "http://bwapp/xss_get.php" in urls
    # anchor ngoài scope bị loại
    assert all("evil.test" not in u for u in urls)


def test_button_submit_field_captured():
    """Nút <button name=form value=submit> phải được gửi kèm (như login bWAPP)."""
    guard = _FakeGuard()
    discover_authenticated_urls(["http://bwapp/portal.php"], guard)
    nav_posts = [d for (m, url, d) in guard.calls
                 if m == "POST" and "portal.php" in url and d and d.get("bug")]
    assert nav_posts, "không có POST điều hướng nào"
    assert all(d.get("form") == "submit" for d in nav_posts)


def test_skips_data_entry_and_config_forms():
    """Form nhập dữ liệu (user_new) + form đổi cấu hình (security_level) KHÔNG tự submit."""
    guard = _FakeGuard()
    discover_authenticated_urls(["http://bwapp/portal.php"], guard)
    posted = [(url, d) for (m, url, d) in guard.calls if m == "POST"]
    assert all("user_new.php" not in u for (u, _d) in posted)
    # không có POST nào mang field security_level (form cấu hình bị bỏ qua)
    assert all(not (d and "security_level" in d) for (_u, d) in posted)
    assert any("portal.php" in u for (u, _d) in posted)


def test_none_guard_returns_empty():
    assert discover_authenticated_urls(["http://bwapp/"], None) == []


class _BigMenuGuard:
    """Menu dài có mặt trên mọi trang và gửi về chính trang đó, giống bWAPP."""

    SIZE = 159

    def __init__(self):
        self.posts = 0

    def is_in_scope(self, url):
        return "bwapp" in url

    def request(self, method, url, **kwargs):
        if method == "POST":
            self.posts += 1
            url = f"http://bwapp/bug_{kwargs['data']['bug']}.php"
        options = "".join(f"<option value='{i}'>b</option>" for i in range(self.SIZE))
        return _Resp(url, f'<form method="POST" action="{url}"><select name="bug">{options}'
                          '</select><button name="form" value="submit">Hack</button></form>')


def test_long_menu_is_followed_to_the_end():
    guard = _BigMenuGuard()
    urls = discover_authenticated_urls(["http://bwapp/portal.php"], guard)
    assert {f"http://bwapp/bug_{i}.php" for i in range(guard.SIZE)} <= set(urls)


def test_same_menu_on_other_pages_is_not_resubmitted():
    guard = _BigMenuGuard()
    discover_authenticated_urls(["http://bwapp/portal.php"], guard)
    assert guard.posts == guard.SIZE
