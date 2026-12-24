"""Ảnh chụp: chỉ cho phát hiện đã xác minh, chỉ trong phạm vi, và không bao giờ
làm hỏng lần quét.

Chromium tự mở kết nối, KHÔNG đi qua ScopeGuard — đó là chỗ nguy hiểm nhất của
tính năng này: một URL ngoài scope lọt vào findings sẽ được tải thật nếu không
chặn ở đây.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from webproof.models import Finding
from webproof.screenshot import MAX_SHOTS, capture_verified


class FakeDriver:
    """Trình duyệt giả: ghi lại URL đã mở và tạo file ảnh rỗng."""

    def __init__(self, fail_on=None):
        self.visited: list[str] = []
        self.cookies: list[dict] = []
        self.closed = False
        self.size = None
        self._fail_on = fail_on

    def set_window_size(self, w, h):
        self.size = (w, h)

    def get(self, url):
        if self._fail_on and self._fail_on in url:
            raise RuntimeError("tải trang hỏng")
        self.visited.append(url)

    def add_cookie(self, cookie):
        self.cookies.append(cookie)

    def save_screenshot(self, path):
        Path(path).write_bytes(b"\x89PNG\r\n\x1a\n")
        return True

    def quit(self):
        self.closed = True


class FakeGuard:
    def __init__(self, allowed="bwapp", halted=False):
        self.allowed = allowed
        self.halted = halted

    def is_in_scope(self, url):
        return self.allowed in str(url)


def _finding(status="verified", url="http://bwapp/sqli_1.php", check="sqli"):
    return Finding(vuln_type="SQL Injection", subtype="x", check_id=check, url=url,
                   method="GET", param="id", payload="'", status=status, severity="",
                   evidence="x", source="webproof-detector", detected_at="2026-12-23T00:00:00+00:00")


def _run(findings, tmp_path, guard=None, driver=None, cookies=None):
    driver = driver or FakeDriver()
    taken = capture_verified(findings, tmp_path, guard=guard or FakeGuard(),
                             cookies=cookies, driver_factory=lambda: driver)
    return taken, driver


# --- chỉ chụp phát hiện đã xác minh ----------------------------------------

def test_only_verified_findings_are_captured(tmp_path):
    findings = [_finding("verified"), _finding("suspected"),
                _finding("observed"), _finding("unconfirmed")]
    taken, driver = _run(findings, tmp_path)
    assert taken == 1
    assert findings[0].screenshot
    assert all(f.screenshot is None for f in findings[1:])


def test_screenshot_path_is_recorded_and_file_exists(tmp_path):
    f = _finding()
    _run([f], tmp_path)
    assert f.screenshot.endswith(".png")
    assert Path(f.screenshot).exists()


def test_no_verified_findings_opens_no_browser(tmp_path):
    driver = FakeDriver()
    taken, _ = _run([_finding("suspected")], tmp_path, driver=driver)
    assert taken == 0
    assert driver.visited == []


# --- ranh giới phạm vi ------------------------------------------------------

def test_out_of_scope_url_is_never_loaded(tmp_path):
    """Chromium không qua ScopeGuard; nếu không chặn ở đây là gửi request thật
    tới host ngoài phạm vi."""
    inside, outside = _finding(), _finding(url="http://evil.example/x")
    taken, driver = _run([inside, outside], tmp_path)
    assert taken == 1
    assert outside.screenshot is None
    assert not any("evil.example" in u for u in driver.visited)


def test_without_a_guard_nothing_is_captured(tmp_path):
    """Thà mất ảnh còn hơn gửi request mà không ai kiểm phạm vi."""
    f = _finding()
    assert capture_verified([f], tmp_path, guard=None,
                            driver_factory=lambda: FakeDriver()) == 0
    assert f.screenshot is None


def test_halted_scan_stops_capturing(tmp_path):
    f = _finding()
    assert capture_verified([f], tmp_path, guard=FakeGuard(halted=True),
                            driver_factory=lambda: FakeDriver()) == 0


# --- phiên đăng nhập --------------------------------------------------------

def test_session_cookies_are_loaded_once_per_origin(tmp_path):
    findings = [_finding(), _finding(url="http://bwapp/xss.php", check="xss")]
    _, driver = _run(findings, tmp_path, cookies={"PHPSESSID": "abc"})
    names = [c["name"] for c in driver.cookies]
    assert names == ["PHPSESSID"], "cùng một origin thì chỉ nạp cookie một lần"


# --- hỏng thì mất ảnh, không hỏng lần quét ---------------------------------

def test_browser_that_will_not_start_is_tolerated(tmp_path):
    def boom():
        raise RuntimeError("không có chromium")
    f = _finding()
    assert capture_verified([f], tmp_path, guard=FakeGuard(), driver_factory=boom) == 0
    assert f.screenshot is None


def test_one_failing_page_does_not_lose_the_others(tmp_path):
    bad = _finding(url="http://bwapp/broken.php", check="a")
    good = _finding(url="http://bwapp/ok.php", check="b")
    driver = FakeDriver(fail_on="broken")
    taken, _ = _run([bad, good], tmp_path, driver=driver)
    assert taken == 1
    assert bad.screenshot is None and good.screenshot


def test_browser_is_always_closed(tmp_path):
    _, driver = _run([_finding()], tmp_path)
    assert driver.closed


# --- chặn trên --------------------------------------------------------------

def test_capture_count_is_capped(tmp_path):
    findings = [_finding(check=f"c{i}") for i in range(MAX_SHOTS + 10)]
    taken, _ = _run(findings, tmp_path)
    assert taken == MAX_SHOTS


# --- engine mặc định tắt ----------------------------------------------------

def test_engine_does_not_capture_unless_a_directory_is_given():
    """Mặc định tắt: test và lần chạy không có trình duyệt không bị kéo Chromium."""
    from webproof.engine import Engine
    from webproof.models import ScanConfig
    cfg = ScanConfig(target="http://127.0.0.1:8080", scope_hosts=["127.0.0.1:8080"],
                     enabled_checks=["xss"], use_llm=False, rate_limit=10,
                     max_pages=1, scan_mode="safe", zap={})
    assert Engine(cfg, consent_fn=lambda _: True).screenshot_dir is None
    assert Engine(cfg, consent_fn=lambda _: True,
                  screenshot_dir="output/evidence").screenshot_dir == Path("output/evidence")


def test_reporter_emits_screenshot_path():
    from webproof.reporter import finding_to_dict
    f = _finding()
    f.screenshot = "output/evidence/000-sqli.png"
    assert finding_to_dict(f)["screenshot"] == "output/evidence/000-sqli.png"
