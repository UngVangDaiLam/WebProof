"""Chụp màn hình trang web tại thời điểm phát hiện đã được chứng minh.

Chỉ chụp cho phát hiện `verified`. Lý do giới hạn chặt như vậy:

- **Mỗi ảnh là một lần tải trang thêm vào mục tiêu.** Chromium tự mở kết nối,
  KHÔNG đi qua ScopeGuard, nên không chịu giới hạn nhịp của lần quét. Vì thế
  URL được kiểm tra phạm vi trước khi mở, và số ảnh bị chặn trên.
- Một lần quét thật ra 427 phát hiện nhưng chỉ 18 cái ở trạng thái `verified`.
  Chụp hết là thêm hàng trăm request và vài trăm MB ảnh, đổi lại gần như không
  thêm thông tin: với phát hiện chưa chứng minh, ảnh chỉ là trang web bình
  thường.
- Ảnh KHÔNG thay thế được cặp request/response. Nó cho thấy trang trông ra sao,
  còn thứ kiểm chứng được là mã trạng thái, kích thước và nội dung response.

Trình duyệt dùng lại đúng cách khởi tạo của verifier XSS (`CHROME_BIN` /
`CHROMEDRIVER` do Dockerfile đặt), nên không phát sinh phụ thuộc mới.
"""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)

# Chặn trên số ảnh cho một lần quét. Mục tiêu bị thủng nặng có thể ra rất nhiều
# phát hiện đã chứng minh; không chặn thì bước "chụp ảnh" lặng lẽ kéo dài thêm
# hàng chục phút và nã thêm hàng trăm request.
MAX_SHOTS = 25

WIDTH = 1280
HEIGHT = 900


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


class Screenshotter:
    """Mở một trình duyệt dùng cho cả loạt ảnh rồi đóng.

    Mở lại trình duyệt cho từng ảnh tốn vài giây mỗi lần; với 18 phát hiện là
    phí gần một phút. Dùng như context manager để chắc chắn đóng kể cả khi lỗi.
    """

    def __init__(self, out_dir, cookies: dict | None = None, driver_factory=None):
        self.out_dir = Path(out_dir)
        self.cookies = dict(cookies or {})
        self._factory = driver_factory
        self._driver = None
        self._primed: set[str] = set()
        self.taken = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def _driver_or_none(self):
        if self._driver is not None:
            return self._driver
        factory = self._factory
        if factory is None:
            from webproof.verifier import _default_browser_factory
            factory = _default_browser_factory
        try:
            self._driver = factory()
        except Exception as exc:
            # Không có trình duyệt thì mất ảnh, KHÔNG được làm hỏng lần quét.
            logger.warning("Không mở được trình duyệt để chụp ảnh: %s", exc)
            self._driver = False
        return self._driver or None

    def _prime_cookies(self, driver, url: str) -> None:
        """Cookie chỉ đặt được sau khi trình duyệt đã ở đúng origin."""
        origin = _origin(url)
        if origin in self._primed or not self.cookies:
            self._primed.add(origin)
            return
        self._primed.add(origin)
        try:
            driver.get(origin)
            for name, value in self.cookies.items():
                try:
                    driver.add_cookie({"name": name, "value": value})
                except Exception:
                    continue
        except Exception as exc:
            logger.debug("Nạp cookie cho ảnh chụp lỗi: %s", exc)

    def capture(self, url: str, name: str) -> str | None:
        """Chụp một trang. Trả đường dẫn tương đối, hoặc None nếu không chụp được."""
        if self.taken >= MAX_SHOTS:
            return None
        driver = self._driver_or_none()
        if driver is None:
            return None
        path = self.out_dir / f"{name}.png"
        try:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            self._prime_cookies(driver, url)
            driver.set_window_size(WIDTH, HEIGHT)
            driver.get(url)
            if not driver.save_screenshot(str(path)):
                return None
        except Exception as exc:
            logger.warning("Chụp ảnh %s lỗi: %s", url[:60], exc)
            return None
        self.taken += 1
        return path.as_posix()

    def close(self) -> None:
        driver, self._driver = self._driver, None
        if driver:
            try:
                driver.quit()
            except Exception:
                pass


def capture_verified(findings, out_dir, *, guard=None, cookies=None,
                     driver_factory=None) -> int:
    """Chụp ảnh cho mọi phát hiện `verified`, gắn đường dẫn vào từng Finding.

    `guard` dùng để kiểm phạm vi — Chromium tự mở kết nối nên nếu không kiểm ở
    đây thì một URL ngoài scope lọt vào findings sẽ được tải thật. Không có
    guard thì không chụp gì: thà mất ảnh còn hơn gửi request ra ngoài phạm vi.
    """
    targets = [f for f in findings if getattr(f, "status", "") == "verified"]
    if not targets or guard is None:
        return 0
    done = 0
    with Screenshotter(out_dir, cookies=cookies, driver_factory=driver_factory) as shot:
        for index, finding in enumerate(targets):
            url = getattr(finding, "url", "")
            try:
                if not url or not guard.is_in_scope(url):
                    continue
            except Exception:
                continue
            if getattr(guard, "halted", False):
                break
            saved = shot.capture(url, f"{index:03d}-{getattr(finding, 'check_id', 'x')}")
            if saved:
                finding.screenshot = saved
                done += 1
    logger.info("Ảnh chụp: %d/%d phát hiện đã xác minh", done, len(targets))
    return done
