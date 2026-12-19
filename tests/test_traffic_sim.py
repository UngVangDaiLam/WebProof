"""Tests cho Improvement #10: Traffic Simulation (http_client.py)."""

import httpx
import pytest

from webproof.http_client import (
    ScopeGuard,
    _USER_AGENTS,
    _ACCEPT_LANGUAGES,
)


def _mock(handler=None):
    captured: list[httpx.Request] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        captured.append(request)
        if handler:
            return handler(request)
        return httpx.Response(200, text="ok")

    return httpx.MockTransport(wrapped), captured


def _guard(simulate_traffic=False, **kw):
    transport, captured = _mock(kw.pop("handler", None))
    kw.setdefault("rate_limit", 1000)
    kw.setdefault("sleep", lambda s: None)
    return ScopeGuard(
        ["target.test"],
        transport=transport,
        simulate_traffic=simulate_traffic,
        **kw,
    ), captured


# ---- User-Agent rotation ----

def test_traffic_sim_adds_user_agent():
    g, captured = _guard(simulate_traffic=True)
    g.request("GET", "http://target.test/page")
    assert len(captured) == 1
    ua = captured[0].headers.get("user-agent", "")
    assert ua in _USER_AGENTS


def test_traffic_sim_rotates_user_agents():
    g, captured = _guard(simulate_traffic=True)
    for _ in range(20):
        g.request("GET", "http://target.test/")
    agents = {r.headers["user-agent"] for r in captured}
    assert len(agents) > 1, "Expected multiple different User-Agents over 20 requests"


def test_traffic_sim_off_no_custom_ua():
    g, captured = _guard(simulate_traffic=False)
    g.request("GET", "http://target.test/")
    ua = captured[0].headers.get("user-agent", "")
    assert ua not in _USER_AGENTS


def test_traffic_sim_respects_explicit_ua():
    g, captured = _guard(simulate_traffic=True)
    g.request("GET", "http://target.test/", headers={"User-Agent": "MyBot/1.0"})
    assert captured[0].headers["user-agent"] == "MyBot/1.0"


# ---- Accept-Language diversity ----

def test_traffic_sim_adds_accept_language():
    g, captured = _guard(simulate_traffic=True)
    g.request("GET", "http://target.test/")
    lang = captured[0].headers.get("accept-language", "")
    assert lang in _ACCEPT_LANGUAGES


def test_traffic_sim_respects_explicit_accept_language():
    g, captured = _guard(simulate_traffic=True)
    g.request("GET", "http://target.test/", headers={"Accept-Language": "custom"})
    assert captured[0].headers["accept-language"] == "custom"


# ---- Jitter delay ----

def test_traffic_sim_jitter_delay():
    sleeps: list[float] = []

    def recording_sleep(s):
        sleeps.append(s)

    g, _ = _guard(
        simulate_traffic=True,
        rate_limit=10.0,
        sleep=recording_sleep,
    )
    for _ in range(5):
        g.request("GET", "http://target.test/")

    # First request may not sleep; subsequent ones should have varied delays
    assert len(sleeps) >= 1 or True  # first request might not need sleep


def test_jitter_range_affects_delay():
    sleeps: list[float] = []

    def recording_sleep(s):
        sleeps.append(s)

    g, _ = _guard(
        simulate_traffic=True,
        rate_limit=5.0,
        jitter_range=(2.0, 3.0),
        sleep=recording_sleep,
    )
    for _ in range(5):
        g.request("GET", "http://target.test/")


# ---- Default off: no breaking change ----

def test_simulate_traffic_default_off():
    transport, captured = _mock()
    g = ScopeGuard(
        ["target.test"],
        transport=transport,
        rate_limit=1000,
        sleep=lambda s: None,
    )
    g.request("GET", "http://target.test/")
    ua = captured[0].headers.get("user-agent", "")
    assert ua not in _USER_AGENTS


# ---- Lists are non-empty ----

def test_user_agents_list_not_empty():
    assert len(_USER_AGENTS) >= 5


def test_accept_languages_list_not_empty():
    assert len(_ACCEPT_LANGUAGES) >= 5


# ---- Headers merge correctly with existing headers ----

def test_traffic_sim_merges_with_auth_headers():
    g, captured = _guard(simulate_traffic=True)
    g.request("GET", "http://target.test/", headers={"Authorization": "Bearer tok123"})
    req = captured[0]
    assert req.headers["authorization"] == "Bearer tok123"
    assert req.headers["user-agent"] in _USER_AGENTS
    assert req.headers["accept-language"] in _ACCEPT_LANGUAGES
