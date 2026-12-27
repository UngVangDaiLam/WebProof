"""Tests cho Dashboard Flask app."""

import sys
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, ".")


SAMPLE_REPORT = {
    "target": "http://test.local:8080",
    "started_at": "2026-12-17T10:00:00Z",
    "finished_at": "2026-12-17T10:05:00Z",
    "duration_sec": 300.0,
    "urls_crawled": 15,
    "injection_points": 42,
    "requests_sent": 200,
    "findings": [
        {
            "vuln_type": "SQL Injection",
            "subtype": "error-based",
            "check_id": "sqli",
            "url": "http://test.local/search?q=test",
            "method": "GET",
            "param": "q",
            "payload": "' OR 1=1--",
            "status": "verified",
            "severity": "High",
            "evidence": "SQL error in response",
            "verification": {"oracle": "union"},
            "source": "detector",
            "detected_at": "2026-12-17T10:01:00Z",
            "cvss": {"score": 9.8, "severity": "Critical", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            "poc": {"method": "GET", "url": "http://test.local/search?q=' OR 1=1--", "headers": {}, "body": None},
            "impact": "Critical SQL injection.",
            "remediation": "Use parameterized queries.",
            "refs": {"cwe": "CWE-89", "wstg": "WSTG-INPV-05"},
        },
    ],
    "refuted": [],
    "summary": {
        "total": 1,
        "verified": 1,
        "suspected": 0,
        "unconfirmed": 0,
        "observed": 0,
        "refuted": 0,
        "false_positives_filtered": 0,
        "by_status": {"verified": 1},
        "by_severity": {"Critical": 1},
        "by_type": {"SQL Injection": 1},
    },
}


@pytest.fixture
def client(tmp_path):
    report_path = tmp_path / "results.json"
    report_path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")

    from dashboard.app import app
    with patch("dashboard.app.REPORT_PATH", report_path):
        app.config["TESTING"] = True
        with app.test_client() as c:
            yield c


class TestDashboard:
    def test_index_200(self, client):
        resp = client.get("/")
        assert resp.status_code == 200

    def test_index_contains_target(self, client):
        resp = client.get("/")
        assert b"test.local:8080" in resp.data

    def test_finding_detail_200(self, client):
        resp = client.get("/finding/0")
        assert resp.status_code == 200
        assert b"SQL Injection" in resp.data

    def test_finding_detail_404(self, client):
        resp = client.get("/finding/999")
        assert resp.status_code == 404

    def test_about_200(self, client):
        resp = client.get("/about")
        assert resp.status_code == 200
        assert b"WebProof" in resp.data

    def test_scan_page_200(self, client):
        resp = client.get("/scan")
        assert resp.status_code == 200
        assert b"Launch" in resp.data or b"scan" in resp.data.lower()

    def test_scan_status_api(self, client):
        resp = client.get("/api/scan/status")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "running" in data
        assert data["running"] is False

    def test_scan_start_missing_target(self, client):
        resp = client.post("/api/scan/start", json={})
        assert resp.status_code == 400

    def test_scan_stop_when_not_running(self, client):
        resp = client.post("/api/scan/stop")
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["status"] == "not_running"

    def test_index_no_report_file(self, tmp_path):
        """Dashboard loads gracefully even without results.json.

        DB_PATH cũng phải trỏ vào chỗ trống: từ lỗi #55, trang chủ lấy lần quét mới
        nhất THEO DB nên nếu còn trỏ vào DB thật thì nó hiện lần quét thật chứ không
        phải "no scan yet" — test sẽ đỏ dù code vẫn đúng."""
        from dashboard.app import app
        missing = tmp_path / "nope.json"
        with patch("dashboard.app.REPORT_PATH", missing), \
             patch("dashboard.app.DB_PATH", tmp_path / "nope.db"), \
             patch("dashboard.app.OUTPUT_DIR", tmp_path):
            app.config["TESTING"] = True
            with app.test_client() as c:
                resp = c.get("/")
                assert resp.status_code == 200
                assert b"no scan yet" in resp.data


class TestEventBus:
    def test_publish_and_subscribe(self):
        from dashboard.app import EventBus
        bus = EventBus()
        q = bus.subscribe()
        bus.publish("test_event", {"key": "value"})
        msg = q.get_nowait()
        data = json.loads(msg)
        assert data["type"] == "test_event"
        assert data["key"] == "value"
        bus.unsubscribe(q)

    def test_multiple_subscribers(self):
        from dashboard.app import EventBus
        bus = EventBus()
        q1 = bus.subscribe()
        q2 = bus.subscribe()
        bus.publish("broadcast", {"n": 1})
        assert json.loads(q1.get_nowait())["n"] == 1
        assert json.loads(q2.get_nowait())["n"] == 1
        bus.unsubscribe(q1)
        bus.unsubscribe(q2)

    def test_unsubscribe_removes(self):
        from dashboard.app import EventBus
        bus = EventBus()
        q = bus.subscribe()
        assert bus.subscriber_count == 1
        bus.unsubscribe(q)
        assert bus.subscriber_count == 0

    def test_full_queue_drops_oldest_keeps_subscriber(self):
        from dashboard.app import EventBus
        bus = EventBus()
        q = bus.subscribe()
        for i in range(60):
            bus.publish("flood", {"i": i})
        assert bus.subscriber_count == 1
        items = []
        while not q.empty():
            items.append(q.get_nowait())
        assert len(items) == 50
        assert '"i": 59' in items[-1]

    def test_unsubscribe_nonexistent_no_error(self):
        from dashboard.app import EventBus
        import queue as queue_mod
        bus = EventBus()
        bus.unsubscribe(queue_mod.Queue())


class TestSSEEndpoint:
    def test_sse_endpoint_returns_event_stream(self, client):
        from dashboard.app import event_bus
        import threading

        def publish_later():
            import time
            time.sleep(0.1)
            event_bus.publish("test_sse", {"msg": "hello"})

        t = threading.Thread(target=publish_later)
        t.start()

        resp = client.get("/api/events")
        assert resp.content_type.startswith("text/event-stream")
        t.join()


@pytest.mark.parametrize("content", ["", '{"completed_inj', None])
def test_unreadable_checkpoint_is_treated_as_missing(tmp_path, monkeypatch, content):
    import dashboard.app as app_module
    path = tmp_path / "checkpoint.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    monkeypatch.setattr(app_module, "CHECKPOINT_PATH", path)
    assert app_module.load_checkpoint() is None


def test_executive_summary_is_rendered_as_markdown(tmp_path):
    """LLM viết markdown; trang chủ từng chỉ thay \n → <br> nên ## và ** hiện ra thô."""
    report = dict(SAMPLE_REPORT)
    report["executive_summary"] = (
        "## 1. Tổng quan rủi ro\nMức rủi ro là **Nghiêm trọng**.\n\n"
        "## 2. Khuyến nghị\n- Vá SQL Injection trước\n"
    )
    path = tmp_path / "results.json"
    path.write_text(json.dumps(report), encoding="utf-8")

    from dashboard.app import app
    with patch("dashboard.app.REPORT_PATH", path):
        app.config["TESTING"] = True
        with app.test_client() as c:
            page = c.get("/").get_data(as_text=True)

    assert "Tổng quan rủi ro" in page          # nội dung có lên trang
    assert "## 1." not in page                 # không còn dấu markdown thô
    assert "**Nghiêm trọng**" not in page
    assert "<strong>Nghiêm trọng</strong>" in page
    assert "md-h" in page                      # tiêu đề thành thẻ heading
