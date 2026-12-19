"""Tests cho anomaly module — ResponseProfile + heuristic detection."""

import sys

sys.path.insert(0, ".")

from webproof.anomaly import ResponseProfile, detect_heuristic_issues


# --- ResponseProfile -------------------------------------------------------

class TestResponseProfile:
    def test_record_and_sample_count(self):
        rp = ResponseProfile()
        assert rp.sample_count == 0
        rp.record(100.0, 5000, 200)
        rp.record(120.0, 5100, 200)
        assert rp.sample_count == 2

    def test_no_anomaly_with_few_samples(self):
        rp = ResponseProfile()
        for i in range(3):
            rp.record(100.0, 5000, 200)
        assert not rp.is_time_anomaly(9999.0)
        assert not rp.is_size_anomaly(999999)

    def test_time_anomaly_detected(self):
        rp = ResponseProfile()
        for t in [80, 120, 90, 110, 85, 115, 95, 105, 88, 112]:
            rp.record(float(t), 5000, 200)
        assert rp.is_time_anomaly(5000.0)
        assert not rp.is_time_anomaly(110.0)

    def test_size_anomaly_detected(self):
        rp = ResponseProfile()
        for s in [5000, 5100, 4900, 5050, 4950, 5080, 4920, 5060, 4990, 5010]:
            rp.record(100.0, s, 200)
        assert rp.is_size_anomaly(50000)
        assert not rp.is_size_anomaly(5050)

    def test_status_anomaly(self):
        rp = ResponseProfile()
        for _ in range(5):
            rp.record(100.0, 5000, 200)
        assert rp.is_status_anomaly(500)
        assert not rp.is_status_anomaly(200)

    def test_detect_anomalies_returns_list(self):
        rp = ResponseProfile()
        for t, s in zip([80, 120, 90, 110, 85, 115, 95, 105, 88, 112],
                        [4800, 5200, 4700, 5300, 4850, 5150, 4900, 5100, 4750, 5250]):
            rp.record(float(t), s, 200)
        anomalies = rp.detect_anomalies(5000.0, 50000, 500)
        assert len(anomalies) == 3
        assert any("time_anomaly" in a for a in anomalies)
        assert any("size_anomaly" in a for a in anomalies)
        assert any("status_anomaly" in a for a in anomalies)

    def test_no_anomalies_for_normal_values(self):
        rp = ResponseProfile()
        for t, s in zip([80, 120, 90, 110, 85, 115, 95, 105, 88, 112],
                        [4800, 5200, 4700, 5300, 4850, 5150, 4900, 5100, 4750, 5250]):
            rp.record(float(t), s, 200)
        assert rp.detect_anomalies(105.0, 5010, 200) == []

    def test_to_dict(self):
        rp = ResponseProfile()
        rp.record(100.0, 5000, 200)
        rp.record(200.0, 6000, 200)
        d = rp.to_dict()
        assert d["sample_count"] == 2
        assert d["avg_time_ms"] == 150.0
        assert "std_time_ms" in d
        assert "avg_size" in d

    def test_low_std_no_false_positive(self):
        rp = ResponseProfile()
        for _ in range(10):
            rp.record(100.0, 5000, 200)
        assert not rp.is_time_anomaly(100.5)


# --- Heuristic detection ---------------------------------------------------

class TestDetectHeuristicIssues:
    def test_error_disclosure(self):
        body = "<p>Fatal error: Uncaught Exception in /var/www/app.php</p>"
        issues = detect_heuristic_issues(body, {})
        types = [i["type"] for i in issues]
        assert "error_disclosure" in types

    def test_path_disclosure(self):
        body = "File not found at /var/www/html/index.php"
        issues = detect_heuristic_issues(body, {})
        types = [i["type"] for i in issues]
        assert "path_disclosure" in types

    def test_version_disclosure_in_body(self):
        body = "Powered by Apache/2.4.52"
        issues = detect_heuristic_issues(body, {})
        types = [i["type"] for i in issues]
        assert "version_disclosure" in types

    def test_debug_info(self):
        body = '<div>debug = true</div>'
        issues = detect_heuristic_issues(body, {})
        types = [i["type"] for i in issues]
        assert "debug_info" in types

    def test_server_header_version(self):
        issues = detect_heuristic_issues("", {"server": "nginx/1.21.3"})
        types = [i["type"] for i in issues]
        assert "server_version_header" in types

    def test_tech_header_disclosure(self):
        issues = detect_heuristic_issues("", {"x-powered-by": "PHP/8.2.1"})
        types = [i["type"] for i in issues]
        assert "tech_header_disclosure" in types

    def test_clean_response_no_issues(self):
        body = "<html><body><h1>Welcome</h1></body></html>"
        issues = detect_heuristic_issues(body, {"content-type": "text/html"})
        assert issues == []

    def test_stack_trace_detection(self):
        body = "at com.example.App.main(App.java:42)"
        issues = detect_heuristic_issues(body, {})
        types = [i["type"] for i in issues]
        assert "error_disclosure" in types

    def test_php_function_in_warning(self):
        body = "Warning: mysqli_query() expects parameter 1"
        issues = detect_heuristic_issues(body, {})
        types = [i["type"] for i in issues]
        assert "error_disclosure" in types
