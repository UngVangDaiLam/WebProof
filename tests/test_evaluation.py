import csv
import json

from webproof.evaluation import evaluate_json, evaluate_report, load_labels, normalize_url


def _report():
    return {
        "requests_sent": 12,
        "duration_sec": 3.5,
        "findings": [
            {"url": "http://app.test/true-sqli/", "check_id": "sqli", "status": "verified"},
            {"url": "http://app.test/false-sqli", "check_id": "sqli", "status": "suspected"},
            {"url": "http://app.test/true-xss", "check_id": "xss", "status": "verified"},
        ],
    }


def test_evaluate_strict_and_full():
    labels = {
        (normalize_url("http://app.test/true-sqli"), "sqli"): True,
        (normalize_url("http://app.test/false-sqli"), "sqli"): False,
        (normalize_url("http://app.test/true-xss"), "xss"): True,
        (normalize_url("http://app.test/missed-xss"), "xss"): False,
    }
    strict = evaluate_report(_report(), labels, mode="strict")
    full = evaluate_report(_report(), labels, mode="full")
    assert (strict["tp"], strict["fp"], strict["fn"], strict["tn"]) == (2, 0, 0, 2)
    assert (full["tp"], full["fp"], full["fn"], full["tn"]) == (2, 1, 0, 1)
    assert strict["precision"] == 1.0
    assert full["fpr"] == 0.5
    assert strict["requests_sent"] == 12


def test_load_labels_supports_benchmark_like_columns(tmp_path):
    path = tmp_path / "expectedresults.csv"
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["testcase", "category", "realvuln"])
        writer.writeheader()
        writer.writerow({"testcase": "http://app.test/a/", "category": "sqli", "realvuln": "true"})
        writer.writerow({"testcase": "http://app.test/b", "category": "xss", "realvuln": "false"})
    labels = load_labels(path)
    assert labels[("http://app.test/a", "sqli")] is True
    assert labels[("http://app.test/b", "xss")] is False


def test_evaluate_json_reads_report_and_labels(tmp_path):
    report_path = tmp_path / "results.json"
    labels_path = tmp_path / "labels.csv"
    report_path.write_text(json.dumps(_report()), encoding="utf-8")
    labels_path.write_text(
        "url,check_id,label\nhttp://app.test/true-sqli,sqli,true\n",
        encoding="utf-8",
    )
    result = evaluate_json(report_path, labels_path)
    assert result["tp"] == 1
    assert result["fn"] == 0

