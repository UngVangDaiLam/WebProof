"""Dashboard Flask — xem kết quả scan + trigger scan mới + SSE real-time."""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, render_template, abort, request, jsonify, redirect, url_for, send_from_directory, Response

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)

app = Flask(__name__)
logger = logging.getLogger("webproof.dashboard")

REPORT_PATH = Path("output/results.json")
CHECKPOINT_PATH = Path("output/checkpoint.json")
CONFIG_PATH = Path("config.yaml")

# --- SSE Event Bus ---

class EventBus:
    """Thread-safe event bus cho SSE — nhiều client lắng nghe cùng lúc."""

    def __init__(self):
        self._subscribers: list[queue.Queue] = []
        self._lock = threading.Lock()

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=50)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            try:
                self._subscribers.remove(q)
            except ValueError:
                pass

    def publish(self, event_type: str, data: dict) -> None:
        payload = json.dumps({"type": event_type, **data}, ensure_ascii=False)
        with self._lock:
            for q in self._subscribers:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        pass
                    try:
                        q.put_nowait(payload)
                    except queue.Full:
                        pass

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)


event_bus = EventBus()

# --- Scan state (in-memory, single scan at a time) ---

_scan_state: dict = {
    "running": False,
    "thread": None,
    "error": None,
    "started_at": None,
    "config": None,
}


def load_report(path: str | Path | None = None) -> dict:
    p = Path(path) if path else REPORT_PATH
    if not p.exists():
        return {
            "target": "(no scan yet)",
            "started_at": "", "finished_at": "", "duration_sec": 0,
            "urls_crawled": 0, "injection_points": 0, "requests_sent": 0,
            "findings": [], "refuted": [],
            "summary": {
                "total": 0, "verified": 0, "suspected": 0,
                "unconfirmed": 0, "observed": 0, "refuted": 0,
                "false_positives_filtered": 0,
                "by_status": {}, "by_severity": {}, "by_type": {},
            },
        }
    return json.loads(p.read_text(encoding="utf-8"))


def load_checkpoint() -> dict | None:
    if CHECKPOINT_PATH.exists():
        return json.loads(CHECKPOINT_PATH.read_text(encoding="utf-8"))
    return None


# --- View routes ---

@app.route("/")
def index():
    report = load_report()
    return render_template("index.html", report=report, scan_state=_scan_state)


@app.route("/finding/<int:idx>")
def finding_detail(idx: int):
    report = load_report()
    findings = report.get("findings", [])
    if idx < 0 or idx >= len(findings):
        abort(404)
    total = len(findings)
    return render_template("finding.html", finding=findings[idx], idx=idx, total=total)


@app.route("/about")
def about():
    return render_template("about.html")


@app.route("/output/<path:filename>")
def serve_output(filename: str):
    """Serve generated reports for explicit download links in the dashboard."""
    return send_from_directory(Path("output").resolve(), filename, as_attachment=False)


@app.route("/scan")
def scan_page():
    config = {}
    if CONFIG_PATH.exists():
        import yaml
        config = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
    if isinstance(config.get("auth"), dict) and config["auth"].get("password", "").startswith("${"):
        config["auth"]["password_from_env"] = True
    return render_template("scan.html", config=config, scan_state=_scan_state)


# --- Scan API routes ---

@app.route("/api/scan/start", methods=["POST"])
def api_scan_start():
    if _scan_state["running"]:
        return jsonify({"error": "Scan đang chạy, chờ hoàn thành hoặc dừng trước"}), 409

    data = request.get_json(silent=True) or {}
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "Thiếu target URL"}), 400

    scope_hosts = data.get("scope_hosts", [])
    if not scope_hosts:
        from urllib.parse import urlparse
        parsed = urlparse(target)
        host = parsed.hostname or ""
        port = parsed.port
        scope_hosts = [f"{host}:{port}" if port else host]

    scan_config = {
        "target": target,
        "scope_hosts": scope_hosts,
        "enabled_checks": data.get("enabled_checks", [
            "sqli", "xss", "cmdi", "ssti", "xxe",
            "path-traversal", "lfi", "rfi",
            "open-redirect", "idor", "csrf",
            "session-fixation", "security-headers",
            "ssrf", "cors", "crlf", "host-header", "jwt",
            "nosqli", "deserialization", "http-smuggling", "websocket",
        ]),
        "use_llm": data.get("use_llm", False),
        "rate_limit": data.get("rate_limit", 10),
        "scan_mode": data.get("scan_mode", "safe"),
        "auth": data.get("auth"),
        "exclude_url_patterns": data.get("exclude_url_patterns", []),
    }

    _scan_state["running"] = True
    _scan_state["error"] = None
    _scan_state["started_at"] = datetime.now(timezone.utc).isoformat()
    _scan_state["config"] = scan_config

    thread = threading.Thread(target=_run_scan, args=(scan_config,), daemon=True)
    _scan_state["thread"] = thread
    thread.start()

    return jsonify({"status": "started", "target": target})


@app.route("/compare")
def compare_page():
    history = _list_scan_history()
    sel_a = request.args.get("a", "")
    sel_b = request.args.get("b", "")
    report_a = None
    report_b = None
    if sel_a:
        report_a = _load_history_report(sel_a)
    if sel_b:
        report_b = _load_history_report(sel_b)
    return render_template("compare.html", history=history, sel_a=sel_a, sel_b=sel_b, report_a=report_a, report_b=report_b)


def _list_scan_history() -> list[dict]:
    output_dir = Path("output")
    if not output_dir.exists():
        return []
    history = []
    for f in sorted(output_dir.glob("results*.json"), reverse=True):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            meta = data.get("scan_metadata", {})
            history.append({
                "file": f.name,
                "target": data.get("target", "?"),
                "started_at": data.get("started_at", "?"),
                "scan_mode": meta.get("scan_mode", "?"),
                "total_findings": data.get("summary", {}).get("total", 0),
                "duration_sec": data.get("duration_sec", 0),
            })
        except Exception:
            continue
    return history


def _load_history_report(filename: str) -> dict | None:
    path = Path("output") / filename
    if not path.exists() or not path.name.startswith("results"):
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _run_scan(scan_config: dict) -> None:
    try:
        from webproof.config_loader import load_config
        from webproof.engine import Engine
        from webproof.models import ScanConfig
        from webproof.reporter import write_report, write_html_report, result_to_dict
        from webproof.llm_interface import create_adapter

        event_bus.publish("scan_started", {
            "target": scan_config["target"],
            "started_at": _scan_state["started_at"],
        })

        zap_cfg = {"api_url": "", "api_key": ""}
        disk = {}
        if CONFIG_PATH.exists():
            import yaml
            disk = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
            zap_cfg = disk.get("zap", zap_cfg)
        import os, re
        _env_re = re.compile(r"^\$\{([^}]+)\}$")
        def _resolve(val):
            if isinstance(val, str):
                m = _env_re.match(val)
                if m:
                    return os.environ.get(m.group(1), val)
            return val
        for k, v in list(zap_cfg.items()):
            zap_cfg[k] = _resolve(v)

        auth_cfg = None
        auth_raw = scan_config.get("auth")
        disk_auth = disk.get("auth") or {}
        if not auth_raw and disk_auth:
            auth_raw = disk_auth
        if isinstance(auth_raw, dict) and auth_raw.get("login_url"):
            from webproof.models import AuthConfig
            def _auth_val(key, default=""):
                v = auth_raw.get(key, "")
                if not v and isinstance(disk_auth, dict):
                    v = disk_auth.get(key, "")
                return v or default
            auth_cfg = AuthConfig(
                login_url=_auth_val("login_url"),
                method=_auth_val("method", "form"),
                username=_auth_val("username"),
                password=_resolve(str(_auth_val("password"))),
                logged_in_indicator=_auth_val("logged_in_indicator"),
                username_field=_auth_val("username_field", "username"),
                password_field=_auth_val("password_field", "password"),
                csrf_field=_auth_val("csrf_field"),
                extra_login_params=(auth_raw.get("extra_login_params") or disk_auth.get("extra_login_params") or {}),
                extra_cookies=(auth_raw.get("extra_cookies") or disk_auth.get("extra_cookies") or {}),
                post_login_url=_auth_val("post_login_url"),
                post_login_params=(auth_raw.get("post_login_params") or disk_auth.get("post_login_params") or {}),
            )

        cfg = ScanConfig(
            target=scan_config["target"],
            scope_hosts=scan_config["scope_hosts"],
            enabled_checks=scan_config["enabled_checks"],
            use_llm=scan_config["use_llm"],
            rate_limit=scan_config["rate_limit"],
            scan_mode=scan_config["scan_mode"],
            exclude_url_patterns=scan_config.get("exclude_url_patterns", []),
            zap=zap_cfg,
            auth=auth_cfg,
            llm_url=os.environ.get("WEBPROOF_LLM_URL") or disk.get("llm_url") or "http://localhost:11434",
            llm_model=os.environ.get("WEBPROOF_LLM_MODEL") or disk.get("llm_model") or "gemma2:9b",
            llm_timeout=float(os.environ.get("WEBPROOF_LLM_TIMEOUT") or disk.get("llm_timeout") or 60.0),
        )

        def on_progress(phase, detail, **kwargs):
            evt = {"phase": phase, "detail": detail}
            if "completed" in kwargs:
                evt["completed"] = kwargs["completed"]
            if "total" in kwargs:
                evt["total"] = kwargs["total"]
            if "progress" in kwargs:
                evt["progress"] = kwargs["progress"]
            event_bus.publish("scan_progress", evt)
            if phase == "finding_new" and "finding" in kwargs:
                f = kwargs["finding"]
                event_bus.publish("finding_new", {
                    "check_id": f.check_id,
                    "url": f.url,
                    "param": f.param,
                    "status": f.status,
                    "severity": f.severity,
                    "vuln_type": f.vuln_type,
                })

        engine = Engine(
            cfg,
            consent_fn=lambda _: True,
            checkpoint_path=CHECKPOINT_PATH,
            progress_fn=on_progress,
        )

        result = engine.run()

        llm = create_adapter({
            "use_llm": cfg.use_llm,
            "llm_model": cfg.llm_model,
            "llm_url": cfg.llm_url,
            "llm_timeout": cfg.llm_timeout,
        })

        REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
        event_bus.publish("scan_progress", {
            "phase": "report",
            "detail": "Engine xong — bắt đầu tạo báo cáo (LLM enrichment)...",
        })

        def report_progress(phase, detail, **kw):
            event_bus.publish("scan_progress", {"phase": phase, "detail": detail})

        report = result_to_dict(result, llm=llm, progress_fn=report_progress)
        write_report(result, REPORT_PATH, report=report)
        write_html_report(result, REPORT_PATH.with_suffix(".html"), report=report)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        write_report(result, REPORT_PATH.parent / f"results_{ts}.json", report=report)
        logger.info("Scan completed: %d findings", len(result.findings))

        event_bus.publish("scan_completed", {
            "total_findings": len(result.findings),
            "duration_sec": result.duration_sec,
        })

    except Exception as exc:
        logger.error("Scan failed: %s", exc)
        _scan_state["error"] = str(exc)
        event_bus.publish("scan_error", {"error": str(exc)})
    finally:
        _scan_state["running"] = False
        _scan_state["thread"] = None


@app.route("/api/scan/status")
def api_scan_status():
    checkpoint = load_checkpoint()
    return jsonify({
        "running": _scan_state["running"],
        "error": _scan_state["error"],
        "started_at": _scan_state["started_at"],
        "checkpoint": checkpoint,
    })


@app.route("/api/scan/stop", methods=["POST"])
def api_scan_stop():
    if not _scan_state["running"]:
        return jsonify({"status": "not_running"})
    _scan_state["running"] = False
    event_bus.publish("scan_stopped", {"reason": "user_requested"})
    return jsonify({"status": "stop_requested"})


# --- SSE Endpoint ---

@app.route("/api/events")
def api_events():
    """Server-Sent Events — push scan progress, findings, errors real-time."""
    q = event_bus.subscribe()

    def stream():
        try:
            while True:
                try:
                    payload = q.get(timeout=30)
                    yield f"data: {payload}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        except GeneratorExit:
            pass
        finally:
            event_bus.unsubscribe(q)

    return Response(
        stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )


if __name__ == "__main__":
    app.run(debug=True, port=5001)
