"""Dashboard Flask — xem kết quả scan + trigger scan mới + SSE real-time."""

from __future__ import annotations

import html as _html
import json
import logging
import os
import queue
import re
import threading
import time
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, render_template, abort, request, jsonify, redirect, url_for, send_from_directory, Response
from markupsafe import Markup

from dashboard import i18n
from dashboard import architecture as arch
from webproof import db
from webproof import evidence as evidence_i18n
from webproof.partial import incomplete_notice, load_partial

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)

app = Flask(__name__)
logger = logging.getLogger("webproof.dashboard")

OUTPUT_DIR = Path("output")
REPORT_PATH = OUTPUT_DIR / "results.json"
CHECKPOINT_PATH = OUTPUT_DIR / "checkpoint.json"
# Kết quả lưu dần của lần quét đang chạy. Còn file này sau khi khởi động lại
# nghĩa là lần quét trước bị ngắt đột ngột.
PARTIAL_PATH = OUTPUT_DIR / "partial.jsonl"
CONFIG_PATH = Path("config.yaml")
# SQLite: nơi tra cứu và so sánh giữa các lần quét. Chỉ giữ phần có cấu trúc —
# request/response và ảnh chụp vẫn nằm ở file JSON và output/evidence/.
DB_PATH = OUTPUT_DIR / "webproof.db"

# Archived scans are written as results_YYYYMMDD_HHMMSS.json next to results.json.
# Mẫu tên file mà một lần quét từ dashboard sinh ra. Dùng để GLOB thư mục, nên
# phải hẹp: nới ra là checkpoint.json và các file lạc chỗ lọt vào trang lịch sử.
_ARCHIVE_RE = re.compile(r"^results_\d{8}_\d{6}\.json$")

# Mẫu tên file được phép mở qua ?scan=. Rộng hơn _ARCHIVE_RE vì DB có cả những
# lần quét chạy từ CLI với tên tự đặt (bwapp.json, m2.json) — chúng vẫn phải mở
# được. Vẫn an toàn: lớp ký tự này không chứa dấu phân cách đường dẫn nào, nên
# không thể viết ".." hay "/" để đi ra khỏi output/, và _resolve_archive còn
# kiểm tra lại đường dẫn sau khi resolve.
_SAFE_JSON_RE = re.compile(r"^[A-Za-z0-9._-]+\.json$")


def _ten_file(duong_dan: str) -> str:
    """Lấy tên file, chịu được cả dấu / lẫn \\ bất kể đang chạy trên HĐH nào.

    ``Path(...).name`` KHÔNG đủ: dashboard chạy trong container Linux, nhưng DB có
    thể được ghi từ host Windows (vd scripts/import_reports.py), và ở Linux thì
    ``Path('output\\results_x.json').name`` trả về nguyên cả chuỗi — tên đó không
    khớp mẫu file hợp lệ nên mọi dòng lịch sử rơi về cùng một link và không mở được
    lần quét nào. Xem lỗi #54. ``db.save_report`` nay đã chuẩn hoá khi ghi, hàm này
    lo nốt những dòng đã lỡ lưu sai từ trước.
    """
    return str(duong_dan or "").replace("\\", "/").rsplit("/", 1)[-1]


def _resolve_archive(name: str | None) -> Path | None:
    """Map a ?scan= value to an archived report, or None if it is not one.

    Rejects anything that is not an exact archive filename, then confirms the
    resolved path really sits inside output/ before it is read."""
    if not name or not _SAFE_JSON_RE.match(name):
        return None
    path = OUTPUT_DIR / name
    try:
        if path.resolve().parent != OUTPUT_DIR.resolve():
            return None
    except OSError:
        return None
    return path if path.is_file() else None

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
    # Engine của lần quét đang chạy, để /api/scan/stop bảo được nó dừng.
    # None khi không có lần quét nào.
    "engine": None,
    # Tiến độ giữ ở máy chủ để trang tải lại, hoặc lỡ sự kiện SSE, vẫn dựng lại
    # được. result chỉ có giá trị khi lần quét gần nhất kết thúc bình thường.
    "phase": None,
    "findings_count": 0,
    "result": None,
}

# Giai đoạn ứng với thanh 5 bước trên trang quét (PHASE_MAP trong scan.html).
# Engine còn phát những phase khác (screenshot, waf_detected...) không thuộc
# bước nào, lưu chúng thì trang tải lại sẽ không biết đang ở đâu.
_PIPELINE_PHASES = {
    "recon", "recon_done", "auth", "auth_done",
    "spider", "spider_progress", "spider_done",
    "detect", "detect_progress", "report",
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
    return _read_report_cached(p)


# Báo cáo mang theo request/response của từng phát hiện nên có thể lên vài chục
# MB; parse lại ở mỗi lượt xem trang là lãng phí. Khoá cache theo (mtime, size)
# để lần quét mới ghi đè file là cache tự hết hiệu lực.
_REPORT_CACHE: dict[str, tuple[tuple[int, int], dict]] = {}
_REPORT_CACHE_LOCK = threading.Lock()


def _read_report_cached(p: Path) -> dict:
    stat = p.stat()
    key = str(p.resolve())
    stamp = (stat.st_mtime_ns, stat.st_size)
    with _REPORT_CACHE_LOCK:
        hit = _REPORT_CACHE.get(key)
        if hit and hit[0] == stamp:
            return hit[1]
    data = json.loads(p.read_text(encoding="utf-8"))
    with _REPORT_CACHE_LOCK:
        # Giữ tối đa 4 báo cáo: bản mới nhất cộng vài bản lưu trữ đang so sánh.
        if len(_REPORT_CACHE) >= 4:
            _REPORT_CACHE.clear()
        _REPORT_CACHE[key] = (stamp, data)
    return data


def load_checkpoint() -> dict | None:
    """Tiến độ quét. File đang ghi dở hoặc hỏng thì coi như chưa có, không báo lỗi 500."""
    try:
        return json.loads(CHECKPOINT_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# --- Language ---

LANG_COOKIE = "webproof_lang"
LANG_COOKIE_MAX_AGE = 60 * 60 * 24 * 365


def current_lang() -> str:
    return i18n.normalize(request.cookies.get(LANG_COOKIE))


# ===== Markdown tối giản cho văn bản LLM sinh ra =====
# LLM trả về Markdown (## tiêu đề, - gạch đầu dòng, **đậm**, khối ```code```).
# Trước đây template chỉ tách dòng và cắt dấu "-", nên "##" và "**" hiện
# nguyên xi trên trang. Đây là bộ render nhỏ, tự chứa, không thêm phụ thuộc.
#
# AN TOÀN: escape HTML TRƯỚC rồi mới chèn thẻ. Văn bản này do model sinh ra
# từ dữ liệu của mục tiêu quét, nên phải coi là không tin cậy — nếu chèn thẳng
# thì chính dashboard của ta dính XSS.
_MD_BOLD = re.compile(r"\*\*(.+?)\*\*", re.S)
_MD_INLINE_CODE = re.compile(r"`([^`]+)`")
_MD_BULLET = re.compile(r"^[-*+]\s+(.*)")
_MD_ORDERED = re.compile(r"^\d+[.)]\s+(.*)")


def _md_inline(text: str) -> str:
    out = _html.escape(text, quote=False)
    out = _MD_BOLD.sub(r"<strong>\1</strong>", out)
    out = _MD_INLINE_CODE.sub(r"<code>\1</code>", out)
    return out


def render_markdown(text) -> Markup:
    """Chuyển Markdown cơ bản thành HTML đã escape."""
    if not text:
        return Markup("")

    parts: list[str] = []
    code: list[str] = []
    items: list[str] = []
    para: list[str] = []
    in_code = False
    list_tag = "ul"

    def flush_para() -> None:
        if para:
            parts.append("<p>" + _md_inline(" ".join(para)) + "</p>")
            para.clear()

    def flush_list() -> None:
        if items:
            parts.append("<%s class=\"md-list\">%s</%s>"
                         % (list_tag, "".join("<li>%s</li>" % i for i in items), list_tag))
            items.clear()

    def flush_code() -> None:
        if code:
            # Bỏ phần thụt lề chung: LLM thường thụt cả khối code vào trong
            # gạch đầu dòng, khiến mọi dòng thừa vài dấu cách bên trái.
            widths = [len(ln) - len(ln.lstrip()) for ln in code if ln.strip()]
            cut = min(widths) if widths else 0
            body = "\n".join(ln[cut:] if ln.strip() else "" for ln in code)
            parts.append("<pre class=\"md-code\"><code>"
                         + _html.escape(body.strip("\n"), quote=False)
                         + "</code></pre>")
            code.clear()

    for raw in str(text).split("\n"):
        stripped = raw.strip()

        if stripped.startswith("```"):
            if in_code:
                flush_code()
                in_code = False
            else:
                flush_para()
                flush_list()
                in_code = True
            continue
        if in_code:
            code.append(raw)
            continue

        if not stripped:
            flush_para()
            flush_list()
            continue

        if stripped.startswith("#"):
            flush_para()
            flush_list()
            heading = stripped.lstrip("#").strip()
            if heading:
                parts.append("<h4 class=\"md-h\">" + _md_inline(heading) + "</h4>")
            continue

        bullet = _MD_BULLET.match(stripped)
        ordered = _MD_ORDERED.match(stripped)
        if bullet or ordered:
            flush_para()
            tag = "ul" if bullet else "ol"
            if items and tag != list_tag:
                flush_list()
            list_tag = tag
            items.append(_md_inline((bullet or ordered).group(1)))
            continue

        if items:
            # Dòng thụt vào tiếp nối gạch đầu dòng ngay trước nó.
            items[-1] += " " + _md_inline(stripped)
            continue

        para.append(stripped)

    if in_code:
        flush_code()
    flush_para()
    flush_list()
    return Markup("".join(parts))


def evidence_snippet(exchange, radius: int = 200) -> Markup:
    """Đoạn response quanh chỗ khớp dấu hiệu, dấu hiệu được tô.

    Bắt người đọc dò một trang HTML 14 KB để tìm chuỗi đánh dấu là vô nghĩa.
    Escape TRƯỚC rồi mới chèn thẻ <mark>, nếu không nội dung của mục tiêu —
    vốn là dữ liệu không tin cậy — chạy được script ngay trong báo cáo.
    """
    if not exchange:
        return Markup("")
    body = ((exchange.get("response") or {}).get("body") or "")
    marker = exchange.get("marker") or ""
    if not body:
        return Markup("")
    if not marker:
        return Markup(_html.escape(body[: radius * 2], quote=False))
    at = body.lower().find(str(marker).lower())
    if at < 0:
        return Markup(_html.escape(body[: radius * 2], quote=False))
    start, end = max(0, at - radius), min(len(body), at + len(marker) + radius)
    before = _html.escape(body[start:at], quote=False)
    hit = _html.escape(body[at:at + len(marker)], quote=False)
    after = _html.escape(body[at + len(marker):end], quote=False)
    lead = "…" if start > 0 else ""
    tail = "…" if end < len(body) else ""
    return Markup(f"{lead}{before}<mark>{hit}</mark>{after}{tail}")


def size_text(num) -> str:
    """Kích thước dạng người đọc được; 14238 byte không nói lên điều gì."""
    try:
        value = float(num or 0)
    except (TypeError, ValueError):
        return "—"
    if value < 1024:
        return f"{int(value)} B"
    if value < 1024 * 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value / (1024 * 1024):.1f} MB"


app.jinja_env.filters["markdown"] = render_markdown


def proof_view(finding: dict, lang: str) -> dict:
    """Đã gửi gì, nhận lại gì, dựng từ `verification` mà lần quét đã ghi.

    Trả về chuỗi thường để template tự escape: payload và phản hồi đến từ mục
    tiêu. `mark` là đoạn cần tô. Báo cáo cũ thiếu trường nào thì rơi về payload
    và evidence, không tự điền."""
    recorded = finding.get("verification")
    v = recorded if isinstance(recorded, dict) else {}
    method, nonce = v.get("method"), str(v.get("nonce") or "")
    payload = str(finding.get("payload") or "")
    evidence = evidence_i18n.render(finding.get("evidence") or "", lang)
    param = f"{finding['param']}=" if finding.get("param") else ""

    if method == "id-swap" and v.get("swapped_id") not in (None, ""):
        new_id = str(v["swapped_id"])
        same = v.get("similarity")
        note = (i18n.translate("proof.swap_same", lang, n=round(float(same) * 100))
                if isinstance(same, (int, float)) else evidence)
        return {"sent": param + new_id, "sent_mark": new_id, "got_mark": "",
                "got": i18n.translate("proof.swap_got", lang), "note": note}
    if v.get("oracle") == "host-reflection" and payload:
        return {"sent": f"Host: {payload}", "sent_mark": payload,
                "got": payload, "got_mark": payload,
                "note": i18n.translate("proof.host_note", lang)}
    if nonce:
        sent = payload
        if method == "union-marker" and v.get("template"):
            try:
                cols = ["NULL"] * int(v["columns"])
                cols[int(v["marker_position"])] = f"'{nonce}'"
                sent = str(v["template"]).replace("{cols}", ", ".join(cols))
            except (KeyError, TypeError, ValueError, IndexError):
                pass
        elif method == "data-uri-marker":
            sent = i18n.translate("proof.data_uri", lang, nonce=nonce)
        elif v.get("payload_template"):
            sent = str(v["payload_template"])
        return {"sent": param + sent, "sent_mark": nonce, "got": nonce,
                "got_mark": nonce, "note": evidence}
    return {"sent": param + payload, "sent_mark": "", "got": evidence,
            "got_mark": "", "note": ""}


@app.context_processor
def inject_i18n():
    lang = current_lang()
    return {
        "lang": lang,
        "languages": i18n.LANGUAGES,
        "t": lambda key, **kw: i18n.translate(key, lang, **kw),
        "ranked": ranked_findings,
        "proof": lambda finding: proof_view(finding, lang),
        "incomplete_notice": lambda meta: incomplete_notice(meta, lang),
        # Nhãn cho khóa máy sinh trong dict `verification`; khóa lạ giữ nguyên.
        "tv": lambda key: i18n.verif_label(key, lang),
        # Chuỗi evidence do engine sinh. Evidence của ZAP là trích nguyên văn
        # từ response nên không nằm trong catalog và được trả lại y nguyên.
        "te": lambda text: evidence_i18n.render(text, lang),
        # Thời gian hiển thị theo giờ Việt Nam, tới phút; tooltip giữ mốc gốc UTC.
        "td": lambda value: format_time(value, lang),
        "td_full": format_time_full,
        "dur": format_duration,
        # Vector CVSS tách thành cặp đã dịch; "AV:N" một mình thì phải tra bảng.
        "cvssp": lambda vector: i18n.cvss_parts(vector, lang),
        # Link tra cứu CWE/WSTG; không nhận ra thì trả rỗng và template in chữ.
        "refurl": i18n.ref_url,
        # Trích đoạn response quanh dấu hiệu, đã escape và đã tô.
        "snip": evidence_snippet,
        "sz": size_text,
        # Nội dung trang Kiến trúc: mỗi trường là dict {"vi": …, "en": …}.
        "ap": lambda value: arch.pick(value, lang),
    }


def _safe_next(raw: str | None) -> str:
    """Only ever redirect back to a path on this dashboard.

    A bare 'startswith("/")' check is not enough: '//evil.com' and
    '/\\evil.com' are both read as protocol-relative URLs by browsers."""
    if not raw or not raw.startswith("/"):
        return "/"
    if raw.startswith("//") or raw.startswith("/\\"):
        return "/"
    return raw


@app.route("/lang/<code>")
def set_language(code: str):
    target = _safe_next(request.args.get("next"))
    resp = redirect(target)
    resp.set_cookie(
        LANG_COOKIE, i18n.normalize(code),
        max_age=LANG_COOKIE_MAX_AGE, samesite="Lax",
    )
    return resp


# --- View routes ---

_DISPLAY_ORDER = ["verified", "suspected", "unconfirmed", "observed"]


def ranked_findings(report: dict) -> list[tuple[int, dict]]:
    """Cặp (vị trí gốc, phát hiện), mục đã chứng minh trước rồi tới CVSS cao.

    Giữ vị trí gốc vì /finding/<idx> tra theo mảng `findings` chưa sắp xếp."""
    def key(pair: tuple[int, dict]) -> tuple[int, float]:
        f = pair[1]
        status = f.get("status")
        rank = (_DISPLAY_ORDER.index(status) if status in _DISPLAY_ORDER
                else len(_DISPLAY_ORDER))
        return rank, -((f.get("cvss") or {}).get("score") or 0)

    return sorted(enumerate(report.get("findings") or []), key=key)


def _ban_moi_nhat() -> Path | None:
    """Bản lưu trữ của lần quét MỚI NHẤT theo DB, hoặc None nếu không có.

    Trang chủ trước đây đọc cứng ``output/results.json``. File đó CHỈ được ghi bởi lần
    quét bấm từ dashboard; lần quét chạy bằng ``scripts/scan-ba-lab.sh`` ghi ra
    ``results-<lab>.json``. Hệ quả: quét xong 3 lab mà trang chủ vẫn trưng lần quét
    bWAPP từ 24/12 — người dùng mở dashboard lên thấy số liệu cũ mèm và tưởng lần quét
    không chạy. Nay lấy theo DB, và chỉ khi DB không có mới quay về results.json.
    Xem lỗi #55.
    """
    try:
        with db.open_db(DB_PATH) as conn:
            rows = db.list_scans(conn, limit=1)
    except Exception as e:  # noqa: BLE001 — hỏng DB không được làm trắng trang chủ
        logger.warning("Không đọc được lần quét mới nhất từ DB: %s", e)
        return None
    if not rows:
        return None
    ten = _ten_file(rows[0]["report_path"])
    if not ten or ten == REPORT_PATH.name:
        return None            # chính results.json → đường cũ đã đúng
    duong_dan = OUTPUT_DIR / ten
    # So mtime: results.json mới hơn nghĩa là vừa có lần quét từ dashboard chưa kịp
    # vào DB (LLM viết báo cáo xong mới ghi DB) → ưu tiên file mới hơn.
    if REPORT_PATH.exists() and duong_dan.exists():
        if REPORT_PATH.stat().st_mtime > duong_dan.stat().st_mtime:
            return None
    return duong_dan if duong_dan.exists() else None


def _requested_report() -> tuple[dict, str]:
    """Report to show: an archived scan when ?scan= names one, else the latest.

    Returns the report and the archive filename ('' for the latest scan)."""
    archive = _resolve_archive(request.args.get("scan"))
    if archive is None:
        moi = _ban_moi_nhat()
        if moi is not None:
            return load_report(moi), moi.name
        return load_report(), ""
    return load_report(archive), archive.name


@app.route("/")
def index():
    report, archived = _requested_report()
    return render_template("index.html", report=report, scan_state=_scan_state,
                           archived=archived)


@app.route("/finding/<int:idx>")
def finding_detail(idx: int):
    report, archived = _requested_report()
    findings = report.get("findings", [])
    if idx < 0 or idx >= len(findings):
        abort(404)
    total = len(findings)
    return render_template("finding.html", finding=findings[idx], idx=idx, total=total,
                           archived=archived)


@app.route("/history")
def history_page():
    scans = _list_scan_history()
    # The latest scan lives in results.json. A scan launched from the dashboard
    # also leaves a timestamped archive, but one run from the CLI does not, so
    # add it here when no archive already covers it — otherwise the scan the
    # dashboard is currently showing would be missing from its own history.
    if REPORT_PATH.exists():
        latest = load_report()
        started = latest.get("started_at", "")
        if started and not any(s["started_at"] == started for s in scans):
            meta = latest.get("scan_metadata") or {}
            summary = latest.get("summary") or {}
            scans.insert(0, {
                "file": "",  # empty = the live results.json, opened at "/"
                "target": latest.get("target", "?"),
                "started_at": started,
                "scan_mode": meta.get("scan_mode", "?"),
                "total_findings": summary.get("total", 0),
                "verified": summary.get("verified", 0),
                "duration_sec": latest.get("duration_sec", 0),
                "requests_sent": latest.get("requests_sent", 0),
                "urls_crawled": latest.get("urls_crawled", 0),
            })
            scans.sort(key=lambda s: s["started_at"], reverse=True)
    # Group by target so it is obvious which scans are comparable at all:
    # two scans of different sites have nothing meaningful to diff.
    groups: dict[str, list[dict]] = {}
    for s in scans:
        groups.setdefault(s["target"], []).append(s)
    ordered = sorted(
        groups.items(),
        key=lambda kv: kv[1][0]["started_at"],
        reverse=True,
    )
    return render_template("history.html", groups=ordered, total_scans=len(scans))


@app.route("/about")
def about():
    # Bảng chế độ sinh từ _MODE_FLAGS của engine ngay lúc dựng trang, nên
    # không thể lệch với hành vi quét thật.
    return render_template(
        "about.html",
        layers=arch.LAYERS, pipeline=arch.PIPELINE, blocks=arch.BLOCKS,
        checks=arch.CHECKS, modes=arch.mode_rows(),
        mode_flags=arch.MODE_FLAG_LABELS, mode_depths=arch.MODE_DEPTH_LABELS,
        statuses=arch.STATUSES, safety=arch.SAFETY, stack=arch.STACK,
    )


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
    # Kiểm tra LUỒNG còn sống, không chỉ cờ running: trước đây /api/scan/stop
    # hạ cờ xuống ngay trong khi luồng vẫn chạy, nên bấm "Quét mới" lúc đó sẽ
    # tạo lần quét thứ hai chạy song song trên cùng target.
    thread = _scan_state.get("thread")
    if _scan_state["running"] or (thread is not None and thread.is_alive()):
        engine = _scan_state.get("engine")
        if engine is not None and getattr(engine, "stop_requested", False):
            return jsonify({
                "error": "Lần quét trước đang dừng dở, chờ nó kết thúc rồi bấm lại"
            }), 409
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
        # LLM viết báo cáo bằng đúng ngôn ngữ giao diện đang chọn. Chốt ngay
        # lúc bấm Quét: scan chạy nền, người dùng có đổi ngôn ngữ giữa chừng
        # thì báo cáo vẫn nhất quán với lúc họ khởi chạy.
        "llm_lang": current_lang(),
    }

    _scan_state["phase"] = None
    _scan_state["findings_count"] = 0
    _scan_state["result"] = None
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

    # Only a target with at least two archived scans can be compared at all.
    by_target: dict[str, list[dict]] = {}
    for s in history:
        by_target.setdefault(s["target"], []).append(s)
    targets = sorted((t for t, scans in by_target.items() if len(scans) >= 2))

    sel_a = request.args.get("a", "")
    sel_b = request.args.get("b", "")
    report_a = _load_history_report(sel_a) if sel_a else None
    report_b = _load_history_report(sel_b) if sel_b else None

    # Which target is in play: an explicit choice, else the one the picked scans belong to.
    target = request.args.get("target", "")
    if not target:
        for r in (report_b, report_a):
            if r:
                target = r.get("target", "")
                break
    if target not in by_target:
        target = targets[0] if targets else ""

    # Comparing two different sites produces a meaningless diff — every finding
    # would read as both fixed and new. Refuse it and say why.
    mismatch = bool(
        report_a and report_b
        and report_a.get("target") != report_b.get("target")
    )
    if mismatch:
        report_a = report_b = None

    scans = by_target.get(target, [])
    # Default to the two most recent scans of the chosen target.
    if not mismatch and not (report_a and report_b) and len(scans) >= 2:
        if not sel_b:
            sel_b = scans[0]["file"]
            report_b = _load_history_report(sel_b)
        if not sel_a:
            sel_a = scans[1]["file"]
            report_a = _load_history_report(sel_a)

    diff = None
    if report_a and report_b and not mismatch:
        diff = _compare_reports(report_a, report_b)

    return render_template(
        "compare.html",
        targets=targets, target=target, scans=scans,
        sel_a=sel_a, sel_b=sel_b,
        report_a=report_a, report_b=report_b,
        diff=diff, mismatch=mismatch,
        scans_by_target=by_target,
    )


def _list_scan_history() -> list[dict]:
    """Các lần quét đã lưu, mới nhất trước — đọc từ SQLite.

    Trước đây hàm này mở và parse TẤT CẢ file JSON trong output/ mỗi lần có
    người bấm vào trang lịch sử. Với 21 lần quét đã là vài MB; từ khi mỗi phát
    hiện mang theo cặp request/response thì một file có thể hàng trăm MB và
    trang lịch sử sẽ đứng hình. DB chỉ giữ phần tóm tắt nên truy vấn tức thì.

    Khi DB trống hoặc lỗi thì quay về đọc file, để trang lịch sử không bao giờ
    trắng trơn chỉ vì thiếu mỗi file .db.
    """
    try:
        with db.open_db(DB_PATH) as conn:
            rows = db.list_scans(conn, limit=500)
    except Exception as e:
        logger.warning("Đọc DB lỗi, quay về đọc file JSON: %s", e)
        rows = []
    if not rows:
        return _scan_history_from_files()
    history = []
    for r in rows:
        name = _ten_file(r["report_path"]) if r["report_path"] else ""
        history.append({
            # Rỗng = results.json, tức lần quét đang hiển thị ở trang chủ.
            # Tên khác phải qua _SAFE_JSON_RE vì nó đi thẳng vào ?scan= trên URL.
            "file": "" if name == REPORT_PATH.name or not _SAFE_JSON_RE.match(name) else name,
            "target": r["target"] or "?",
            "started_at": r["started_at"] or "?",
            "scan_mode": r["scan_mode"] or "?",
            "total_findings": r["total_findings"],
            "verified": r["verified_findings"],
            "duration_sec": r["duration_sec"],
            "requests_sent": r["requests_sent"],
            "urls_crawled": r["urls_crawled"],
        })
    return history


def _scan_history_from_files() -> list[dict]:
    """Đường lui khi chưa có DB: đọc thẳng các file lưu trữ.

    Only the timestamped archives are listed: every scan also writes
    results.json, so globbing results*.json listed the newest scan twice."""
    if not OUTPUT_DIR.exists():
        return []
    history = []
    for f in sorted(OUTPUT_DIR.glob("results_*.json"), reverse=True):
        if not _ARCHIVE_RE.match(f.name):
            continue
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        meta = data.get("scan_metadata") or {}
        summary = data.get("summary") or {}
        history.append({
            "file": f.name,
            "target": data.get("target", "?"),
            "started_at": data.get("started_at", "?"),
            "scan_mode": meta.get("scan_mode", "?"),
            "total_findings": summary.get("total", 0),
            "verified": summary.get("verified", 0),
            "duration_sec": data.get("duration_sec", 0),
            "requests_sent": data.get("requests_sent", 0),
            "urls_crawled": data.get("urls_crawled", 0),
        })
    return history


_SEV_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unrated": 0}
_STATUS_RANK = {"verified": 3, "suspected": 2, "observed": 1, "unconfirmed": 0}


def _finding_key(f: dict) -> tuple[str, str, str]:
    """Identity of a finding across two scans: the check, the URL, the parameter.

    The payload is deliberately left out. Evasion generates a different payload
    variant on every run, so keying on it reported the same SQL injection as
    both 'fixed' and 'new' between two scans of an unchanged site."""
    return (f.get("check_id", ""), f.get("url", ""), f.get("param", ""))


def _group_findings(report: dict) -> dict[tuple[str, str, str], list[dict]]:
    grouped: dict[tuple[str, str, str], list[dict]] = {}
    for f in report.get("findings", []) or []:
        grouped.setdefault(_finding_key(f), []).append(f)
    return grouped


def _worst_status(findings: list[dict]) -> str:
    return max((f.get("status", "") for f in findings),
               key=lambda s: _STATUS_RANK.get(s, -1), default="")


def _representative(findings: list[dict]) -> dict:
    """The most severe finding in a group — what the diff row should describe."""
    return max(findings, key=lambda f: _SEV_RANK.get(
        ((f.get("cvss") or {}).get("severity") or "Unrated"), 0))


def _diff_row(key, a_list: list[dict], b_list: list[dict]) -> dict:
    rep = _representative(b_list or a_list)
    cvss = rep.get("cvss") or {}
    severity = cvss.get("severity") or "Unrated"
    return {
        "check_id": key[0],
        "url": key[1],
        "param": key[2],
        "vuln_type": rep.get("vuln_type") or key[0],
        "severity": severity,
        "sev_rank": _SEV_RANK.get(severity, 0),
        "score": cvss.get("score"),
        "count_a": len(a_list),
        "count_b": len(b_list),
        "status_a": _worst_status(a_list),
        "status_b": _worst_status(b_list),
    }


def _compare_reports(report_a: dict, report_b: dict) -> dict:
    """Diff two scans of the same target into fixed / new / still-present."""
    ga, gb = _group_findings(report_a), _group_findings(report_b)
    keys_a, keys_b = set(ga), set(gb)

    fixed = [_diff_row(k, ga[k], []) for k in keys_a - keys_b]
    new = [_diff_row(k, [], gb[k]) for k in keys_b - keys_a]
    same = [_diff_row(k, ga[k], gb[k]) for k in keys_a & keys_b]

    def order(rows):
        return sorted(rows, key=lambda r: (-r["sev_rank"], r["url"], r["param"]))

    # A finding that hardened or worsened in confidence is worth calling out.
    changed = [r for r in same
               if _STATUS_RANK.get(r["status_a"], -1) != _STATUS_RANK.get(r["status_b"], -1)]

    return {
        "fixed": order(fixed),
        "new": order(new),
        "same": order(same),
        "changed": order(changed),
    }


def _load_history_report(filename: str) -> dict | None:
    # Was: Path("output") / filename with a .name.startswith("results") check —
    # that validated only the basename, so "../../etc/results_x" slipped through.
    path = _resolve_archive(filename)
    if path is None:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


# Giờ Việt Nam: UTC+7 cố định, không có DST. Dùng offset cứng thay vì zoneinfo
# để không phụ thuộc gói tzdata (Windows thường thiếu).
VN_TZ = timezone(timedelta(hours=7))


def format_time(value, lang: str = "vi") -> str:
    """Mốc thời gian ISO -> giờ Việt Nam, tới phút."""
    if not value:
        return ""
    raw = str(value).strip()
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    # Mốc không ghi múi giờ thì coi là UTC — engine luôn ghi UTC.
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(VN_TZ)
    return dt.strftime("%d/%m/%Y %H:%M" if lang == "vi" else "%Y-%m-%d %H:%M")


def format_time_full(value) -> str:
    """Mốc gốc kèm múi giờ, dùng cho tooltip — báo cáo pháp chứng cần mốc chính xác."""
    if not value:
        return ""
    raw = str(value).strip()
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return f"{dt.astimezone(VN_TZ):%d/%m/%Y %H:%M:%S} GMT+7  ·  {dt.astimezone(timezone.utc):%Y-%m-%dT%H:%M:%S} UTC"


def format_duration(seconds) -> str:
    """Số giây -> 1h16' / 40' / 45s. Số thô kiểu 4574.9s rất khó đọc."""
    try:
        total = int(round(float(seconds)))
    except (TypeError, ValueError):
        return ""
    if total < 0:
        return ""
    if total < 60:
        return f"{total}s"
    hours, rest = divmod(total, 3600)
    minutes = rest // 60
    if hours:
        return f"{hours}h{minutes:02d}'"
    return f"{minutes}'"


def _same_host(a: str, b: str) -> bool:
    """Hai URL có cùng host:port không (bỏ qua scheme, path)."""
    def host(u: str) -> str:
        u = (u or "").strip()
        if not u:
            return ""
        if "://" not in u:
            u = "http://" + u
        try:
            return (urlparse(u).netloc or "").lower()
        except ValueError:
            return ""
    ha, hb = host(a), host(b)
    return bool(ha) and ha == hb


def _save_scan(result, report: dict) -> None:
    """Ghi results.json, bản HTML, bản lưu trữ và DB, rồi bỏ file lưu dần."""
    from webproof.reporter import write_report, write_html_report

    write_report(result, REPORT_PATH, report=report)
    write_html_report(result, REPORT_PATH.with_suffix(".html"), report=report)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    archive_path = REPORT_PATH.parent / f"results_{ts}.json"
    write_report(result, archive_path, report=report)
    # Báo cáo đã nằm trên đĩa, từ đây không cần bản lưu dần nữa. Xoá ở đây chứ
    # không sớm hơn: phần LLM viết báo cáo cũng chạy lâu và có thể bị ngắt.
    PARTIAL_PATH.unlink(missing_ok=True)

    # report_path trỏ vào BẢN LƯU TRỮ chứ không phải results.json: results.json
    # sẽ bị lần quét sau ghi đè, còn bản lưu trữ thì không — mà đó mới là nơi
    # giữ request/response và ảnh chụp mà DB cố ý không chứa.
    try:
        with db.open_db(DB_PATH) as conn:
            scan_id = db.save_report(conn, report, report_path=str(archive_path))
        logger.info("Đã lưu vào DB: scan_id=%d", scan_id)
    except Exception as e:
        # Hỏng DB thì mất chỗ tra cứu, KHÔNG được làm hỏng cả lần quét.
        logger.warning("Lưu DB lỗi (bỏ qua, báo cáo JSON vẫn đủ): %s", e)


def recover_partial_scan() -> bool:
    """Dựng báo cáo từ lần quét bị ngắt đột ngột, nếu có."""
    try:
        result = load_partial(PARTIAL_PATH)
        if result is None:
            return False
        from webproof.reporter import result_to_dict
        # Không gọi LLM: chạy lúc khởi động, Ollama có thể chưa sẵn sàng.
        _save_scan(result, result_to_dict(result))
        logger.info("Đã khôi phục lần quét bị ngắt: %d phát hiện", len(result.findings))
        return True
    except Exception as e:
        logger.warning("Không khôi phục được lần quét bị ngắt: %s", e)
        return False


def _run_scan(scan_config: dict) -> None:
    try:
        from webproof.config_loader import load_config
        from webproof.engine import Engine
        from webproof.models import ScanConfig, DEFAULT_LLM_MODEL
        from webproof.reporter import result_to_dict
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
        # Chỉ kế thừa auth từ config.yaml khi file đó nói về CÙNG host đang quét.
        # Form trên UI không có ô cho post_login_url / extra_cookies /
        # post_login_params, nên nếu không chặn, quét bWAPP vẫn lôi nguyên mảnh
        # cấu hình DVWA vào (cookie lạ, POST sang host ngoài scope) mà UI không báo.
        if disk_auth and not _same_host(disk.get("target", ""), scan_config.get("target", "")):
            logger.info(
                "Bỏ qua auth trong config.yaml (%s) vì khác host với target quét (%s)",
                disk.get("target", "?"), scan_config.get("target", "?"),
            )
            disk_auth = {}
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
            llm_model=os.environ.get("WEBPROOF_LLM_MODEL") or disk.get("llm_model") or DEFAULT_LLM_MODEL,
            llm_timeout=float(os.environ.get("WEBPROOF_LLM_TIMEOUT") or disk.get("llm_timeout") or 60.0),
            llm_lang=scan_config.get("llm_lang", i18n.DEFAULT_LANG),
        )

        def on_progress(phase, detail, **kwargs):
            if phase in _PIPELINE_PHASES:
                _scan_state["phase"] = phase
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
                # Engine luôn báo finding_new từ một luồng tại một thời điểm
                # (trong result_lock hoặc luồng chính) nên cộng thẳng được.
                _scan_state["findings_count"] += 1
                event_bus.publish("finding_new", {
                    "count": _scan_state["findings_count"],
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
            partial_path=PARTIAL_PATH,
            progress_fn=on_progress,
            # Ảnh nằm dưới output/ nên route /output/<path> phục vụ được luôn,
            # không cần thêm route riêng.
            screenshot_dir=Path("output") / "evidence",
        )
        # Ghi lại TRƯỚC khi chạy: /api/scan/stop cần tham chiếu này để bảo
        # engine dừng. Đặt sau engine.run() thì suốt cả lần quét sẽ không dừng
        # được — mà run() chính là phần chạy hàng giờ.
        _scan_state["engine"] = engine

        result = engine.run()

        llm = create_adapter({
            "use_llm": cfg.use_llm,
            "llm_model": cfg.llm_model,
            "llm_url": cfg.llm_url,
            "llm_timeout": cfg.llm_timeout,
            "llm_lang": cfg.llm_lang,
        })

        _scan_state["phase"] = "report"
        event_bus.publish("scan_progress", {
            "phase": "report",
            "detail": "Engine xong — bắt đầu tạo báo cáo (LLM enrichment)...",
        })

        def report_progress(phase, detail, **kw):
            event_bus.publish("scan_progress", {"phase": phase, "detail": detail})

        report = result_to_dict(result, llm=llm, progress_fn=report_progress)
        _save_scan(result, report)

        logger.info("Scan completed: %d findings", len(result.findings))

        _scan_state["result"] = {
            "total_findings": len(result.findings),
            "duration_sec": result.duration_sec,
        }
        event_bus.publish("scan_completed", dict(_scan_state["result"]))

    except Exception as exc:
        # exception() để log có traceback: thiếu nó thì lần quét hỏng chỉ để lại một
        # dòng thông báo và không thể lần ra dòng code gây lỗi.
        logger.exception("Scan failed: %s", exc)
        recover_partial_scan()      # lỗi giữa chừng vẫn giữ phần đã quét
        _scan_state["error"] = str(exc)
        event_bus.publish("scan_error", {"error": str(exc)})
    finally:
        _scan_state["running"] = False
        _scan_state["thread"] = None
        _scan_state["engine"] = None


@app.route("/api/scan/status")
def api_scan_status():
    checkpoint = load_checkpoint()
    return jsonify({
        "running": _scan_state["running"],
        "error": _scan_state["error"],
        "started_at": _scan_state["started_at"],
        "checkpoint": checkpoint,
        "phase": _scan_state["phase"],
        "findings_count": _scan_state["findings_count"],
        "result": _scan_state["result"],
    })


@app.route("/api/scan/stop", methods=["POST"])
def api_scan_stop():
    """Yêu cầu dừng lần quét đang chạy.

    KHÔNG hạ cờ running ở đây. Trước đây hàm này chỉ đặt running=False rồi
    báo SSE, trong khi luồng quét không hề biết và vẫn chạy tiếp hàng chục
    phút — giao diện nói "đã dừng" còn máy thì vẫn đang bắn request. Giờ nó
    báo cho engine, và cờ running chỉ hạ khi luồng thật sự kết thúc (ở khối
    finally của _run_scan).
    """
    thread = _scan_state.get("thread")
    if not _scan_state["running"] and not (thread is not None and thread.is_alive()):
        return jsonify({"status": "not_running"})

    engine = _scan_state.get("engine")
    if engine is None:
        # Luồng đã khởi động nhưng chưa dựng xong engine (còn ở bước trinh
        # sát hoặc đăng nhập). Nói thật thay vì báo đã dừng.
        return jsonify({
            "status": "not_ready",
            "detail": "Lần quét chưa tới giai đoạn dừng được, thử lại sau vài giây",
        }), 409

    engine.request_stop()
    event_bus.publish("scan_stopped", {"reason": "user_requested"})
    return jsonify({
        "status": "stop_requested",
        "detail": "Đang dừng: các điểm chèn đang dở sẽ làm nốt rồi kết thúc, "
                  "báo cáo vẫn được dựng từ những gì đã tìm được.",
    })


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


# Chỉ khôi phục khi chạy như server, không phải khi test hay script import module.
if os.environ.get("FLASK_RUN_FROM_CLI") == "true":
    recover_partial_scan()


if __name__ == "__main__":
    recover_partial_scan()
    app.run(debug=True, port=5001)
