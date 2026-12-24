"""Sinh results.json, HTML report và chấm CVSS 3.1 cho finding đã đủ bằng chứng."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from webproof import evidence as _evidence
from webproof import evidence_capture as _capture
from webproof.models import Finding, ScanResult
from webproof.partial import incomplete_notice


# Vector là template khởi điểm. Điểm luôn được tính từ vector bằng thư viện cvss.
CVSS_TEMPLATES: dict[str, dict[str, str]] = {
    "sqli": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89",
        "wstg": "WSTG-INPV-05",
    },
    "cmdi": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-78",
        "wstg": "WSTG-INPV-12",
    },
    "xss-reflected": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cwe": "CWE-79",
        "wstg": "WSTG-INPV-01",
    },
    "xss": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cwe": "CWE-79",
        "wstg": "WSTG-INPV-01",
    },
    "xss-stored": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N",
        "cwe": "CWE-79",
        "wstg": "WSTG-INPV-02",
    },
    "ssti": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-1336",
        "wstg": "WSTG-INPV-18",
    },
    "xxe": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-611",
        "wstg": "WSTG-INPV-07",
    },
    "path-traversal": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-22",
        "wstg": "WSTG-ATHZ-01",
    },
    "lfi": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-98",
        "wstg": "WSTG-ATHZ-01",
    },
    "rfi": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-98",
        "wstg": "WSTG-INPV-11",
    },
    "idor": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-639",
        "wstg": "WSTG-ATHZ-04",
    },
    "open-redirect": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N",
        "cwe": "CWE-601",
        "wstg": "WSTG-CLNT-04",
    },
    "csrf": {
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "cwe": "CWE-352",
        "wstg": "WSTG-SESS-05",
    },
    "session-fixation": {
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "cwe": "CWE-384",
        "wstg": "WSTG-SESS-03",
    },
    "security-headers": {
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "cwe": "CWE-693",
        "wstg": "WSTG-CONF-07",
    },
    "ssrf": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", "cwe": "CWE-918", "wstg": "WSTG-INPV-19"},
    "cors": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", "cwe": "CWE-942", "wstg": "WSTG-CLNT-07"},
    "crlf": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "cwe": "CWE-93", "wstg": "WSTG-INPV-15"},
    "host-header": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "cwe": "CWE-644", "wstg": "WSTG-INPV-17"},
    "jwt": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "cwe": "CWE-347", "wstg": "WSTG-SESS-10"},
    "nosqli": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "cwe": "CWE-943", "wstg": "WSTG-INPV-05"},
    "deserialization": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "cwe": "CWE-502", "wstg": "WSTG-INPV-11"},
    "http-smuggling": {"vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N", "cwe": "CWE-444", "wstg": "WSTG-INPV-16"},
    "websocket": {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "cwe": "CWE-1385", "wstg": "WSTG-CLNT-10"},
}


def _template_for(finding: Finding) -> dict[str, str] | None:
    key = finding.check_id.lower()
    # Xét stored trước: "xss" cũng có mẫu riêng nên tra thẳng sẽ ra mẫu reflected.
    if key == "xss" and finding.subtype.lower() == "stored":
        return CVSS_TEMPLATES["xss-stored"]
    return CVSS_TEMPLATES.get(key)


def _severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"


def calculate_cvss(vector: str) -> tuple[float, str, str]:
    """Trả về score, severity và vector chuẩn hóa từ thư viện ``cvss``."""
    try:
        from cvss import CVSS3
    except ImportError as exc:
        raise RuntimeError(
            "Reporter cần dependency 'cvss'. Hãy cài requirements.txt trước khi xuất báo cáo."
        ) from exc
    calculator = CVSS3(vector)
    score = float(calculator.scores()[0])
    clean_vector = calculator.clean_vector()
    return score, _severity(score), clean_vector


def cvss(finding: Finding) -> dict[str, Any] | None:
    """Tính CVSS chỉ cho ``verified`` và ``observed``."""
    if finding.status not in {"verified", "observed"}:
        return None
    template = _template_for(finding)
    if template is None:
        return None
    score, severity, vector = calculate_cvss(template["vector"])
    return {"score": score, "severity": severity, "vector": vector}


_IMPACT_TEMPLATES: dict[str, str] = {
    "sqli": "An attacker can inject SQL queries via the '{param}' parameter at {url}, potentially reading, modifying or deleting database contents including user credentials and sensitive records.",
    "xss": "An attacker can inject malicious scripts via the '{param}' parameter at {url}, enabling session hijacking, credential theft, and defacement for any user visiting the affected page.",
    "cmdi": "An attacker can execute arbitrary operating system commands via the '{param}' parameter at {url}, potentially gaining full control of the server.",
    "ssti": "An attacker can inject template expressions via the '{param}' parameter at {url}, potentially achieving remote code execution on the server.",
    "xxe": "An attacker can read server-side files and potentially perform SSRF via XML entity injection at {url}, exposing sensitive configuration files and internal services.",
    "path-traversal": "An attacker can read arbitrary files from the server via the '{param}' parameter at {url}, exposing source code, configuration files, and credentials.",
    "lfi": "An attacker can include local files via the '{param}' parameter at {url}, potentially reading sensitive files or achieving code execution through log poisoning.",
    "rfi": "An attacker can include remote files via the '{param}' parameter at {url}, enabling remote code execution on the server.",
    "open-redirect": "An attacker can redirect users to malicious sites via the '{param}' parameter at {url}, facilitating phishing attacks and credential theft.",
    "idor": "An attacker can access other users' resources by manipulating the '{param}' parameter at {url}, bypassing authorization controls.",
    "csrf": "An attacker can forge requests on behalf of authenticated users at {url}, performing unauthorized state-changing actions such as password changes or fund transfers.",
    "session-fixation": "An attacker can fixate session identifiers at {url}, hijacking user sessions after authentication to gain unauthorized access.",
    "security-headers": "Missing security headers at {url} leave users vulnerable to clickjacking, MIME type confusion, and other client-side attacks.",
    "ssrf": "An attacker can make the server issue requests to internal services via the '{param}' parameter at {url}, potentially accessing cloud metadata, internal APIs, and sensitive infrastructure.",
    "cors": "Misconfigured CORS at {url} allows unauthorized origins to read sensitive API responses, enabling cross-origin data theft from authenticated users.",
    "crlf": "An attacker can inject HTTP headers via the '{param}' parameter at {url}, enabling response splitting, cache poisoning, and session fixation.",
    "host-header": "An attacker can manipulate the Host header at {url} to poison password reset links, cache entries, or redirect users to malicious sites.",
    "jwt": "The JWT implementation at {url} accepts tokens with the 'none' algorithm or malformed signatures, allowing an attacker to forge authentication tokens and impersonate any user.",
    "nosqli": "An attacker can inject NoSQL operators via the '{param}' parameter at {url}, potentially bypassing authentication or extracting database contents.",
    "deserialization": "An attacker can supply malicious serialized data via the '{param}' parameter at {url}, potentially achieving remote code execution through unsafe deserialization.",
    "http-smuggling": "HTTP request smuggling is possible at {url} due to parsing discrepancies, enabling request hijacking, cache poisoning, and bypassing security controls.",
    "websocket": "A WebSocket endpoint was detected at {url}. Without proper origin validation and input sanitization, it may be vulnerable to cross-site WebSocket hijacking and injection attacks.",
}


def _impact(finding: Finding) -> str:
    if finding.status not in {"verified", "observed"}:
        return "Finding is not fully verified and requires manual review to confirm exploitability."
    template = _IMPACT_TEMPLATES.get(finding.check_id.lower())
    if template:
        return template.format(url=finding.url, param=finding.param)
    return f"{finding.vuln_type} was confirmed at {finding.url} via the '{finding.param}' parameter."


def _remediation(finding: Finding) -> str:
    fixes = {
        "sqli": "Use prepared statements or parameterized queries and validate input types.",
        "xss": "Encode output for its context and apply an appropriate Content Security Policy.",
        "cmdi": "Use safe API calls instead of shell commands. Validate and whitelist allowed input.",
        "ssti": "Avoid passing user input into template engines. Use sandboxed templates.",
        "xxe": "Disable external entity processing in XML parsers. Use JSON instead of XML where possible.",
        "path-traversal": "Validate and canonicalize file paths. Use a whitelist of allowed directories.",
        "lfi": "Avoid file inclusion based on user input. Use a whitelist of allowed files.",
        "rfi": "Disable remote file inclusion in PHP (allow_url_include=Off). Validate input strictly.",
        "open-redirect": "Validate redirect URLs against a whitelist of allowed domains.",
        "idor": "Implement proper authorization checks for every object access. Use indirect references.",
        "csrf": "Implement anti-CSRF tokens for all state-changing operations.",
        "session-fixation": "Regenerate session ID after authentication. Use secure cookie attributes.",
        "security-headers": "Add recommended security headers: CSP, X-Frame-Options, HSTS, X-Content-Type-Options.",
        "ssrf": "Validate and whitelist allowed URLs/domains. Block internal IP ranges and cloud metadata endpoints.",
        "cors": "Whitelist trusted origins and never combine credentials with a wildcard origin.",
        "crlf": "Strip or encode CR/LF characters before including user input in HTTP headers.",
        "host-header": "Use a server-side canonical hostname and ignore untrusted Host overrides.",
        "jwt": "Verify JWT signatures server-side and reject the none algorithm.",
        "nosqli": "Use parameterized NoSQL queries and validate operator characters.",
        "deserialization": "Avoid deserializing untrusted data; use safe formats such as JSON.",
        "http-smuggling": "Normalize request parsing between front-end and back-end servers.",
        "websocket": "Validate WebSocket origins, authenticate connections, and sanitize frame data.",
    }
    return fixes.get(finding.check_id.lower(), "Apply remediation appropriate to the recorded CWE.")


def _poc(finding: Finding) -> dict[str, Any]:
    """Request tái lập được.

    Trước đây hàm này trả headers={} và body=None cho mọi phát hiện, nên ô
    "Request minh chứng" chỉ có đúng một dòng "POST <url>" — không tái lập được
    gì. Giờ dựng từ request đã thật sự gửi, kèm lệnh curl tương ứng.
    """
    exchange = finding.exchange or {}
    request = exchange.get("request") or {}
    return {
        "method": request.get("method") or finding.method,
        "url": request.get("url") or finding.url,
        "headers": request.get("headers") or {},
        "body": request.get("body") or None,
        "curl": _capture.curl(exchange) if exchange else "",
    }


def finding_to_dict(finding: Finding, llm=None, progress_fn=None) -> dict[str, Any]:
    template = _template_for(finding)
    result: dict[str, Any] = {
        "vuln_type": finding.vuln_type,
        "subtype": finding.subtype,
        "check_id": finding.check_id,
        "url": finding.url,
        "method": finding.method,
        "param": finding.param,
        "payload": finding.payload,
        "status": finding.status,
        "evidence": finding.evidence,
        "verification": finding.verification,
        # Cặp request/response tại thời điểm phát hiện. None = không ghi lại
        # được (báo cáo cũ, hoặc check không đi qua một response cụ thể).
        "exchange": finding.exchange,
        "screenshot": finding.screenshot,
        "source": finding.source,
        "detected_at": finding.detected_at,
    }
    result["cvss"] = cvss(finding)
    result["poc"] = _poc(finding)
    result["impact"] = _impact(finding)
    result["remediation"] = _remediation(finding)
    result["refs"] = (
        {"cwe": template["cwe"], "wstg": template["wstg"]} if template else {}
    )
    if llm and finding.status == "verified":
        _emit(progress_fn, f"LLM: viết impact cho {finding.vuln_type} @ {finding.url[:40]}")
        llm_impact = llm.describe_impact(result)
        if llm_impact:
            result["impact"] = llm_impact
        _emit(progress_fn, f"LLM: viết remediation cho {finding.vuln_type}")
        llm_remed = llm.suggest_remediation(result)
        if llm_remed:
            result["remediation"] = llm_remed
    return result


def _emit(progress_fn, detail: str) -> None:
    if progress_fn:
        try:
            progress_fn("report", detail)
        except Exception:
            pass


# Check mô tả CẤU HÌNH MÁY CHỦ: cùng một thiếu sót lặp lại trên mọi trang.
_SITE_WIDE_CHECKS = frozenset({"security-headers", "heuristic"})
_SITE_WIDE_EXAMPLES = 5


def _collapse_site_wide(findings: list) -> list:
    """Gộp cùng một vấn đề cấu hình máy chủ thành MỘT mục, kèm số trang bị ảnh hưởng.

    `x-content-type-options` thiếu là một việc phải sửa ở máy chủ, không phải 79 việc.
    Lần quét 24/12/2026: 342 mục báo cáo nhưng chỉ 187 vấn đề riêng biệt, phần chênh gần
    như toàn bộ đến từ hai mục lặp theo trang (79 thiếu header + 78 lộ phiên bản server).
    """
    kept: dict[tuple, object] = {}
    urls: dict[tuple, list[str]] = {}
    out: list = []
    for f in findings:
        if f.check_id not in _SITE_WIDE_CHECKS:
            out.append(f)
            continue
        key = (f.check_id, f.subtype, f.payload, f.evidence)
        if key not in kept:
            kept[key] = f
            urls[key] = []
            out.append(f)
        urls[key].append(f.url)

    for key, first in kept.items():
        affected = urls[key]
        if len(affected) > 1:
            sample = ", ".join(affected[:_SITE_WIDE_EXAMPLES])
            more = f" và {len(affected) - _SITE_WIDE_EXAMPLES} trang nữa" \
                if len(affected) > _SITE_WIDE_EXAMPLES else ""
            first.evidence = (f"{first.evidence} — ảnh hưởng {len(affected)} trang: "
                              f"{sample}{more}")
    return out


def _dedupe_findings(findings: list) -> list:
    """Gộp các phát hiện trùng hệt nhau (cùng url/method/param/check/payload/status).

    Khi nhiều nguồn cùng tìm ra một điểm chèn, cùng một lỗi bị báo hai lần — lần quét
    24/12/2026 có 12/57 phát hiện "đã xác minh" là bản lặp. Giữ bản có ảnh chụp màn hình.
    """
    kept: dict[tuple, object] = {}
    order: list[tuple] = []
    for f in findings:
        key = (f.url, f.method, f.param, f.check_id, f.payload, f.status)
        old = kept.get(key)
        if old is None:
            kept[key] = f
            order.append(key)
        elif not getattr(old, "screenshot", None) and getattr(f, "screenshot", None):
            kept[key] = f
    return [kept[k] for k in order]


def result_to_dict(result: ScanResult, llm=None, progress_fn=None) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_type: dict[str, int] = {}
    findings = []
    source_findings = _collapse_site_wide(_dedupe_findings(result.findings))
    verified_total = sum(1 for f in source_findings if f.status == "verified")
    verified_done = 0
    if llm and verified_total:
        _emit(progress_fn, f"LLM enrichment: {verified_total} finding(s) verified cần mô tả — bắt đầu")
    for finding in source_findings:
        if llm and finding.status == "verified":
            verified_done += 1
            _emit(progress_fn, f"LLM enrichment {verified_done}/{verified_total}: {finding.vuln_type}")
        findings.append(finding_to_dict(finding, llm=llm, progress_fn=progress_fn))
        by_status[finding.status] = by_status.get(finding.status, 0) + 1
        severity = findings[-1]["cvss"]["severity"] if findings[-1]["cvss"] else "Unrated"
        by_severity[severity] = by_severity.get(severity, 0) + 1
        by_type[finding.vuln_type] = by_type.get(finding.vuln_type, 0) + 1

    summary = {
        "total": len(findings),
        "verified": by_status.get("verified", 0),
        "suspected": by_status.get("suspected", 0),
        "unconfirmed": by_status.get("unconfirmed", 0),
        "observed": by_status.get("observed", 0),
        "refuted": by_status.get("refuted", 0),
        "false_positives_filtered": len(result.refuted),
        "by_status": by_status,
        "by_severity": by_severity,
        "by_type": by_type,
    }
    report = {
        "target": result.target,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "duration_sec": result.duration_sec,
        "urls_crawled": result.urls_crawled,
        "injection_points": result.injection_points,
        "requests_sent": result.requests_sent,
        "scan_metadata": result.scan_metadata,
        "recon_summary": result.recon_summary,
        "findings": findings,
        "refuted": result.refuted,
        "summary": summary,
        "executive_summary": "",
    }
    if llm:
        # MỘT lần gọi LLM duy nhất → báo cáo tiếng Việt chi tiết (thay 4 call rời rạc).
        if hasattr(llm, "full_report"):
            _emit(progress_fn, "LLM: đang viết báo cáo tiếng Việt...")
            full = llm.full_report(report)
            if full:
                report["executive_summary"] = full
            _emit(progress_fn, "LLM: hoàn tất báo cáo")
        else:
            # Fallback (adapter cũ không có full_report): dùng executive_summary.
            exec_summary = llm.executive_summary(report)
            if exec_summary:
                report["executive_summary"] = exec_summary
    return report


def to_json(result: ScanResult, *, indent: int = 2, llm=None, report: dict | None = None) -> str:
    if report is None:
        report = result_to_dict(result, llm=llm)
    return json.dumps(report, ensure_ascii=False, indent=indent)


def write_report(result: ScanResult, path: str | Path, llm=None, report: dict | None = None) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(to_json(result, llm=llm, report=report) + "\n", encoding="utf-8")
    return output


_STATUS_COLORS = {
    "verified": "#22c55e", "suspected": "#eab308",
    "observed": "#3b82f6", "unconfirmed": "#6b7280", "refuted": "#ef4444",
}
_SEVERITY_COLORS = {
    "Critical": "#991b1b", "High": "#dc2626",
    "Medium": "#ea580c", "Low": "#ca8a04", "None": "#6b7280",
}


def _h(text: str) -> str:
    return html.escape(str(text)) if text else ""


_FEATURE_LABELS = {
    "evasion": "WAF Evasion",
    "fuzzer": "Mutation Fuzzer",
    "deep_recon": "Deep Recon",
    "llm_detect": "LLM Detector",
    "oob_listener": "OOB Listener",
    "traffic_simulation": "Traffic Simulation",
    "time_based_blind": "Time-based Blind",
    "passive_only": "Passive Only",
}


def _scan_features_html(metadata: dict | None) -> str:
    if not metadata or "features" not in metadata:
        return ""
    features = metadata["features"]
    rows = ""
    for key, label in _FEATURE_LABELS.items():
        val = features.get(key, False)
        color = "#22c55e" if val else "#475569"
        text = "On" if val else "Off"
        rows += f'<tr><td>{_h(label)}</td><td style="color:{color};font-weight:600">{text}</td></tr>'
    mode = metadata.get("scan_mode", "")
    extra = ""
    if mode == "aggressive":
        extra = (
            f'<tr><td colspan="2" style="color:#eab308;padding-top:.5rem">'
            f'Evasion depth: {metadata.get("evasion_depth", "?")} · '
            f'Fuzzer depth: {metadata.get("fuzzer_depth", "?")} · '
            f'Time delay: {metadata.get("time_delay", "?")}s</td></tr>'
        )
    checks = metadata.get("enabled_checks", [])
    total = metadata.get("total_checks_available", 22)
    pct = round(len(checks) / total * 100) if total else 0
    coverage = (
        f'<div style="margin:1rem 0"><strong>Check coverage:</strong> {len(checks)}/{total} ({pct}%)'
        f'<div style="background:#1e293b;border-radius:6px;height:8px;margin-top:4px">'
        f'<div style="width:{pct}%;height:100%;border-radius:6px;background:linear-gradient(90deg,#2563eb,#0ea5e9)"></div>'
        f'</div></div>'
    )
    return f'<table><tr><th>Feature</th><th>Status</th></tr>{rows}{extra}</table>{coverage}'


_COV_TEXT = {
    "vi": {"title": "Phạm vi quét", "urls": "Danh sách URL", "points": "Danh sách điểm chèn",
           "method": "Phương thức", "param": "Tham số", "source": "Nguồn", "status": "Trạng thái",
           "zap_yes": "Có chạy ZAP", "zap_no": "Không dùng ZAP", "spider": "URL do Spider tìm",
           "alerts": "Cảnh báo ZAP", "scanned": "Đã quét", "partial": "Dở dang",
           "pending": "Chưa quét"},
    "en": {"title": "Scan coverage", "urls": "URL list", "points": "Injection point list",
           "method": "Method", "param": "Parameter", "source": "Source", "status": "Status",
           "zap_yes": "ZAP ran", "zap_no": "ZAP not used", "spider": "URLs found by Spider",
           "alerts": "ZAP alerts", "scanned": "Scanned", "partial": "Partial",
           "pending": "Not scanned"},
}


def _coverage_html(metadata: dict | None, lang: str) -> str:
    """URL, điểm chèn và ZAP — để người đọc file HTML tự kiểm chứng phạm vi."""
    meta = metadata or {}
    cov = meta.get("coverage")
    if not cov:
        return ""      # báo cáo bản cũ không lưu danh sách
    L = _COV_TEXT["en" if lang == "en" else "vi"]
    zap = meta.get("zap") or {}
    facts = [L["zap_yes"] + (f" {zap['version']}" if zap.get("version") else "")
             if zap.get("used") else L["zap_no"]]
    if zap.get("used"):
        facts.append(f"{L['spider']}: {zap.get('spider_urls_found', 0)}")
        if zap.get("alerts_surfaced") is not None:
            facts.append(f"{L['alerts']}: {zap['alerts_surfaced']}")
    url_status = cov.get("url_status") or {}

    def state(value):
        return _h(L.get(value, "—"))

    urls = "".join(
        f'<tr><td class="mono">{_h(u)}</td><td>{state(url_status.get(u))}</td></tr>'
        for u in cov.get("crawled_urls") or [])
    points = "".join(
        f'<tr><td>{_h(p.get("method", ""))}</td><td class="mono">{_h(p.get("param") or "—")}</td>'
        f'<td class="mono">{_h(p.get("url", ""))}</td><td>{_h(p.get("source") or "—")}</td>'
        f'<td>{state(p.get("status"))}</td></tr>'
        for p in cov.get("injection_points") or [])
    return (
        f'<h2 id="coverage">{L["title"]}</h2><p>{_h("; ".join(facts))}</p>'
        f'<details><summary>{L["urls"]} ({len(cov.get("crawled_urls") or [])})</summary>'
        f'<table><tr><th>URL</th><th>{L["status"]}</th></tr>{urls}</table></details>'
        f'<details><summary>{L["points"]} ({len(cov.get("injection_points") or [])})</summary>'
        f'<table><tr><th>{L["method"]}</th><th>{L["param"]}</th><th>URL</th>'
        f'<th>{L["source"]}</th><th>{L["status"]}</th></tr>{points}</table></details>'
    )


def _incomplete_html(metadata: dict | None, lang: str) -> str:
    text = incomplete_notice(metadata, lang)
    return (
        '<div style="margin:1rem 0;padding:1rem;border-radius:8px;'
        f'background:#422006;border:1px solid #d97706;color:#fde68a">{_h(text)}</div>'
    ) if text else ""


def _waf_block_html(metadata: dict | None) -> str:
    """Banner cảnh báo khi phát hiện WAF hoặc nghi target chặn (kết quả có thể thiếu)."""
    if not metadata:
        return ""
    waf = metadata.get("waf_detected")
    blocked_reason = metadata.get("blocked_reason")
    coverage = metadata.get("coverage_warning")
    if not waf and not blocked_reason and not coverage:
        return ""
    parts = []
    if coverage:
        parts.append(f"<strong>Độ phủ:</strong> {_h(coverage)}")
    if waf:
        parts.append(f"Phát hiện WAF: <strong>{_h(waf)}</strong>. Tool đã tự động giảm tốc gửi request.")
    if blocked_reason:
        parts.append(
            f"<strong>Target nghi bị chặn:</strong> {_h(blocked_reason)}. "
            "Một số endpoint có thể chưa được kiểm tra đầy đủ — cần soát lại thủ công."
        )
    body = "<br>".join(parts)
    return (
        '<div style="margin:1rem 0;padding:1rem;border-radius:8px;'
        'background:#422006;border:1px solid #d97706;color:#fde68a">'
        f'⚠️ {body}</div>'
    )


def _llm_report_html(text: str) -> str:
    """Render báo cáo LLM (markdown tiếng Việt) → HTML: ## heading, - bullet, **bold**, đoạn."""
    if not text:
        return ""
    import re as _re
    html_lines = []
    in_list = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            if in_list:
                html_lines.append("</ul>")
                in_list = False
            continue
        esc = _h(line)
        esc = _re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", esc)
        if line.startswith("### "):
            if in_list:
                html_lines.append("</ul>"); in_list = False
            html_lines.append(f"<h4>{esc[4:]}</h4>")
        elif line.startswith("## "):
            if in_list:
                html_lines.append("</ul>"); in_list = False
            html_lines.append(f'<h3 style="color:#93c5fd;margin-top:1.2rem">{esc[3:]}</h3>')
        elif line.startswith("# "):
            if in_list:
                html_lines.append("</ul>"); in_list = False
            html_lines.append(f"<h3>{esc[2:]}</h3>")
        elif line[:2] in ("- ", "* ") or _re.match(r"^\d+\.\s", line):
            if not in_list:
                html_lines.append("<ul>"); in_list = True
            item = _re.sub(r"^(\-|\*|\d+\.)\s+", "", esc)
            html_lines.append(f"<li>{item}</li>")
        else:
            if in_list:
                html_lines.append("</ul>"); in_list = False
            html_lines.append(f"<p>{esc}</p>")
    if in_list:
        html_lines.append("</ul>")
    disclaimer = (
        '<p style="font-size:.8rem;color:#94a3b8;font-style:italic;margin-bottom:.6rem">'
        'Phần phân tích dưới đây do AI (LLM) tạo, chỉ mang tính tham khảo. Dữ kiện gốc '
        '(lỗi, URL, tham số, CVSS) nằm ở bảng Findings — ưu tiên bảng đó khi có khác biệt.</p>'
    )
    return '<div class="finding llm-report">' + disclaimer + "".join(html_lines) + "</div>"


def write_html_report(result: ScanResult, path: str | Path, llm=None, report: dict | None = None) -> Path:
    """Xuất báo cáo HTML tĩnh self-contained."""
    if report is None:
        report = result_to_dict(result, llm=llm)
    # Evidence hiện theo đúng ngôn ngữ của lần quét, khớp với phần LLM đã viết.
    # Evidence do ZAP sinh là trích nguyên văn từ response nên giữ nguyên.
    lang = (result.scan_metadata or {}).get("llm_lang") or _evidence.DEFAULT_LANG
    findings = report["findings"]
    summary = report["summary"]

    rows = ""
    details = ""
    for i, f in enumerate(findings):
        sc = _STATUS_COLORS.get(f["status"], "#6b7280")
        cvss_info = f["cvss"] or {}
        score = cvss_info.get("score", "-")
        sev = cvss_info.get("severity", "Unrated")
        sevc = _SEVERITY_COLORS.get(sev, "#6b7280")
        rows += (
            f'<tr><td><span class="badge" style="background:{sc}">{_h(f["status"])}</span></td>'
            f'<td><span class="badge" style="background:{sevc}">{_h(sev)}</span></td>'
            f'<td>{_h(f["vuln_type"])}</td>'
            f'<td class="mono">{_h(f["url"])}</td>'
            f'<td>{_h(f["param"])}</td>'
            f'<td>{score}</td>'
            f'<td><a href="#f{i}">Details</a></td></tr>\n'
        )
        verification_html = ""
        if f.get("verification"):
            vrows = "".join(
                f"<tr><td>{_h(k)}</td><td>{_h(v)}</td></tr>"
                for k, v in f["verification"].items()
            )
            verification_html = f'<table class="kv">{vrows}</table>'
        refs_html = ""
        if f.get("refs"):
            refs_html = " | ".join(f"{_h(k)}: {_h(v)}" for k, v in f["refs"].items())
        details += f"""
<details class="finding" id="f{i}" open>
  <summary>{_h(f["vuln_type"])} — {_h(f["subtype"])}
    <span class="badge" style="background:{sc}">{_h(f["status"])}</span>
    <span class="badge" style="background:{sevc}">{score} {_h(sev)}</span>
  </summary>
  <p><strong>URL:</strong> <span class="mono">{_h(f["url"])}</span> | <strong>Method:</strong> {_h(f["method"])} | <strong>Param:</strong> {_h(f["param"])}</p>
  <p><strong>Evidence:</strong> {_h(_evidence.render(f["evidence"], lang))}</p>
  {f'<div><strong>Verification:</strong>{verification_html}</div>' if verification_html else ''}
  <div><strong>PoC:</strong><pre>{_h(f["method"])} {_h(f["poc"]["url"])}</pre></div>
  <p><strong>Impact:</strong> {_h(f["impact"])}</p>
  <p><strong>Remediation:</strong> {_h(f["remediation"])}</p>
  {f'<p class="refs">{refs_html}</p>' if refs_html else ''}
</details>"""

    refuted_html = ""
    if report.get("refuted"):
        rrows = "".join(
            f"<tr><td>{_h(r.get('vuln_type',''))}</td><td>{_h(r.get('url',''))}</td>"
            f"<td>{_h(r.get('param',''))}</td><td>{_h(r.get('reason',''))}</td></tr>"
            for r in report["refuted"]
        )
        refuted_html = f"""
<h2>False Positives Filtered ({summary['false_positives_filtered']})</h2>
<table><tr><th>Type</th><th>URL</th><th>Param</th><th>Reason</th></tr>{rrows}</table>"""

    content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WebProof Scan Report — {_h(report["target"])}</title>
<style>
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:Inter,-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:linear-gradient(140deg,#071321,#12243b);color:#e2e8f0;padding:2rem;line-height:1.6;max-width:1440px;margin:auto}}
h1{{color:#f1f5f9;margin-bottom:.5rem}}
h2{{color:#94a3b8;margin:2rem 0 1rem;border-bottom:1px solid #334155;padding-bottom:.5rem}}
h3{{margin-bottom:.5rem}}
.summary{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1rem;margin:1.5rem 0}}
.card{{background:#14243a;border:1px solid #29415f;border-radius:12px;padding:1rem;text-align:center;box-shadow:0 12px 30px #0003}}
.card .num{{font-size:2rem;font-weight:700;color:#f1f5f9}}
.card .label{{color:#94a3b8;font-size:.85rem}}
table{{width:100%;border-collapse:collapse;margin:1rem 0}}
th,td{{text-align:left;padding:.5rem .75rem;border-bottom:1px solid #334155}}
th{{background:#1e293b;color:#94a3b8;font-size:.85rem;text-transform:uppercase}}
.badge{{display:inline-block;padding:2px 8px;border-radius:4px;color:#fff;font-size:.8rem;font-weight:600}}
.mono{{font-family:'Courier New',monospace;font-size:.85rem;word-break:break-all}}
.finding{{background:#14243a;border:1px solid #29415f;border-radius:12px;padding:1.5rem;margin:1rem 0}}
.finding summary{{cursor:pointer;color:#f1f5f9;font-size:1.05rem}}
.toc{{background:#14243a;border:1px solid #29415f;border-radius:12px;padding:1rem 1.25rem;margin:1rem 0}}
.toc a{{display:inline-block;margin:.2rem .8rem .2rem 0}}
.risk{{display:inline-block;border-radius:99px;padding:.4rem 1rem;background:#4a202a;color:#ffadb6;font-weight:700}}
.metadata{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.5rem;margin:1rem 0;color:#94a3b8}}
.metadata strong{{display:block;color:#f1f5f9}}
.severity-chart{{width:100%;max-width:680px;height:130px;background:#0b1728;border-radius:8px;margin:1rem 0}}
.finding p{{margin:.5rem 0}}
pre{{background:#0f172a;padding:.75rem;border-radius:4px;overflow-x:auto;font-size:.85rem}}
.kv td:first-child{{font-weight:600;color:#94a3b8;width:30%}}
.refs{{color:#64748b;font-size:.85rem}}
a{{color:#60a5fa;text-decoration:none}}
a:hover{{text-decoration:underline}}
footer{{margin-top:3rem;padding-top:1rem;border-top:1px solid #334155;color:#64748b;font-size:.85rem;text-align:center}}
@media print{{
  body{{background:#fff;color:#1e293b}}
  .finding,.card{{border:1px solid #e2e8f0}}
  th{{background:#f1f5f9}}
}}
@media(max-width:700px){{body{{padding:1rem}}table{{font-size:.8rem}}}}
</style>
</head>
<body>
<h1>WebProof Scan Report</h1>
<p class="risk" id="risk-badge">Risk profile · evaluating</p>
<p>Target: <strong class="mono">{_h(report["target"])}</strong> | Started: {_h(report["started_at"])} | Duration: {report["duration_sec"]:.1f}s</p>

{_incomplete_html(report.get("scan_metadata"), lang)}
<div class="metadata"><div><strong>Target</strong>{_h(report["target"])}</div><div><strong>Finished</strong>{_h(report["finished_at"])}</div><div><strong>Requests</strong>{report["requests_sent"]}</div><div><strong>Scope</strong>guarded</div></div>

<nav class="toc"><strong>Contents</strong> · <a href="#scan-config">Scan configuration</a><a href="#summary">Executive summary</a><a href="#findings">Findings</a><a href="#details">Evidence details</a></nav>

<h2 id="scan-config">Scan Configuration</h2>
<div class="metadata">
<div><strong>Scan Mode</strong>{_h((report.get("scan_metadata") or {}).get("scan_mode", "N/A")).upper()}</div>
<div><strong>Checks Enabled</strong>{len((report.get("scan_metadata") or {}).get("enabled_checks", []))} / {(report.get("scan_metadata") or {}).get("total_checks_available", 22)}</div>
<div><strong>Requests</strong>{report["requests_sent"]}</div>
<div><strong>Duration</strong>{report["duration_sec"]:.1f}s</div>
</div>
{_scan_features_html(report.get("scan_metadata"))}
{_waf_block_html(report.get("scan_metadata"))}
{_coverage_html(report.get("scan_metadata"), lang)}

<h2 id="summary">Executive Summary</h2>
{_llm_report_html(report.get("executive_summary", ""))}
<div class="summary">
  <div class="card"><div class="num">{summary["total"]}</div><div class="label">Total Findings</div></div>
  <div class="card"><div class="num" style="color:#22c55e">{summary.get("verified",0)}</div><div class="label">Verified</div></div>
  <div class="card"><div class="num" style="color:#eab308">{summary.get("suspected",0)}</div><div class="label">Suspected</div></div>
  <div class="card"><div class="num" style="color:#3b82f6">{summary.get("observed",0)}</div><div class="label">Observed</div></div>
  <div class="card"><div class="num" style="color:#6b7280">{summary.get("unconfirmed",0)}</div><div class="label">Unconfirmed</div></div>
  <div class="card"><div class="num" style="color:#ef4444">{summary["false_positives_filtered"]}</div><div class="label">False Positives Filtered</div></div>
</div>
<div class="summary">
  <div class="card"><div class="num">{report["urls_crawled"]}</div><div class="label">URLs Crawled</div></div>
  <div class="card"><div class="num">{report["injection_points"]}</div><div class="label">Injection Points</div></div>
  <div class="card"><div class="num">{report["requests_sent"]}</div><div class="label">Requests Sent</div></div>
</div>

<h2 id="findings">Findings ({summary["total"]})</h2>
<svg class="severity-chart" viewBox="0 0 600 120" role="img" aria-label="Findings by severity"><text x="12" y="20" fill="#94a3b8" font-size="12">Severity distribution</text><rect x="12" y="38" width="{max(1, summary.get('by_severity', {}).get('Critical', 0) * 70)}" height="16" fill="#ef4444"/><text x="{18 + max(1, summary.get('by_severity', {}).get('Critical', 0) * 70)}" y="51" fill="#e2e8f0" font-size="11">Critical</text><rect x="12" y="64" width="{max(1, summary.get('by_severity', {}).get('High', 0) * 70)}" height="16" fill="#f97316"/><text x="{18 + max(1, summary.get('by_severity', {}).get('High', 0) * 70)}" y="77" fill="#e2e8f0" font-size="11">High</text><rect x="12" y="90" width="{max(1, summary.get('by_severity', {}).get('Medium', 0) * 70)}" height="16" fill="#eab308"/><text x="{18 + max(1, summary.get('by_severity', {}).get('Medium', 0) * 70)}" y="103" fill="#e2e8f0" font-size="11">Medium</text></svg>
<table>
<tr><th>Status</th><th>Severity</th><th>Type</th><th>URL</th><th>Param</th><th>CVSS</th><th></th></tr>
{rows}
</table>

<h2 id="details">Finding Details</h2>
{details}

{refuted_html}

<footer>Generated by WebProof | {_h(report["finished_at"])}</footer>
<script>(function(){{var s={{verified:{summary.get("verified",0)},critical:{summary.get("by_severity",dict()).get("Critical",0)},high:{summary.get("by_severity",dict()).get("High",0)}}};var b=document.getElementById('risk-badge');if(s.critical)b.textContent='Risk profile · Critical';else if(s.high||s.verified)b.textContent='Risk profile · High';else b.textContent='Risk profile · No critical findings';}})();</script>
</body>
</html>"""

    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(content, encoding="utf-8")
    return output
