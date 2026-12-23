"""LLM adapter: Ollama local hoặc NullLLM fallback.

LLM viết mô tả impact/remediation chuyên sâu và đề xuất payload bổ sung.
LLM KHÔNG quyết định vuln có thật (oracle quyết) và KHÔNG chấm CVSS (công thức FIRST).
"""

from __future__ import annotations

import json
import logging
import re
from typing import Protocol

import httpx

from webproof.payloads import safety_filter

logger = logging.getLogger("webproof.llm_interface")

_FENCE_RE = re.compile(r"^\s*```(?:json|javascript|js)?\s*|\s*```\s*$", re.IGNORECASE)
_JSON_SPAN_RE = re.compile(r"(\{.*\}|\[.*\])", re.DOTALL)
_LIST_PREFIX_RE = re.compile(r"^\s*(?:[-*>]|\d+[.)])\s+")


def _strip_fences(text: str) -> str:
    """Bỏ ```json ... ``` fences mà model nhỏ hay thêm dù đã dặn không."""
    return _FENCE_RE.sub("", text).strip()


def _parse_json(raw: str):
    """Parse JSON chịu được fences và text thừa quanh JSON. None nếu không parse được."""
    if not raw or not raw.strip():
        return None
    candidate = _strip_fences(raw)
    try:
        return json.loads(candidate)
    except (json.JSONDecodeError, ValueError):
        pass
    m = _JSON_SPAN_RE.search(candidate)
    if m:
        try:
            return json.loads(m.group(1))
        except (json.JSONDecodeError, ValueError):
            return None
    return None


def _clean_payload_lines(raw: str) -> list[str]:
    """Tách payload từ output LLM: bỏ fences, đánh số, bullet, dòng rỗng."""
    lines: list[str] = []
    for line in _strip_fences(raw).splitlines():
        line = line.strip()
        if not line or line.startswith("```"):
            continue
        line = _LIST_PREFIX_RE.sub("", line)
        if line:
            lines.append(line)
    return lines


_SYSTEM_PROMPT = (
    "You are a senior penetration tester writing a professional security assessment report. "
    "You have deep expertise in OWASP Top 10, CWE classifications, and CVSS 3.1 scoring. "
    "Be precise, technical, and actionable. Never invent findings — only describe what the evidence shows. "
    "Output in English unless told otherwise."
)

# System prompt riêng cho báo cáo tiếng Việt — nhấn mạnh CHỐNG BỊA (grounding).
_REPORT_SYSTEM_VI = (
    "Bạn là chuyên gia kiểm thử xâm nhập, viết báo cáo bằng TIẾNG VIỆT. "
    "QUY TẮC TUYỆT ĐỐI: chỉ được dùng dữ kiện có trong dữ liệu được cung cấp. "
    "TUYỆT ĐỐI KHÔNG bịa thêm lỗ hổng, mã CVE/CWE, endpoint, tham số, số liệu, hay "
    "phiên bản phần mềm nào không xuất hiện trong dữ liệu. "
    "Không suy đoán vượt quá bằng chứng. Nếu thiếu thông tin cho một mục, ghi rõ "
    "'Không đủ dữ liệu để kết luận' thay vì tự nghĩ ra. "
    "Chỉ nói về đúng các phát hiện được liệt kê; không thêm loại lỗi mới."
)


class LLMAdapter(Protocol):
    def suggest_payloads(self, context: dict) -> list[str]: ...
    def describe_impact(self, finding_dict: dict) -> str: ...
    def suggest_remediation(self, finding_dict: dict) -> str: ...
    def executive_summary(self, report_dict: dict) -> str: ...
    def analyze_patterns(self, findings: list[dict]) -> dict: ...
    def suggest_exploit_chains(self, findings: list[dict]) -> list[dict]: ...
    def correlate_severity(self, findings: list[dict]) -> list[dict]: ...
    def full_report(self, report_dict: dict) -> str: ...


class NullLLM:
    """Fallback khi không có Ollama — trả empty, reporter dùng template rule-based."""

    def suggest_payloads(self, context: dict) -> list[str]:
        return []

    def describe_impact(self, finding_dict: dict) -> str:
        return ""

    def suggest_remediation(self, finding_dict: dict) -> str:
        return ""

    def executive_summary(self, report_dict: dict) -> str:
        return ""

    def analyze_patterns(self, findings: list[dict]) -> dict:
        return {}

    def suggest_exploit_chains(self, findings: list[dict]) -> list[dict]:
        return []

    def correlate_severity(self, findings: list[dict]) -> list[dict]:
        return []

    def full_report(self, report_dict: dict) -> str:
        return ""


class OllamaLLM:
    """Adapter cho Ollama API (chạy local, dữ liệu không ra ngoài)."""

    def __init__(
        self,
        model: str = "gemma2:9b",
        base_url: str = "http://localhost:11434",
        timeout: float = 60.0,
    ):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _generate(self, prompt: str, *, system: str = _SYSTEM_PROMPT,
                  json_mode: bool = False, max_tokens: int | None = None,
                  temperature: float = 0.3) -> str:
        options = {"temperature": temperature, "top_p": 0.9}
        if max_tokens:
            options["num_predict"] = max_tokens  # chặn độ dài output → bounded thời gian
        payload = {
            "model": self.model,
            "system": system,
            "prompt": prompt,
            "stream": False,
            "keep_alive": "30m",  # giữ model trong VRAM suốt scan, tránh reload lạnh
            "options": options,
        }
        if json_mode:
            payload["format"] = "json"  # Ollama ép xuất JSON hợp lệ
        try:
            resp = httpx.post(
                f"{self.base_url}/api/generate",
                json=payload,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            return resp.json().get("response", "").strip()
        except Exception as exc:
            logger.warning("Ollama không phản hồi: %s", exc)
            return ""

    def suggest_payloads(self, context: dict) -> list[str]:
        check_id = context.get("check_id", "unknown")
        param = context.get("param", "")
        url = context.get("url", "")
        evidence = context.get("evidence", "")
        existing = context.get("existing_payloads", [])[:5]
        technologies = context.get("technologies", {})

        tech_hint = ""
        if technologies:
            tech_parts = []
            for category, names in technologies.items():
                tech_parts.append(f"{category}: {', '.join(names)}")
            tech_hint = f"\n- Detected technologies: {'; '.join(tech_parts)}"

        prompt = f"""Generate 10 non-destructive detection payloads for **{check_id}** vulnerability testing.

**Target context:**
- URL: {url}
- Parameter: {param}
- Evidence from initial scan: {evidence}
- Existing payloads already tried (do NOT repeat): {json.dumps(existing)}{tech_hint}

**Requirements:**
- Read-only, non-destructive only — NO DROP, DELETE, UPDATE, rm, shutdown, reboot
- Focus on DETECTION, not exploitation
- Include encoding variants (URL-encode, double-encode, unicode, case variation)
- Include evasion techniques (WAF bypass, filter evasion)
- Each payload must be different from existing ones

**Check-specific guidance:**
- sqli: error-based, boolean-based, time-based probes. Try different quote types and comment styles.
- xss: context-aware payloads (HTML body, attribute, script, URL). Try event handlers, SVG, MathML.
- cmdi: different separators (|, ||, $(), ``). Target both Linux and Windows.
- ssrf: internal IPs with encoding bypass (octal, hex, decimal, IPv6). Cloud metadata endpoints.
- nosqli: MongoDB operators ($ne, $gt, $regex). JSON body and query string variants. NO semicolons.
- ssti: multi-engine probes (Jinja2, Twig, Freemarker, Mako). Mathematical expressions.
- deserialization: PHP serialize, Java magic bytes, Python pickle, .NET BinaryFormatter headers.

Return ONLY the payloads, one per line. No explanations, no numbering, no markdown."""

        raw = self._generate(prompt)
        return safety_filter(_clean_payload_lines(raw))

    def explain_block(self, facts: dict) -> str:
        """Diễn giải tình huống bị target chặn + khuyến nghị (tiếng Việt).

        CHỈ nhận telemetry của scanner (tỉ lệ chặn, tên WAF, số request) — KHÔNG đưa
        nội dung response của target vào prompt, tránh prompt-injection từ máy đích.
        """
        prompt = f"""Bạn là chuyên gia pentest. Scanner vừa TỰ ĐỘNG DỪNG vì target chặn chủ động.

Dữ liệu đo được (của scanner, không phải nội dung target):
- Lý do dừng: {facts.get('reason', '')}
- Tỉ lệ request bị chặn gần đây: {facts.get('block_rate', 0)}
- WAF nhận diện: {facts.get('waf') or 'không rõ (dựa vào status chặn)'}
- Tổng request đã gửi: {facts.get('requests_sent', 0)}

Viết NGẮN GỌN bằng tiếng Việt (tối đa 6 câu):
1. Giải thích chuyện gì đã xảy ra (token/session/IP bị chặn).
2. Vì sao chạy tiếp là vô ích/nguy hiểm.
3. 2-3 bước tiếp theo nên làm (hợp pháp, trong phạm vi được phép).
Không bịa số liệu ngoài dữ liệu trên. Chỉ trả về văn bản giải thích."""
        return self._generate(prompt).strip()

    def describe_impact(self, finding_dict: dict) -> str:
        vuln_type = finding_dict.get("vuln_type", "")
        check_id = finding_dict.get("check_id", "")
        url = finding_dict.get("url", "")
        param = finding_dict.get("param", "")
        evidence = finding_dict.get("evidence", "")
        payload = finding_dict.get("payload", "")
        status = finding_dict.get("status", "")
        cvss = finding_dict.get("cvss") or {}
        score = cvss.get("score", "N/A")
        severity = cvss.get("severity", "N/A")
        refs = finding_dict.get("refs", {})
        cwe = refs.get("cwe", "")

        prompt = f"""Write a professional impact assessment for this confirmed vulnerability.

**Finding:**
- Type: {vuln_type} ({check_id})
- Status: {status}
- URL: {url}
- Parameter: {param}
- Payload: {payload}
- Evidence: {evidence}
- CVSS: {score} ({severity})
- CWE: {cwe}

**Write exactly 3-4 sentences covering:**
1. What the vulnerability allows an attacker to do (specific to this finding)
2. What data or systems are at risk
3. Potential escalation paths (e.g., SQLi → data exfiltration → account takeover)
4. Business impact (data breach, compliance violation, reputation damage)

Be specific to this finding — don't write generic descriptions. Reference the actual URL and parameter."""

        return self._generate(prompt)

    def suggest_remediation(self, finding_dict: dict) -> str:
        vuln_type = finding_dict.get("vuln_type", "")
        check_id = finding_dict.get("check_id", "")
        evidence = finding_dict.get("evidence", "")
        refs = finding_dict.get("refs", {})
        cwe = refs.get("cwe", "")
        wstg = refs.get("wstg", "")

        prompt = f"""Write specific remediation steps for this vulnerability.

**Finding:**
- Type: {vuln_type} ({check_id})
- CWE: {cwe}
- WSTG: {wstg}
- Evidence: {evidence}

**Write 4-6 bullet points. Each must be:**
- Specific and actionable (not "validate input" — HOW to validate)
- Include a code example or configuration snippet where applicable
- Prioritized: most effective fix first
- Reference relevant security headers, libraries, or framework features

Format: bullet points with `-` prefix. Include short code snippets in backticks where helpful."""

        return self._generate(prompt)

    def analyze_patterns(self, findings: list[dict], recon_summary: dict | None = None) -> dict:
        if not findings:
            return {}
        brief = []
        for f in findings[:20]:
            brief.append({
                "check_id": f.get("check_id"),
                "url": f.get("url"),
                "param": f.get("param"),
                "status": f.get("status"),
                "severity": (f.get("cvss") or {}).get("severity", ""),
            })

        recon_ctx = ""
        if recon_summary:
            parts = []
            if recon_summary.get("technologies"):
                parts.append(f"Technologies: {json.dumps(recon_summary['technologies'])}")
            if recon_summary.get("open_ports"):
                parts.append(f"Open ports: {json.dumps(recon_summary['open_ports'][:10])}")
            if recon_summary.get("tls") and recon_summary["tls"].get("issues"):
                parts.append(f"TLS issues: {recon_summary['tls']['issues']}")
            if parts:
                recon_ctx = "\n\n**Reconnaissance context:**\n" + "\n".join(f"- {p}" for p in parts)

        prompt = f"""Analyze these {len(brief)} security findings for patterns and correlations.

**Findings:**
{json.dumps(brief, indent=2)}{recon_ctx}

**Identify:**
1. **Clustering**: Which endpoints/parameters share multiple vulnerability types?
2. **Root causes**: What common coding mistakes explain groups of findings? Consider the detected technology stack.
3. **Attack surface hotspots**: Which parts of the application are most vulnerable?
4. **Missing defenses**: What security layers are absent (input validation, output encoding, auth checks)?

Return a JSON object with keys: clusters (list of {{endpoints, vuln_types, root_cause}}), hotspots (list of {{url, risk_level, reason}}), missing_defenses (list of strings).
Return ONLY valid JSON, no markdown fences."""

        raw = self._generate(prompt, json_mode=True)
        parsed = _parse_json(raw)
        if isinstance(parsed, dict):
            return parsed
        logger.warning("LLM analyze_patterns trả về JSON không hợp lệ")
        return {"raw_analysis": raw} if raw.strip() else {}

    def suggest_exploit_chains(self, findings: list[dict]) -> list[dict]:
        if not findings:
            return []
        brief = []
        for f in findings[:15]:
            brief.append({
                "check_id": f.get("check_id"),
                "url": f.get("url"),
                "param": f.get("param"),
                "status": f.get("status"),
            })

        prompt = f"""Given these confirmed/suspected vulnerabilities, suggest possible exploit chains.

**Findings:**
{json.dumps(brief, indent=2)}

**Exploit chain examples:**
- XSS + CSRF → account takeover
- SQLi + IDOR → mass data exfiltration
- SSRF + XXE → internal network access
- Path traversal + LFI → source code disclosure → credential theft

**For each chain, provide:**
1. chain_name: short descriptive name
2. steps: ordered list of vulnerabilities used
3. impact: what the attacker achieves
4. likelihood: low/medium/high
5. combined_severity: the aggregate severity when chained

Return a JSON object with a single key "chains" whose value is the array of chain objects. No markdown fences."""

        raw = self._generate(prompt, json_mode=True)
        result = _parse_json(raw)
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            for v in result.values():
                if isinstance(v, list):
                    return v
        logger.warning("LLM suggest_exploit_chains trả về JSON không hợp lệ")
        return []

    def correlate_severity(self, findings: list[dict]) -> list[dict]:
        if not findings:
            return []
        brief = []
        for f in findings[:15]:
            cvss = f.get("cvss") or {}
            brief.append({
                "check_id": f.get("check_id"),
                "url": f.get("url"),
                "param": f.get("param"),
                "score": cvss.get("score", 0),
                "severity": cvss.get("severity", ""),
                "status": f.get("status"),
            })

        prompt = f"""Re-evaluate the severity of these findings considering their combined effect.

**Individual findings:**
{json.dumps(brief, indent=2)}

**Rules:**
- Two medium findings on the same endpoint that can be chained → HIGH
- A low finding that enables a high finding (e.g., info disclosure + auth bypass) → both upgrade
- Multiple low/info findings on the same parameter suggest deeper issues → medium
- Findings that can't be chained keep their original severity

**For each finding that should be re-evaluated, return:**
- check_id, url, param: to identify the finding
- original_severity: current severity
- adjusted_severity: recommended severity
- reason: why the adjustment is warranted

Return a JSON object with a single key "adjustments" whose value is the array. Only include findings whose severity should change. No markdown fences."""

        raw = self._generate(prompt, json_mode=True)
        result = _parse_json(raw)
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            for v in result.values():
                if isinstance(v, list):
                    return v
        logger.warning("LLM correlate_severity trả về JSON không hợp lệ")
        return []

    def executive_summary(self, report_dict: dict) -> str:
        summary = report_dict.get("summary", {})
        target = report_dict.get("target", "")
        total = summary.get("total", 0)
        verified = summary.get("verified", 0)
        by_severity = summary.get("by_severity", {})
        by_type = summary.get("by_type", {})
        duration = report_dict.get("duration_sec", 0)
        recon = report_dict.get("recon_summary", {})

        findings_brief = []
        for f in report_dict.get("findings", [])[:10]:
            cvss_info = f.get("cvss") or {}
            findings_brief.append({
                "type": f.get("vuln_type"),
                "url": f.get("url"),
                "severity": cvss_info.get("severity", "Unrated"),
                "status": f.get("status"),
            })

        recon_section = ""
        if recon:
            parts = []
            if recon.get("technologies"):
                tech_items = []
                for cat, names in recon["technologies"].items():
                    tech_items.append(f"{cat}: {', '.join(names)}")
                parts.append(f"Technologies: {'; '.join(tech_items)}")
            if recon.get("open_ports"):
                port_strs = [f"{p['port']}/{p['service']}" for p in recon["open_ports"][:10]]
                parts.append(f"Open ports: {', '.join(port_strs)}")
            tls = recon.get("tls")
            if tls and tls.get("issues"):
                parts.append(f"TLS issues: {', '.join(tls['issues'])}")
            if recon.get("hsts") and recon["hsts"].get("issues"):
                parts.append(f"HSTS issues: {', '.join(recon['hsts']['issues'])}")
            if recon.get("cookies"):
                insecure = [c["name"] for c in recon["cookies"] if not c.get("httponly") or not c.get("secure")]
                if insecure:
                    parts.append(f"Insecure cookies: {', '.join(insecure[:5])}")
            perf = recon.get("performance")
            if perf:
                parts.append(f"Avg response: {perf.get('avg_response_ms', 0):.0f}ms")
            if parts:
                recon_section = "\n\n**Reconnaissance findings:**\n" + "\n".join(f"- {p}" for p in parts)

        prompt = f"""Write an executive summary for this penetration test report.

**Scan results:**
- Target: {target}
- Duration: {duration:.0f} seconds
- Total findings: {total}
- Verified: {verified}
- By severity: {json.dumps(by_severity)}
- By type: {json.dumps(by_type)}
- Top findings: {json.dumps(findings_brief)}{recon_section}

**Write 2-3 paragraphs covering:**
1. Overall security posture assessment (critical/high/medium risk level)
2. Most significant findings and their potential impact
3. Reconnaissance insights (exposed services, technology stack risks, TLS/HSTS issues)
4. Priority recommendations (what to fix first and why)

Write in professional tone suitable for a CTO or security manager. Be direct — state the risk level upfront."""

        return self._generate(prompt)

    def full_report(self, report_dict: dict) -> str:
        """MỘT lần gọi LLM duy nhất → báo cáo phân tích TIẾNG VIỆT chi tiết,
        gộp tổng quan + phát hiện nổi bật + trinh sát + chuỗi khai thác + khuyến nghị.
        Thay cho 4 call riêng (executive_summary / patterns / chains / severity)."""
        summary = report_dict.get("summary", {})
        target = report_dict.get("target", "")
        total = summary.get("total", 0)
        verified = summary.get("verified", 0)
        by_severity = summary.get("by_severity", {})
        by_type = summary.get("by_type", {})
        duration = report_dict.get("duration_sec", 0)
        meta = report_dict.get("scan_metadata", {}) or {}
        recon = report_dict.get("recon_summary", {}) or {}

        findings_brief = []
        for f in report_dict.get("findings", [])[:15]:
            cvss_info = f.get("cvss") or {}
            ev = (f.get("evidence") or "")[:160]
            findings_brief.append({
                "loai": f.get("vuln_type"),
                "url": f.get("url"),
                "param": f.get("param"),
                "muc_do": cvss_info.get("severity", "Unrated"),
                "trang_thai": f.get("status"),
                "bang_chung": ev,
            })

        recon_section = ""
        if recon:
            parts = []
            if recon.get("technologies"):
                tech_items = [f"{cat}: {', '.join(names)}"
                              for cat, names in recon["technologies"].items()]
                parts.append(f"Công nghệ: {'; '.join(tech_items)}")
            if recon.get("open_ports"):
                port_strs = [f"{p['port']}/{p['service']}" for p in recon["open_ports"][:10]]
                parts.append(f"Cổng mở: {', '.join(port_strs)}")
            tls = recon.get("tls")
            if tls and tls.get("issues"):
                parts.append(f"Vấn đề TLS: {', '.join(tls['issues'])}")
            if recon.get("hsts") and recon["hsts"].get("issues"):
                parts.append(f"Vấn đề HSTS: {', '.join(recon['hsts']['issues'])}")
            if recon.get("cookies"):
                insecure = [c["name"] for c in recon["cookies"]
                            if not c.get("httponly") or not c.get("secure")]
                if insecure:
                    parts.append(f"Cookie thiếu cờ bảo mật: {', '.join(insecure[:5])}")
            perf = recon.get("performance")
            if perf:
                parts.append(f"Thời gian phản hồi TB: {perf.get('avg_response_ms', 0):.0f}ms")
            if parts:
                recon_section = "\n**Trinh sát (recon):**\n" + "\n".join(f"- {p}" for p in parts)

        cov = meta.get("coverage_warning")
        waf = meta.get("waf_detected")
        notes = []
        if cov:
            notes.append(f"CẢNH BÁO ĐỘ PHỦ: {cov}")
        if waf:
            notes.append(f"Phát hiện WAF: {waf}")
        if meta.get("blocked"):
            notes.append(f"Nghi bị chặn: {meta.get('blocked_reason')}")
        notes_section = ("\n**Lưu ý vận hành:**\n" + "\n".join(f"- {n}" for n in notes)) if notes else ""

        prompt = f"""Bạn là chuyên gia kiểm thử xâm nhập. Viết BÁO CÁO PHÂN TÍCH bằng TIẾNG VIỆT,
chi tiết, chuyên nghiệp, dựa trên kết quả quét dưới đây.

**Kết quả quét:**
- Mục tiêu: {target}
- Thời gian quét: {duration:.0f} giây
- Tổng số phát hiện: {total} (đã xác minh: {verified})
- Theo mức độ: {json.dumps(by_severity, ensure_ascii=False)}
- Theo loại: {json.dumps(by_type, ensure_ascii=False)}
- Danh sách phát hiện: {json.dumps(findings_brief, ensure_ascii=False)}{recon_section}{notes_section}

**Trình bày báo cáo theo đúng các mục sau (dùng tiêu đề Markdown ##):**
## 1. Tổng quan rủi ro
Nêu mức rủi ro tổng thể (Nghiêm trọng/Cao/Trung bình/Thấp) ngay câu đầu, kèm lý do.
## 2. Các phát hiện nổi bật và tác động
Phân tích các lỗi quan trọng nhất, cơ chế và hậu quả nếu bị khai thác.
## 3. Thông tin trinh sát
Nhận định về công nghệ, cổng dịch vụ, TLS/HSTS, cookie (nếu có).
## 4. Chuỗi khai thác khả dĩ
Mô tả cách kẻ tấn công có thể kết hợp các lỗi thành kịch bản tấn công thực tế.
## 5. Khuyến nghị ưu tiên
Liệt kê việc cần khắc phục trước, kèm lý do, theo thứ tự ưu tiên.

Viết bằng tiếng Việt có dấu đầy đủ, giọng chuyên nghiệp, đi thẳng vào vấn đề.
Nếu có CẢNH BÁO ĐỘ PHỦ, nêu rõ rằng kết quả có thể CHƯA ĐẦY ĐỦ ở mục 1.
Viết SÚC TÍCH: mỗi mục 2-4 câu, tổng thể gọn gàng, tránh lan man.

RÀNG BUỘC CHỐNG BỊA (bắt buộc):
- CHỈ dùng các phát hiện và số liệu đã liệt kê ở trên. KHÔNG thêm lỗ hổng, URL,
  tham số, mã CVE/CWE, phiên bản phần mềm nào không có trong dữ liệu.
- Nếu danh sách phát hiện rỗng hoặc chỉ là cảnh báo passive, nói rõ "chưa phát
  hiện lỗ hổng chủ động được xác minh", KHÔNG tự nghĩ ra lỗi.
- Mục 4 (chuỗi khai thác) chỉ dựa trên các lỗi ĐÃ liệt kê; nếu không đủ cơ sở,
  ghi 'Không đủ dữ liệu để dựng chuỗi khai thác'."""

        # temperature thấp + system chống bịa → giảm hallucination trong báo cáo bảo mật.
        return self._generate(prompt, system=_REPORT_SYSTEM_VI,
                              max_tokens=900, temperature=0.1)


def suggest_payloads(adapter: LLMAdapter | None, context: dict) -> list[str]:
    if adapter is None:
        return []
    return safety_filter(adapter.suggest_payloads(context))


def explain_block(adapter: "LLMAdapter | None", facts: dict) -> str | None:
    """Nhờ LLM diễn giải tình huống bị chặn. Duck-typed: adapter không hỗ trợ → None.

    Lỗi/không có LLM đều trả None để caller fallback về thông báo deterministic."""
    if adapter is None:
        return None
    fn = getattr(adapter, "explain_block", None)
    if fn is None:
        return None
    try:
        text = fn(facts)
        return text.strip() if text and text.strip() else None
    except Exception:
        return None


def create_adapter(config: dict) -> LLMAdapter:
    """Tạo adapter từ config dict. Trả NullLLM nếu use_llm=false hoặc Ollama không kết nối được."""
    if not config.get("use_llm", False):
        return NullLLM()
    model = config.get("llm_model", "gemma2:9b")
    base_url = config.get("llm_url", "http://localhost:11434")
    timeout = config.get("llm_timeout", 60.0)
    try:
        resp = httpx.get(f"{base_url.rstrip('/')}/api/tags", timeout=3.0)
        resp.raise_for_status()
        logger.info("Ollama kết nối OK: %s (model=%s)", base_url, model)
    except Exception:
        logger.warning("Ollama không khả dụng tại %s — dùng NullLLM fallback", base_url)
        return NullLLM()
    return OllamaLLM(model=model, base_url=base_url, timeout=timeout)
