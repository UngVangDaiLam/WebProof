"""Heuristic detection & anomaly detection — kế thừa đề xuất bài báo (Section 5).

Module cung cấp:
- ResponseProfile: thu thập thống kê response (time, size, status) để phát hiện bất thường.
- Heuristic functions: nhận diện hành vi đáng ngờ ngoài signature matching.
"""

from __future__ import annotations

import logging
import math
import re
from dataclasses import dataclass, field

logger = logging.getLogger("webproof.anomaly")


@dataclass
class ResponseProfile:
    """Thu thập thống kê response để phát hiện anomaly."""

    times_ms: list[float] = field(default_factory=list)
    sizes: list[int] = field(default_factory=list)
    status_codes: list[int] = field(default_factory=list)

    def record(self, time_ms: float, size: int, status: int) -> None:
        self.times_ms.append(time_ms)
        self.sizes.append(size)
        self.status_codes.append(status)

    @property
    def sample_count(self) -> int:
        return len(self.times_ms)

    def _mean(self, values: list[float]) -> float:
        return sum(values) / len(values) if values else 0.0

    def _std(self, values: list[float]) -> float:
        if len(values) < 2:
            return 0.0
        mean = self._mean(values)
        return math.sqrt(sum((v - mean) ** 2 for v in values) / (len(values) - 1))

    def is_time_anomaly(self, time_ms: float, threshold_sigma: float = 2.5) -> bool:
        if len(self.times_ms) < 5:
            return False
        mean = self._mean(self.times_ms)
        std = self._std(self.times_ms)
        if std < 10:
            return False
        return abs(time_ms - mean) > threshold_sigma * std

    def is_size_anomaly(self, size: int, threshold_sigma: float = 2.5) -> bool:
        if len(self.sizes) < 5:
            return False
        float_sizes = [float(s) for s in self.sizes]
        mean = self._mean(float_sizes)
        std = self._std(float_sizes)
        if std < 50:
            return False
        return abs(size - mean) > threshold_sigma * std

    def is_status_anomaly(self, status: int) -> bool:
        if len(self.status_codes) < 3:
            return False
        common = max(set(self.status_codes), key=self.status_codes.count)
        return status != common

    def detect_anomalies(self, time_ms: float, size: int, status: int) -> list[str]:
        anomalies = []
        if self.is_time_anomaly(time_ms):
            avg = self._mean(self.times_ms)
            anomalies.append(f"time_anomaly:avg={avg:.0f}ms,got={time_ms:.0f}ms")
        if self.is_size_anomaly(size):
            avg = self._mean([float(s) for s in self.sizes])
            anomalies.append(f"size_anomaly:avg={avg:.0f}B,got={size}B")
        if self.is_status_anomaly(status):
            anomalies.append(f"status_anomaly:expected={self.status_codes[-1]},got={status}")
        return anomalies

    def to_dict(self) -> dict:
        return {
            "sample_count": self.sample_count,
            "avg_time_ms": round(self._mean(self.times_ms), 2),
            "std_time_ms": round(self._std(self.times_ms), 2),
            "avg_size": round(self._mean([float(s) for s in self.sizes]), 0),
            "std_size": round(self._std([float(s) for s in self.sizes]), 0),
        }


# --- Heuristic detection ---------------------------------------------------

_ERROR_DISCLOSURE_PATTERNS = [
    re.compile(r"(?:fatal\s+error|exception|stack\s*trace|traceback)", re.I),
    re.compile(r"(?:Warning|Notice):\s+\w+\(\)", re.I),
    re.compile(r"at\s+\w+(?:\.\w+)+\([\w.]+:\d+\)", re.I),
    re.compile(r"(?:mysqli?|pg|oci|sqlite)_\w+\(\)", re.I),
]

_PATH_DISCLOSURE_PATTERNS = [
    re.compile(r"(?:/var/www/|/home/\w+/|/usr/share/|C:\\\\inetpub|C:\\\\Users)", re.I),
    re.compile(r"(?:\.py|\.php|\.java|\.rb|\.js):\d+", re.I),
]

_VERSION_DISCLOSURE_PATTERNS = [
    re.compile(r"(?:Apache|nginx|IIS|Tomcat|Express)/[\d.]+", re.I),
    re.compile(r"X-Powered-By:\s*\S+", re.I),
    re.compile(r"(?:PHP|Python|Ruby|Node\.js|Java)/[\d.]+", re.I),
]

_DEBUG_INFO_PATTERNS = [
    re.compile(r"(?:debug\s*=\s*true|DEBUG\s+mode|DJANGO_DEBUG|app\.debug)", re.I),
    re.compile(r"(?:phpinfo\(\)|var_dump\(|print_r\()", re.I),
]


def detect_heuristic_issues(body: str, headers: dict[str, str]) -> list[dict[str, str]]:
    """Phát hiện vấn đề bảo mật theo heuristic — không cần payload."""
    issues = []
    combined = body[:100_000]

    for pattern in _ERROR_DISCLOSURE_PATTERNS:
        m = pattern.search(combined)
        if m:
            issues.append({
                "type": "error_disclosure",
                "detail": f"error message pattern found: '{m.group()[:100]}'",
            })
            break

    for pattern in _PATH_DISCLOSURE_PATTERNS:
        m = pattern.search(combined)
        if m:
            issues.append({
                "type": "path_disclosure",
                "detail": f"server path leaked: '{m.group()[:100]}'",
            })
            break

    for pattern in _VERSION_DISCLOSURE_PATTERNS:
        m = pattern.search(combined)
        if m:
            issues.append({
                "type": "version_disclosure",
                "detail": f"software version exposed: '{m.group()[:100]}'",
            })
            break

    for pattern in _DEBUG_INFO_PATTERNS:
        m = pattern.search(combined)
        if m:
            issues.append({
                "type": "debug_info",
                "detail": f"debug information found: '{m.group()[:100]}'",
            })
            break

    server = headers.get("server", "")
    if server and re.search(r"/[\d.]+", server):
        issues.append({
            "type": "server_version_header",
            "detail": f"Server header reveals version: '{server}'",
        })

    for name in ("x-aspnet-version", "x-aspnetmvc-version", "x-powered-by"):
        val = headers.get(name, "")
        if val:
            issues.append({
                "type": "tech_header_disclosure",
                "detail": f"Header '{name}' reveals: '{val}'",
            })

    return issues
