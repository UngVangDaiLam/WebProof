from __future__ import annotations
from dataclasses import dataclass, field
from typing import Callable, Optional


# Tên model LLM mặc định — NGUỒN DUY NHẤT. Trước đây chuỗi này nằm rải rác
# 14 chỗ (config loader, llm_interface, dashboard, i18n, trang kiến trúc),
# nên đổi model là giao diện vẫn khoe tên model cũ cho người đọc báo cáo.
# Đổi model: sửa ở đây + OLLAMA_MODEL trong docker-compose.yml + llm_model
# trong config.*.yaml (ba chỗ đó là cấu hình hạ tầng, phải ghi tường minh).
DEFAULT_LLM_MODEL = "qwen2.5:3b"


@dataclass
class AuthConfig:
    login_url: str
    method: str                   # "form" | "json" | "basic" | "none"
    username: str
    password: str                 # test creds, chỉ lab — đọc từ env qua config_loader
    logged_in_indicator: str
    username_field: str = "username"
    password_field: str = "password"
    extra_login_params: dict = field(default_factory=dict)
    extra_cookies: dict = field(default_factory=dict)  # cookie ép vào session, vd DVWA security=medium
    post_login_url: str = ""                            # form POST sau login để set trạng thái app
    post_login_params: dict = field(default_factory=dict)  # vd DVWA security.php: {security: medium}
    csrf_field: str = ""
    token_json_path: str = ""          # vd "authentication.token"
    token_header: str = "Authorization"
    token_prefix: str = "Bearer "
    login_check_url: str = ""
    # OAuth2 fields
    oauth_authorize_url: str = ""
    oauth_token_url: str = ""
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    oauth_redirect_uri: str = ""
    oauth_scope: str = ""


@dataclass
class Session:
    cookies: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    csrf_token: Optional[str] = None
    logged_in_check: Optional[Callable] = field(default=None, repr=False)


SCAN_MODES = ("passive", "safe", "moderate", "full", "aggressive")


@dataclass
class ScanConfig:
    target: str
    scope_hosts: list[str]
    enabled_checks: list[str]     # vd ["sqli", "xss"]
    use_llm: bool
    rate_limit: float             # req/giây
    scan_mode: str                # "passive" | "safe" | "moderate" | "full" | "aggressive"
    max_pages: int = 0            # 0 = không giới hạn (ZAP Spider tự quyết)
    # Số injection point quét song song. Luồng chỉ giúp trong lúc CHỜ mạng (Python chỉ
    # cho một luồng tính toán mỗi lúc), nên giá trị đúng phụ thuộc sức của target chứ
    # không phải số nhân CPU. Mặc định 4: target nhỏ (Apache/PHP một tiến trình, trang
    # chạy ping/bcrypt/SQL nặng) đã đuối ở mức cao hơn.
    detect_concurrency: int = 4
    simulate_traffic: bool = False
    # Bỏ qua injection point có URL khớp 1 trong các pattern (substring, case-insensitive).
    # Vd ["brute", "login.php", "setup.php"] để tránh endpoint chậm/nguy hiểm.
    exclude_url_patterns: list[str] = field(default_factory=list)
    zap: dict = field(default_factory=dict)
    auth: Optional[AuthConfig] = None
    llm_model: str = DEFAULT_LLM_MODEL
    llm_url: str = "http://localhost:11434"
    llm_timeout: float = 60.0
    llm_lang: str = "vi"          # ngôn ngữ LLM viết báo cáo: "vi" | "en"

    def __post_init__(self):
        if self.scan_mode not in SCAN_MODES:
            raise ValueError(
                f"scan_mode phải là một trong {SCAN_MODES}, nhận: {self.scan_mode!r}"
            )
        if not 1 <= self.detect_concurrency <= 32:
            raise ValueError(
                f"detect_concurrency phải trong 1..32, nhận: {self.detect_concurrency!r}"
            )
        if self.llm_lang not in ("vi", "en"):
            raise ValueError(
                f"llm_lang phải là 'vi' hoặc 'en', nhận: {self.llm_lang!r}"
            )


# Vị trí chèn payload trong InjectionPoint.body. Khuôn thân (XML/JSON) chứa
# đúng một marker này ở chỗ sẽ thay bằng payload. Chọn chuỗi khó đụng độ nội
# dung thật của request. Xem InjectionPoint.body và scan_helpers.request_kwargs.
BODY_MARKER = "__WP_INJECT__"


@dataclass
class InjectionPoint:
    url: str
    method: str                   # GET | POST | PUT
    param: str
    params: dict[str, str]
    source: str                   # nguồn phát hiện: "webproof-detector" | "zap-alert" | "recon"
                                  # (điểm chèn dùng nguồn crawl riêng: "zap-spider"/"zap-params"/"form-scrape"/"js-xhr"…)
    # Điểm chèn THÂN có cấu trúc (XML/JSON) — cho XXE, NoSQL body, API JSON...
    # Khi body khác None: request gửi thân thô này (marker thay bằng payload),
    # KHÔNG dùng params urlencoded. param giữ tên phần tử bị chèn (vd "login")
    # để báo cáo đọc được. content_type đặt header Content-Type.
    # Khi body là None: điểm chèn query/form thường như trước.
    body: Optional[str] = None
    content_type: Optional[str] = None

    @property
    def is_body_point(self) -> bool:
        """Điểm chèn vào thân có cấu trúc, không phải query/form param."""
        return self.body is not None


@dataclass
class Finding:
    vuln_type: str
    subtype: str
    check_id: str
    url: str
    method: str
    param: str
    payload: str
    status: str    # "suspected"|"verified"|"unconfirmed"|"refuted"|"observed"
    severity: str
    evidence: str
    source: str
    detected_at: str
    verification: Optional[dict] = None
    # Request đã gửi và response nhận về tại đúng thời điểm phát hiện.
    # None nghĩa là KHÔNG ghi lại được, không phải "không có" — trang chi tiết
    # nói rõ hai thứ đó khác nhau, để không ai tưởng công cụ gửi request rỗng.
    exchange: Optional[dict] = None
    # Đường dẫn ảnh chụp trang, chỉ có với phát hiện đã xác minh.
    screenshot: Optional[str] = None


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str
    duration_sec: float
    urls_crawled: int
    injection_points: int
    requests_sent: int
    findings: list[Finding] = field(default_factory=list)
    refuted: list[dict] = field(default_factory=list)
    scan_metadata: dict = field(default_factory=dict)
    recon_summary: dict = field(default_factory=dict)

    @property
    def summary(self) -> dict:
        counts: dict = {"by_status": {}, "by_severity": {}, "by_type": {}}
        for f in self.findings:
            counts["by_status"][f.status] = counts["by_status"].get(f.status, 0) + 1
            counts["by_severity"][f.severity] = counts["by_severity"].get(f.severity, 0) + 1
            counts["by_type"][f.vuln_type] = counts["by_type"].get(f.vuln_type, 0) + 1
        counts["total"] = len(self.findings)
        counts["false_positives_filtered"] = len(self.refuted)
        return counts
