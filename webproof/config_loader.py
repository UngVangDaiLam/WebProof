import os
import re
import yaml
from webproof.http_client import ScopeGuard
from webproof.models import AuthConfig, ScanConfig, DEFAULT_LLM_MODEL

_ENV_PATTERN = re.compile(r"^\$\{([^}]+)\}$")

VALID_SCAN_MODES = {"passive", "safe", "moderate", "full", "aggressive"}


def _resolve_env(value: str, field_name: str) -> str:
    """Nếu value là ${VAR}, thay bằng giá trị env. Raise ValueError nếu env không tồn tại."""
    m = _ENV_PATTERN.match(value)
    if m:
        var = m.group(1)
        resolved = os.environ.get(var)
        if resolved is None:
            raise ValueError(
                f"Config field '{field_name}' yêu cầu biến môi trường ${{{var}}} nhưng chưa được set."
            )
        return resolved
    return value


def load_config(path: str) -> ScanConfig:
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    if not isinstance(raw, dict):
        raise ValueError("config.yaml phải chứa một mapping ở cấp cao nhất")

    for required in ("target", "scope_hosts", "enabled_checks"):
        if required not in raw:
            raise ValueError(f"config.yaml thiếu trường bắt buộc: '{required}'")

    if not isinstance(raw["target"], str) or not raw["target"].strip():
        raise ValueError("target phải là URL dạng chuỗi")
    if not isinstance(raw["scope_hosts"], list) or not raw["scope_hosts"]:
        raise ValueError("scope_hosts phải là list không rỗng")
    if not all(isinstance(host, str) and host.strip() for host in raw["scope_hosts"]):
        raise ValueError("mỗi scope_hosts phải là chuỗi host[:port]")
    if not isinstance(raw["enabled_checks"], list):
        raise ValueError("enabled_checks phải là list")

    auth: AuthConfig | None = None
    if "auth" in raw and raw["auth"] is not None:
        a = raw["auth"]
        if not isinstance(a, dict):
            raise ValueError("config.yaml[auth] phải là mapping")
        for required_auth in ("login_url", "method", "username", "password", "logged_in_indicator"):
            if required_auth not in a:
                raise ValueError(f"config.yaml[auth] thiếu trường: '{required_auth}'")
        auth = AuthConfig(
            login_url=a["login_url"],
            method=a["method"],
            username=a["username"],
            password=_resolve_env(str(a["password"]), "auth.password"),
            logged_in_indicator=a["logged_in_indicator"],
            username_field=a.get("username_field", "username"),
            password_field=a.get("password_field", "password"),
            extra_login_params=a.get("extra_login_params", {}) or {},
            csrf_field=a.get("csrf_field", "") or "",
            extra_cookies=a.get("extra_cookies", {}) or {},
            post_login_url=a.get("post_login_url", "") or "",
            post_login_params=a.get("post_login_params", {}) or {},
        )

    zap_raw = raw.get("zap", {})
    if not isinstance(zap_raw, dict):
        raise ValueError("config.yaml[zap] phải là mapping")
    if "api_key" in zap_raw:
        zap_raw = dict(zap_raw)
        zap_raw["api_key"] = _resolve_env(str(zap_raw["api_key"]), "zap.api_key")

    scan_mode = raw.get("scan_mode", "safe")
    if scan_mode not in VALID_SCAN_MODES:
        raise ValueError(f"scan_mode phải là một trong {VALID_SCAN_MODES}, nhận được: '{scan_mode}'")

    try:
        rate_limit = float(raw.get("rate_limit", 20))
    except (TypeError, ValueError) as exc:
        raise ValueError("rate_limit phải là số dương") from exc
    if rate_limit <= 0:
        raise ValueError("rate_limit phải > 0")

    guard = ScopeGuard(raw["scope_hosts"])
    try:
        if not guard.is_in_scope(raw["target"]):
            raise ValueError(f"target '{raw['target']}' không nằm trong scope_hosts")
        if auth is not None and not guard.is_in_scope(auth.login_url):
            raise ValueError(f"auth.login_url '{auth.login_url}' không nằm trong scope_hosts")
    finally:
        guard.close()

    try:
        max_pages = int(raw.get("max_pages", 100))
    except (TypeError, ValueError) as exc:
        raise ValueError("max_pages phải là số nguyên dương") from exc
    if max_pages <= 0:
        raise ValueError("max_pages phải > 0")
    try:
        detect_concurrency = int(raw.get("detect_concurrency", 4))
    except (TypeError, ValueError) as exc:
        raise ValueError("detect_concurrency phải là số nguyên") from exc
    if not 1 <= detect_concurrency <= 32:
        raise ValueError("detect_concurrency phải trong 1..32")
    use_llm = raw.get("use_llm", False)
    if not isinstance(use_llm, bool):
        raise ValueError("use_llm phải là boolean YAML true/false")

    llm_model = raw.get("llm_model", DEFAULT_LLM_MODEL)
    if not isinstance(llm_model, str):
        raise ValueError("llm_model phải là chuỗi")
    llm_url = raw.get("llm_url", "http://localhost:11434")
    if not isinstance(llm_url, str):
        raise ValueError("llm_url phải là chuỗi URL")
    try:
        llm_timeout = float(raw.get("llm_timeout", 30.0))
    except (TypeError, ValueError) as exc:
        raise ValueError("llm_timeout phải là số") from exc
    llm_lang = raw.get("llm_lang", "vi")
    if llm_lang not in ("vi", "en"):
        raise ValueError("llm_lang phải là 'vi' hoặc 'en'")

    return ScanConfig(
        target=raw["target"],
        scope_hosts=raw["scope_hosts"],
        auth=auth,
        enabled_checks=raw["enabled_checks"],
        use_llm=use_llm,
        rate_limit=rate_limit,
        max_pages=max_pages,
        detect_concurrency=detect_concurrency,
        scan_mode=scan_mode,
        zap=zap_raw,
        llm_model=llm_model,
        llm_url=llm_url,
        llm_timeout=llm_timeout,
        llm_lang=llm_lang,
    )
