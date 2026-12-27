# WebProof — Sổ tay tham chiếu chi tiết

> **Phiên bản:** 1.3 — Cập nhật 27/12/2026
> **Tác giả hệ thống:** Hồ Đắc Hiệp
> **Stack:** Python 3.12 · httpx (HTTP/2) · OWASP ZAP · Selenium · Ollama LLM · Flask Dashboard · Docker
>
> **Đọc cái nào trước:** muốn *hiểu kiến trúc* thì mở
> [`02-kien-truc-he-thong.md`](02-kien-truc-he-thong.md) — đó là tài liệu kiến trúc chính
> thức, có sơ đồ tổng thể, sơ đồ từng tầng và ERD. File này là **sổ tay tra cứu chi tiết
> từng module**: tham số, kỹ thuật dò, công thức, lệnh chạy. Chỗ nào hai bên nói khác nhau
> thì `02` đúng.

---

## Mục lục

1. [Tổng quan dự án](#1-tổng-quan-dự-án)
2. [Kiến trúc hệ thống](#2-kiến-trúc-hệ-thống)
3. [Pipeline quét chi tiết](#3-pipeline-quét-chi-tiết)
4. [Cấu trúc thư mục](#4-cấu-trúc-thư-mục)
5. [Data Model](#5-data-model)
6. [Config & Khởi chạy](#6-config--khởi-chạy)
7. [Module 1: Scope Guard — Cửa kiểm soát duy nhất](#7-module-1-scope-guard)
8. [Module 2: Authentication](#8-module-2-authentication)
9. [Module 3: Recon — Trinh sát](#9-module-3-recon)
10. [Module 4: Crawler (ZAP)](#10-module-4-crawler-zap)
11. [Module 5: Detector — 22 bộ dò](#11-module-5-detector)
12. [Module 6: Verifier — 19 oracle xác minh](#12-module-6-verifier)
13. [Module 7: Payload System](#13-module-7-payload-system)
14. [Module 8: OOB Listener](#14-module-8-oob-listener)
15. [Module 9: LLM Interface](#15-module-9-llm-interface)
16. [Module 10: Reporter & CVSS](#16-module-10-reporter--cvss)
17. [Module 11: Dashboard](#17-module-11-dashboard)
18. [Module 12: Evaluation](#18-module-12-evaluation)
19. [Docker & Deployment](#19-docker--deployment)
20. [An toàn & Ràng buộc](#20-an-toàn--ràng-buộc)
21. [Danh sách 22 loại kiểm thử](#21-danh-sách-22-loại-kiểm-thử)
22. [Thống kê hệ thống](#22-thống-kê-hệ-thống)
23. [Luồng dữ liệu end-to-end](#23-luồng-dữ-liệu-end-to-end)

---

## 1. Tổng quan dự án

**WebProof** là công cụ kiểm thử bảo mật ứng dụng web tự động (Automated Web Application Security Testing), được thiết kế theo nguyên tắc **"Evidence before certainty"** — mọi phát hiện phải có bằng chứng trước khi kết luận.

### Điểm khác biệt chính

| Đặc điểm | WebProof | Scanner thông thường |
|-----------|----------|---------------------|
| **Phương pháp** | Detector → Verifier (2 bước) | Quét 1 bước, dựa vào signature |
| **Kết quả** | 5 trạng thái khai báo: verified / suspected / observed / unconfirmed / refuted (refuted chưa được sử dụng trong code hiện tại) | Chỉ có "found" hoặc không |
| **False Positive** | Lọc bằng oracle xác minh | Thường bỏ qua hoặc dồn tất cả |
| **Payload** | 2.390 payload từ file, lọc qua Safety Filter → 2.325 sau lọc | Hardcoded, không kiểm soát |
| **LLM** | AI viết báo cáo, đề xuất payload (không quyết định vuln) | Không có |
| **Scope** | ScopeGuard chặn request ngoài scope — tất cả module (Detector, Verifier, Auth, Recon) đều đi qua | Thường là soft warning |

### Mục tiêu

```
Quét → Phát hiện → Xác minh → Chấm điểm (CVSS 3.1) → Báo cáo có bằng chứng
```

---

## 2. Kiến trúc hệ thống

### Sơ đồ tổng quan (ASCII)

```
┌─────────────────────────────────────────────────────────────────────┐
│                        WebProof System                              │
│                                                                     │
│  ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────────┐  │
│  │  Config   │───→│  Auth    │───→│  Recon   │───→│  ZAP Crawler │  │
│  │  Loader   │    │  Module  │    │  Module  │    │  (Spider)    │  │
│  └──────────┘    └──────────┘    └──────────┘    └──────┬───────┘  │
│       │                                                  │          │
│       │              ┌───────────────────────────────────┘          │
│       │              │ InjectionPoint[]                             │
│       │              ▼                                              │
│       │    ┌──────────────────┐    ┌──────────────────┐            │
│       │    │   22 Detectors   │───→│   19 Verifiers   │            │
│       │    │   (suspected)    │    │   (oracle-based)  │            │
│       │    └────────┬─────────┘    └────────┬─────────┘            │
│       │             │                        │                      │
│       │     ┌───────┴────────────────────────┘                     │
│       │     │ Finding[] (verified/suspected/observed/unconfirmed)    │
│       │     ▼                                                       │
│  ┌────┴─────────────────────────────────────────────┐              │
│  │                    Engine                         │              │
│  │  Điều phối toàn bộ pipeline, checkpoint, timer   │              │
│  └──────────────────────┬────────────────────────────┘              │
│                         │                                           │
│          ┌──────────────┼──────────────┐                           │
│          ▼              ▼              ▼                            │
│  ┌──────────────┐ ┌──────────┐ ┌───────────────┐                  │
│  │   Reporter   │ │   LLM    │ │   Dashboard   │                  │
│  │ JSON + HTML  │ │  Ollama  │ │  Flask + JS   │                  │
│  │ + CVSS 3.1   │ │qwen2.5:3b│ │  Chart.js     │                  │
│  └──────────────┘ └──────────┘ └───────────────┘                  │
│                                                                     │
│  ════════════════════════════════════════════════════════════════   │
│  ║  SCOPE GUARD — MỌI HTTP request đều đi qua đây                  ║
│  ║  Rate limit · Redirect check · Emergency stop · Request log     ║
│  ════════════════════════════════════════════════════════════════   │
│                                                                     │
│  ┌────────────────┐  ┌────────────────┐  ┌────────────────┐       │
│  │  Payload Files  │  │  Safety Filter │  │  OOB Listener  │       │
│  │  22 × .txt     │  │  Chặn ghi/xóa  │  │  Blind verify  │       │
│  └────────────────┘  └────────────────┘  └────────────────┘       │
└─────────────────────────────────────────────────────────────────────┘

                    ┌─── Docker Compose ───┐
                    │  DVWA    (port 8080) │
                    │  ZAP     (port 8090) │
                    │  WebProof(port 5001) │
                    └──────────────────────┘
```

### Luồng dữ liệu chính

```
config.yaml
    │
    ▼
ConfigLoader ──→ ScanConfig (data model)
    │
    ▼
Engine.run()
    │
    ├─→ confirm_scan()     ← Bắt buộc: người dùng gõ "yes"
    ├─→ recon()            ← DNS, port scan, tech fingerprint (luôn chạy)
    │     ├─→ seed URLs → zap.crawl()
    │     ├─→ technologies → detector (LLM suggest_payloads)
    │     ├─→ TLS/ports/cookies/HSTS → Finding trực tiếp
    │     └─→ toàn bộ → LLM report context
    ├─→ login()            ← Nếu có auth config
    ├─→ zap.crawl()        ← Spider + Recon seed URLs → InjectionPoint[]
    │
    ├─→ for each InjectionPoint:
    │       │
    │       ├─→ detector.find_candidates(point)  → Finding[status=suspected]
    │       │
    │       └─→ verifier.verify(finding, point)  → verified | unconfirmed
    │
    ├─→ zap.surface_alerts()   ← Alert bề mặt từ ZAP
    ├─→ _findings_from_recon() ← Finding từ Recon (TLS, ports, cookies)
    │
    └─→ ScanResult
            │
            ├─→ write_report()       → output/results.json
            ├─→ write_html_report()  → output/results.html
            └─→ Dashboard hiển thị
```

---

## 3. Pipeline quét chi tiết

### Bước 1: Nạp cấu hình (`config_loader.py`)
- Đọc `config.yaml`
- Giải quyết biến môi trường (`${VAR}`)
- Validate tất cả trường bắt buộc
- Kiểm tra target nằm trong scope_hosts
- Tạo `ScanConfig` dataclass

### Bước 2: Xác nhận quét (`consent.py`)
- In target, scope, chế độ quét
- **Bắt buộc** người dùng gõ "yes" → không có cách bypass

### Bước 3: Đăng nhập (`auth.py`)
- 4 phương thức: `form` | `json` | `basic` | `none`
- Trích CSRF token tự động cho form-based
- Trả về `Session` (cookies + headers) dùng chung cho cả pipeline

### Bước 4: Trinh sát (`recon.py`)
- DNS resolve
- Port scan 100 cổng phổ biến (concurrent, 30 workers)
- Web service detection + fingerprint (server, powered-by, title)
- TLS certificate info (SAN, issuer, expiry)
- Technology detection (16 patterns: WordPress, Django, React, Angular...)
- Cookie analysis (Secure, HttpOnly, SameSite)
- Path discovery (38 đường dẫn phổ biến: robots.txt, .env, .git/HEAD, /admin, /api...)
- robots.txt + sitemap.xml parser

### Bước 5: Crawler — ZAP Spider (`zap_client.py`)
- ZAP Browser-based Authentication (lái browser thật đăng nhập)
- Cookie-based Session Management + Forced User mode
- ZAP Traditional Spider (crawl HTML links, chạy trong context đã xác thực)
- Trích xuất `InjectionPoint[]` từ ZAP site tree
- Mỗi InjectionPoint = (url, method, param, params, source)

### Bước 5b: Lọc URL (`engine.py`)
- `exclude_url_patterns`: loại bỏ InjectionPoint match regex (vd: login, logout, setup)
- Tránh quét trang làm mất session hoặc trang không phải mục tiêu

### Bước 6: Detector — 22 bộ dò (`scanner.py`)
- Với mỗi InjectionPoint, chạy từng detector được bật
- Gửi probe → so sánh với baseline → tạo Finding(status="suspected")
- **Detector KHÔNG kết luận** — chỉ tạo ứng viên

### Bước 7: Verifier — 19 oracle (`verifier.py`)
- Nhận Finding suspected → chạy oracle tương ứng
- **19/22 check** có oracle xác minh; 3 check (csrf, session-fixation, security-headers) chỉ có detector, không qua verifier
- Mỗi oracle dùng kỹ thuật riêng để xác minh
- Trả về: `verified` | `unconfirmed` (code hiện tại chưa trả về `refuted`)
- Ghi lại bằng chứng xác minh vào `finding.verification`

### Bước 8: Chấm điểm & Báo cáo (`reporter.py`)
- Tính CVSS 3.1 cho finding verified/observed
- Sinh JSON report + HTML report
- LLM sinh executive summary nếu bật

---

## 4. Cấu trúc thư mục

```
WebProof/
├── webproof/                    # Core library
│   ├── __init__.py
│   ├── models.py                # Data models (dataclass)
│   ├── config_loader.py         # YAML → ScanConfig
│   ├── consent.py               # User consent gate
│   ├── http_client.py           # ScopeGuard — HTTP gateway
│   ├── auth.py                  # Authentication (form/json/basic)
│   ├── recon.py                 # Reconnaissance module
│   ├── zap_client.py            # OWASP ZAP integration
│   ├── scanner.py               # 22 Detectors
│   ├── verifier.py              # 19 Verification oracles (3 check chỉ có detector)
│   ├── scan_helpers.py          # Shared: body(), request_kwargs()
│   ├── payloads.py              # Payload loader + Safety Filter
│   ├── oob_listener.py          # Out-of-Band callback server
│   ├── llm_interface.py         # Ollama LLM adapter
│   ├── reporter.py              # JSON/HTML report + CVSS
│   └── evaluation.py            # Offline evaluation (ground truth)
│
├── payloads/                    # 22 payload files
│   ├── sqli.txt          (432)
│   ├── xss.txt           (361)
│   ├── cmdi.txt          (202)
│   ├── ssti.txt          (201)
│   ├── lfi.txt           (189)
│   ├── xxe.txt           (137)
│   ├── nosqli.txt        (116)
│   ├── ssrf.txt          (110)
│   ├── session-fixation.txt(90)
│   ├── deserialization.txt (80)
│   ├── path-traversal.txt  (74)
│   ├── idor.txt            (61)
│   ├── open-redirect.txt   (58)
│   ├── cors.txt            (40)
│   ├── crlf.txt            (40)
│   ├── host-header.txt     (36)
│   ├── websocket.txt       (32)
│   ├── jwt.txt             (31)
│   ├── csrf.txt            (30)
│   ├── rfi.txt             (25)
│   ├── http-smuggling.txt  (23)
│   └── security-headers.txt(22)
│
├── dashboard/                   # Flask web UI
│   ├── app.py                   # Flask routes + scan API
│   ├── templates/
│   │   ├── base.html            # Layout chung (navbar, container)
│   │   ├── index.html           # Dashboard chính (findings table, charts)
│   │   ├── scan.html            # Trang launch scan
│   │   ├── finding.html         # Chi tiết finding (CVSS, PoC, remediation)
│   │   └── about.html           # Kiến trúc + capabilities
│   └── static/css/style.css     # Dark theme, responsive
│
├── tests/                       # 50 file, 949 test cases
│   ├── test_module1.py          # Config, scope guard, payloads
│   ├── test_scope_guard.py      # ScopeGuard edge cases
│   ├── test_auth.py             # Authentication
│   ├── test_reporter.py         # CVSS + report generation
│   ├── test_scanner.py          # Original 13 detectors
│   ├── test_detectors.py        # Detector unit tests
│   ├── test_detectors_new.py    # 9 new detectors (parametrized)
│   ├── test_verifier.py         # Verifier unit tests
│   ├── test_verifiers.py        # Original verifiers
│   ├── test_verifiers_new.py    # 9 new verifiers + OOB
│   ├── test_payloads.py         # Safety filter tests
│   ├── test_payloads_expanded.py# Payload count thresholds
│   ├── test_engine.py           # Engine integration
│   ├── test_integration.py      # Full pipeline
│   ├── test_zap_client.py       # ZAP mock tests
│   ├── test_llm.py              # LLM adapter tests
│   ├── test_oob_listener.py     # OOB listener tests
│   ├── test_recon.py            # Recon tests
│   ├── test_recon_takeover.py   # Subdomain takeover
│   ├── test_evaluation.py       # Evaluation module
│   ├── test_html_report.py      # HTML report output
│   ├── test_run_scan.py         # CLI entry point
│   └── test_dashboard.py        # Dashboard routes
│
├── docs/                        # Documentation
├── output/                      # Scan results (generated)
│   ├── results.json
│   └── results.html
│
├── run_scan.py                  # CLI entry point
├── config.yaml                  # Scan configuration
├── config.docker.yaml           # Docker-specific config
├── docker-compose.yml           # DVWA + ZAP + WebProof
├── Dockerfile                   # Python 3.12-slim
├── requirements.txt             # Dependencies
└── CLAUDE.md                    # AI conductor instructions
```

---

## 5. Data Model

### Sơ đồ quan hệ (ASCII)

```
┌─────────────────────────────────────────────────────┐
│                    ScanConfig                        │
│  target: str           scope_hosts: list[str]        │
│  enabled_checks: list  scan_mode: passive|safe|full  │
│  rate_limit: float     max_pages: int                │
│  use_llm: bool         zap: dict                     │
│  auth: AuthConfig?     llm_model/url/timeout         │
└───────────────────────────┬─────────────────────────┘
                            │
                            ▼
┌─────────────────┐    ┌─────────────────┐
│   AuthConfig    │    │     Session     │
│  login_url      │───→│  cookies: dict  │
│  method (4)     │    │  headers: dict  │
│  username       │    │  csrf_token     │
│  password       │    └────────┬────────┘
│  csrf_field     │             │ (dùng chung cho
│  token_json_path│             │  crawler+detector
│  token_header   │             │  +verifier)
└─────────────────┘             │
                                ▼
┌───────────────────────────────────────────────┐
│              InjectionPoint                    │
│  url: str          method: GET|POST            │
│  param: str        params: dict[str, str]      │
│  source: "zap-spider"|"zap-client"|"script"    │
└───────────────────────┬───────────────────────┘
                        │ (mỗi point → 1+ Finding)
                        ▼
┌───────────────────────────────────────────────┐
│                  Finding                       │
│  vuln_type: str    subtype: str                │
│  check_id: str     url: str                    │
│  method: str       param: str                  │
│  payload: str      evidence: str               │
│  source: str       detected_at: str            │
│  status: suspected|verified|observed|           │
│          unconfirmed  (refuted: khai báo nhưng  │
│          chưa được sử dụng trong code hiện tại) │
│  severity: str (from CVSS)                     │
│  verification: dict? (oracle evidence)         │
└───────────────────────┬───────────────────────┘
                        │
                        ▼
┌───────────────────────────────────────────────┐
│               ScanResult                       │
│  target: str          started_at: str          │
│  finished_at: str     duration_sec: float      │
│  urls_crawled: int    injection_points: int    │
│  requests_sent: int                            │
│  findings: list[Finding]                       │
│  refuted: list[dict]                           │
│  summary: dict (computed property)             │
└───────────────────────────────────────────────┘
```

### 5 trạng thái Finding

```
                   ┌───────────┐
                   │ suspected │   ← Detector tạo ra
                   └─────┬─────┘
                         │
                   Verifier.verify()
                         │
              ┌──────────┼──────────┐
              ▼          ▼          ▼
        ┌──────────┐ ┌───────────┐
        │ verified │ │unconfirmed│
        │ (oracle  │ │ (oracle   │
        │  passed) │ │  unclear) │
        └──────────┘ └───────────┘
        (refuted: khai báo trong model nhưng verifier chưa trả về)

        ┌──────────┐
        │ observed │   ← Detector trực tiếp (security-headers, websocket)
        └──────────┘
```

---

## 6. Config & Khởi chạy

### config.yaml (ví dụ DVWA)

```yaml
target: "http://127.0.0.1:8080"
scope_hosts:
  - "127.0.0.1:8080"
rate_limit: 10            # request/giây
max_pages: 100
scan_mode: "safe"         # passive | safe | full
use_llm: false

auth:
  method: "form"          # form | json | basic | none
  login_url: "http://127.0.0.1:8080/login.php"
  username: "admin"
  password: "${WEBPROOF_PASSWORD}"    # ← biến môi trường, KHÔNG hardcode
  logged_in_indicator: "Logout"

enabled_checks:
  - "sqli"
  - "xss"
  # ... thêm check_id cần bật

zap:
  api_url: "http://127.0.0.1:8090"
  api_key: "${WEBPROOF_ZAP_KEY}"
```

### 5 chế độ quét

Danh sách chuẩn nằm ở `models.py::SCAN_MODES`.

| Mode | Mô tả | Time-based SQLi | OOB Listener | Rủi ro |
|------|--------|-----------------|--------------|--------|
| **passive** | Chỉ crawl + phân tích response, **không bơm payload** | Không | Không | Thấp nhất |
| **safe** | Gửi probe read-only cơ bản, không evasion | Không | Không | Thấp |
| **moderate** | Thêm fuzzer, dò sâu hơn | Không | Không | Thấp–TB |
| **full** | Đủ 22 check, bật evasion + time-based + OOB callback | Có (SLEEP max 3s) | Có (port 9999) | Trung bình |
| **aggressive** | Như `full` nhưng nới trần số request | Có | Có | Cao nhất |

### Chạy CLI

```bash
# Set biến môi trường
export WEBPROOF_PASSWORD="password"
export WEBPROOF_ZAP_KEY="webproof-dev-key"

# Chạy scan
python run_scan.py --config config.yaml --output output/results.json

# Chạy dashboard
python -m flask --app dashboard.app run --port 5001
```

---

## 7. Module 1: Scope Guard

**File:** `webproof/http_client.py` — **ScopeGuard class**

Đây là **module quan trọng nhất** của hệ thống. **Tất cả** module gửi HTTP request (Detector, Verifier, Auth, Recon) đều đi qua ScopeGuard.

### Sơ đồ hoạt động

```
Detector, Verifier, Auth, Recon
         │
         │  guard.request("GET", url, ...)
         ▼
┌─────────────────────────────────────────────────────┐
│                   ScopeGuard                         │
│                                                      │
│  1. Emergency Stop check (đã halt?)                  │
│     └─→ halt? → EmergencyStopError                  │
│                                                      │
│  2. URL validation (_check)                          │
│     ├─→ Scheme: chỉ http/https                      │
│     ├─→ Không có userinfo                            │
│     ├─→ Host phải trong scope_hosts                  │
│     └─→ Port phải khớp (hoặc port mặc định)        │
│         └─→ Ngoài scope? → OutOfScopeError          │
│                                                      │
│  3. Rate limiting                                    │
│     └─→ sleep() đến khi đủ interval                 │
│                                                      │
│  4. Gửi request (httpx)                              │
│     └─→ HTTP/2 enabled, follow_redirects=False       │
│                                                      │
│  5. Redirect handling (tối đa 5 lần)                 │
│     └─→ Mỗi redirect target kiểm tra scope lại     │
│         └─→ Redirect ra ngoài scope? → trả 3xx      │
│                                                      │
│  6. Emergency Stop recording                         │
│     └─→ 50%+ request gần nhất là 5xx → HALT         │
│                                                      │
│  7. Retry-After handling (429/503)                   │
│     └─→ Chờ theo header, tối đa 120s               │
│                                                      │
│  8. Logging (redact sensitive params)                │
│                                                      │
└─────────────────────────────────────────────────────┘
         │
         ▼
    httpx.Response
```

### An toàn

```
scope_hosts: ["127.0.0.1:8080"]

✅ http://127.0.0.1:8080/page?id=1    → cho phép
✅ http://127.0.0.1:8080/admin         → cho phép
❌ http://127.0.0.1:9090/              → CHẶN (port sai)
❌ http://evil.com/                     → CHẶN (host sai)
❌ http://admin:pass@127.0.0.1:8080    → CHẶN (có userinfo)
❌ ftp://127.0.0.1/                     → CHẶN (scheme sai)
```

---

## 8. Module 2: Authentication

**File:** `webproof/auth.py`

### 4 phương thức đăng nhập

```
┌─────────────────────────────────────────────────────────────┐
│                   auth.login(cfg, guard)                     │
│                                                              │
│  method="form"  ───→  GET login page                        │
│    (DVWA)             → Trích CSRF token                    │
│                       → POST form + cookies                  │
│                       → Session(cookies=...)                 │
│                                                              │
│  method="json"  ───→  POST JSON body                        │
│    (Juice Shop)       → Trích token từ response             │
│                       → Session(headers={Authorization:...}) │
│                                                              │
│  method="basic" ───→  Base64(user:pass)                     │
│                       → Session(headers={Authorization:...}) │
│                                                              │
│  method="none"  ───→  Session() rỗng                        │
└─────────────────────────────────────────────────────────────┘
```

Session được dùng chung cho: Crawler, Detector, Verifier — đảm bảo quét được trang yêu cầu đăng nhập.

---

## 9. Module 3: Recon — Trinh sát

**File:** `webproof/recon.py`

Recon **luôn chạy đầu tiên** trong pipeline, bất kể có ZAP hay không. HTTP request đi qua hàm `_guarded_get()` → `guard.request()` với kiểm tra scope, rate limit và audit log. Các thao tác socket thuần (DNS resolve, port scan, TLS handshake) không qua ScopeGuard vì chúng không phải HTTP request.

Kết quả Recon được tận dụng bởi toàn bộ pipeline:
- **ZAP Spider**: `discovered_paths` + `sitemap_urls` + `robots_paths` → seed URL, giúp spider tìm thêm trang
- **Detector**: `technologies` truyền vào LLM `suggest_payloads` → payload thông minh hơn theo stack (PHP/MySQL, Java/Oracle...)
- **LLM Report**: `executive_summary` và `analyze_patterns` nhận Recon context (technologies, TLS, ports, cookies, HSTS, performance)
- **Finding trực tiếp**: TLS issues, exposed sensitive ports, insecure cookies, HSTS missing → tạo Finding `source="recon"` không cần Detector/Verifier

### 7 bước trinh sát

```
recon("http://target:8080")
    │
    ├─→ 1. DNS resolve         → IP addresses
    ├─→ 2. Port scan           → 100 cổng TCP, 30 workers song song
    ├─→ 3. Web service detect  → Server/X-Powered-By/Title
    ├─→ 4. TLS certificate     → Subject, Issuer, SAN, Expiry
    ├─→ 5. Tech fingerprint    → 16 patterns (WordPress, Django, React...)
    ├─→ 6. robots.txt + sitemap → Paths ẩn, URL map
    └─→ 7. Path discovery      → 38 đường dẫn phổ biến
                                   (.env, .git/HEAD, /admin, /api,
                                    /phpinfo.php, /actuator, /graphql...)
```

### Subdomain Takeover Detection

Kiểm tra CNAME → fingerprint cho 11 dịch vụ:
GitHub Pages, Heroku, S3, Azure, CloudFront, Pantheon, Shopify, Fastly, Ghost, Surge, Bitbucket.

---

## 10. Module 4: Crawler (ZAP)

**File:** `webproof/zap_client.py`

### Quy trình crawl

```
ZapClient.crawl(target, session)
    │
    ├─→ setup_context()
    │     ├─→ Tạo ZAP context với scope regex chặt
    │     ├─→ Browser-based Authentication (lái browser thật đăng nhập)
    │     ├─→ Cookie-based Session Management
    │     ├─→ Forced User mode (scan_as_user)
    │     └─→ Logged-in indicator regex
    │
    ├─→ Traditional Spider    → Crawl HTML links
    │     └─→ poll mỗi 5s, timeout 300s
    │
    ├─→ Client Spider         → Crawl SPA (Selenium)
    │     └─→ poll mỗi 5s, timeout 300s
    │
    └─→ _extract_injection_points()
          ├─→ Đọc ZAP params view
          ├─→ Kiểm tra scope cho từng URL
          └─→ InjectionPoint(url, method, param, params, source)
```

### Tắt rule trùng

WebProof tự làm sâu SQLi + XSS → tắt 10 rule ZAP tương ứng để không quét trùng:
- SQLi rules: 40018, 40019, 40020, 40021, 40022, 40024
- XSS rules: 40012, 40014, 40016, 40017

---

## 11. Module 5: Detector — 22 bộ dò

**File:** `webproof/scanner.py` — **Detector class**

### Nguyên tắc

> **Detector KHÔNG BAO GIỜ kết luận.** Nó chỉ tạo Finding(status="suspected").
> Quyết định "vuln thật" là của Verifier.

### Kỹ thuật dò cho từng loại

```
┌──────────────────┬──────────────────────────────────────────────────┐
│ Check ID         │ Kỹ thuật Detector                                │
├──────────────────┼──────────────────────────────────────────────────┤
│ sqli             │ Gửi probe (' " )) + payload file                │
│                  │ → tìm SQL error signature HOẶC response khác    │
│                  │ baseline (SequenceMatcher < 0.85)                │
│                  │                                                  │
│ xss              │ Gửi marker duy nhất (WPXSS_<hex>)               │
│                  │ → kiểm tra marker có phản chiếu trong response   │
│                  │ → ghi nhận context (script/attribute/html-body)  │
│                  │                                                  │
│ cmdi             │ Gửi probe (|, ||, $(), ``) từ file              │
│                  │ → tìm signature: uid=, gid=, groups=            │
│                  │                                                  │
│ ssti             │ Gửi template expression ({{7*7}}, ${7*7})       │
│                  │ → tìm kết quả tính toán (49, 7777777)           │
│                  │                                                  │
│ path-traversal   │ Gửi ../../../etc/passwd variants                │
│                  │ → tìm file signature (root:x:0:0:)              │
│                  │                                                  │
│ lfi              │ Tương tự path-traversal + php://filter           │
│                  │ → tìm base64 encoded file content               │
│                  │                                                  │
│ xxe              │ POST XML với entity declaration                   │
│                  │ → tìm file content trong response                │
│                  │                                                  │
│ rfi              │ Gửi URL ngoài (example.com)                     │
│                  │ → tìm "example domain" trong response            │
│                  │                                                  │
│ open-redirect    │ Gửi //example.com                               │
│                  │ → kiểm tra Location header chứa example.com     │
│                  │                                                  │
│ csrf             │ Kiểm tra POST form có CSRF token field không    │
│                  │ → 20 tên token phổ biến (csrf_token, _token...) │
│                  │                                                  │
│ session-fixation │ Gửi cookie cố định → server chấp nhận?         │
│                  │                                                  │
│ security-headers │ Kiểm tra missing: CSP, HSTS, X-Frame-Options,  │
│                  │ X-Content-Type-Options                           │
│                  │                                                  │
│ idor             │ Thay param id (1→0, 99999)                      │
│                  │ → response khác và hợp lệ?                      │
│                  │                                                  │
│ ssrf             │ Gửi internal URL (127.0.0.1, metadata...)       │
│                  │ → tìm signature: ami-id, redis_version...       │
│                  │                                                  │
│ cors             │ Gửi Origin header evil                          │
│                  │ → ACAO phản chiếu origin hoặc *?                │
│                  │                                                  │
│ crlf             │ Gửi %0d%0a + header name                       │
│                  │ → header được inject vào response?               │
│                  │                                                  │
│ host-header      │ Gửi X-Forwarded-Host/Host override              │
│                  │ → marker xuất hiện trong body/Location?         │
│                  │                                                  │
│ jwt              │ Forge token alg=none + gửi probe từ file       │
│                  │ → server chấp nhận token không hợp lệ?          │
│                  │                                                  │
│ nosqli           │ Gửi MongoDB operators ($ne, $gt, $regex)       │
│                  │ → response khác baseline?                        │
│                  │                                                  │
│ deserialization  │ Gửi serialized data (PHP, Java, Python...)      │
│                  │ → tìm error signature (unpicklingerror...)       │
│                  │                                                  │
│ http-smuggling   │ Gửi CL.TE + TE.TE obfuscation variants        │
│                  │ → server trả 5xx (parser confusion)?             │
│                  │                                                  │
│ websocket        │ Gửi Upgrade: websocket header                   │
│                  │ → 101 Switching Protocols? (observed)            │
└──────────────────┴──────────────────────────────────────────────────┘
```

---

## 12. Module 6: Verifier — 19 oracle xác minh

**File:** `webproof/verifier.py` — **Verifier class**

### Nguyên tắc

> **Verifier dùng oracle riêng** để xác minh finding. Oracle là kỹ thuật chứng minh tuyệt đối rằng lỗ hổng tồn tại. 19/22 check có oracle; 3 check (csrf, session-fixation, security-headers) chỉ có detector, không qua verifier. Code hiện tại trả `verified` hoặc `unconfirmed`, chưa trả `refuted`.

### Oracle cho từng loại

```
┌──────────────────┬─────────────────────────────────────────────────┐
│ Check ID         │ Oracle / Kỹ thuật xác minh                      │
├──────────────────┼─────────────────────────────────────────────────┤
│ sqli             │ 3 oracle theo thứ tự:                            │
│                  │  1. UNION marker: WPUNION_<hex> xuất hiện?      │
│                  │     (thử 1-10 cột × 5 template)                 │
│                  │  2. Boolean differential: AND 1=1 vs AND 1=2    │
│                  │     khác ổn định? (lặp 2 lần, similarity<0.90) │
│                  │  3. Time-based: SLEEP(2) tạo delay?             │
│                  │     (chỉ full mode, so sánh với baseline)       │
│                  │                                                  │
│ xss              │ Browser-exec: Selenium headless                  │
│                  │ → inject <script> ghi nonce vào window          │
│                  │ → đọc window.__webproof_xss_nonce               │
│                  │ → khớp? = verified                               │
│                  │                                                  │
│ cmdi             │ Echo marker: echo WPCMD_<hex>                   │
│                  │ → marker xuất hiện nguyên vẹn?                   │
│                  │ Fallback: OOB callback (curl callback_url)      │
│                  │                                                  │
│ ssti             │ Unique computation: a*b (random 300-1000)       │
│                  │ → kết quả chính xác xuất hiện?                   │
│                  │ (thử 6 template engine syntax)                  │
│                  │                                                  │
│ path-traversal   │ Known file read: /etc/passwd hoặc win.ini      │
│                  │ → regex root:[x*]:0:0: hoặc [extensions]       │
│                  │ (thử nhiều độ sâu + encoding variants)          │
│                  │                                                  │
│ lfi              │ PHP filter + base64 decode                       │
│                  │ → giải mã được nội dung file thật?               │
│                  │ Fallback: direct file read                       │
│                  │                                                  │
│ xxe              │ Entity expansion: ghi nonce + &xxe;             │
│                  │ → file content sau nonce?                        │
│                  │ Fallback: OOB callback (entity → URL)           │
│                  │                                                  │
│ rfi              │ Data URI marker: data://text/plain,<nonce>      │
│                  │ → nonce xuất hiện trong response?                │
│                  │                                                  │
│ open-redirect    │ Unique domain marker                             │
│                  │ → Location header chứa marker domain?           │
│                  │                                                  │
│ idor             │ ID swap: thay id nhiều lần                      │
│                  │ → response ổn định, khác original, không error?  │
│                  │ (similarity ≥ 0.90 giữa 2 lần request)         │
│                  │                                                  │
│ ssrf             │ OOB callback hoặc internal status difference    │
│                  │                                                  │
│ cors             │ Origin reflection check với unique domain       │
│                  │                                                  │
│ crlf             │ Unique header marker injection                   │
│                  │                                                  │
│ host-header      │ Unique domain in body/Location                   │
│                  │                                                  │
│ jwt              │ none-alg bypass: forged accepted, invalid rejected│
│                  │                                                  │
│ nosqli           │ Boolean differential: $ne vs $eq                │
│                  │ → true response lớn hơn false + 50 chars         │
│                  │                                                  │
│ deserialization  │ OOB callback hoặc error signature only          │
│                  │                                                  │
│ http-smuggling   │ Timing differential: 3 probes, ≥2 slow (>5s)   │
│                  │                                                  │
│ websocket        │ Upgrade observed (không verify thêm)            │
│                  │                                                  │
│ csrf             │ Detector-only (không cần verify)                │
│ session-fixation │ Detector-only                                   │
│ security-headers │ Detector-only                                   │
└──────────────────┴─────────────────────────────────────────────────┘
```

---

## 13. Module 7: Payload System

**File:** `webproof/payloads.py`

### Kiến trúc

```
payloads/*.txt (22 files, 2.390 payload gốc → 2.325 sau Safety Filter)
       │
       ▼
payloads.load(check_id)
       │
       ├─→ Đọc file → bỏ comment (#) và dòng trống
       ├─→ safety_filter()
       │     ├─→ Chặn: DROP, DELETE, UPDATE, INSERT, TRUNCATE,
       │     │          ALTER, GRANT, REVOKE, SHUTDOWN, REBOOT, MKFS
       │     ├─→ Chặn: ; (semicolon — ngăn stacked SQL)
       │     ├─→ Chặn: INTO OUTFILE, LOAD_FILE, XP_CMDSHELL
       │     ├─→ Chặn: rm -rf, curl|sh, wget|bash
       │     ├─→ Chặn: SLEEP(), BENCHMARK(), PG_SLEEP()
       │     ├─→ Ngoại lệ: XXE payload cho phép ; (entity syntax)
       │     └─→ Loại trùng lặp
       │
       └─→ list[str] payload sạch
```

### Thống kê payload

| File | Số lượng | Nội dung chính |
|------|----------|---------------|
| sqli.txt | 432 | Error-based, boolean, UNION, comment bypass, encoding |
| xss.txt | 361 | HTML tags, event handlers, SVG, MathML, encoding |
| cmdi.txt | 202 | Pipes, backticks, $(), separators cho Linux + Windows |
| ssti.txt | 201 | Jinja2, Twig, Freemarker, Mako, Smarty, EL expressions |
| lfi.txt | 189 | PHP wrappers, /proc, null byte, traversal + encoding |
| xxe.txt | 137 | SYSTEM entity, parameter entity, DOCTYPE variants |
| nosqli.txt | 116 | $ne, $gt, $regex, $where, $or, auth bypass, URL-encoded |
| ssrf.txt | 110 | Cloud metadata (AWS/GCP/Azure/DO/Oracle), IPv6, encoding |
| session-fixation.txt | 90 | Fixed session IDs, cookie names |
| deserialization.txt | 80 | PHP/Java/Python/C#/.NET/Node.js/Ruby/YAML serialized |
| path-traversal.txt | 74 | ../ sequences, encoding bypass, Windows + Linux |
| idor.txt | 61 | Numeric IDs, UUIDs, encoded references |
| open-redirect.txt | 58 | Protocol relative, encoding, parameter pollution |
| cors.txt | 40 | Evil origins, subdomain tricks, null, unicode |
| crlf.txt | 40 | %0d%0a variants, double/triple encoding, unicode |
| host-header.txt | 36 | Override headers, port tricks, JNDI, null-byte |
| websocket.txt | 32 | XSS/SQLi/CMDi via WS, CSWSH origins |
| jwt.txt | 31 | None algorithm, KID injection, JWK/JKU, expired claims |
| csrf.txt | 30 | CSRF token field names |
| rfi.txt | 25 | Remote URL inclusion variants |
| http-smuggling.txt | 23 | CL.TE, TE.CL, TE.TE obfuscation, H2 downgrade |
| security-headers.txt | 22 | Required header names |
| **Tổng gốc** | **2.390** | Sau Safety Filter: **2.325** (loại payload ghi/xóa) |

---

## 14. Module 8: OOB Listener

**File:** `webproof/oob_listener.py`

### Cơ chế blind injection verification

```
┌──────────┐    1. Payload chứa callback URL       ┌──────────┐
│ WebProof │  ──────────────────────────────────→   │  Target  │
│ Verifier │                                        │  Server  │
└──────────┘                                        └────┬─────┘
                                                          │
                                              2. Target gọi lại
                                                 (nếu vuln thật)
                                                          │
                                                          ▼
┌──────────────────────────────────────────────────────────────┐
│                     OOB Listener                              │
│            http://0.0.0.0:9999                                │
│                                                               │
│  Lắng nghe HTTP GET/POST                                     │
│  Trích token WPOOB_<hex> từ path hoặc query                 │
│  Lưu vào received_tokens set                                 │
│                                                               │
│  Verifier gọi: oob.has_token("WPOOB_abc123")               │
│  → True = target thực sự gọi callback = blind vuln verified │
└──────────────────────────────────────────────────────────────┘
```

Dùng cho: blind CMDi (curl callback), blind XXE (entity → URL), blind SSRF, blind Deserialization.

Chỉ bật khi `scan_mode: "full"`.

---

## 15. Module 9: LLM Interface

**File:** `webproof/llm_interface.py`

### Kiến trúc LLM

```
┌───────────────────────────────────────────────────────┐
│                  LLMAdapter (Protocol)                  │
│  suggest_payloads(context) → list[str]                 │
│  describe_impact(finding) → str                        │
│  suggest_remediation(finding) → str                    │
│  executive_summary(report) → str                       │
├───────────────────────────────────────────────────────┤
│                                                        │
│  NullLLM (fallback)      OllamaLLM (production)       │
│  → trả "" cho mọi call  → Ollama local API            │
│  → reporter dùng template  model: qwen2.5:3b            │
│                             temperature: 0.3            │
│                             timeout: 60s                │
└───────────────────────────────────────────────────────┘
```

### 4 chức năng LLM

| Chức năng | Mô tả | Khi nào dùng |
|-----------|--------|-------------|
| `suggest_payloads` | Đề xuất 10 payload mới dựa trên context | Bổ sung payload file |
| `describe_impact` | Viết 3-4 câu impact assessment | Report finding verified |
| `suggest_remediation` | 4-6 bullet remediation steps | Report finding verified |
| `executive_summary` | 2-3 đoạn tóm tắt cho CTO | Toàn bộ report |

### Ràng buộc LLM

- LLM **KHÔNG** quyết định vuln có thật (oracle quyết)
- LLM **KHÔNG** chấm CVSS (công thức FIRST)
- LLM chạy local (Ollama) → dữ liệu không ra ngoài
- Payload từ LLM đi qua `safety_filter()` trước khi dùng
- System prompt: "senior pentester, precise, technical, never invent findings"

---

## 16. Module 10: Reporter & CVSS

**File:** `webproof/reporter.py`

### CVSS 3.1 Scoring

```
Finding (verified/observed)
    │
    ├─→ _template_for(finding) → CVSS vector template
    │     22 templates, mỗi check_id có vector riêng
    │     VD: sqli → "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    │
    ├─→ calculate_cvss(vector) → (score, severity, clean_vector)
    │     Dùng thư viện cvss (FIRST standard)
    │
    └─→ Severity mapping:
          0.0       → None
          0.1 - 3.9 → Low
          4.0 - 6.9 → Medium
          7.0 - 8.9 → High
          9.0 - 10.0 → Critical
```

### Output

```
result_to_dict(scan_result, llm)
    │
    ├─→ output/results.json
    │     ├─→ findings[] (with CVSS, impact, remediation, refs)
    │     ├─→ refuted[] (khai báo nhưng hiện luôn rỗng — verifier chưa trả refuted)
    │     ├─→ summary (totals, by_status, by_severity, by_type)
    │     └─→ executive_summary (from LLM)
    │
    └─→ output/results.html
          └─→ Self-contained HTML report
               ├─→ Risk profile badge
               ├─→ Executive summary
               ├─→ Summary cards (total, verified, suspected...)
               ├─→ Severity chart (SVG)
               ├─→ Findings table
               ├─→ Finding details (expandable)
               │     ├─→ Evidence
               │     ├─→ Verification oracle details
               │     ├─→ PoC request
               │     ├─→ Impact assessment
               │     ├─→ Remediation steps
               │     └─→ CWE/WSTG references
               └─→ Refuted (false positives) table
```

### Impact Templates

22 mẫu impact chuyên biệt cho từng check_id:
- `sqli`: "An attacker can inject SQL queries via the '{param}' parameter at {url}, potentially reading, modifying or deleting database contents..."
- `xss`: "An attacker can inject malicious scripts... enabling session hijacking, credential theft..."
- Và 20 template khác

---

## 17. Module 11: Dashboard

**File:** `dashboard/app.py` + `dashboard/templates/` + `dashboard/static/`

### Sơ đồ trang

```
┌─────────────────────────────────────────────────────────┐
│                    Dashboard (Flask)                      │
│                    http://localhost:5001                  │
├─────────────────────────────────────────────────────────┤
│                                                          │
│  / (index.html) ─── Dashboard chính                     │
│  │  ├─→ Executive Summary (AI-generated)                │
│  │  ├─→ Summary Cards (total, verified, suspected...)   │
│  │  ├─→ Charts (status, severity, type — Chart.js)     │
│  │  ├─→ Findings table (sort, search, filter, paginate)│
│  │  │     ├─→ Status badge   ├─→ Severity badge        │
│  │  │     ├─→ Type + subtype ├─→ URL (truncated)       │
│  │  │     ├─→ Param          ├─→ Payload (truncated)   │
│  │  │     ├─→ CVSS score     └─→ View → link           │
│  │  └─→ Export: ⇩ HTML Report / ⇩ JSON                 │
│  │                                                       │
│  /finding/<idx> (finding.html) ─── Chi tiết finding     │
│  │  ├─→ ← Previous / Next → navigation                 │
│  │  ├─→ Finding header + CVSS gauge (circular)          │
│  │  ├─→ CVSS vector breakdown (metric chips)            │
│  │  ├─→ Location facts (URL, method, param, time)       │
│  │  ├─→ Evidence text                                    │
│  │  ├─→ Verification oracle details (key-value table)   │
│  │  ├─→ Impact assessment                                │
│  │  ├─→ Remediation (bullet list)                        │
│  │  ├─→ PoC request (copyable code block)               │
│  │  └─→ References (CWE, WSTG)                          │
│  │                                                       │
│  /scan (scan.html) ─── Launch scan                      │
│  │  ├─→ Target URL + Scope hosts                        │
│  │  ├─→ Scan mode: Passive / Safe / Full                │
│  │  ├─→ Rate limit + Max pages                          │
│  │  ├─→ LLM enrichment toggle + description             │
│  │  ├─→ 22 checks grid (tooltip mô tả từng loại)      │
│  │  ├─→ Select all / Deselect all                       │
│  │  ├─→ Launch scan button (confirm dialog)             │
│  │  └─→ Progress: bar animation + ETA + live stats     │
│  │                                                       │
│  /about (about.html) ─── Kiến trúc hệ thống            │
│  │  ├─→ Pipeline 5 bước (Scope → Crawler → Detect →    │
│  │  │   Verify → Report)                                │
│  │  ├─→ Capabilities: 22 detectors, 19 oracles, CVSS   │
│  │  └─→ 22 check coverage list                          │
│  │                                                       │
│  /output/<file> ─── Serve generated reports              │
│  │                                                       │
│  /api/scan/start  (POST) ─── Start scan                 │
│  /api/scan/status (GET)  ─── Poll progress              │
│  /api/scan/stop   (POST) ─── Stop scan                  │
│                                                          │
│  Theme: Dark (radial gradient #08111f → #173255)        │
│  Font: Inter + JetBrains Mono                            │
│  Responsive: 850px + 520px breakpoints                  │
└─────────────────────────────────────────────────────────┘
```

---

## 18. Module 12: Evaluation

**File:** `webproof/evaluation.py`

Đánh giá offline accuracy của WebProof so với ground truth (OWASP Benchmark format).

```
Ground Truth CSV                WebProof results.json
(url, check_id, is_vulnerable) (url, check_id, status)
         │                              │
         ▼                              ▼
    load_labels()               _finding_pairs()
         │                              │
         └─────────────┬────────────────┘
                       ▼
              evaluate_report()
                       │
                       ▼
         ┌─────────────────────────────┐
         │  Confusion Matrix            │
         │  TP / FP / FN / TN          │
         │                              │
         │  Precision = TP/(TP+FP)     │
         │  Recall    = TP/(TP+FN)     │
         │  FPR       = FP/(FP+TN)    │
         │  F1        = harmonic mean   │
         │  Benchmark = Recall - FPR   │
         └─────────────────────────────┘

2 mode:
  strict → chỉ đếm "verified"
  full   → đếm "verified" + "suspected"
```

---

## 19. Docker & Deployment

### Docker Compose Stack

```
┌─────────────────────────────────────────────────┐
│              docker-compose.yml                  │
│              Network: webproof (bridge)          │
│                                                  │
│  ┌────────────┐   ┌────────────┐   ┌─────────┐ │
│  │   DVWA     │   │    ZAP     │   │WebProof │ │
│  │ (target)   │   │  (daemon)  │   │(scanner)│ │
│  │            │   │            │   │         │ │
│  │ Port: 8080 │   │ Port: 8090 │   │Port:5001│ │
│  │            │   │            │   │         │ │
│  │ web-dvwa   │   │ zaproxy    │   │python   │ │
│  │ image      │◄──│ stable     │◄──│3.12-slim│ │
│  └────────────┘   └────────────┘   └─────────┘ │
│                                                  │
│  Env vars:                                       │
│  WEBPROOF_PASSWORD=password                      │
│  WEBPROOF_ZAP_KEY=webproof-dev-key              │
└─────────────────────────────────────────────────┘
```

### Chạy

```bash
# Khởi động stack
docker-compose up -d

# Truy cập
# DVWA:      http://localhost:8080
# ZAP API:   http://localhost:8090
# Dashboard: http://localhost:5001
```

---

## 20. An toàn & Ràng buộc

### 5 quy tắc tuyệt đối

```
┌─────────────────────────────────────────────────────────────────┐
│                  AN TOÀN — KHÔNG THƯƠNG LƯỢNG                    │
│                                                                  │
│  1. SCOPE GUARD BẮT BUỘC                                       │
│     Chỉ quét target trong scope_hosts.                          │
│     Ngoài scope → chặn cứng, không gửi request.                │
│     Mỗi redirect cũng kiểm tra lại scope.                      │
│     Tất cả module (Detector, Verifier, Auth, Recon) đều         │
│     gửi HTTP request qua ScopeGuard.                            │
│                                                                  │
│  2. PAYLOAD CHỈ ĐỌC                                            │
│     Non-destructive. Cấm: DROP, DELETE, UPDATE, INSERT,         │
│     TRUNCATE, ALTER, rm, shutdown, reboot.                      │
│     Safety Filter chặn 100% — không có override.                │
│                                                                  │
│  3. SECRET TỪ BIẾN MÔI TRƯỜNG                                  │
│     Password, API key đọc qua ${VAR}.                           │
│     KHÔNG BAO GIỜ commit vào code.                              │
│                                                                  │
│  4. XÁC NHẬN TRƯỚC KHI QUÉT                                    │
│     consent.py bắt buộc gõ "yes".                               │
│     Dashboard hiện confirm dialog.                               │
│     Không tự động quét khi khởi động.                           │
│                                                                  │
│  5. CHỈ TEST TRÊN LAB ĐƯỢC PHÉP                                │
│     DVWA, Juice Shop, OWASP Benchmark                           │
│     hoặc target có văn bản cho phép.                            │
│     Không tự vượt CAPTCHA/MFA.                                  │
│     Không tự tạo account / đổi mật khẩu.                       │
└─────────────────────────────────────────────────────────────────┘
```

### Emergency Stop

```
Nếu ≥50% request gần nhất (window=20, min=10) là 5xx hoặc lỗi kết nối:
  → HALT toàn bộ scan
  → Log error
  → Raise EmergencyStopError
  → Target có thể đang quá tải → dừng để bảo vệ

Không có cách tiếp tục sau emergency stop.
```

---

## 21. Danh sách 22 loại kiểm thử

| # | Check ID | Tên đầy đủ | CVSS Base | CWE | Detector | Verifier |
|---|----------|-----------|-----------|-----|----------|----------|
| 1 | sqli | SQL Injection | 9.8 Critical | CWE-89 | Error sig + response diff | UNION + Boolean + Time |
| 2 | xss | Cross-Site Scripting | 6.1 Medium | CWE-79 | Marker reflection | Browser exec (Selenium) |
| 3 | cmdi | Command Injection | 9.8 Critical | CWE-78 | Command output sig | Echo marker + OOB |
| 4 | ssti | Server-Side Template Injection | 9.8 Critical | CWE-1336 | Math eval (49/7777777) | Unique computation |
| 5 | xxe | XML External Entity | 7.5 High | CWE-611 | File content in XML response | Entity expansion + OOB |
| 6 | path-traversal | Directory Traversal | 7.5 High | CWE-22 | File signature | Known file read |
| 7 | lfi | Local File Inclusion | 7.5 High | CWE-98 | File sig + base64 | PHP filter + file read |
| 8 | rfi | Remote File Inclusion | 9.8 Critical | CWE-98 | External content included | Data URI marker |
| 9 | open-redirect | Open Redirect | 4.7 Medium | CWE-601 | Location → example.com | Unique domain marker |
| 10 | idor | Insecure Direct Object Ref | 6.5 Medium | CWE-639 | Different valid response | ID swap (stable) |
| 11 | csrf | Cross-Site Request Forgery | 4.3 Medium | CWE-352 | Missing CSRF token field | Detector-only |
| 12 | session-fixation | Session Fixation | 6.8 Medium | CWE-384 | Fixed session accepted | Detector-only |
| 13 | security-headers | Security Headers | 3.1 Low | CWE-693 | Missing CSP/HSTS/X-Frame | Detector-only |
| 14 | ssrf | Server-Side Request Forgery | 9.1 Critical | CWE-918 | Metadata signature | OOB + status diff |
| 15 | cors | CORS Misconfiguration | 6.5 Medium | CWE-942 | ACAO reflection | Unique origin check |
| 16 | crlf | CRLF Injection | 6.1 Medium | CWE-93 | Header injection sig | Unique header marker |
| 17 | host-header | Host Header Injection | 4.3 Medium | CWE-644 | Marker in body/Location | Unique domain verify |
| 18 | jwt | JWT Vulnerability | 9.1 Critical | CWE-347 | alg=none accepted | none-alg vs invalid |
| 19 | nosqli | NoSQL Injection | 8.2 High | CWE-943 | Operator changed response | Boolean differential |
| 20 | deserialization | Insecure Deserialization | 9.8 Critical | CWE-502 | Error disclosure sig | OOB callback |
| 21 | http-smuggling | HTTP Request Smuggling | 8.7 High | CWE-444 | Parser error (5xx) | Timing differential |
| 22 | websocket | WebSocket Vulnerability | 6.5 Medium | CWE-1385 | 101 Switching Protocols | Upgrade observed |

---

## 22. Thống kê hệ thống

```
┌──────────────────────────────────────────────┐
│           WebProof — System Stats             │
├──────────────────────────────────────────────┤
│  Python modules      : 28 (.py files)        │
│  Test files           : 50                    │
│  Test cases           : 949 (100% pass)       │
│  Payload files        : 22                    │
│  Total payloads       : 2.385 (sau lọc an toàn)│
│  Detector checks      : 22                    │
│  Verifier oracles     : 19 (3 detector-only)  │
│  CVSS templates       : 23 (incl. xss-stored)│
│  Impact templates     : 22                    │
│  Auth methods         : 4                     │
│  Recon steps          : 7                     │
│  Tech fingerprints    : 16                    │
│  Common paths probed  : 38                    │
│  Takeover fingerprints: 11                    │
│  Dashboard pages      : 5                     │
│  API endpoints        : 3                     │
│  Dependencies         : 7 (httpx, pyyaml,     │
│                            pytest, selenium,  │
│                            cvss, flask, zap)  │
│  Docker services      : 3 + 3 lab mục tiêu    │
│  Lines of code        : 10.676 (webproof/)    │
└──────────────────────────────────────────────┘
```

---

## 23. Luồng dữ liệu end-to-end

### Ví dụ: Quét DVWA cho SQL Injection

```
1. User: python run_scan.py --config config.yaml

2. ConfigLoader:
   config.yaml → ScanConfig(target="http://127.0.0.1:8080", ...)
   ${WEBPROOF_PASSWORD} → "password"

3. Consent:
   "WebProof sắp quét http://127.0.0.1:8080"
   User gõ: "yes"

4. Auth (form-based):
   GET http://127.0.0.1:8080/login.php
     → Trích CSRF token: "abc123"
   POST http://127.0.0.1:8080/login.php
     data={username: admin, password: password, user_token: abc123}
     → Session(cookies={PHPSESSID: xyz, security: medium})

5. Recon:
   DNS: 127.0.0.1 → [127.0.0.1]
   Ports: 8080 open (http)
   Web: http://127.0.0.1:8080/ → 200, Server: Apache, Title: DVWA
   Paths: /robots.txt (404), /admin/ (302), /phpinfo.php (404)...

6. ZAP Crawl:
   Spider http://127.0.0.1:8080 → 45 URLs
   Extract params → 12 InjectionPoints:
     - GET /vulnerabilities/sqli/?id=1&Submit=Submit (param: id)
     - GET /vulnerabilities/xss_r/?name=test (param: name)
     - POST /vulnerabilities/exec/ (param: ip)
     - ...

7. Detector (sqli check on ?id=1):
   Baseline: GET ?id=1 → 200, body="First name: admin"
   Probe: GET ?id=' → 200, body="You have an error in your SQL syntax"
     → signature="sql syntax" found!
     → Finding(status="suspected", evidence="database error signature=sql syntax")

8. Verifier (sqli oracle):
   Oracle 1 — UNION marker:
     Payload: "' UNION SELECT 'WPUNION_a1b2c3',NULL-- "
     GET ?id=' UNION SELECT 'WPUNION_a1b2c3',NULL--  → 200
       → "WPUNION_a1b2c3" found in response!
     → verified! columns=2, marker_position=0

   Finding.status = "verified"
   Finding.verification = {method: "union-marker", columns: 2, nonce: "WPUNION_a1b2c3"}

9. Reporter:
   CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" → 9.8 Critical
   Impact: "An attacker can inject SQL queries via the 'id' parameter..."
   Remediation: "Use prepared statements..."
   Refs: CWE-89, WSTG-INPV-05

10. Output:
    output/results.json (full report with evidence)
    output/results.html (self-contained dark-theme report)

11. Dashboard:
    http://localhost:5001 → findings table, charts, export
```

---

> **WebProof: Evidence before certainty.**
> Mọi phát hiện phải có bằng chứng. Mọi request phải trong scope. Mọi payload phải an toàn.
