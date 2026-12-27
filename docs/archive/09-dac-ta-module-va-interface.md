# Đặc tả module, interface và dữ liệu (để code)

> File này đủ chi tiết để hai người chia nhau code mà không phải hỏi lại nhau nhiều. Mỗi module ghi: trách nhiệm, đầu vào, đầu ra, hàm chính, phụ thuộc ai. Kèm data model, config, cấu trúc thư mục, tech stack.
> Quy ước: mọi kiểu dữ liệu dùng chung ở `models.py`. Mọi module chỉ nói chuyện với nhau qua các kiểu này, không gọi thẳng vào ruột nhau.

---

## 1. Tech stack (đã chốt những cái chắc)

| Thành phần | Chọn | Lý do |
|---|---|---|
| Ngôn ngữ | Python 3.11+ | Đội quen, hệ sinh thái pentest mạnh |
| Crawler + nguồn ứng viên bề mặt | **OWASP ZAP** qua `zaproxy` (zap API) | Đã chốt (05). Spider + Client Spider + active scan |
| HTTP client (cho script WebProof) | `requests` | Đơn giản, đủ cho detect/verify |
| Trình duyệt headless (xác minh XSS) | Playwright hoặc Selenium | Cần chạy JS để xác minh XSS thực thi. Chốt khi code (xem câu hỏi mở) |
| Dashboard | Flask + HTML/CSS | Đã có ở prototype |
| LLM | adapter, mặc định Null; API hoặc local | Chưa chốt (xem `10-lo-trinh.md`) |
| Chạy target | Docker | DVWA, Juice Shop, Benchmark đều có image |
| OOB listener | server nhỏ tự viết (HTTP + DNS) | Cho CmdI/RFI/XXE blind. Pha sau |

---

## 2. Data model (`models.py`) — hợp đồng dữ liệu giữa các module

```
ScanConfig
  target: str                 # URL gốc
  scope_hosts: list[str]      # allowlist host được quét
  auth: AuthConfig | None     # cấu hình đăng nhập
  enabled_checks: list[str]   # mã các mục bật, vd ["sqli","xss"]
  use_llm: bool               # bật tầng LLM hay không
  rate_limit: float           # số request/giây tối đa
  max_pages: int              # giới hạn crawl

AuthConfig
  login_url: str
  method: str                 # "form" | "zap-context"
  username, password: str     # test creds, chỉ cho lab
  logged_in_indicator: str    # chuỗi/điều kiện xác nhận đã đăng nhập

InjectionPoint                # (đã có ở prototype)
  url: str
  method: str                 # GET | POST
  param: str                  # tên tham số đang xét
  params: dict[str,str]       # toàn bộ tham số gốc
  source: str                 # "zap-spider" | "zap-client" | "zap-alert" | "script"

Finding                       # (mở rộng từ prototype)
  vuln_type: str              # "SQL Injection", ...
  subtype: str                # "union-based", "reflected", ...
  check_id: str               # mã mục: "sqli","xss","cmdi",...
  url, method, param: str
  payload: str
  status: str                 # "suspected" | "verified" | "unconfirmed" | "refuted" | "observed"
  severity: str               # tính bằng CVSS (xem Reporter)
  evidence: str               # dấu hiệu phát hiện
  verification: dict | None   # {"method":..., "proof":..., "oracle":...}
  source: str                 # ứng viên đến từ đâu (zap-alert / script)
  detected_at: str

ScanResult
  target, started_at, finished_at, duration_sec
  urls_crawled, injection_points, requests_sent: int
  findings: list[Finding]
  refuted: list[dict]         # ứng viên bị bác (FP đã lọc) — ĐƯA VÀO model, không để script tự chèn
  summary: dict               # đếm theo status/severity/type (tự tính)
```

**Trạng thái `status` — bảng nghĩa chuẩn (mọi module dùng chung):**
| status | nghĩa | khi nào |
|---|---|---|
| suspected | có dấu hiệu, chưa xác minh | detector vừa sinh, hoặc verifier chưa chạy |
| verified | đã chứng minh bằng oracle xác định | oracle khẳng định |
| unconfirmed | có tín hiệu nhưng oracle không khẳng định được | vd error-based mà UNION/boolean đều fail |
| refuted | oracle bác bỏ | vd XSS bị escape → không đưa vào findings, đếm ở `refuted` |
| observed | quan sát trực tiếp, không cần PoC | mục bề mặt (header thiếu, version thư viện) |

---

## 3. Module và interface

Luồng: `Config → Recon → Auth → Crawler → Detector + ZAP → Verifier → Reporter → Dashboard`. (Sơ đồ: `so-do-kien-truc.png`.)

### 3.1 Recon (`recon.py`) — ưu tiên thấp, pha sau
- **Trách nhiệm:** quét port/service, phát hiện web server để ra danh sách URL gốc.
- **Vào:** domain/IP. **Ra:** `list[str]` URL web.
- **Hàm:** `recon(target) -> list[str]`.
- **Phụ thuộc:** gọi Nmap (subprocess) hoặc bỏ qua nếu target đã là URL.

### 3.2 Auth (`auth.py`)
- **Trách nhiệm:** đăng nhập, giữ phiên, cấp session cho crawler và các script.
- **Vào:** `AuthConfig`. **Ra:** `Session` (cookie, header, hàm làm mới CSRF).
- **Hàm:** `login(cfg) -> Session`, `refresh_csrf(session, form) -> str`.
- **Phụ thuộc:** `requests`; với ZAP thì map sang context/user của ZAP.

### 3.3 Crawler / ZapClient (`zap_client.py`)
- **Trách nhiệm:** điều khiển ZAP: spider + client spider để crawl; lấy site tree thành `InjectionPoint[]`; lấy alert SQLi/XSS đã TẮT, alert bề mặt đã BẬT.
- **Vào:** URL gốc, `Session`, scan policy. **Ra:** `list[InjectionPoint]`, `list[Finding(suspected, source="zap-alert")]`.
- **Hàm:**
  - `crawl(url, session) -> list[InjectionPoint]`  (spider + clientSpider)
  - `surface_alerts(url) -> list[Finding]`  (8 mục bề mặt + ứng viên cho các mục sâu khi plugin chưa xong)
  - `disable_rules(rule_ids)`  (tắt SQLi/XSS và mục nào WebProof đã tự làm)
- **Phụ thuộc:** ZAP daemon chạy sẵn (Docker), API key.

### 3.4 Detector (`scanner.py`) — tầng PHÁT HIỆN
- **Trách nhiệm:** với mỗi `InjectionPoint`, bắn probe rẻ để sinh ứng viên `suspected`. Một plugin / lớp lỗi.
- **Vào:** `InjectionPoint`. **Ra:** `list[Finding(suspected, source="script")]`.
- **Hàm:** `find_candidates(ip) -> list[Finding]`; mỗi lớp lỗi là một hàm `_detect_<check>()`.
- **Nguyên tắc:** nhạy, chấp nhận FP (verifier lọc sau). **Không** kết luận ở đây.

### 3.5 Verifier (`verifier.py`) — tầng XÁC MINH ★
- **Trách nhiệm:** với mỗi `Finding(suspected)` (dù từ script hay ZAP alert), chạy oracle để ra verdict.
- **Vào:** `Finding`, `InjectionPoint`. **Ra:** verdict + cập nhật `Finding.verification`.
- **Hàm:** `verify(finding, ip) -> "verified"|"unconfirmed"|"refuted"`; mỗi lớp lỗi một hàm `_verify_<check>()`.
- **Oracle từng mục:** xem `07-verifier-20-muc.md`.
- **Phụ thuộc:** HTTP client; headless browser (XSS); OOB listener (CmdI/RFI/XXE blind).

### 3.6 Payload Generator (`payloads.py` + `llm_interface.py`)
- **Trách nhiệm:** cấp payload cho Detector và Verifier. Tĩnh: nạp từ `payloads/*.txt`. LLM: đề xuất thêm theo ngữ cảnh, qua Safety Filter.
- **Hàm:** `load(check_id) -> list[str]`; `suggest_payloads(context) -> list[str]`; `safety_filter(payloads) -> list[str]`.
- **Safety Filter (bắt buộc):** loại payload chứa từ khóa ghi/xóa (`DROP`, `DELETE`, `UPDATE`, `INSERT`, stacked `;`), lệnh ghi file, lệnh phá hoại. LLM chỉ ĐỀ XUẤT, không bao giờ kết luận.

### 3.7 Engine (`engine.py`)
- **Trách nhiệm:** điều phối toàn pipeline, gom kết quả.
- **Hàm:** `run(cfg) -> ScanResult`.
- **Luồng:** crawl → với mỗi điểm: detect (script) + nhận alert ZAP → verify từng ứng viên → phân loại vào `findings`/`refuted`.

### 3.8 Reporter (`reporter.py`)
- **Trách nhiệm:** xuất `results.json`; tính CVSS cho mỗi finding; gọi LLM viết mô tả cho Dev (chỉ từ evidence của finding đã verified).
- **Hàm:** `to_json(result)`, `cvss(finding) -> float`, `write_report(finding) -> str`.
- **CVSS:** dùng vector CVSS v3.1 chuẩn theo loại lỗi (không nội suy tự chế như Alg 4 của Kaya). Chỉ chấm điểm cho finding `verified`.

### 3.9 Scope Guard (`http_client.py`)
- **Trách nhiệm:** cửa duy nhất gửi request ra ngoài. Chặn host ngoài allowlist, giới hạn tốc độ, log mọi request, tránh link nguy hiểm.
- **Hàm:** `request(method, url, ...) -> (resp, elapsed)`; `check_scope(url) -> bool`.

### 3.10 Dashboard (`dashboard/app.py`)
- **Trách nhiệm:** đọc `results.json`, hiển thị verified/suspected/refuted, PoC, bằng chứng.
- Đã có ở prototype, giữ.

---

## 4. Config mẫu (`config.yaml`)

```yaml
target: "http://127.0.0.1:8080"
scope_hosts: ["127.0.0.1:8080"]
rate_limit: 10          # req/giây
max_pages: 100
use_llm: false
auth:
  method: "form"
  login_url: "http://127.0.0.1:8080/login.php"
  username: "admin"
  password: "password"       # test creds, chỉ lab
  logged_in_indicator: "Logout"
enabled_checks: ["sqli", "xss"]   # bán kết; thêm dần
zap:
  api_url: "http://127.0.0.1:8090"
  api_key: "<env>"
  disable_rules: [40018, 40012, 40014, 40026]  # tắt SQLi/XSS của ZAP
```

---

## 5. Cấu trúc thư mục đích

```
webproof/
├─ config.yaml
├─ run_scan.py                # CLI: nạp config → Engine.run → results.json
├─ requirements.txt
├─ webproof/
│  ├─ models.py               # ScanConfig, InjectionPoint, Finding, ScanResult
│  ├─ engine.py
│  ├─ recon.py                # pha sau
│  ├─ auth.py
│  ├─ zap_client.py           # crawler + surface alerts
│  ├─ scanner.py              # Detector (script)
│  ├─ verifier.py             # Verifier + oracle
│  ├─ payloads.py             # nạp từ payloads/
│  ├─ llm_interface.py        # LLM adapter + safety filter
│  ├─ http_client.py          # Scope Guard
│  └─ oob_listener.py         # pha sau
├─ payloads/                  # bộ payload ngoài (SecLists, PaTT...)
│  ├─ sqli.txt  xss.txt  cmdi.txt  ...
│  └─ README                  # ghi nguồn + license
├─ dashboard/
├─ targets/                   # docker-compose cho DVWA/JuiceShop/Benchmark
├─ eval/                      # script chạy C0–C3, tính precision/recall
└─ output/                    # results.json, dvwa_results.json, ...
```

---

## 6. Câu hỏi kỹ thuật còn mở (chốt khi bắt đầu code)
1. **Headless browser:** Playwright hay Selenium? (ZAP Client Spider dùng Selenium; dùng chung có thể gọn hơn.)
2. **LLM:** API (Claude/GPT) hay local (Ollama)? Ảnh hưởng chi phí và demo offline.
3. **OOB listener:** tự viết hay dùng interactsh? Pha sau.
Các câu này ghi ở `10-lo-trinh.md`, chưa chặn tiến độ SQLi/XSS.
