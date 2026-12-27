# TIẾN TRÌNH DỰ ÁN WEBPROOF — Handoff cho AI tiếp theo

> Cập nhật: 2026-12-18 (14/14 improvements + 13 fixes + 5 scan modes + 6 UI/report cải tiến)
> Người viết: Claude (nhạc trưởng dự án)
> Dự án: WebProof — Automated Web Penetration Testing Tool
> Bài báo gốc: "An effective new penetration test approach to detect web attacks on web applications" — Kaya et al. (2026), Expert Systems With Applications 298

---

## 1. TỔNG QUAN DỰ ÁN

WebProof là công cụ pentest web tự động cho đồ án đại học (HUTECH). Kiến trúc pipeline:

```
Config → Recon → Auth → Crawler → Detector + ZAP → Verifier → Reporter → Dashboard
```

- **Ngôn ngữ**: Python 3.12+
- **HTTP**: httpx (HTTP/2), Selenium headless
- **Scanner tích hợp**: OWASP ZAP (zapv2)
- **LLM**: Ollama local với qwen2.5:3b (timeout 60s, đổi 24/12/2026 từ gemma2:9b)
- **Dashboard**: Flask + Jinja2, Chart.js, dark theme
- **Docker**: DVWA + ZAP + WebProof compose stack
- **22 loại lỗ hổng** được kiểm tra (sqli, xss, cmdi, ssti, path-traversal, lfi, xxe, rfi, open-redirect, csrf, session-fixation, security-headers, idor, ssrf, cors, crlf, host-header, jwt, nosqli, deserialization, http-smuggling, websocket)

---

## 2. RÀNG BUỘC AN TOÀN — BẮT BUỘC

**Tuyệt đối không vi phạm:**

1. **Scope guard bắt buộc** — chỉ quét target trong scope file. Ngoài scope → chặn, không gửi request.
2. **Payload chỉ đọc, non-destructive** — cấm lệnh ghi/xoá/DoS (DROP, DELETE, UPDATE, rm, shutdown...).
3. **Secret đọc từ biến môi trường** — không commit secret vào repo.
4. **Không chạy bất kỳ lệnh quét target nào khi chưa hỏi người dùng.**
5. Không tự vượt CAPTCHA/MFA, không tự tạo account, không đổi mật khẩu.
6. Chỉ test trên lab được phép (DVWA/Juice Shop/Benchmark) hoặc target có văn bản cho phép.

---

## 3. CẤU TRÚC FILE CHÍNH

### Source code (`webproof/`)
| File | Chức năng |
|------|-----------|
| `config_loader.py` | Load & validate YAML config |
| `models.py` | Data models (Finding, AuthConfig, Session, etc.) |
| `http_client.py` | ScopeGuard — cửa duy nhất gửi HTTP ra ngoài, rate limit, emergency stop |
| `recon.py` | Reconnaissance: TLS check, HSTS, path discovery, performance metrics |
| `auth.py` | Đăng nhập: form-based, JSON/JWT, HTTP Basic |
| `engine.py` | Engine chính điều phối pipeline quét |
| `scanner.py` | Detector — phát hiện lỗ hổng (tạo finding "suspected") |
| `verifier.py` | Verifier — xác minh finding bằng oracle (true positive / false positive) |
| `zap_client.py` | Tích hợp OWASP ZAP API |
| `reporter.py` | Sinh báo cáo JSON/HTML với CVSS 3.1 |
| `llm_interface.py` | LLM adapter (Ollama/NullLLM) — suggest payload, describe impact, remediation |
| `payloads.py` | Payload store + safety filter |
| `oob_listener.py` | OOB callback server cho blind injection |
| `evaluation.py` | Đánh giá kết quả quét (precision, recall, F1) |
| `consent.py` | User consent flow |
| `anomaly.py` | **[MỚI]** Heuristic + anomaly detection (Improvement #5 & #6) |
| `evasion.py` | **[MỚI]** Payload obfuscation / WAF bypass (Improvement #7) |
| `scan_helpers.py` | Scan utilities + **[MỚI]** `decode_response()` (Improvement #8) |
| `fuzzer.py` | **[MỚI]** Mutation-based fuzzer (Improvement #9) |

### Tests (`tests/`)
29 file test, **317 test cases passed** (full suite chạy ngày 2026-12-18, 0 failed).

### Dashboard (`dashboard/`)
- `app.py` — Flask app, hiện tại render báo cáo tĩnh

### Docs (`docs/`) — gộp lại 27/12/2026
- `00-README.md` — mục lục, nhật ký quyết định, thuật ngữ (**vào đây trước**)
- `02-kien-truc-he-thong.md` — **tài liệu kiến trúc chính thức**: sơ đồ tổng thể, sơ đồ
  từng tầng, ERD, vòng đời một phát hiện (file đem đi báo cáo)
- `14-nhat-ky-loi-va-sua.md` — 49 lỗi + nguyên nhân gốc + "Lưu ý tránh đè"
- Tham chiếu: `01`, `04`, `07`, `11`, `12`, `13`, `15`, `16`, `17`, `18`, `WEBPROOF-FULL-GUIDE.md`
- `archive/` — tài liệu giai đoạn thiết kế (`03`, `05`, `06`, `08`, `09`, `10`,
  `DIEU-PHOI-AGENT.md`, `BAO-CAO-TONG-QUAN.md`); giữ cho khoá luận, không còn hiệu lực

---

## 4. 14 ĐỀ XUẤT CẢI TIẾN THEO BÀI BÁO

Bài báo đề xuất 16 cải tiến (Section 5 & 6). Trong đó 14 khả thi cho WebProof, 2 ngoài phạm vi (CAPTCHA bypass, binary analysis).

### ĐÃ HOÀN THÀNH ✅

| # | Cải tiến | File | Tests | Ghi chú |
|---|----------|------|-------|---------|
| 1 | TLS/HSTS analysis nâng cao | `recon.py` | `test_recon.py` (5 tests) | `TLSInfo` mở rộng: cipher/key/issues, `_evaluate_tls_issues()`, `check_hsts()` |
| 2 | Deep path discovery | `recon.py` | `test_recon.py` | `DEEP_PATHS` wordlist, `discover_paths_deep()` với recursive link extraction |
| 3 | Performance metrics | `recon.py` | `test_recon.py` | `PerformanceMetrics` dataclass (Eq. 4 & 5), `measure_performance()` |
| 4 | Multi-layer response diff | `scanner.py` | `test_scanner.py` | `_response_changed()` upgraded: status code, content-length ratio, body similarity, HTML skeleton diff |
| 5 | Heuristic detection | `anomaly.py` | `test_anomaly.py` (18 tests) | Error/path/version/debug disclosure patterns, server header check |
| 6 | Anomaly detection | `anomaly.py` | `test_anomaly.py` | `ResponseProfile` với sigma-based anomaly detection (time/size/status) |
| 7 | Payload obfuscation | `evasion.py` | `test_evasion.py` (19 tests) | 6 transforms: double URL encode, unicode, hex, mixed case, SQL comment insertion, null byte |
| 8 | Real-time decoding | `scan_helpers.py` | `test_scan_helpers.py` (7 tests) | `decode_response()`: auto-decode URL/hex/base64 trong response body |
| 9 | Fuzz-testing | `fuzzer.py` | `test_fuzzer.py` (17 tests) | 6 mutation functions, `mutate()`, `fuzz_payloads()` |
| 10 | Traffic simulation | `http_client.py` | `test_traffic_sim.py` (12 tests) | UA rotation (10 agents), Accept-Language diversity (10 locales), jitter delay, `simulate_traffic` param |
| 11 | XXE chaining | `verifier.py` | `test_verifiers.py` (3 tests mới) | 4-stage: file read → SSRF via XXE → blind OOB → parameter entity OOB |
| 12 | Multi-step auth | `auth.py` + `models.py` | `test_auth.py` (5 tests mới) | OAuth2 authorization code flow, SSO redirect chain, AuthConfig mở rộng 6 field |
| 13 | AI threat analysis | `llm_interface.py` | `test_llm.py` (11 tests mới) | analyze_patterns, suggest_exploit_chains, correlate_severity cho cả NullLLM và OllamaLLM |
| 14 | Real-time monitoring | `dashboard/app.py` | `test_dashboard.py` (6 tests mới) | EventBus + SSE `/api/events` endpoint, event publish trong scan flow |

### TẤT CẢ 14 IMPROVEMENTS ĐÃ HOÀN THÀNH ✅

---

## 5. CHI TIẾT CÁC IMPROVEMENT ĐÃ HOÀN THÀNH (#10-#14)

### #10 — Traffic Simulation (`http_client.py`)
- 10 User-Agent strings (Chrome/Firefox/Safari/Edge, desktop+mobile)
- 10 Accept-Language locales
- `simulate_traffic: bool` param trên `ScopeGuard.__init__()`, default False
- Jitter delay với `jitter_range` tuple — multiply lên wait time
- Tự rotate UA + Accept-Language trong `_send()`, tôn trọng explicit headers

### #11 — XXE Chaining (`verifier.py`)
- 4-stage oracle: (1) file read entity → (2) SSRF via XXE (cloud metadata, localhost) → (3) blind OOB general entity → (4) blind OOB parameter entity (`%xxe;`)
- Mỗi stage dừng sớm khi đã verified

### #12 — Multi-step Auth (`auth.py` + `models.py`)
- `_login_oauth2()`: GET authorize → extract code từ redirect/URL/body → POST token endpoint → lấy access_token
- `_login_sso()`: ScopeGuard auto-follow redirect chain, thu thập cookies + optional JSON token
- 6 field mới trong `AuthConfig`: `oauth_authorize_url`, `oauth_token_url`, `oauth_client_id`, `oauth_client_secret`, `oauth_redirect_uri`, `oauth_scope`

### #13 — AI Threat Analysis (`llm_interface.py`)
- `analyze_patterns()`: phân tích cluster, hotspot, missing defenses — trả JSON
- `suggest_exploit_chains()`: đề xuất exploit chain (XSS+CSRF, SQLi+IDOR, etc.) — trả JSON array
- `correlate_severity()`: đánh giá lại severity khi kết hợp findings — trả JSON array
- Cả 3 method có fallback khi JSON parse thất bại, và empty input → empty result
- NullLLM cũng implement cả 3 (trả empty)

### #14 — Real-time Monitoring (`dashboard/app.py`)
- `EventBus` class: thread-safe pub/sub với queue-per-subscriber
- SSE endpoint `/api/events`: `text/event-stream`, keepalive mỗi 30s, auto-cleanup dead subscribers
- Event types: `scan_started`, `scan_progress`, `finding_new`, `scan_completed`, `scan_error`, `scan_stopped`
- Events được publish trong `_run_scan()` tại mỗi phase transition

---

## 6. 13 BUG/INTEGRATION FIX ĐÃ SỬA (2026-12-18)

| # | Vấn đề | File sửa | Mức |
|---|--------|----------|-----|
| 1 | evasion.py chưa tích hợp vào pipeline | `scanner.py` — `_apply_evasion()` mở rộng probe lists | Nghiêm trọng |
| 2 | fuzzer.py chưa tích hợp vào pipeline | `scanner.py` — `_apply_fuzzer()` mở rộng probe lists | Nghiêm trọng |
| 3 | anomaly.py chưa tích hợp vào pipeline | `scanner.py` — `_detect_heuristics()` chạy per-URL | Nghiêm trọng |
| 4 | LLM threat analysis chưa gọi | `reporter.py` — gọi analyze_patterns/suggest_exploit_chains/correlate_severity | Nghiêm trọng |
| 5 | SSE thiếu frontend JS | `scan.html` — thêm EventSource kết nối `/api/events` | Nghiêm trọng |
| 6 | simulate_traffic luôn tắt | `engine.py` — auto bật khi scan_mode=="full" | Trung bình |
| 7 | EventBus xóa subscriber khi queue đầy | `app.py` — drop oldest message, giữ subscriber | Trung bình |
| 8 | recon.py bypass rate limiting | `recon.py` — thêm delay cho discover_paths | Trung bình |
| 9 | XXE verifier chỉ test Linux paths | `verifier.py` — thêm Windows paths | Nhỏ |
| 10 | `decode_response()` viết xong nhưng không gọi | `scanner.py` — tích hợp vào `_detect_sqli`, `_detect_cmdi`, `_detect_path_traversal`, `_detect_lfi` | Nghiêm trọng |
| 11 | `ResponseProfile` viết xong nhưng không gọi | `scanner.py` — tích hợp vào `_baseline()` + `find_candidates()` anomaly detection | Nghiêm trọng |
| 12 | `suggest_payloads()` LLM không gọi khi scan | `scanner.py` — `_detect_with_llm()` gọi khi standard probe không tìm được finding, engine.py truyền LLM adapter | Nghiêm trọng |
| 13 | `discover_paths_deep()` không gọi | `recon.py` — thêm `deep` param vào `recon()`, engine.py truyền `deep=True` khi full mode | Trung bình |

**Kích hoạt tự động theo scan_mode:**
- `full`: evasion=True, fuzzer=True, simulate_traffic=True, deep_recon=True, LLM=True (nếu use_llm config)
- `safe`/`passive`: evasion=False, fuzzer=False, simulate_traffic=False, deep_recon=False

**Test: 323 passed** (giữ nguyên, 0 regressions)

---

## 6b. 5 SCAN MODES ĐÃ HOÀN THÀNH ✅

| Feature | passive | safe | moderate | full | aggressive |
|---------|:-------:|:----:|:--------:|:----:|:----------:|
| Heuristic (passive scan) | ✅ | ✅ | ✅ | ✅ | ✅ |
| Active probes (payload) | ❌ | ✅ | ✅ | ✅ | ✅ |
| Evasion (WAF bypass) | ❌ | ❌ | ✅ | ✅ | ✅ |
| Fuzzer (mutation) | ❌ | ❌ | ❌ | ✅ | ✅ |
| Deep recon | ❌ | ❌ | ❌ | ✅ | ✅ |
| LLM detector | ❌ | ❌ | ❌ | ✅ | ✅ |
| OOB listener | ❌ | ❌ | ❌ | ✅ | ✅ |
| Traffic simulation | ❌ | ❌ | ❌ | ✅ | ✅ |
| Time-based blind | ❌ | ❌ | ❌ | ✅ | ✅ |
| Evasion depth | — | — | 5 | 5 | **10** |
| Fuzzer depth | — | — | — | 3 | **5** |
| Time delay (s) | — | — | — | 2.0 | **3.0** |
| Time/boolean reps | — | — | — | 2 | **3** |

- Mode mapping tập trung trong `engine.py:_MODE_FLAGS`
- `ScanConfig.__post_init__()` validate scan_mode hợp lệ
- Detector hỗ trợ `passive_only`, `evasion_depth`, `fuzzer_depth`
- Verifier hỗ trợ `time_delay` lên đến 5s cho aggressive

**Test: 331 passed** (+8 test mới cho scan modes)

**End-to-end test** với Docker stack (DVWA + ZAP + WebProof) — sau khi code quality ổn.

---

## 6c. 6 CẢI TIẾN UI/REPORT ĐÃ HOÀN THÀNH ✅

| # | Cải tiến | File | Mô tả |
|---|----------|------|-------|
| 1 | 5-mode selector | `scan.html` | 5 nút chọn mode (passive/safe/moderate/full/aggressive) thay vì 3 |
| 2 | Mode tooltip | `scan.html` | Hover/click hiện bảng feature bật/tắt cho từng mode, JS `MODE_INFO` |
| 3 | Scan metadata trong report | `engine.py`, `reporter.py`, `models.py` | `scan_metadata` + `recon_summary` ghi vào ScanResult → JSON/HTML report |
| 4 | Recon summary panel | `index.html` | Hiện IPs, ports, services, paths, cookies, TLS, technologies, performance |
| 5 | Coverage indicator | `index.html`, `reporter.py` | Thanh progress enabled_checks/total, feature cards bật/tắt |
| 6 | Compare mode | `app.py`, `compare.html`, `base.html` | So sánh 2 lần scan: metadata, findings diff, feature diff. Navbar link |

**Vượt bài báo gốc**: Bài báo không có dashboard. WebProof có Chart.js, SSE real-time, interactive finding tables, 5-mode selector, compare mode — tất cả là cải tiến vượt bài báo.

**Test: 331 passed** (0 regressions)

---

## 7. CÁCH CHẠY TEST

```bash
# Chạy full test suite
pytest tests/ -v

# Chạy test cho module cụ thể
pytest tests/test_anomaly.py -v
pytest tests/test_evasion.py -v
pytest tests/test_scan_helpers.py -v
pytest tests/test_fuzzer.py -v

# Chạy với coverage
pytest tests/ --cov=webproof --cov-report=term-missing
```

**Lưu ý**: Một số test cần mock httpx/network. Không có test nào gọi target thật.

---

## 8. QUY TẮC KHI TIẾP TỤC CÔNG VIỆC

1. **Đọc `CLAUDE.md`, `docs/02-kien-truc-he-thong.md` và `docs/14-nhat-ky-loi-va-sua.md` trước** khi làm bất cứ gì. Mục "Lưu ý tránh đè" trong `14` là bắt buộc trước khi sửa `verifier.py`/`http_client.py`.
2. **Mỗi improvement làm chậm và chắc** — code xong, viết test, chạy test riêng, chạy full suite.
3. **Không breaking change** — thêm parameter optional với default giữ hành vi cũ.
4. **Safety filter** — mọi payload mới phải qua `webproof/payloads.py:safety_filter()`.
5. **Scope guard** — mọi HTTP request ra ngoài phải qua `ScopeGuard`.
6. **Test count** — đảm bảo không giảm so với lần chạy trước (**949 test**, 27/12/2026).
7. **Tiếng Việt** — giao tiếp với người dùng (Hiệp) bằng tiếng Việt. Code comment và docstring có thể tiếng Việt hoặc Anh.

---

## 9. THỨ TỰ ƯU TIÊN

```
**14 cải tiến đã hoàn thành.** Bước tiếp theo → Mở rộng scan modes
```

Bước tiếp theo:
1. **End-to-end test** — Docker stack (DVWA + ZAP + WebProof), quét thực tế
2. **UI polish** — responsive, accessibility, error states
3. **Documentation** — cập nhật docs/ cho các cải tiến mới
