# WebProof — Kiến trúc hệ thống

> Sơ đồ: [so-do-kien-truc.png](so-do-kien-truc.png) (nguồn sửa được: `so-do-kien-truc.src.html`, mở bằng Chrome).
> Sơ đồ chia 4 tầng: Thu thập → Phát hiện → **Xác minh** → Báo cáo, LLM đứng ngoài và chỉ hỗ trợ. Sơ đồ không ghi trạng thái code; module nào đã có, có một phần hay cần làm thì xem bảng ở mục 2.

---

## 1. Ba nguyên tắc thiết kế (nói được 3 câu này là giám khảo hiểu kiến trúc)

1. **Tách Phát hiện và Xác minh.** Detector được phép nhạy và sai; Verifier phải chặt và có bằng chứng. Không module nào vừa đoán vừa tự kết luận.
2. **LLM đề xuất, oracle phán quyết.** LLM chỉ đẻ payload và viết văn báo cáo. Trạng thái `verified` chỉ được gán bởi oracle xác định trong Verifier.
3. **Mọi request đi qua một cửa.** HTTP Client + Scope Guard là chỗ duy nhất gửi request ra ngoài, nên kiểm soát phạm vi, tốc độ và log được ở một chỗ.

---

## 2. Thành phần và giao diện (interface) giữa module

| # | Module | Vào | Ra | Hàm chính | Trạng thái |
|---|---|---|---|---|---|
| 0 | Cấu hình quét | file YAML / tham số CLI | `ScanConfig` | — | Một phần (mới có tham số CLI) |
| 1 | Auth/Session | `ScanConfig.login` | `Session` (cookie, CSRF) | `login() -> Session`, `refresh_csrf(form)` | **Cần làm** (đang cứng trong `scan_dvwa.py`) |
| 2 | Crawler | URL gốc, `Session` | `list[InjectionPoint]` | `crawl(base_url)` | Có (cổ điển); cần headless cho SPA |
| 3 | Detector | `InjectionPoint` | `list[Finding]` trạng thái `suspected` | `find_candidates(ip)` | Có: SQLi error-based, XSS reflected |
| 4 | **Verifier** | `Finding`, `InjectionPoint` | verdict + `Finding.verification` (evidence) | `verify(finding, ip) -> "verified"\|"unconfirmed"\|"refuted"` | Có một phần: UNION marker, boolean. Cần: time, browser exec, OOB |
| 5 | Reporter | `ScanResult` | `results.json`, báo cáo cho Dev | `to_dict()`, `write_report(finding)` | Một phần: có JSON, `write_report` chưa được gọi trong engine |
| 6 | Dashboard | `results.json` | trang HTML | Flask route `/` | Có |
| 7 | Payload Generator | ngữ cảnh (đoạn HTML, lỗi DB, payload đã thử) | `list[str]` payload đã lọc an toàn | `suggest_payloads(context)` | Tĩnh có; LLM adapter + safety filter **cần làm** |
| 8 | HTTP Client + Scope Guard | method, url, params | `(response, elapsed)` | `request(...)` | Client có; guard **cần làm** |
| 9 | Recon | domain/IP đích | danh sách URL web (port, subdomain, SSL) | `recon(target)` | **Cần làm** (ưu tiên thấp) |
| 10 | ZAP adapter | URL đích | `list[Finding]` suspected từ alert ZAP | `zap_candidates(url)` | **Cần làm** |
| — | OOB Listener | callback DNS/HTTP từ đích | sự kiện "nonce X đã gọi về" | `wait_for(nonce, timeout)` | **Cần làm** (pha sau, ưu tiên thấp) |

**Kiểu dữ liệu dùng chung** (`models.py`, đã có):
- `InjectionPoint(url, method, param, params)`: một tham số của một request.
- `Finding(vuln_type, subtype, url, method, param, payload, status, severity, evidence, verification, detected_at)`.
- `ScanResult(target, ..., findings)` kèm `summary` đếm verified/suspected.
- **Cần thêm:** danh sách `refuted` vào `ScanResult` (hiện `run_scan.py` tự chèn `refuted_candidates` vào JSON từ `Engine.refuted`, nên mỗi script quét phải nhớ làm lại; đưa vào model cho chuẩn), và `ScanConfig`.

---

## 2b. Chia việc 20 mục: WebProof làm sâu, ZAP quét bề mặt (không chồng lấn)

**Nguyên tắc (giữ đúng logic "hybrid" của Kaya, mục 1.2):** ZAP chỉ để **quét rộng, bề mặt**. Mục nào **cần sâu** thì WebProof tự làm, từ phát hiện đến xác minh.

**Thế nào là "cần sâu":** mục đó là lỗi chèn/khai thác có tác động cao, chỉ khẳng định được bằng PoC, và scanner quét bề mặt hay báo nhầm. Ngược lại, **"bề mặt"** là những mục nhìn response là kết luận được (header, cấu hình, phiên bản), hoặc tác động thấp.

| Nhóm | Mục | Ai làm |
|---|---|---|
| **WebProof làm sâu, bán kết** (2) | SQLi, XSS | Detector + Verifier của WebProof |
| **WebProof làm sâu, sau bán kết** (9) | Command Injection, Directory Traversal, LFI, RFI (đúng nhóm Kaya giao cho script) · SSTI, XXE (cùng kiểu chèn) · IDOR, Broken Auth, Session Fixation (cần module Auth) | Plugin riêng của WebProof |
| **ZAP quét bề mặt** (8) | Security headers, Directory listing, Vulnerable JS library, Error disclosure, CSRF (thiếu token), Open redirect, CRLF, Buffer Overflow (chỉ tín hiệu) | ZAP. Kết quả là quan sát trực tiếp, hoặc giữ `suspected` |
| **Recon** (1) | Port Scanning | Nmap |
| **Loại** | Privilege Escalation (phần web chuyển sang IDOR dọc), MitM (phần web chuyển sang security headers/TLS), DoS | Không làm |

**Không chồng lấn:**
- Mục nào thuộc WebProof thì **tắt** rule tương ứng của ZAP trong scan policy (`ascan.disable_scanners`). Ví dụ tắt SQLi 40018/400xx và XSS 40012/40014/40026.
- **Giai đoạn chuyển tiếp:** 9 mục "sau bán kết" tạm thời vẫn để ZAP quét và ghi nhãn "chưa xác minh". Khi plugin WebProof cho mục nào xong thì tắt rule ZAP của mục đó. Nhờ vậy lúc nào cũng chỉ có **một** bên làm một mục.
- Chỉ crawl một lần: ZAP spider crawl, WebProof lấy danh sách điểm chèn từ đó.
- Baseline "ZAP bật đủ rule" chạy riêng, chỉ để đo so sánh.

**So với Kaya:** cùng logic chia, nhưng sửa 3 chỗ. (1) Mục giao cho script thì phải có thuật toán và oracle thật, không phải chỉ một công thức ký hiệu. (2) Không giao cho ZAP những thứ ZAP không có rule (PrivEsc, MitM). (3) Bổ sung 7 mục theo OWASP 2025.

---

## 3. Luồng dữ liệu cho một điểm chèn

```
Crawler ──InjectionPoint──▶ Detector
                              │ gửi probe rẻ ( '  "  marker )
                              ▼
                     có tín hiệu? ── không ──▶ bỏ qua
                              │ có
                              ▼ Finding(suspected)
                           Verifier
                              │ lấy payload: tĩnh (+ LLM đề xuất, qua Safety Filter)
                              │ chạy lần lượt các oracle hợp với lớp lỗi
                              ▼
          ┌───────────────────┼────────────────────┐
   oracle khẳng định    chỉ có tín hiệu cũ     oracle phủ nhận
   (marker/vi sai/       (vd error-based mà      (vd payload bị
    thực thi/callback)    PoC không ra)           escape)
          ▼                   ▼                    ▼
      verified           unconfirmed            refuted
   (báo + evidence)    (báo "suspected")    (không báo, đếm FP đã lọc)
          └──────────────► Reporter ──► results.json ──► Dashboard
```

**Thứ tự oracle trong Verifier** (mạnh và rẻ trước):
- SQLi: UNION + marker → boolean vi sai → time-based thống kê → OOB.
- XSS: browser exec (headless, payload ghi nonce vào `window`) → nếu không chạy và bị escape thì `refuted`, nếu không chạy mà không escape (CSP, textarea…) thì `unconfirmed`.

---

## 4. Điều cần sửa trong code hiện tại để khớp kiến trúc này

Ngắn gọn, chi tiết lý do đã nằm ở `01-kien-thuc-nen.md` mục 7:

1. XSS verifier: thay check "raw trong HTML" bằng browser exec. **Đây là lỗ lớn nhất**, vì nó nằm ngay trong module novelty.
2. Boolean oracle: so độ tương đồng nội dung thay vì ngưỡng độ dài cứng.
3. Bỏ signature `"loi truy van"` khỏi `payloads.py`.
4. Tách Auth/Session ra module, để DVWA cũng đi qua crawler thật.
5. Thêm Scope Guard vào `HttpClient`.
6. Đưa `refuted` vào `ScanResult.to_dict()` thay vì để từng script tự chèn.

---

## 5. Câu hỏi mở (tao chưa quyết thay mày)

- ~~Phạm vi lớp lỗi cho bán kết~~ **ĐÃ CHỐT (16/12): chỉ SQLi + XSS, làm thật sâu** (XSS browser exec, SQLi time-based, đo precision/recall trên OWASP Benchmark cho 2 lớp này).
- **LLM dùng gì:** API (Claude/GPT, mạnh, tốn tiền, dữ liệu ra ngoài) hay local (Ollama, yếu hơn, demo offline được). Ảnh hưởng tới Safety Filter và chi phí demo.
- **Benchmark đo:** OWASP Benchmark là Java, nặng nhưng có nhãn chuẩn; có thể chỉ chạy tập con SQLi + XSS.
