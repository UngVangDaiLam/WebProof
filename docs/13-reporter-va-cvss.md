# Reporter và chấm điểm CVSS

> Reporter là khâu cuối: biến `ScanResult` thành báo cáo Dev/khách hàng đọc được. Hai việc chính: **chấm CVSS đúng chuẩn** và **viết mô tả + cách sửa** (chỗ LLM phát huy).
> Nguyên tắc: chỉ chấm điểm và viết báo cáo đầy đủ cho finding **`verified`** (và `observed`); `suspected` để riêng, ghi rõ "cần người xem", không chấm điểm chắc như thật.

---

## 1. Kế thừa gì từ Kaya, bỏ gì
Phải phân biệt 2 thứ trong bài Kaya, vì chúng không giống nhau:

**(a) Điểm CVSS theo loại lỗi — CÓ kế thừa.** Table 1 của Kaya liệt kê dải điểm CVSS thật theo từng CWE: CWE-89 SQLi 7.5–9.0, CWE-79 XSS 4.3–6.1, CWE-22 Path Traversal 7.0–9.0, CWE-287 Auth 7.0–9.0... Đây là giá trị CVSS v3.1 chuẩn, không phải Kaya bịa. Chính các số này WebProof kế thừa — bảng vector ở mục 2.1 dưới đây đúng là cụ thể hoá Table 1 thành vector để tính ra con số chính xác.

**(b) Cách Algorithm 4 "tính" điểm lúc chạy — KHÔNG kế thừa.** Algorithm 4 không dùng vector CVSS. Nó lấy nhãn risk Low/Medium/High (do ZAP gán) → map sang dải `[1-3]/[4-6]/[7-10]` → rồi nội suy theo số lần lỗi xuất hiện: `S = Min + (C−1)/MRP × (Max−Min)`, với `C` = occurrence count, `MRP` = "Maximum Risk Probability" **không định nghĩa ở đâu trong bài** (đã rà cả bài). Nội suy điểm theo *số lần xuất hiện* không có trong bất kỳ bản CVSS nào — CVSS chấm mức nghiêm trọng của 1 lỗ, không chấm theo tần suất. Hệ quả cụ thể: Algorithm 4 không tái tạo được Table 1 — XSS ở Table 1 là 4.3–6.1 nhưng Table 8 (kết quả) in 9.7.

**Tóm lại:** WebProof giữ phần giá trị CVSS v3.1 theo loại lỗi (giống Table 1), chỉ thay cách tính runtime: tính thẳng từ **vector** bằng công thức FIRST, bỏ nội suy theo occurrence count. Cùng một loại lỗi thì điểm giống nhau dù gặp 1 hay 100 lần (tần suất là số liệu riêng, không phải mức nghiêm trọng).

---

## 2. CVSS v3.1 — chấm thế nào
Điểm Base tính từ 8 metric, mỗi cái chọn một giá trị:
- **AV** (Attack Vector): N(network)/A/L/P
- **AC** (Attack Complexity): L/H
- **PR** (Privileges Required): N/L/H
- **UI** (User Interaction): N/R
- **S** (Scope): U(unchanged)/C(changed)
- **C, I, A** (Confidentiality/Integrity/Availability impact): N/L/H

Từ vector ra điểm 0.0–10.0 bằng **công thức chuẩn của FIRST** (dùng thư viện `cvss` của Python, không tự tính tay). Mức:
| Điểm | Mức |
|---|---|
| 0.0 | None |
| 0.1–3.9 | Low |
| 4.0–6.9 | Medium |
| 7.0–8.9 | High |
| 9.0–10.0 | Critical |

### 2.1 Vector khởi điểm theo loại lỗi (template, chỉnh theo ngữ cảnh)
Mỗi loại có một vector mặc định; pentester chỉnh lại theo tình huống thật (vd lỗi sau đăng nhập thì PR:L).

| Lỗi | Vector CVSS 3.1 | Điểm | Mức |
|---|---|---|---|
| SQL Injection | `AV:N/AC:L/PR:N/UI:N/S:N/C:H/I:H/A:H` | 9.8 | Critical |
| Command Injection | `AV:N/AC:L/PR:N/UI:N/S:N/C:H/I:H/A:H` | 9.8 | Critical |
| SSTI (dẫn RCE) | `AV:N/AC:L/PR:N/UI:N/S:N/C:H/I:H/A:H` | 9.8 | Critical |
| XXE | `AV:N/AC:L/PR:N/UI:N/S:N/C:H/I:N/A:N` | 7.5 | High |
| Path Traversal / LFI | `AV:N/AC:L/PR:N/UI:N/S:N/C:H/I:N/A:N` | 7.5 | High |
| RFI | `AV:N/AC:L/PR:N/UI:N/S:N/C:H/I:H/A:H` | 9.8 | Critical |
| IDOR | `AV:N/AC:L/PR:L/UI:N/S:N/C:H/I:N/A:N` | 6.5 | Medium |
| Reflected XSS | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 | Medium |
| Stored XSS | `AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N` | 5.4 | Medium |
| Open Redirect | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N` | 4.7 | Medium |
| CSRF | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` | 4.3 | Medium |
| Session Fixation | `AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N` | 6.8 | Medium |
| Security headers thiếu | `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | 3.1 | Low |

> Con số là tra theo công thức FIRST với vector bên cạnh. Khi code, **đừng hard-code điểm**, hãy lưu **vector** rồi để thư viện tính ra điểm — vậy khi chỉnh vector thì điểm tự đúng.

### 2.2 Chỉ chấm cho finding đã verified
Chấm điểm một lỗi chưa chắc có thật là vô nghĩa (đúng lỗi của Kaya). Quy tắc:
- `verified` → chấm CVSS đầy đủ, đưa vào danh sách ưu tiên sửa.
- `observed` (mục bề mặt) → chấm theo template, thường Low/Medium.
- `suspected` → **không** chấm điểm chắc; ghi "chưa xác minh, cần người xem".

### 2.3 Nhánh ZAP (quét trang con) chấm CVSS thế nào — và điểm rời rạc của Kaya
Nhận xét quan trọng: trong bài Kaya, Algorithm 4 **chỉ chạy được cho nhánh ZAP**, không cho nhánh script. Lý do:
- Algorithm 4 cần `Risk Level R` làm đầu vào. Nhãn risk Low/Medium/High này do **ZAP gán** (Algorithm 3 bước 6: "Categorize alert by risk level"). Cuối mục 3.5 bài cũng tự nói CVSS "uses data obtained from the ZAP tool".
- Nhánh script tự viết (Algorithm 1 SQLi, Algorithm 2 XSS) **chỉ log "có lỗ/không"**, không gán risk level, không có occurrence count kiểu ZAP → không có đầu vào cho Algorithm 4.
- ⇒ Đây là một chỗ **rời rạc** của Kaya: 2 nhánh phát hiện nhưng chỉ 1 nhánh (ZAP) được chấm điểm. Lỗi SQLi/XSS do script tìm ra thực ra không đi qua công thức CVSS nào trong bài.

**WebProof làm khác — cả 2 nhánh về chung một cách chấm:**
- Điểm CVSS **không lấy từ risk label**, mà từ **loại lỗi → vector** (bảng 2.1). Loại lỗi thì cả nhánh verified (script sâu) lẫn nhánh observed (ZAP) đều biết (ZAP cho CWE ID).
- Nhánh **ZAP observed**: ZAP core **không xuất CVSS** (chỉ có risk 0–3, confidence, CWE). WebProof map `CWE → vector mặc định` trong bảng 2.1 để ra điểm, nhưng **gắn nhãn `observed`** và ghi "chưa xác minh" — điểm chỉ là ước lượng theo loại, confidence thấp hơn.
- Nhánh **verified**: biết loại + ngữ cảnh thật → chỉnh vector → điểm chắc, đưa vào danh sách ưu tiên sửa.
- Nhờ vậy điểm không phụ thuộc nhánh nào tìm ra, mà phụ thuộc **đã xác minh hay chưa** (trạng thái finding) — thống nhất, không rời như Kaya.

---

## 3. Nội dung báo cáo mỗi lỗi
Mỗi finding trong báo cáo có đủ:
1. **Tiêu đề + loại + mức** (CVSS điểm + vector).
2. **Vị trí:** URL, method, tham số.
3. **Trạng thái:** verified / observed / suspected, kèm **bằng chứng** (`verification.proof`).
4. **PoC tái hiện được:** request thô (method, URL, header, body) để Dev tự chạy lại.
5. **Tác động:** giải thích hậu quả theo ngữ cảnh app.
6. **Cách sửa:** cụ thể theo stack (vd "dùng prepared statement với thư viện X", "escape output theo ngữ cảnh Y").
7. **Tham chiếu:** CWE, OWASP WSTG, link tài liệu.

Mục 5 và 6 là **chỗ LLM viết** (xem mục 4). Mục 1–4, 7 sinh tự động từ `Finding`.

---

## 4. LLM trong Reporter (Ollama)
- **Đầu vào:** chỉ dữ liệu của finding **đã verified** (loại lỗi, vị trí, evidence, stack phát hiện được). **Không** đưa toàn bộ trang hay dữ liệu nhạy cảm vào prompt.
- **Việc của LLM:** viết đoạn *tác động* và *cách sửa* bằng văn xuôi, theo đúng ngôn ngữ/framework của target.
- **Ranh giới:** LLM **không** quyết định lỗi có thật hay không (oracle đã quyết), **không** tự chấm CVSS (công thức FIRST chấm). LLM chỉ diễn giải.
- **An toàn:** chạy **local bằng Ollama** nên dữ liệu khách không ra ngoài — lợi thế thực tế. Nếu tắt LLM thì Reporter dùng template rule-based có sẵn (như `NullLLM` ở prototype).

---

## 5. Định dạng xuất
| Định dạng | Khi nào | Trạng thái |
|---|---|---|
| `results.json` | luôn luôn, máy đọc, nguồn cho mọi thứ khác | có (prototype) |
| HTML dashboard | xem nhanh, chụp ảnh demo | có (prototype) |
| PDF | gửi khách/thầy | pha sau |
| SARIF | nhét vào GitHub/GitLab security, CI/CD | pha sau |

Thiết kế Reporter **tách phần sinh dữ liệu khỏi phần render**: `to_dict()` ra cấu trúc chung, mỗi định dạng là một renderer đọc cấu trúc đó. Nhờ vậy thêm PDF/SARIF sau không phải sửa lõi.

---

## 6. `results.json` — schema (mở rộng từ prototype)
```json
{
  "target": "...",
  "started_at": "...", "finished_at": "...", "duration_sec": 0,
  "urls_crawled": 0, "injection_points": 0, "requests_sent": 0,
  "findings": [
    {
      "vuln_type": "SQL Injection",
      "subtype": "union-based",
      "check_id": "sqli",
      "url": "...", "method": "GET", "param": "id",
      "payload": "...",
      "status": "verified",
      "cvss": {"score": 9.8, "severity": "Critical",
               "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:N/C:H/I:H/A:H"},
      "evidence": "...",
      "verification": {"method": "...", "proof": "...", "oracle": "union-marker"},
      "poc": {"method": "GET", "url": "...", "headers": {}, "body": null},
      "impact": "<LLM viết>",
      "remediation": "<LLM viết>",
      "refs": {"cwe": "CWE-89", "wstg": "WSTG-INPV-05"},
      "source": "script",
      "detected_at": "..."
    }
  ],
  "refuted": [ {"vuln_type": "...", "param": "...", "url": "...", "reason": "..."} ],
  "summary": {
    "total": 0, "verified": 0, "suspected": 0, "observed": 0,
    "false_positives_filtered": 0,
    "by_severity": {}, "by_type": {}
  }
}
```

> `false_positives_filtered` = số ứng viên bị Verifier bác (`refuted`). Đây là **con số bán hàng của đề tài**: "WebProof đã lọc N false positive". Phải đưa lên dashboard và báo cáo.
