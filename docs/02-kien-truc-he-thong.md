# WebProof — Kiến trúc hệ thống

> **Tài liệu kiến trúc chính thức.** Đọc file này là hiểu được toàn bộ hệ thống mà không cần mở file khác.
> Mọi sơ đồ trong đây viết bằng **Mermaid** — GitHub, VS Code và hầu hết trình đọc Markdown tự vẽ ra hình.
>
> | | |
> |---|---|
> | **Tên hệ thống** | WebProof — Công cụ kiểm thử xâm nhập web tự động có tầng xác minh |
> | **Tác giả** | Hồ Đắc Hiệp — MSSV 2380600634 |
> | **Nền tảng** | Python 3.12 · httpx (HTTP/2) · OWASP ZAP · Selenium/Chromium · Ollama · Flask · SQLite · Docker |
> | **Quy mô mã** | 28 module · ~10.580 dòng · 50 tệp kiểm thử · 943 test (toàn bộ PASS) |
> | **Phạm vi kiểm thử** | 22 bộ dò · 19 oracle xác minh · 22 tệp payload (3.367 mẫu) · 5 chế độ quét |
> | **Cập nhật** | 27/12/2026 — kiến trúc đã chốt, giai đoạn hiện tại là sửa lỗi |

---

## Mục lục

1. [Vấn đề và ý tưởng giải quyết](#1-vấn-đề-và-ý-tưởng-giải-quyết)
2. [Ba nguyên tắc thiết kế](#2-ba-nguyên-tắc-thiết-kế)
3. [Sơ đồ tổng thể — toàn cảnh một lần quét](#3-sơ-đồ-tổng-thể--toàn-cảnh-một-lần-quét)
4. [Sơ đồ triển khai — phần mềm chạy ở đâu](#4-sơ-đồ-triển-khai--phần-mềm-chạy-ở-đâu)
5. [Sơ đồ phân lớp mã nguồn](#5-sơ-đồ-phân-lớp-mã-nguồn)
6. [Chi tiết Tầng ① — Thu thập bề mặt tấn công](#6-chi-tiết-tầng--thu-thập-bề-mặt-tấn-công)
7. [Chi tiết Tầng ② — Phát hiện](#7-chi-tiết-tầng--phát-hiện)
8. [Chi tiết Tầng ③ — Xác minh (lõi đề tài)](#8-chi-tiết-tầng--xác-minh-lõi-đề-tài)
9. [Chi tiết Tầng ④ — Báo cáo](#9-chi-tiết-tầng--báo-cáo)
10. [Cổng ra mạng — ScopeGuard](#10-cổng-ra-mạng--scopeguard)
11. [Mô hình dữ liệu trong bộ nhớ](#11-mô-hình-dữ-liệu-trong-bộ-nhớ)
12. [Sơ đồ ERD — cơ sở dữ liệu](#12-sơ-đồ-erd--cơ-sở-dữ-liệu)
13. [Vòng đời một phát hiện](#13-vòng-đời-một-phát-hiện)
14. [Ranh giới an toàn](#14-ranh-giới-an-toàn)
15. [Bảng tra nhanh](#15-bảng-tra-nhanh)

---

## 1. Vấn đề và ý tưởng giải quyết

### Vấn đề

Công cụ quét bảo mật web thông thường chạy **một bước**: thấy dấu hiệu lạ là kết luận "có lỗ hổng". Hệ quả là **báo động giả** (false positive) rất nhiều - người kiểm thử phải ngồi xác minh tay lại từng mục, mất đi phần lớn giá trị của việc tự động hoá.

Bài báo gốc mà đề tài phản biện (*Kaya et al., 2026, Expert Systems With Applications*) mắc đúng lỗi này: kết luận SQL injection chỉ dựa trên việc máy chủ trả về mã HTTP 200, và không có bước xác minh nào.

### Ý tưởng của WebProof

Tách làm **hai bước độc lập**, do hai module khác nhau đảm nhiệm:

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart LR
    A["<b>Bề mặt tấn công</b><br/>URL + tham số"]:::plain
    B["<b>① DETECTOR</b><br/>Phát hiện<br/>được phép nhạy và sai"]:::t2
    C["<b>② VERIFIER</b><br/>Xác minh bằng oracle<br/>phải có bằng chứng"]:::t3
    D["<b>verified</b><br/>đưa vào báo cáo"]:::t4
    E["<b>unconfirmed</b><br/>ghi nhận, không kết luận"]:::plain

    A --> B
    B -->|"suspected"| C
    C -->|"chứng minh được"| D
    C -->|"chưa đủ cơ sở"| E

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef t4 fill:#34a85333,stroke:#34a853
```

**Oracle** là quy tắc phán quyết của bước xác minh. Nguyên tắc sống còn của nó:

> Bằng chứng phải là thứ **chỉ lỗ hổng thật mới tạo ra được** — không bao giờ là chính dữ liệu mình gửi vào.

Ví dụ với XSS: Detector chỉ thấy chuỗi nhập vào bị in lại trên trang (điều mà trang tìm kiếm nào cũng làm). Verifier thì mở **trình duyệt Chromium thật**, chạy trang đó, và kiểm tra xem mã JavaScript có **thực thi** hay không — việc mà chỉ engine JS mới làm được.

### Điểm mới, nói đúng mức

Xác minh tự động không mới tuyệt đối (công cụ thương mại Invicti đã làm, `sqlmap` làm cho riêng SQLi). Đóng góp của WebProof nằm ở:

1. **Mã nguồn mở, kiến trúc tách lớp Detector → Verifier**, oracle cắm thêm được cho nhiều lớp lỗi, cái gì không chứng minh được thì ghi `unconfirmed` chứ không im lặng bỏ, kèm bằng chứng đi theo từng phát hiện.
2. **LLM đề xuất, oracle phán quyết** — khác hẳn các add-on LLM để chính mô hình tự chấm đúng/sai.
3. **Đo bằng precision/recall trên benchmark có nhãn** — thứ bài báo gốc không làm.

---

## 2. Ba nguyên tắc thiết kế

Nói được ba câu này là nắm được kiến trúc:

| #     | Nguyên tắc                                                                                                                                        | Hệ quả trong mã nguồn                                                        |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- |
| **1** | **Tách Phát hiện khỏi Xác minh.** Detector được phép nhạy và sai; Verifier phải chặt và có bằng chứng. Không module nào vừa đoán vừa tự kết luận. | `scanner.py` chỉ sinh `suspected`; **chỉ** `verifier.py` được gán `verified` |
| **2** | **LLM đề xuất, oracle phán quyết.** LLM chỉ gợi ý payload và viết văn báo cáo, không bao giờ quyết định lỗi có thật hay không.                    | `llm_interface.py` không có đường nào ghi vào `Finding.status`               |
| **3** | **Mọi request đi qua một cửa.** Một chỗ duy nhất gửi gói tin ra ngoài → kiểm soát phạm vi, tốc độ và nhật ký tập trung.                           | `http_client.py::ScopeGuard`; không module nào tự mở `httpx.Client` riêng    |

---

## 3. Sơ đồ tổng thể — toàn cảnh một lần quét

Đây là sơ đồ quan trọng nhất. Mỗi tầng nhận đầu ra của tầng trước làm đầu vào.

> **Quy ước màu, dùng chung cho các sơ đồ luồng:** vàng = thu thập, xanh dương = phát hiện, đỏ = xác minh hoặc mục tiêu,
> xanh lá = kết quả và báo cáo, tím = LLM. Nét đứt = luồng phụ trợ.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    U["<b>Người dùng</b><br/>Dashboard :5001 hoặc CLI"]:::plain

    subgraph NET ["Vùng gửi request — mọi gói tin đi qua ScopeGuard"]
        T1["<b>① THU THẬP</b><br/>Recon · Auth · Crawler ZAP<br/><i>Có những chỗ nào để tấn công?</i>"]:::t1
        T2["<b>② PHÁT HIỆN</b><br/>22 bộ dò · ZAP thụ động · Heuristic<br/><i>Chỗ này có dấu hiệu lỗi không?</i>"]:::t2
        T3["<b>③ XÁC MINH ★</b><br/>19 oracle · Chromium · OOB Listener<br/><i>Lỗi đó có thật không?</i>"]:::t3
    end

    T4["<b>④ BÁO CÁO</b><br/>CVSS · PoC · JSON · HTML · SQLite<br/><i>Người sửa cần biết gì?</i>"]:::t4
    LLM["<b>LLM cục bộ</b><br/>Ollama qwen2.5:3b"]:::llm
    PL[("<b>Kho payload</b><br/>payloads/ · 22 tệp<br/>+ biến thể evasion, fuzzer")]:::plain

    U --->|"ScanConfig"| NET
    PL -->|"nạp trước khi dò"| T2
    T1 -->|"InjectionPoint"| T2
    T2 -->|"suspected"| T3
    T3 -->|"verified · unconfirmed"| T4
    T2 -->|"observed"| T4
    T2 -.->|"không thấy gì: xin gợi ý"| LLM
    LLM -.->|"trả payload, qua Safety Filter"| T2
    T4 -.->|"gửi kết quả sau xác minh"| LLM
    LLM -.->|"trả văn diễn giải"| T4

    style NET fill:none,stroke:#9aa0a6,stroke-width:2px

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t1 fill:#f9ab0033,stroke:#f9ab00
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef t4 fill:#34a85333,stroke:#34a853
    classDef llm fill:#a142f433,stroke:#a142f4
```

### Đọc sơ đồ này thế nào

| Tầng             | Câu hỏi nó trả lời               | Đầu vào → Đầu ra                                     |
| ---------------- | -------------------------------- | ---------------------------------------------------- |
| ① **Thu thập**   | Có những chỗ nào để tấn công?    | địa chỉ web → danh sách **điểm chèn**                |
| ② **Phát hiện**  | Chỗ này *có dấu hiệu* lỗi không? | điểm chèn → `suspected` / `observed`                 |
| ③ **Xác minh ★** | Lỗi đó *có thật* không?          | `suspected` → `verified` / `unconfirmed`             |
| ④ **Báo cáo**    | Người sửa cần biết gì?           | phát hiện → JSON + HTML + CSDL                       |

Ba chi tiết đáng chú ý:

- **Payload đến từ ba nguồn.** (1) Nguồn chính là kho `payloads/`, nạp một lần khi khởi tạo Detector, kèm biến thể evasion/fuzzer tuỳ chế độ quét. (2) LLM chỉ là nguồn dự phòng của tầng ②. (3) Tầng ③ thường tự dựng payload riêng kèm nonce để làm bằng chứng.
- **LLM nằm ngoài bốn tầng** (nét đứt), chỉ nối vào hai chỗ: gợi ý payload cho tầng ② và viết diễn giải cho tầng ④. Payload gợi ý quay về tầng ②, do **tầng ② gửi đi** chứ LLM không tự gửi. LLM **không** chạm vào việc kết luận lỗi. Điều kiện gọi LLM: xem mục 7. Ở tầng ④, LLM chỉ được gọi **sau khi xác minh xong**: tác hại và cách sửa chỉ viết cho phát hiện `verified`; bản tóm tắt điều hành nhận tối đa 15 phát hiện quan trọng nhất (`verified` trước, rồi tới điểm CVSS cao) kèm trạng thái của từng cái, nên có thể gồm cả `suspected`, `unconfirmed`, `observed`.
- **ScopeGuard bao quanh cả ba tầng đầu** (khung xám): mọi gói tin của Recon, Auth, Detector, Verifier đều phải đi qua nó.

### Không chồng lấn với ZAP

ZAP trong WebProof làm **hai vai** và **cố ý không làm** vai thứ ba:

|                                   | ZAP làm gì                                                           | Hàm                | Kết quả            |
| --------------------------------- | -------------------------------------------------------------------- | ------------------ | ------------------ |
| **Vai 1 — Thu thập**              | Spider thường + Client Spider (trình duyệt thật) liệt kê URL         | `crawl()`          | URL → điểm chèn    |
| **Vai 2 — Quét bề mặt thụ động**  | Đọc cảnh báo thụ động: thiếu header, thư viện lỗi thời, lộ thông tin | `surface_alerts()` | Finding `observed` |
| **KHÔNG làm — tấn công chủ động** | Rule active-scan của ZAP (SQLi, XSS…) bị **tắt**                     | `disable_rules()`  | —                  |

**Vì sao tắt phần tấn công của ZAP:** ZAP active-scan vừa dò vừa tự kết luận mà không có tầng oracle, nên sinh nhiều báo động giả — đúng thứ đề tài muốn khắc phục. Để nó tấn công song song sẽ (1) trùng việc với bộ dò WebProof, (2) đẻ ra kết quả không đi qua Verifier, phá vỡ nguyên tắc "chỉ oracle mới gán `verified`".

→ Ranh giới: **ZAP lo bề rộng (tìm URL, soi bề mặt), WebProof lo bề sâu (dò và chứng minh).**

---

## 4. Sơ đồ triển khai — phần mềm chạy ở đâu

Toàn hệ thống chạy bằng Docker trên một mạng riêng `webproof-net`, **không mở ra internet**.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    LT["<b>Laptop ở xa</b>"]:::plain

    subgraph PC ["Máy PC chạy quét — Windows 11 + WSL2 + Docker"]
        VOL[("<b>Thư mục gắn ngoài</b><br/>output/ · logs/ · payloads/")]:::plain
        subgraph NET ["Mạng Docker webproof-net — không mở ra internet"]
            WP["<b>webproof :5001</b><br/>Dashboard + Engine + Chromium<br/>8 nhân · 2 GB"]:::t2
            OL["<b>ollama :11434</b><br/>LLM qwen2.5:3b<br/>4 nhân · 4 GB · 1 GPU"]:::llm
            ZAP["<b>zap :8090</b><br/>OWASP ZAP 2.17<br/>4 nhân · 4 GB"]:::t1
            TG["<b>Lab mục tiêu</b><br/>dvwa :80 — PHP/MySQL<br/>bwapp :80 — PHP/MySQL<br/>juiceshop :3000 — Node.js"]:::t3
        end
    end

    LT -->|"Tailscale / RustDesk"| PC
    WP --- VOL
    WP -->|"sinh văn bản"| OL
    WP -->|"điều khiển crawl"| ZAP
    WP -->|"request kiểm thử"| TG
    ZAP -->|"duyệt trang"| TG

    style PC fill:none,stroke:#9aa0a6
    style NET fill:none,stroke:#9aa0a6

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef llm fill:#a142f433,stroke:#a142f4
    classDef t1 fill:#f9ab0033,stroke:#f9ab00
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
```

### Vì sao chia như vậy

| Container                      | Vai trò                                                             | Lý do tách riêng                                                                                              |
| ------------------------------ | ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `webproof`                     | Bộ não: giao diện + toàn bộ logic quét + trình duyệt cho oracle XSS | Là sản phẩm của đề tài                                                                                        |
| `zap`                          | Crawler và quét bề mặt                                              | Phần mềm bên thứ ba, nặng, chạy daemon riêng và nói chuyện qua REST API                                       |
| `ollama`                       | Mô hình ngôn ngữ cục bộ                                             | **Chạy trên máy nên dữ liệu của mục tiêu không rời khỏi máy** — điều kiện bắt buộc khi kiểm thử hệ thống thật |
| `dvwa` · `bwapp` · `juiceshop` | Ba lab mục tiêu, mỗi lab một kiểu web và một tập lỗ hổng khác nhau  | Kiểm tra công cụ chạy ổn định với nhiều kiểu web, không bám riêng một lab                                     |

> ⚠️ **Luật vàng khi vận hành:** ZAP, Ollama và ngữ cảnh ZAP tên `webproof` đều **dùng chung**, nên trên **cùng một stack chỉ được chạy 1 lượt quét tại 1 thời điểm**. Hai lượt quét cùng trỏ vào một ZAP sẽ phá kết quả của nhau.

---

## 5. Sơ đồ phân lớp mã nguồn

Sơ đồ ở mục 3 nói về *luồng xử lý*. Sơ đồ này nói về *cách mã nguồn được xếp lớp* — mỗi lớp chỉ gọi lớp ngay dưới nó.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    L1["<b>① GIAO DIỆN</b><br/>dashboard/app.py · run_scan.py"]:::plain
    L2["<b>② ĐIỀU PHỐI</b><br/>engine.py :: Engine.run"]:::t1
    L3["<b>③ XỬ LÝ</b><br/>recon · auth · zap_client<br/>scanner · verifier · reporter"]:::t2
    L4["<b>④ RA MẠNG</b><br/>http_client.py :: ScopeGuard"]:::guard
    L5[("<b>⑤ LƯU TRỮ</b><br/>db.py · output/")]:::t4
    TARGET(["Mục tiêu được phép quét"]):::t3
    MODELS["<b>models.py</b><br/>kiểu dữ liệu dùng chung"]:::note

    L1 --> L2 --> L3
    L3 --> L4 --> TARGET
    L3 --> L5
    MODELS -.->|"mọi lớp đều dùng"| L3

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t1 fill:#f9ab0033,stroke:#f9ab00
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef guard fill:#9aa0a633,stroke:#9aa0a6,stroke-width:2px
    classDef t4 fill:#34a85333,stroke:#34a853
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef note fill:#f57c0022,stroke:#f57c00,stroke-dasharray:5 5
```

| Lớp             | Tệp chính                         | Nhiệm vụ                                                                                                                                                                         |
| --------------- | --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ① **Giao diện** | `dashboard/app.py`, `run_scan.py` | Ba đường vào cùng một Engine: trang web Flask (cổng 5001), luồng SSE đẩy tiến trình thời gian thực, và CLI. Đầu ra chuẩn hoá về một `ScanConfig`.                                |
| ② **Điều phối** | `engine.py`                       | `Engine.run()` dựng từng giai đoạn đúng thứ tự, **cô lập lỗi từng khối** (recon hỏng không làm chết cả lần quét), ghi checkpoint sau mỗi điểm chèn để quét lại được từ chỗ dừng. |
| ③ **Xử lý**     | 6 khối nghiệp vụ                  | Chạy tuần tự theo bốn tầng ở mục 3.                                                                                                                                              |
| ④ **Ra mạng**   | `http_client.py`                  | `ScopeGuard` — xem mục 10.                                                                                                                                                       |
| ⑤ **Lưu trữ**   | `db.py`, `output/`                | SQLite giữ phần có cấu trúc; phần nặng để ở file. Sợi dây nối hai bên là trường `idx`.                                                                                           |

---

## 6. Chi tiết Tầng ① — Thu thập bề mặt tấn công

Tầng này trả lời: **"Có những chỗ nào để tấn công?"** Kết quả là danh sách **điểm chèn** (*injection point*) — mỗi điểm là **một tham số của một request**. Một trang có 2 ô nhập liệu thì tính là 2 điểm chèn.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    START(["Địa chỉ mục tiêu"]):::plain
    RECON["<b>Recon — recon.py</b><br/>• Quét cổng bằng socket<br/>• Đọc TLS, HSTS, cookie<br/>• Nhận diện công nghệ<br/>• Đọc robots.txt, sitemap.xml<br/>• Đoán đường dẫn ẩn"]:::t1L
    AUTH["<b>Auth — auth.py</b><br/>• Đăng nhập: form / JWT / Basic<br/>• Giữ cookie, làm mới CSRF<br/>• Tự đăng nhập lại<br/>• Tránh link đăng xuất và<br/>&nbsp;&nbsp;form đổi mật khẩu"]:::t2L
    REP(["Tầng ④ Báo cáo"]):::t4
    ZAP["<b>Crawler — zap_client.py</b><br/>• Spider: đọc HTML tĩnh<br/>• Client Spider: Firefox thật, chạy SPA<br/>• core.urls: gộp mọi URL tìm được"]:::t1L
    EX["<b>Trích điểm chèn — url_discovery.py</b><br/>• Tham số trên URL<br/>• Ô nhập trong form<br/>• Thân XML (XXE) và JSON (NoSQL)"]:::t1L
    OUT(["InjectionPoint → Tầng ②"]):::t2

    START -->|"trước đăng nhập"| RECON
    START --> AUTH
    RECON -->|"observed"| REP
    RECON -->|"URL mồi"| ZAP
    AUTH -->|"Session"| ZAP
    ZAP --> EX --> OUT

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t1L fill:#f9ab0033,stroke:#f9ab00,text-align:left
    classDef t2L fill:#4285f433,stroke:#4285f4,text-align:left
    classDef t4 fill:#34a85333,stroke:#34a853
    classDef t2 fill:#4285f433,stroke:#4285f4
```

URL mồi được `engine.py::_build_recon_seeds` nạp vào site tree của ZAP trước khi bò. Ví dụ phát hiện `observed` của Recon: cổng 3306 mở, HSTS sai.

### Vì sao cần cả Recon lẫn ZAP

Câu hỏi hay gặp: ZAP bò ra URL rồi, còn cần Recon làm gì? **Cần** — hai thứ sinh ra kết quả khác nhau:

|                                                   | Recon    | ZAP                                |
| ------------------------------------------------- | -------- | ---------------------------------- |
| Quét cổng, TLS, cookie, công nghệ                 | ✅        | ❌ ZAP chỉ nói HTTP, không làm được |
| Tìm đường dẫn **ẩn** (đoán path, robots, sitemap) | ✅        | ❌ crawler chỉ đi theo link có sẵn  |
| Bò sâu theo link                                  | gieo mồi | ✅ việc chính                       |

Hai việc Recon làm mà ZAP **không thể**:

1. **Phát hiện hạ tầng.** Trên lab bWAPP, Recon ra 2 phát hiện ZAP không bao giờ thấy: cổng MySQL 3306 mở ra mạng, và HSTS cấu hình sai.
2. **Tìm trang không có liên kết trỏ tới.** Crawler chỉ đi theo link nên không bao giờ tới được trang mà không trang nào link đến (trang quản trị, file sao lưu, endpoint ẩn). Recon đoán đường dẫn thì tới được.

> **Ví dụ cho dễ hình dung:** *ZAP đi qua mọi cánh cửa nó thấy lối tới. Recon cho biết toà nhà có tầng hầm (cổng 3306), kiểm xem khoá cửa có chắc không (TLS/HSTS), và tìm những cánh cửa không nối với hành lang nào.* Việc thứ hai không thể thay bằng "đi bộ nhiều hơn".

**Quan trọng — hai thứ này hợp nhất, không phải hai danh sách rời:** URL mồi của Recon được nạp vào site tree của ZAP từ đầu, nên `core.urls()` trả về **hợp của cả ba nguồn**. Đo trên lab: Recon gieo 305 mồi → Spider bò lên 368 URL. Hệ thống còn **tự kiểm tra độ phủ** — nếu Recon thấy nhiều đường dẫn hơn hẳn số URL bò được, nó ghi cảnh báo thẳng vào báo cáo thay vì giấu đi.

---

## 7. Chi tiết Tầng ② — Phát hiện

Tầng này trả lời: **"Chỗ này có dấu hiệu lỗi không?"** Nó được phép nhạy và sai, vì Verifier sẽ lọc lại.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    IN(["InjectionPoint"]):::plain
    HEUR["<b>Heuristic — anomaly.py</b><br/>đọc phản hồi gốc, không bơm payload"]:::t1
    GATE{"Chế độ<br/>passive?"}:::plain
    DET["<b>22 bộ dò — scanner.py :: find_candidates</b><br/>• <b>Chèn mã:</b> sqli · xss · cmdi · ssti · nosqli · xxe · crlf<br/>• <b>Đọc file:</b> path-traversal · lfi · rfi · ssrf<br/>• <b>Logic, phiên:</b> idor · open-redirect · jwt · deserialization<br/>• <b>Mức endpoint:</b> csrf · session-fixation · cors<br/>&nbsp;&nbsp;host-header · http-smuggling · websocket<br/>• <b>Cấu hình:</b> security-headers"]:::t2L
    LLM["<b>LLM gợi ý payload</b><br/>chỉ cho sqli · xss · cmdi"]:::llm
    TRY["<b>Detector gửi thử payload gợi ý</b><br/>tối đa 5 payload mỗi loại, so với phản hồi gốc"]:::t2
    COL["<b>Gom Finding</b>"]:::plain
    S(["suspected → Tầng ③"]):::t3
    O(["observed → Tầng ④"]):::t4

    IN --> HEUR --> GATE
    GATE -->|"không"| DET
    GATE -->|"có: dừng ở đây"| COL
    DET -->|"có kết quả"| COL
    DET -.->|"không thấy gì"| LLM
    LLM -.->|"payload đã qua Safety Filter"| TRY
    TRY -->|"phản hồi thay đổi"| COL
    COL --> S
    COL --> O

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t1 fill:#f9ab0033,stroke:#f9ab00
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t2L fill:#4285f433,stroke:#4285f4,text-align:left
    classDef llm fill:#a142f433,stroke:#a142f4
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef t4 fill:#34a85333,stroke:#34a853
```

**Khi nào LLM được gọi:** phải đủ cả ba điều kiện — (1) bật `use_llm`, chế độ quét là `full` hoặc `aggressive`, và Ollama chạy được; (2) điểm chèn là tham số thường, không phải thân XML/JSON; (3) điểm chèn đó chưa có phát hiện nào, kể cả `observed`. Payload gợi ý làm phản hồi thay đổi thì chỉ được ghi `suspected`, vẫn phải qua tầng ③ như mọi phát hiện khác.

### Ba quyết định thiết kế đáng giải thích

1. **Cô lập lỗi theo từng bộ dò.** Mỗi bộ dò nằm trong `try/except` riêng. Một request hỏng chỉ làm bỏ **bộ dò đó**, không vứt các ứng viên mà những bộ dò trước đã tìm được. (Trước đây lỗi ở `xxe` làm mất cả phát hiện `sqli` — nhật ký lỗi mục #4.)

2. **Tách "check mức endpoint" khỏi "check mức tham số".** Sáu check — `csrf`, `session-fixation`, `cors`, `host-header`, `http-smuggling`, `websocket` — chỉ phụ thuộc vào (method, URL) và header/cookie, **không** phụ thuộc giá trị tham số. Chạy chúng một lần cho mỗi endpoint thay vì lặp theo từng tham số giúp giảm rất nhiều request thừa.

3. **Điểm chèn THÂN chỉ chạy check hiểu thân có cấu trúc.** Bơm payload theo-tham-số vào một thân XML/JSON chỉ sinh nhiễu, nên chỉ `xxe` và `nosqli` được chạy ở đó.

**Chạy song song:** 4 luồng cùng xử lý các điểm chèn, nhưng **nhịp gửi vẫn do một ScopeGuard chung điều phối** — 4 luồng không có nghĩa là gửi nhanh gấp 4.

---

## 8. Chi tiết Tầng ③ — Xác minh (lõi đề tài)

Tầng này trả lời: **"Lỗi đó có thật không?"** Đây là phần đóng góp chính của đề tài.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    IN(["Finding: suspected"]):::plain
    V["<b>verifier.py :: verify</b><br/>chọn 1 trong 19 oracle theo loại lỗi"]:::t2
    RUN["<b>Oracle chạy thử nghiệm</b><br/>và thu bằng chứng"]:::t2
    J{"Bằng chứng này<br/>CHỈ lỗ hổng thật<br/>mới tạo ra?"}:::t3
    VER["<b>verified</b><br/>lưu oracle, nonce,<br/>request/response"]:::t4
    UNC["<b>unconfirmed</b><br/>ghi nhận"]:::plain

    IN --> V --> RUN --> J
    J -->|"có, lặp lại ổn định"| VER
    J -->|"không chứng minh được"| UNC

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef t4 fill:#34a85333,stroke:#34a853
```

Bằng chứng mà từng oracle đòi hỏi (các mục tiêu biểu trong 19 oracle):

| Loại lỗi | Bằng chứng được chấp nhận |
| --- | --- |
| **SQLi** | UNION trả giá trị do DB tự tính · chênh lệch TRUE/FALSE · độ trễ ổn định trong dải |
| **XSS** | Chromium thật chạy JS và ghi nonce vào `window` |
| **CmdI** | Kết quả lệnh `echo` nonce do shell hệ điều hành sinh |
| **LFI · Path Traversal** | Nội dung `/etc/passwd` do hệ thống tệp trả về |
| **Open Redirect** | Header `Location` do máy chủ đặt, kèm mã 3xx |
| **CRLF** | Marker là **tên** một header thật, không phải chuỗi trong body |
| **SSRF · XXE mù** | Mục tiêu tự gọi về listener OOB |
| **CORS** | Máy chủ dội lại Origin độc, tách riêng khỏi wildcard |
| **NoSQL** | Toán tử `ne` được DB diễn giải, có đối chứng khoá-ngoặc-bịa |

### Quy tắc vàng của oracle

> **Oracle không được lấy chính dữ liệu mình gửi làm bằng chứng.**

Trang web nào cũng hay in lại tham số nhập vào, nên *"thấy chuỗi đánh dấu trong phản hồi"* là **bằng chứng vòng tròn**. Đây là nguồn báo động giả lớn nhất, và là thứ đã phải sửa đi sửa lại nhiều lần khi chạy thật:

| Cạm bẫy đã gặp                                                                     | Vì sao sai                                                                                                                                                                                                                          | Cách sửa                                                                                                                                                                                                   |
| ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| SSRF: máy chủ trả mã 500                                                           | App nào gặp đầu vào lạ cũng có thể trả 500                                                                                                                                                                                          | Bỏ hẳn oracle "500"; chỉ nhận OOB hoặc tái lập chữ ký dịch vụ nội bộ                                                                                                                                       |
| SSRF: thấy chữ `instance-id` trong phản hồi                                        | Chữ đó **nằm sẵn trong URL ta gửi** — máy chủ chỉ phản chiếu lại                                                                                                                                                                    | Loại mọi chữ ký là chuỗi con của payload                                                                                                                                                                   |
| SQLi UNION: thấy nonce trong trang                                                 | Nonce nằm trong **thông báo lỗi cú pháp** của MySQL, không chứng minh UNION chạy                                                                                                                                                    | Loại trang có chữ ký lỗi SQL                                                                                                                                                                               |
| SQLi theo thời gian: lấy trung bình mẫu                                            | Một mẫu dị thường 98 giây kéo trung bình lên                                                                                                                                                                                        | Dùng `min(payload)` so `max(baseline)`, kèm chặn trên                                                                                                                                                      |
| NoSQL: `[$ne]` cho trang dài hơn `[$eq]`                                           | PHP **array-hoá mọi khoá ngoặc** như nhau, không phải MongoDB diễn giải toán tử                                                                                                                                                     | Thêm probe đối chứng khoá-ngoặc-bịa `[wpzz]`                                                                                                                                                               |
| CRLF: marker xuất hiện trong header                                                | Marker chỉ là **chuỗi con trong giá trị** một header, không phải header bị tách                                                                                                                                                     | Đòi marker là **tên** một header                                                                                                                                                                           |
| CORS: `Access-Control-Allow-Origin: *`                                             | `*` **không phải** phản chiếu Origin, tác động khác hẳn                                                                                                                                                                             | Tách nhãn `wildcard-acao` khỏi `origin-reflection`                                                                                                                                                         |
| SSRF: payload `file:///etc/passwd` đọc được file                                   | Scheme `file:` **không tạo request mạng** nào — đó là LFI, không phải SSRF                                                                                                                                                          | Chặn trước mọi scheme cục bộ (`file:`, `php:`, `data:`…)                                                                                                                                                   |
| Thời gian: lấy "thời gian trôi qua" làm thời gian máy chủ xử lý **request của ta** | Quét 4 luồng dùng chung một `PHPSESSID`; PHP khoá file session theo từng request → một luồng chạy `SLEEP(2)` thật làm **mọi** luồng khác đứng ~2s. Đo thật: `POST /security.php` (chỉ đặt cookie, không có SQL) chậm 2007ms 344 lần | **Kẹp cặp**: mỗi mẫu payload nằm giữa hai request vô hại; mẫu kẹp cũng chậm ⇒ cả máy chủ khựng ⇒ loại                                                                                                      |
| Thời gian: oracle smuggling đếm "2/3 lần chậm > 5 giây"                            | Thời gian **chờ retry của chính ta** (tới 12s) nằm trong cửa sổ đo → tự chế ra một lỗ hổng mức nghiêm trọng                                                                                                                         | Probe framing không retry với mọi lỗi vận chuyển, **và** thêm POST đối chứng                                                                                                                               |
| CORS: `Allow-Origin: *` là `verified`                                              | Trình duyệt **chặn hẳn** `*` kèm credentials → không đọc được dữ liệu có phiên của ai. Đo thật: 6/6 phát hiện `verified` của Juice Shop chỉ là header này                                                                           | Hạ xuống `observed` — quan sát cấu hình, không phải khai thác                                                                                                                                              |
| IDOR: đổi id ra object khác, hợp lệ, ổn định                                       | Đó là hành vi **bình thường** của mọi endpoint tài nguyên (`?id=1` so `?id=2`), không nói gì về phân quyền. Đo thật: 5/5 ca sai, param còn là ô tìm kiếm / ô chọn mức khó                                                           | Hạ xuống `suspected`; muốn `verified` phải có **hai tài khoản**                                                                                                                                            |
| Host header: marker ở **bất kỳ đâu** trong body                                    | Trang chẩn đoán in `Host: <marker>` thì không đầu độc được link hay cache                                                                                                                                                           | Đòi marker nằm **trong một URL** (hoặc trong `Location`), và lưu kèm `snippet` làm bằng chứng                                                                                                              |
| SQLi chỉ thử payload mở đầu bằng dấu nháy `'`                                      | Điểm tiêm **dạng số** (`WHERE id = $x`, không nháy) bị bỏ sót — đo thật trên DVWA medium: `1' AND SLEEP(2)` không ăn nhưng `1 AND SLEEP(2)` trễ 2s                                                                                  | Thêm họ biến thể **dạng số**, và seed `1` làm toán hạng trái khi giá trị gốc rỗng                                                                                                                          |
| Thời gian: vòng kẹp chạy **song song nhiều luồng**                                 | Mẫu kẹp của luồng này bị `SLEEP` của luồng anh em (chung PHPSESSID) làm chậm → loại oan **SQLi thật** (mặt trái của dòng session-lock ở trên)                                                                                       | **Nối tiếp** probe time-based bằng một khoá (#61): cứu được 2 SQLi thật trên bWAPP. DVWA (3 điểm time-based cùng lúc) vẫn là FN an toàn — sửa triệt để: session riêng mỗi luồng / oracle boolean tương đối |

Mỗi lần sửa đều kèm một bài kiểm thử được chứng minh **thất bại trên mã lỗi cũ** trước, rồi mới **đạt trên mã đã sửa** — để chắc chắn bài kiểm thử thật sự bắt được lỗi chứ không chạy chiếu lệ. Toàn bộ ghi ở [`14-nhat-ky-loi-va-sua.md`](14-nhat-ky-loi-va-sua.md).

### Bốn trạng thái của một phát hiện

| Trạng thái    | Nghĩa                                                                          | Có chấm CVSS?              |
| ------------- | ------------------------------------------------------------------------------ | -------------------------- |
| `verified`    | Oracle đã chứng minh, có bằng chứng kèm theo                                   | ✅                          |
| `observed`    | Quan sát trực tiếp được, không có gì để "chứng minh" — vd thiếu header bảo mật | ✅ nếu loại lỗi có mẫu CVSS |
| `suspected`   | Detector thấy dấu hiệu nhưng loại lỗi này **chưa có oracle** — vd CSRF         | ❌                          |
| `unconfirmed` | Oracle đã chạy nhưng không đủ cơ sở kết luận                                   | ❌                          |

> **22 bộ dò nhưng 19 oracle** — ba check (`csrf`, `session-fixation`, `security-headers`) chỉ có tầng phát hiện, không có oracle.
>
> **Ngoại lệ:** oracle IDOR cao nhất chỉ giữ `suspected` (muốn chứng minh phải có hai tài khoản). CORS wildcard `*` và Host header chỉ in lại ngoài URL thì oracle hạ xuống `observed`.
>
> **Vì sao không có trạng thái "đã chứng minh là báo nhầm":** không oracle nào kết luận như vậy. Thử vài payload không thành công chỉ cho biết *chưa chứng minh được*, không chứng minh được là *không có lỗi*. Mã nguồn và CSDL có chỗ dành sẵn tên `refuted`, nhưng hiện luôn rỗng.

---

## 9. Chi tiết Tầng ④ — Báo cáo

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    IN(["ScanResult: findings + recon"]):::plain
    RP["<b>Reporter — reporter.py</b><br/>• Chấm CVSS v3.1 (chỉ verified và observed)<br/>• Dựng PoC: lệnh cURL<br/>• Gắn CWE + WSTG<br/>• Gộp cảnh báo ZAP và Recon, giữ trường source"]:::t4L
    LLM["<b>LLM viết diễn giải — chạy sau cùng</b><br/>• Tác hại<br/>• Cách sửa: 4-6 gạch đầu dòng<br/>• Tóm tắt điều hành<br/>• Phân tích mẫu chung, chuỗi rủi ro"]:::llmL
    OUT["<b>Đầu ra — thư mục output/</b><br/>• results.json: đầy đủ request/response<br/>• results.html: bản để đọc và nộp<br/>• webproof.db: tra cứu, so lịch sử<br/>• evidence/: ảnh chụp màn hình"]:::t1L
    DASH(["Dashboard :5001"]):::t2

    IN --> RP --> LLM --> OUT --> DASH

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t4L fill:#34a85333,stroke:#34a853,text-align:left
    classDef llmL fill:#a142f433,stroke:#a142f4,text-align:left
    classDef t1L fill:#f9ab0033,stroke:#f9ab00,text-align:left
    classDef t2 fill:#4285f433,stroke:#4285f4
```

**Nguyên tắc với CVSS:** điểm được tính **bằng thư viện `cvss` từ vector chuẩn**, không dùng công thức nội suy theo số lần xuất hiện như bài báo gốc. **LLM không chấm điểm này.** Trường `cvss_score` để `NULL` được — "chưa tính CVSS" và "CVSS bằng 0" là hai điều khác hẳn nhau.

**Nguyên tắc với LLM:** mọi lần gọi đều kèm một system prompt chung, nhiệt độ 0,3 cho ít ngẫu nhiên. Nếu Ollama không chạy được, công cụ dùng câu mẫu viết sẵn — **báo cáo vẫn được tạo**, không hỏng cả lần quét.

---

## 10. Cổng ra mạng — ScopeGuard

Toàn bộ nằm trong `http_client.py`. Đây là **chỗ duy nhất** gói tin rời khỏi máy.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    M["<b>Module gọi guard.request</b><br/>Recon · Auth · Detector · Verifier"]:::plain
    S{"1. Host và cổng<br/>trong phạm vi?"}:::guard
    X["<b>CHẶN</b><br/>gói tin không rời máy"]:::t3
    W["<b>2. Giới hạn nhịp · 3. Back-off</b><br/>bị chặn nhiều thì chờ lâu hơn"]:::t1
    T(["Gửi tới mục tiêu, nhận response"]):::t2
    C["<b>4. Đếm tỷ lệ bị chặn · 5. Ghi nhật ký</b><br/>vượt ngưỡng thì dừng quét"]:::t1
    R{"6. Response là<br/>redirect?"}:::guard
    OK["<b>Trả response cho module</b>"]:::t4

    M --> S
    S -->|"không"| X
    S -->|"có"| W --> T --> C --> R
    R -->|"không"| OK
    R -->|"có: kiểm lại đích mới"| S

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef guard fill:#9aa0a633,stroke:#9aa0a6,stroke-width:2px
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef t1 fill:#f9ab0033,stroke:#f9ab00
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t4 fill:#34a85333,stroke:#34a853
```

| Bước | Cơ chế                                                                                                 | Vì sao cần                                                                                                    |
| ---- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------- |
| 1    | So **cả host lẫn cổng** với `scope_hosts`, kiểm lại ở **từng bước** redirect, không cờ nào bypass được | Ràng buộc pháp lý: quét ngoài phạm vi cho phép là vi phạm                                                     |
| 2    | `rate_limit` req/giây **và** trần số request bay đồng thời (hai thứ độc lập)                           | Không làm sập mục tiêu                                                                                        |
| 3    | Back-off thích ứng, co lại khi mục tiêu khoẻ trở lại                                                   | Bị chặn thì chậm lại, đừng cố đấm                                                                             |
| 4    | Hai mức: cảnh báo mềm → dừng cứng                                                                      | Tránh bị ban IP, và tránh tự gây DoS                                                                          |
| 5    | Redact URL trước khi ghi; secret đọc từ **biến môi trường**                                            | Không để mật khẩu/khoá API lọt vào nhật ký hay kho mã                                                         |
| 6    | Tự xử lý redirect thay vì để thư viện làm                                                              | Trang open-redirect hay dội payload vào `Location`, làm thư viện ném lỗi và **bỏ cả check** (nhật ký lỗi #45) |

Ngưỡng cụ thể:

- **Back-off:** nhân hệ số chờ 1,5 lần, trần 8 lần.
- **Bị chặn:** từ 50% thì cảnh báo và quét chậm lại; từ 85% thì dừng cứng.
- **Quá tải:** 70% trong 50 request gần nhất là 502/503/504 hoặc lỗi kết nối thì dừng khẩn cấp.
- **Redirect:** `Location` dị dạng hoặc trỏ ra ngoài phạm vi thì không đi theo, trả về chính response đó. Chỉ request gốc ngoài phạm vi mới ném `OutOfScopeError`.

> Chromium của oracle XSS tự mở kết nối riêng, nên **được truyền ScopeGuard vào** để vẫn chịu kiểm phạm vi.

---

## 11. Mô hình dữ liệu trong bộ nhớ

Tất cả là `dataclass` trong `models.py` — đây là **hợp đồng dữ liệu** giữa mọi module.

```mermaid
classDiagram
    direction TB

    class ScanConfig {
        target, scope_hosts
        enabled_checks, scan_mode
        rate_limit, detect_concurrency
        use_llm, llm_model
        zap, auth
    }
    class AuthConfig {
        login_url, method
        username, password
        logged_in_indicator
        csrf_field, extra_cookies
        post_login_url
    }
    class Session {
        cookies, headers
        csrf_token
        logged_in_check
    }
    class InjectionPoint {
        url, method
        param, params
        source
        body, content_type
        is_body_point
    }
    class Finding {
        vuln_type, subtype, check_id
        url, method, param, payload
        status, severity, source
        evidence, screenshot
        verification, exchange
    }
    class ScanResult {
        target, started_at, duration_sec
        urls_crawled, injection_points
        requests_sent, recon_summary
        findings, refuted
    }

    ScanConfig "1" *-- "0..1" AuthConfig : chứa
    AuthConfig ..> Session : auth.py tạo
    ScanConfig ..> InjectionPoint : crawler sinh
    InjectionPoint ..> Finding : detector sinh
    Finding "n" --* "1" ScanResult : gói vào
```

Hai trường đáng chú ý trên `Finding`:

- **`verification`** — kết quả oracle: tên oracle, nonce, số lần lặp. Đây là thứ phân biệt "đã chứng minh" với "đoán".
- **`exchange`** — cặp request/response đầy đủ làm bằng chứng (tối đa 256 KB mỗi chiều). Vì nặng nên **không** vào CSDL, chỉ nằm trong file JSON.

---

## 12. Sơ đồ ERD — cơ sở dữ liệu

SQLite, tệp `output/webproof.db`, định nghĩa trong `db.py`. Bật chế độ WAL nên dashboard vẫn đọc được trong khi một lần quét đang ghi.

```mermaid
erDiagram
    SCANS ||--o{ FINDINGS : "có"
    SCANS ||--o{ REFUTED : "dành sẵn, hiện rỗng"
    SCANS ||--o{ COVERAGE_URLS : "đã bò"
    SCANS ||--o{ COVERAGE_POINTS : "đã thử"

    SCANS {
        INTEGER id PK
        TEXT target UK
        TEXT started_at UK
        TEXT scan_mode
        TEXT report_path
    }
    FINDINGS {
        INTEGER id PK
        INTEGER scan_id FK
        INTEGER idx
        TEXT vuln_type
        TEXT status
        REAL cvss_score
    }
    REFUTED {
        INTEGER scan_id FK
        TEXT vuln_type
        TEXT url
        TEXT reason
    }
    COVERAGE_URLS {
        INTEGER scan_id FK
        TEXT url
        INTEGER from_spider
    }
    COVERAGE_POINTS {
        INTEGER scan_id FK
        TEXT url
        TEXT method
        TEXT param
    }
```

Sơ đồ chỉ vẽ khoá và các cột chính cho dễ đọc. Các cột còn lại:

| Bảng | Cột còn lại |
| --- | --- |
| `scans` | `finished_at`, `duration_sec`, `urls_crawled`, `injection_points`, `requests_sent`, `total_findings`, `verified_findings`, `metadata_json`, `recon_json`, `imported_at` |
| `findings` — định danh | `subtype`, `check_id`, `url`, `method`, `param`, `payload`, `source`, `detected_at` |
| `findings` — đánh giá | `cvss_severity`, `cvss_vector`, `cwe`, `wstg`, `impact` và `remediation` (LLM viết) |
| `findings` — bằng chứng | `evidence`, `verification_json` (kết quả oracle), `has_exchange` (1 = JSON có request/response), `screenshot` |
| `refuted` | `param` |
| `coverage_points` | `source` |
| `schema_info` | `version`, `applied_at` — bảng độc lập, ghi phiên bản schema |

`cvss_score` bằng `NULL` nghĩa là chưa tính, **khác** 0. `from_spider` bằng 1 nghĩa là ZAP Spider tìm ra URL đó. `UNIQUE (scan_id, idx)` trên `findings`. Kiểu dữ liệu đầy đủ xem `webproof/db.py`.

### Giải thích thiết kế

**① Ranh giới: cái gì vào CSDL, cái gì không** — đây là quyết định quan trọng nhất của phần này.

| Dữ liệu                                     | Nơi lưu            | Vì sao                                                  |
| ------------------------------------------- | ------------------ | ------------------------------------------------------- |
| Thông tin lần quét, phát hiện, CVSS, độ phủ | **SQLite**         | Có cấu trúc, cần lọc và đếm                             |
| Thân request/response từng phát hiện        | file JSON          | Khối lượng lớn (tới 256 KB/chiều), chỉ xem từng cái một |
| Ảnh chụp màn hình                           | `output/evidence/` | Tệp nhị phân                                            |
| Báo cáo HTML                                | `output/*.html`    | Sản phẩm để nộp, không phải dữ liệu                     |

**Sợi dây nối hai bên:** mỗi lần quét lưu `report_path` trỏ tới file JSON; mỗi phát hiện lưu `idx` là vị trí của nó trong mảng `findings` của file đó. Từ một dòng trong CSDL luôn tìm lại được bằng chứng đầy đủ.

**② `UNIQUE (target, started_at)` trên `scans`.** Một mục tiêu chỉ có thể bắt đầu quét một lần tại một thời điểm, nên cặp này là **khoá tự nhiên**. Nhờ nó, nhập lại cùng một báo cáo sẽ **ghi đè** bản cũ thay vì đẻ bản sao — script nhập hàng loạt chạy lại bao nhiêu lần cũng không làm bẩn dữ liệu.

**③ Bảng `refuted` là chỗ dành sẵn, hiện luôn rỗng.** Nó dành cho ứng viên đã được chứng minh là báo nhầm, nhưng chưa oracle nào trả về trạng thái này. Ứng viên không chứng minh được nằm trong `findings` với trạng thái `unconfirmed`, nên vẫn tra lại được để dò xem bộ lọc có quá tay không.

**④ `total_findings` và `verified_findings` là dữ liệu lặp có chủ đích.** Trang lịch sử liệt kê hàng chục lần quét và chỉ cần hai con số này, nên để sẵn thay vì `COUNT` qua bảng `findings` cho từng dòng.

**⑤ Mọi khoá ngoại đều `ON DELETE CASCADE`** — xoá một lần quét là sạch toàn bộ dữ liệu con. Lưu ý `PRAGMA foreign_keys` phải **bật** thì cascade mới chạy; `db.py::connect()` lo việc đó.

**⑥ Vì sao SQLite chứ không phải PostgreSQL:** WebProof là công cụ một người dùng chạy trên máy cá nhân, mỗi lúc chỉ một lần quét đang ghi. Vế yếu của SQLite (nhiều phiên ghi đồng thời) không chạm tới ta; còn vế mạnh (không thêm container, thư viện có sẵn trong Python, sao lưu bằng một lệnh copy) thì chạm đúng.

**⑦ Ghi CSDL được bọc `try/except`.** Báo cáo JSON ghi xong trước và đã đầy đủ, nên CSDL hỏng chỉ mất chỗ tra cứu, **không được làm hỏng một lần quét vừa chạy hàng giờ**.

---

## 13. Vòng đời một phát hiện

Ghép tất cả lại: theo chân **một ô nhập liệu** từ lúc được tìm thấy đến lúc lên báo cáo.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460}}}%%
flowchart TD
    IP(["<b>Điểm chèn</b><br/>URL + method + tham số"]):::plain
    SUS["<b>suspected</b><br/>nghi ngờ, chưa kết luận"]:::t2
    OBS["<b>observed</b><br/>quan sát trực tiếp"]:::t2
    OR{"Oracle<br/>xác minh"}:::t3
    V["<b>verified ★</b><br/>có bằng chứng"]:::t4
    U["<b>unconfirmed</b><br/>không chứng minh được"]:::plain
    B1(["Báo cáo, có CVSS"]):::t4
    B2(["Báo cáo, không CVSS"]):::plain

    IP -->|"thấy dấu hiệu"| SUS --> OR
    IP -->|"thấy ngay, vd thiếu header"| OBS
    OR --> V --> B1
    OR --> U --> B2
    OBS -->|"nếu có mẫu CVSS"| B1

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef t4 fill:#34a85333,stroke:#34a853
```

> **Hai nhánh không vẽ trên sơ đồ cho đỡ rối:** điểm chèn không có dấu hiệu gì thì bỏ qua; và với loại lỗi **chưa có oracle** (như CSRF),
> phát hiện **ở nguyên trạng thái `suspected`** và đi thẳng sang báo cáo — được ghi nhận
> nhưng không chấm CVSS và không bao giờ được gọi là `verified`.

### Ví dụ cụ thể — ô `name` trên trang XSS của DVWA

| Bước | Việc xảy ra                                                                         | Trạng thái  |
| ---- | ----------------------------------------------------------------------------------- | ----------- |
| 1    | ZAP Client Spider tìm ra trang; `url_discovery` đọc form, ghi nhận điểm chèn `name` | —           |
| 2    | Detector gửi một chuỗi đánh dấu vô hại, thấy nó bị **in lại** trên trang            | `suspected` |
| 3    | Verifier mở **Chromium thật**, nạp trang, chèn payload có `window.<nonce>`          | —           |
| 4    | Đọc `window` trong trình duyệt: **nonce có ở đó** → JavaScript đã thực thi          | `verified`  |
| 5    | Lưu cặp request/response + ảnh chụp màn hình làm bằng chứng                         | —           |
| 6    | Chấm CVSS từ vector; LLM viết tác hại và cách sửa                                   | → báo cáo   |

Nếu ở bước 4 nonce **không** có trong `window` — nghĩa là chuỗi chỉ bị in ra dưới dạng văn bản, đã được trang web escape đúng cách — thì kết quả là `unconfirmed`, **không** phải `verified`. Đây chính là chỗ tầng xác minh loại báo động giả.

---

## 14. Ranh giới an toàn

Đây là **điều kiện tiên quyết**, không phải tính năng phụ. Vi phạm bất kỳ mục nào là sai phạm, không phải lỗi kỹ thuật.

| #   | Ràng buộc                                                                                                                                                   | Thực thi ở đâu                                     |
| --- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| 1   | `scope_hosts` rỗng → Engine **từ chối chạy**                                                                                                                | `engine.py`                                        |
| 2   | Chỉ quét host/URL **trong** scope; kiểm lại ở từng bước redirect, không cờ nào bypass                                                                       | `http_client.py::ScopeGuard`                       |
| 3   | Payload **chỉ đọc / thăm dò**. Bộ lọc loại payload ghi/xoá/DoS (`DROP`, `DELETE`, `UPDATE`, `rm`, `shutdown`…) **trước khi gửi**, kể cả payload do LLM sinh | `payloads.py::Safety Filter`                       |
| 4   | Không tự vượt CAPTCHA/MFA, không tự tạo tài khoản, không đổi mật khẩu                                                                                       | `auth.py` — loại form đổi mật khẩu khỏi phạm vi bò |
| 5   | Mục tiêu chặn >85% → **tự dừng** và nói rõ lý do                                                                                                            | `ScopeGuard`                                       |
| 6   | Secret (mật khẩu, khoá ZAP) đọc từ **biến môi trường**; không vào tệp cấu hình, không vào kho mã                                                            | `config_loader.py`                                 |
| 7   | **Không port-forward** các cổng 5001/8090/11434/8080/8081/8082 ra internet                                                                                  | Vận hành                                           |
| 8   | Chỉ chạy trên lab huấn luyện hoặc hệ thống **có văn bản cho phép**                                                                                          | `consent.py` — bắt xác nhận trước khi quét         |

**Nguyên tắc báo cáo trung thực:** báo cáo phải nói cả phần **thiếu** — độ phủ thấp, bị chặn giữa chừng, WAF can thiệp đều được ghi lại.

> Một lần quét sót trang mà **im lặng** còn nguy hiểm hơn là không quét, vì nó tạo cảm giác an toàn giả.

---

## 15. Bảng tra nhanh

### 22 bộ dò, chia theo nhóm

| Nhóm                              | Các check                                                                             |
| --------------------------------- | ------------------------------------------------------------------------------------- |
| **Chèn mã**                       | `sqli` · `xss` · `cmdi` · `ssti` · `nosqli` · `xxe` · `crlf`                                   |
| **Đọc file / tài nguyên**         | `path-traversal` · `lfi` · `rfi` · `ssrf`                                             |
| **Logic và phiên**                | `idor` · `open-redirect` · `jwt` · `deserialization`                                  |
| **Mức endpoint** (chạy 1 lần/URL) | `csrf` · `session-fixation` · `cors` · `host-header` · `http-smuggling` · `websocket` |
| **Cấu hình**                      | `security-headers`                                                                    |
| **Thống kê** (ngoài 22 bộ dò)     | `anomaly` (heuristic + so baseline)                                                   |

### 5 chế độ quét

| Chế độ       | Bật gì                                        |
| ------------ | --------------------------------------------- |
| `passive`    | Chỉ quan sát, **không bơm payload**           |
| `safe`       | Probe cơ bản, không evasion, không time-based |
| `moderate`   | Thêm evasion (biến thể payload né WAF)        |
| `full`       | Đủ 22 check, thêm fuzzer, LLM gợi ý payload, OOB, time-based |
| `aggressive` | Như `full` nhưng nới trần request             |

### Thứ tự đọc mã nguồn

```
models.py      (hợp đồng dữ liệu)
  → engine.py  (luồng chính, đọc Engine.run)
  → zap_client.py / url_discovery.py
  → scanner.py (22 bộ dò)
  → verifier.py (19 oracle — LÕI ĐỀ TÀI)
  → reporter.py → llm_interface.py
```

### Tài liệu liên quan

| Cần gì                                             | Mở file                                                        |
| -------------------------------------------------- | -------------------------------------------------------------- |
| Nhật ký lỗi khi chạy thật + cách sửa + test bảo vệ | [`14-nhat-ky-loi-va-sua.md`](14-nhat-ky-loi-va-sua.md)         |
| Chi tiết thuật toán phát hiện + oracle từng mục    | [`07-verifier-20-muc.md`](07-verifier-20-muc.md)               |
| Danh mục kiểm thử đối chiếu OWASP Top 10           | [`04-danh-muc-kiem-thu.md`](04-danh-muc-kiem-thu.md)           |
| Đăng nhập và quản lý phiên                         | [`11-auth.md`](11-auth.md)                                     |
| Yêu cầu để dùng trong engagement thật              | [`12-tu-lab-ra-thuc-te.md`](12-tu-lab-ra-thuc-te.md)           |
| Chấm CVSS và cấu trúc báo cáo                      | [`13-reporter-va-cvss.md`](13-reporter-va-cvss.md)             |
| Dựng hệ thống trên máy mới                         | [`16-thiet-lap-may-pc-o-nha.md`](16-thiet-lap-may-pc-o-nha.md) |
| Tài liệu giai đoạn thiết kế (lưu trữ)              | [`archive/`](archive/)                                         |
