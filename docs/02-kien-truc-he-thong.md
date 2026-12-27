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

Công cụ quét bảo mật web thông thường chạy **một bước**: thấy dấu hiệu lạ là kết luận "có lỗ hổng". Hệ quả là **báo động giả** (false positive) rất nhiều — người kiểm thử phải ngồi xác minh tay lại từng mục, mất đi phần lớn giá trị của việc tự động hoá.

Bài báo gốc mà đề tài phản biện (*Kaya et al., 2026, Expert Systems With Applications*) mắc đúng lỗi này: kết luận SQL injection chỉ dựa trên việc máy chủ trả về mã HTTP 200, và không có bước xác minh nào.

### Ý tưởng của WebProof

Tách làm **hai bước độc lập**, do hai module khác nhau đảm nhiệm:

```mermaid
flowchart LR
    A["Bề mặt tấn công<br/>URL + tham số"] --> B["① DETECTOR<br/>Phát hiện<br/>được phép nhạy và sai"]
    B -->|"nghi ngờ<br/>suspected"| C["② VERIFIER<br/>Xác minh bằng oracle<br/>phải chặt, phải có bằng chứng"]
    C -->|"chứng minh được"| D["verified<br/>→ đưa vào báo cáo"]
    C -->|"không đủ cơ sở"| E["unconfirmed<br/>→ ghi nhận, không kết luận"]
    C -->|"chứng minh là sai"| F["refuted<br/>→ loại, nêu lý do"]

    style B fill:#e8f0fe,stroke:#4285f4,stroke-width:2px
    style C fill:#fce8e6,stroke:#ea4335,stroke-width:3px
    style D fill:#e6f4ea,stroke:#34a853,stroke-width:2px
```

**Oracle** là quy tắc phán quyết của bước xác minh. Nguyên tắc sống còn của nó:

> Bằng chứng phải là thứ **chỉ lỗ hổng thật mới tạo ra được** — không bao giờ là chính dữ liệu mình gửi vào.

Ví dụ với XSS: Detector chỉ thấy chuỗi nhập vào bị in lại trên trang (điều mà trang tìm kiếm nào cũng làm). Verifier thì mở **trình duyệt Chromium thật**, chạy trang đó, và kiểm tra xem mã JavaScript có **thực thi** hay không — việc mà chỉ engine JS mới làm được.

### Điểm mới, nói đúng mức

Xác minh tự động không mới tuyệt đối (công cụ thương mại Invicti đã làm, `sqlmap` làm cho riêng SQLi). Đóng góp của WebProof nằm ở:

1. **Mã nguồn mở, kiến trúc tách lớp Detector → Verifier**, oracle cắm thêm được cho nhiều lớp lỗi, có trạng thái `refuted` minh bạch kèm bằng chứng đi theo từng phát hiện.
2. **LLM đề xuất, oracle phán quyết** — khác hẳn các add-on LLM để chính mô hình tự chấm đúng/sai.
3. **Đo bằng precision/recall trên benchmark có nhãn** — thứ bài báo gốc không làm.

---

## 2. Ba nguyên tắc thiết kế

Nói được ba câu này là nắm được kiến trúc:

| # | Nguyên tắc | Hệ quả trong mã nguồn |
|---|---|---|
| **1** | **Tách Phát hiện khỏi Xác minh.** Detector được phép nhạy và sai; Verifier phải chặt và có bằng chứng. Không module nào vừa đoán vừa tự kết luận. | `scanner.py` chỉ sinh `suspected`; **chỉ** `verifier.py` được gán `verified` |
| **2** | **LLM đề xuất, oracle phán quyết.** LLM chỉ gợi ý payload và viết văn báo cáo, không bao giờ quyết định lỗi có thật hay không. | `llm_interface.py` không có đường nào ghi vào `Finding.status` |
| **3** | **Mọi request đi qua một cửa.** Một chỗ duy nhất gửi gói tin ra ngoài → kiểm soát phạm vi, tốc độ và nhật ký tập trung. | `http_client.py::ScopeGuard`; không module nào tự mở `httpx.Client` riêng |

---

## 3. Sơ đồ tổng thể — toàn cảnh một lần quét

Đây là sơ đồ quan trọng nhất. Mỗi tầng nhận đầu ra của tầng trước làm đầu vào.

```mermaid
flowchart TD
    U["Người dùng — Dashboard :5001 hoặc CLI"] --> CFG["ScanConfig<br/>target · scope · checks · mode"]
    CFG --> T1

    subgraph T1 ["① TẦNG THU THẬP — Có những chỗ nào để tấn công?"]
        direction LR
        R["Recon — recon.py<br/>cổng · TLS · công nghệ<br/>đoán đường dẫn ẩn"]
        AU["Auth — auth.py<br/>đăng nhập · giữ phiên<br/>tự đăng nhập lại"]
        CR["Crawler ZAP — zap_client.py<br/>Spider + Client Spider"]
        R -->|"URL mồi"| CR
        AU -->|"Session cookie/header"| CR
    end

    T1 -->|"danh sách InjectionPoint<br/>URL + method + tham số"| T2

    subgraph T2 ["② TẦNG PHÁT HIỆN — Chỗ này CÓ DẤU HIỆU lỗi không?"]
        direction LR
        D["Detector — scanner.py<br/>22 bộ dò · probe rẻ"]
        ZA["ZAP quét thụ động<br/>header · thư viện cũ"]
        AN["Anomaly + Heuristic<br/>anomaly.py"]
    end

    T2 -->|"Finding: suspected"| T3
    T2 -->|"Finding: observed<br/>quan sát trực tiếp"| T4

    subgraph T3 ["③ TẦNG XÁC MINH ★ — Lỗi đó CÓ THẬT không?"]
        direction LR
        V["Verifier — verifier.py<br/>19 oracle"]
        BR["Chromium headless<br/>oracle XSS"]
        OOB["OOB Listener<br/>bắt callback"]
        V --- BR
        V --- OOB
    end

    T3 -->|"verified / unconfirmed / refuted"| T4

    subgraph T4 ["④ TẦNG BÁO CÁO — Người sửa cần biết gì?"]
        direction LR
        RP["Reporter — reporter.py<br/>CVSS 3.1 · PoC · cURL"]
        DB[("SQLite — db.py")]
        OUT["results.json<br/>report.html"]
        RP --> DB
        RP --> OUT
    end

    LLM["LLM cục bộ — Ollama qwen2.5:3b"]
    LLM -.->|"gợi ý payload khi probe tĩnh không ra gì"| T2
    LLM -.->|"viết tác hại · cách sửa · tóm tắt"| T4

    SG["ScopeGuard — http_client.py<br/>CỔNG DUY NHẤT ra mạng"]
    T1 -.-> SG
    T2 -.-> SG
    T3 -.-> SG

    style T3 fill:#fce8e6,stroke:#ea4335,stroke-width:3px
    style T2 fill:#e8f0fe,stroke:#4285f4
    style T1 fill:#fef7e0,stroke:#fbbc04
    style T4 fill:#e6f4ea,stroke:#34a853
    style SG fill:#f1f3f4,stroke:#5f6368,stroke-width:2px
    style LLM fill:#f3e8fd,stroke:#a142f4
```

### Đọc sơ đồ này thế nào

| Tầng | Câu hỏi nó trả lời | Đầu vào → Đầu ra |
|---|---|---|
| ① **Thu thập** | Có những chỗ nào để tấn công? | địa chỉ web → danh sách **điểm chèn** |
| ② **Phát hiện** | Chỗ này *có dấu hiệu* lỗi không? | điểm chèn → `suspected` / `observed` |
| ③ **Xác minh ★** | Lỗi đó *có thật* không? | `suspected` → `verified` / `unconfirmed` / `refuted` |
| ④ **Báo cáo** | Người sửa cần biết gì? | phát hiện → JSON + HTML + CSDL |

Hai chi tiết đáng chú ý:

- **LLM nằm ngoài bốn tầng** (nét đứt tím), chỉ nối vào hai chỗ: gợi ý payload cho tầng ② và viết diễn giải cho tầng ④. Nó **không** chạm vào việc kết luận lỗi.
- **ScopeGuard nằm dưới cả ba tầng đầu** (nét đứt xám): mọi gói tin của Recon, Auth, Detector, Verifier đều phải đi qua nó.

### Không chồng lấn với ZAP

ZAP trong WebProof làm **hai vai** và **cố ý không làm** vai thứ ba:

| | ZAP làm gì | Hàm | Kết quả |
|---|---|---|---|
| **Vai 1 — Thu thập** | Spider thường + Client Spider (trình duyệt thật) liệt kê URL | `crawl()` | URL → điểm chèn |
| **Vai 2 — Quét bề mặt thụ động** | Đọc cảnh báo thụ động: thiếu header, thư viện lỗi thời, lộ thông tin | `surface_alerts()` | Finding `observed` |
| **KHÔNG làm — tấn công chủ động** | Rule active-scan của ZAP (SQLi, XSS…) bị **tắt** | `disable_rules()` | — |

**Vì sao tắt phần tấn công của ZAP:** ZAP active-scan vừa dò vừa tự kết luận mà không có tầng oracle, nên sinh nhiều báo động giả — đúng thứ đề tài muốn khắc phục. Để nó tấn công song song sẽ (1) trùng việc với bộ dò WebProof, (2) đẻ ra kết quả không đi qua Verifier, phá vỡ nguyên tắc "chỉ oracle mới gán `verified`".

→ Ranh giới: **ZAP lo bề rộng (tìm URL, soi bề mặt), WebProof lo bề sâu (dò và chứng minh).**

---

## 4. Sơ đồ triển khai — phần mềm chạy ở đâu

Toàn hệ thống chạy bằng Docker trên một mạng riêng `webproof-net`, **không mở ra internet**.

```mermaid
flowchart TB
    LT["Laptop người dùng ở xa"] -->|"Tailscale / RustDesk<br/>KHÔNG port-forward"| PC

    subgraph PC ["Máy PC chạy quét — Windows 11 + WSL2 + Docker"]
        direction TB
        subgraph NET ["Mạng Docker webproof-net — nội bộ, không ra internet"]
            direction LR

            WP["<b>webproof</b> :5001<br/>Dashboard Flask + Engine<br/>+ Chromium headless<br/>8 nhân · 2 GB"]

            ZAP["<b>zap</b> :8090<br/>OWASP ZAP 2.17<br/>Spider · Client Spider<br/>quét thụ động<br/>4 nhân · 4 GB"]

            OL["<b>ollama</b> :11434<br/>LLM qwen2.5:3b<br/>chạy cục bộ<br/>4 nhân · 4 GB · 1 GPU"]

            subgraph TG ["Lab mục tiêu — cố ý chứa lỗ hổng"]
                direction TB
                T1["dvwa :80 — PHP/MySQL"]
                T2["bwapp :80 — PHP/MySQL"]
                T3["juiceshop :3000 — SPA Node.js"]
            end

            WP -->|"REST API điều khiển crawl"| ZAP
            WP -->|"HTTP sinh văn bản"| OL
            WP -->|"request kiểm thử<br/>qua ScopeGuard"| TG
            ZAP -->|"duyệt trang bằng Firefox"| TG
        end

        VOL[("Thư mục gắn ngoài<br/>output/ · logs/ · payloads/")]
        WP --- VOL
    end

    style WP fill:#e8f0fe,stroke:#4285f4,stroke-width:3px
    style ZAP fill:#fef7e0,stroke:#fbbc04
    style OL fill:#f3e8fd,stroke:#a142f4
    style TG fill:#fce8e6,stroke:#ea4335
```

### Vì sao chia như vậy

| Container | Vai trò | Lý do tách riêng |
|---|---|---|
| `webproof` | Bộ não: giao diện + toàn bộ logic quét + trình duyệt cho oracle XSS | Là sản phẩm của đề tài |
| `zap` | Crawler và quét bề mặt | Phần mềm bên thứ ba, nặng, chạy daemon riêng và nói chuyện qua REST API |
| `ollama` | Mô hình ngôn ngữ cục bộ | **Chạy trên máy nên dữ liệu của mục tiêu không rời khỏi máy** — điều kiện bắt buộc khi kiểm thử hệ thống thật |
| `dvwa` · `bwapp` · `juiceshop` | Ba lab mục tiêu, mỗi lab một kiểu web và một tập lỗ hổng khác nhau | Kiểm tra công cụ chạy ổn định với nhiều kiểu web, không bám riêng một lab |

> ⚠️ **Luật vàng khi vận hành:** ZAP, Ollama và ngữ cảnh ZAP tên `webproof` đều **dùng chung**, nên trên **cùng một stack chỉ được chạy 1 lượt quét tại 1 thời điểm**. Hai lượt quét cùng trỏ vào một ZAP sẽ phá kết quả của nhau.

---

## 5. Sơ đồ phân lớp mã nguồn

Sơ đồ ở mục 3 nói về *luồng xử lý*. Sơ đồ này nói về *cách mã nguồn được xếp lớp* — mỗi lớp chỉ gọi lớp ngay dưới nó.

```mermaid
flowchart TB
    subgraph L1 ["① LỚP GIAO DIỆN — nhận lệnh, trả kết quả"]
        direction LR
        A1["dashboard/app.py<br/>Flask + SSE đẩy tiến trình"]
        A2["run_scan.py<br/>CLI không cần giao diện"]
    end

    subgraph L2 ["② LỚP ĐIỀU PHỐI — bộ não xếp thứ tự công việc"]
        B["engine.py :: Engine.run<br/>dựng từng giai đoạn · cô lập lỗi từng khối · ghi checkpoint"]
    end

    subgraph L3 ["③ LỚP XỬ LÝ — nơi làm việc thật"]
        direction LR
        C1["recon.py"]
        C2["auth.py"]
        C3["zap_client.py<br/>url_discovery.py"]
        C4["scanner.py<br/>anomaly · evasion · fuzzer"]
        C5["verifier.py<br/>screenshot · text_compare"]
        C6["reporter.py<br/>evidence · evaluation"]
    end

    subgraph L4 ["④ LỚP RA MẠNG — cổng duy nhất"]
        D["http_client.py :: ScopeGuard<br/>chặn phạm vi · giới hạn nhịp · back-off · dừng khẩn cấp · nhật ký che bí mật"]
    end

    subgraph L5 ["⑤ LỚP LƯU TRỮ"]
        direction LR
        E1[("db.py → SQLite<br/>phần có cấu trúc, cần truy vấn")]
        E2["output/*.json · output/evidence/<br/>phần nặng: thân request/response, ảnh"]
    end

    L1 --> L2 --> L3 --> L4 --> TARGET(["Mục tiêu được phép quét"])
    L3 --> L5

    MODELS["models.py — hợp đồng dữ liệu dùng chung<br/>ScanConfig · Session · InjectionPoint · Finding · ScanResult"]
    MODELS -.->|"mọi lớp đều dùng"| L3

    style L4 fill:#f1f3f4,stroke:#5f6368,stroke-width:3px
    style MODELS fill:#fff3e0,stroke:#f57c00,stroke-dasharray: 5 5
    style L3 fill:#e8f0fe,stroke:#4285f4
```

| Lớp | Tệp chính | Nhiệm vụ |
|---|---|---|
| ① **Giao diện** | `dashboard/app.py`, `run_scan.py` | Ba đường vào cùng một Engine: trang web Flask (cổng 5001), luồng SSE đẩy tiến trình thời gian thực, và CLI. Đầu ra chuẩn hoá về một `ScanConfig`. |
| ② **Điều phối** | `engine.py` | `Engine.run()` dựng từng giai đoạn đúng thứ tự, **cô lập lỗi từng khối** (recon hỏng không làm chết cả lần quét), ghi checkpoint sau mỗi điểm chèn để quét lại được từ chỗ dừng. |
| ③ **Xử lý** | 6 khối nghiệp vụ | Chạy tuần tự theo bốn tầng ở mục 3. |
| ④ **Ra mạng** | `http_client.py` | `ScopeGuard` — xem mục 10. |
| ⑤ **Lưu trữ** | `db.py`, `output/` | SQLite giữ phần có cấu trúc; phần nặng để ở file. Sợi dây nối hai bên là trường `idx`. |

---

## 6. Chi tiết Tầng ① — Thu thập bề mặt tấn công

Tầng này trả lời: **"Có những chỗ nào để tấn công?"** Kết quả là danh sách **điểm chèn** (*injection point*) — mỗi điểm là **một tham số của một request**. Một trang có 2 ô nhập liệu thì tính là 2 điểm chèn.

```mermaid
flowchart TD
    START(["Địa chỉ mục tiêu"]) --> RECON
    START --> AUTH

    subgraph RECON ["Recon — recon.py, chạy TRƯỚC khi đăng nhập"]
        direction TB
        R1["Quét cổng bằng socket<br/>không gọi Nmap ngoài"]
        R2["Đọc TLS, HSTS, cookie"]
        R3["Nhận diện công nghệ, máy chủ"]
        R4["Đọc robots.txt, sitemap.xml, .well-known"]
        R5["Đoán đường dẫn phổ biến<br/>admin/ · backup/ · .git/"]
    end

    subgraph AUTH ["Auth — auth.py"]
        A1["Đăng nhập: form / JSON-JWT / HTTP Basic"]
        A2["Giữ cookie + header, làm mới CSRF"]
        A3["Tự đăng nhập lại khi phiên hết hạn"]
        A4["Loại link đăng xuất và form đổi mật khẩu<br/>khỏi phạm vi bò"]
    end

    RECON -->|"recon_summary + URL mồi"| SEED
    RECON -->|"Finding observed<br/>vd cổng 3306 mở, HSTS sai"| REPORT1[["sang Tầng ④"]]
    AUTH -->|"Session"| SEED

    SEED["engine.py :: _build_recon_seeds<br/>nạp từng URL mồi vào site tree của ZAP"] --> ZAP

    subgraph ZAP ["Crawler — zap_client.py"]
        direction TB
        Z1["ZAP Spider<br/>phân tích HTML tĩnh"]
        Z2["ZAP Client Spider<br/>mở Firefox thật, theo dõi DOM<br/>xử lý được SPA/JavaScript"]
        Z1 --> Z3
        Z2 --> Z3
        Z3["core.urls — site tree hợp nhất<br/>mồi Recon + Spider + Client Spider"]
    end

    ZAP --> EXTRACT

    subgraph EXTRACT ["Trích điểm chèn — url_discovery.py"]
        direction TB
        E1["Tham số trên URL — query string"]
        E2["Ô nhập trong form HTML"]
        E3["Điểm chèn THÂN có cấu trúc<br/>XML cho XXE · JSON cho NoSQL"]
    end

    EXTRACT --> OUT(["Danh sách InjectionPoint → Tầng ②"])

    style RECON fill:#fef7e0,stroke:#fbbc04
    style ZAP fill:#fff8e1,stroke:#f9ab00
    style AUTH fill:#e8eaf6,stroke:#3f51b5
```

### Vì sao cần cả Recon lẫn ZAP

Câu hỏi hay gặp: ZAP bò ra URL rồi, còn cần Recon làm gì? **Cần** — hai thứ sinh ra kết quả khác nhau:

| | Recon | ZAP |
|---|---|---|
| Quét cổng, TLS, cookie, công nghệ | ✅ | ❌ ZAP chỉ nói HTTP, không làm được |
| Tìm đường dẫn **ẩn** (đoán path, robots, sitemap) | ✅ | ❌ crawler chỉ đi theo link có sẵn |
| Bò sâu theo link | gieo mồi | ✅ việc chính |

Hai việc Recon làm mà ZAP **không thể**:

1. **Phát hiện hạ tầng.** Trên lab bWAPP, Recon ra 2 phát hiện ZAP không bao giờ thấy: cổng MySQL 3306 mở ra mạng, và HSTS cấu hình sai.
2. **Tìm trang không có liên kết trỏ tới.** Crawler chỉ đi theo link nên không bao giờ tới được trang mà không trang nào link đến (trang quản trị, file sao lưu, endpoint ẩn). Recon đoán đường dẫn thì tới được.

> **Ví dụ cho dễ hình dung:** *ZAP đi qua mọi cánh cửa nó thấy lối tới. Recon cho biết toà nhà có tầng hầm (cổng 3306), kiểm xem khoá cửa có chắc không (TLS/HSTS), và tìm những cánh cửa không nối với hành lang nào.* Việc thứ hai không thể thay bằng "đi bộ nhiều hơn".

**Quan trọng — hai thứ này hợp nhất, không phải hai danh sách rời:** URL mồi của Recon được nạp vào site tree của ZAP từ đầu, nên `core.urls()` trả về **hợp của cả ba nguồn**. Đo trên lab: Recon gieo 305 mồi → Spider bò lên 368 URL. Hệ thống còn **tự kiểm tra độ phủ** — nếu Recon thấy nhiều đường dẫn hơn hẳn số URL bò được, nó ghi cảnh báo thẳng vào báo cáo thay vì giấu đi.

---

## 7. Chi tiết Tầng ② — Phát hiện

Tầng này trả lời: **"Chỗ này có dấu hiệu lỗi không?"** Nó được phép nhạy và sai, vì Verifier sẽ lọc lại.

```mermaid
flowchart TB
    IN(["InjectionPoint"]) --> GATE{"Chế độ quét?"}
    GATE -->|"passive"| HEUR
    GATE -->|"safe / moderate / full / aggressive"| DISPATCH

    HEUR["Heuristic + Anomaly — anomaly.py<br/>so với baseline: kích thước, mã trạng thái"] --> COLLECT

    subgraph DISPATCH ["scanner.py :: find_candidates — bảng điều phối 22 bộ dò"]
        direction TB

        subgraph G1 ["Nhóm chèn mã — bơm payload vào tham số"]
            direction LR
            P1["sqli"]
            P2["xss"]
            P3["cmdi"]
            P4["ssti"]
            P5["nosqli"]
            P6["xxe"]
        end

        subgraph G2 ["Nhóm đọc file / tài nguyên"]
            direction LR
            F1["path-traversal"]
            F2["lfi"]
            F3["rfi"]
            F4["ssrf"]
        end

        subgraph G3 ["Nhóm logic và phiên"]
            direction LR
            S1["idor"]
            S2["open-redirect"]
            S3["jwt"]
            S4["deserialization"]
        end

        subgraph G4 ["Nhóm mức ENDPOINT — chạy 1 lần/URL, không lặp theo tham số"]
            direction LR
            H1["csrf"]
            H2["session-fixation"]
            H3["cors"]
            H4["host-header"]
            H5["http-smuggling"]
            H6["websocket"]
        end

        G5["security-headers — tự cache theo URL"]
    end

    DISPATCH --> COLLECT
    DISPATCH -.->|"nếu KHÔNG bộ dò nào ra kết quả"| LLM
    LLM["LLM gợi ý payload<br/>lọc qua Safety Filter trước khi gửi"] --> COLLECT

    COLLECT["Gom Finding"] --> OUT(["suspected → Tầng ③<br/>observed → Tầng ④"])

    style G4 fill:#e8f0fe,stroke:#4285f4
    style LLM fill:#f3e8fd,stroke:#a142f4
    style DISPATCH fill:#f8f9fa,stroke:#5f6368
```

### Ba quyết định thiết kế đáng giải thích

1. **Cô lập lỗi theo từng bộ dò.** Mỗi bộ dò nằm trong `try/except` riêng. Một request hỏng chỉ làm bỏ **bộ dò đó**, không vứt các ứng viên mà những bộ dò trước đã tìm được. (Trước đây lỗi ở `xxe` làm mất cả phát hiện `sqli` — nhật ký lỗi mục #4.)

2. **Tách "check mức endpoint" khỏi "check mức tham số".** Sáu check — `csrf`, `session-fixation`, `cors`, `host-header`, `http-smuggling`, `websocket` — chỉ phụ thuộc vào (method, URL) và header/cookie, **không** phụ thuộc giá trị tham số. Chạy chúng một lần cho mỗi endpoint thay vì lặp theo từng tham số giúp giảm rất nhiều request thừa.

3. **Điểm chèn THÂN chỉ chạy check hiểu thân có cấu trúc.** Bơm payload theo-tham-số vào một thân XML/JSON chỉ sinh nhiễu, nên chỉ `xxe` và `nosqli` được chạy ở đó.

**Chạy song song:** 4 luồng cùng xử lý các điểm chèn, nhưng **nhịp gửi vẫn do một ScopeGuard chung điều phối** — 4 luồng không có nghĩa là gửi nhanh gấp 4.

---

## 8. Chi tiết Tầng ③ — Xác minh (lõi đề tài)

Tầng này trả lời: **"Lỗi đó có thật không?"** Đây là phần đóng góp chính của đề tài.

```mermaid
flowchart TB
    IN(["Finding: suspected"]) --> DISP{"verifier.py :: verify<br/>chọn oracle theo loại lỗ hổng"}

    DISP --> O1["<b>SQLi</b><br/>UNION trả giá trị DB tự tính<br/>chênh lệch TRUE/FALSE<br/>độ trễ ổn định trong dải"]
    DISP --> O2["<b>XSS</b><br/>Chromium thật chạy JS<br/>và ghi nonce vào window"]
    DISP --> O3["<b>CmdI</b><br/>kết quả lệnh echo nonce<br/>do shell hệ điều hành sinh"]
    DISP --> O4["<b>LFI · Path Traversal</b><br/>nội dung /etc/passwd<br/>do hệ thống tệp trả về"]
    DISP --> O5["<b>Open Redirect</b><br/>header Location do máy chủ đặt<br/>kèm mã 3xx"]
    DISP --> O6["<b>CRLF</b><br/>marker là TÊN một header thật<br/>không phải chuỗi trong body"]
    DISP --> O7["<b>SSRF · XXE mù</b><br/>mục tiêu TỰ GỌI VỀ<br/>listener OOB"]
    DISP --> O8["<b>CORS</b><br/>máy chủ dội lại Origin độc<br/>tách riêng khỏi wildcard"]
    DISP --> O9["<b>NoSQL</b><br/>toán tử ne được DB diễn giải<br/>đối chứng khoá-ngoặc-bịa"]
    DISP --> O10["<b>… đủ 19 oracle</b>"]

    O1 --> JUDGE
    O2 --> JUDGE
    O3 --> JUDGE
    O4 --> JUDGE
    O5 --> JUDGE
    O6 --> JUDGE
    O7 --> JUDGE
    O8 --> JUDGE
    O9 --> JUDGE
    O10 --> JUDGE

    JUDGE{"Bằng chứng có phải thứ<br/>CHỈ lỗ hổng thật mới tạo ra?"}

    JUDGE -->|"có, và lặp lại ổn định"| VER["<b>verified</b><br/>lưu verification: oracle, nonce<br/>lưu cặp request/response làm PoC"]
    JUDGE -->|"không đủ cơ sở"| UNC["<b>unconfirmed</b>"]
    JUDGE -->|"chứng minh ngược lại"| REF["<b>refuted</b> + lý do"]

    style VER fill:#e6f4ea,stroke:#34a853,stroke-width:3px
    style JUDGE fill:#fce8e6,stroke:#ea4335,stroke-width:2px
    style O2 fill:#e8f0fe,stroke:#4285f4
    style O7 fill:#e8f0fe,stroke:#4285f4
```

### Quy tắc vàng của oracle

> **Oracle không được lấy chính dữ liệu mình gửi làm bằng chứng.**

Trang web nào cũng hay in lại tham số nhập vào, nên *"thấy chuỗi đánh dấu trong phản hồi"* là **bằng chứng vòng tròn**. Đây là nguồn báo động giả lớn nhất, và là thứ đã phải sửa đi sửa lại nhiều lần khi chạy thật:

| Cạm bẫy đã gặp | Vì sao sai | Cách sửa |
|---|---|---|
| SSRF: máy chủ trả mã 500 | App nào gặp đầu vào lạ cũng có thể trả 500 | Bỏ hẳn oracle "500"; chỉ nhận OOB hoặc tái lập chữ ký dịch vụ nội bộ |
| SSRF: thấy chữ `instance-id` trong phản hồi | Chữ đó **nằm sẵn trong URL ta gửi** — máy chủ chỉ phản chiếu lại | Loại mọi chữ ký là chuỗi con của payload |
| SQLi UNION: thấy nonce trong trang | Nonce nằm trong **thông báo lỗi cú pháp** của MySQL, không chứng minh UNION chạy | Loại trang có chữ ký lỗi SQL |
| SQLi theo thời gian: lấy trung bình mẫu | Một mẫu dị thường 98 giây kéo trung bình lên | Dùng `min(payload)` so `max(baseline)`, kèm chặn trên |
| NoSQL: `[$ne]` cho trang dài hơn `[$eq]` | PHP **array-hoá mọi khoá ngoặc** như nhau, không phải MongoDB diễn giải toán tử | Thêm probe đối chứng khoá-ngoặc-bịa `[wpzz]` |
| CRLF: marker xuất hiện trong header | Marker chỉ là **chuỗi con trong giá trị** một header, không phải header bị tách | Đòi marker là **tên** một header |
| CORS: `Access-Control-Allow-Origin: *` | `*` **không phải** phản chiếu Origin, tác động khác hẳn | Tách nhãn `wildcard-acao` khỏi `origin-reflection` |
| SSRF: payload `file:///etc/passwd` đọc được file | Scheme `file:` **không tạo request mạng** nào — đó là LFI, không phải SSRF | Chặn trước mọi scheme cục bộ (`file:`, `php:`, `data:`…) |
| Thời gian: lấy "thời gian trôi qua" làm thời gian máy chủ xử lý **request của ta** | Quét 4 luồng dùng chung một `PHPSESSID`; PHP khoá file session theo từng request → một luồng chạy `SLEEP(2)` thật làm **mọi** luồng khác đứng ~2s. Đo thật: `POST /security.php` (chỉ đặt cookie, không có SQL) chậm 2007ms 344 lần | **Kẹp cặp**: mỗi mẫu payload nằm giữa hai request vô hại; mẫu kẹp cũng chậm ⇒ cả máy chủ khựng ⇒ loại |
| Thời gian: oracle smuggling đếm "2/3 lần chậm > 5 giây" | Thời gian **chờ retry của chính ta** (tới 12s) nằm trong cửa sổ đo → tự chế ra một lỗ hổng mức nghiêm trọng | Probe framing không retry với mọi lỗi vận chuyển, **và** thêm POST đối chứng |
| CORS: `Allow-Origin: *` là `verified` | Trình duyệt **chặn hẳn** `*` kèm credentials → không đọc được dữ liệu có phiên của ai. Đo thật: 6/6 phát hiện `verified` của Juice Shop chỉ là header này | Hạ xuống `observed` — quan sát cấu hình, không phải khai thác |
| IDOR: đổi id ra object khác, hợp lệ, ổn định | Đó là hành vi **bình thường** của mọi endpoint tài nguyên (`?id=1` so `?id=2`), không nói gì về phân quyền. Đo thật: 5/5 ca sai, param còn là ô tìm kiếm / ô chọn mức khó | Hạ xuống `suspected`; muốn `verified` phải có **hai tài khoản** |
| Host header: marker ở **bất kỳ đâu** trong body | Trang chẩn đoán in `Host: <marker>` thì không đầu độc được link hay cache | Đòi marker nằm **trong một URL** (hoặc trong `Location`), và lưu kèm `snippet` làm bằng chứng |
| SQLi chỉ thử payload mở đầu bằng dấu nháy `'` | Điểm tiêm **dạng số** (`WHERE id = $x`, không nháy) bị bỏ sót — đo thật trên DVWA medium: `1' AND SLEEP(2)` không ăn nhưng `1 AND SLEEP(2)` trễ 2s | Thêm họ biến thể **dạng số**, và seed `1` làm toán hạng trái khi giá trị gốc rỗng |
| Thời gian: vòng kẹp chạy **song song nhiều luồng** | Mẫu kẹp của luồng này bị `SLEEP` của luồng anh em (chung PHPSESSID) làm chậm → loại oan **SQLi thật** (mặt trái của dòng session-lock ở trên) | **Nối tiếp** probe time-based bằng một khoá (#61): cứu được 2 SQLi thật trên bWAPP. DVWA (3 điểm time-based cùng lúc) vẫn là FN an toàn — sửa triệt để: session riêng mỗi luồng / oracle boolean tương đối |

Mỗi lần sửa đều kèm một bài kiểm thử được chứng minh **thất bại trên mã lỗi cũ** trước, rồi mới **đạt trên mã đã sửa** — để chắc chắn bài kiểm thử thật sự bắt được lỗi chứ không chạy chiếu lệ. Toàn bộ ghi ở [`14-nhat-ky-loi-va-sua.md`](14-nhat-ky-loi-va-sua.md).

### Năm trạng thái của một phát hiện

| Trạng thái | Nghĩa | Có chấm CVSS? |
|---|---|---|
| `verified` | Oracle đã chứng minh, có bằng chứng kèm theo | ✅ |
| `observed` | Quan sát trực tiếp được, không có gì để "chứng minh" — vd thiếu header bảo mật | ✅ nếu loại lỗi có mẫu CVSS |
| `suspected` | Detector thấy dấu hiệu nhưng loại lỗi này **chưa có oracle** — vd CSRF | ❌ |
| `unconfirmed` | Oracle đã chạy nhưng không đủ cơ sở kết luận | ❌ |
| `refuted` | Đã chứng minh là báo nhầm, có ghi lý do | ❌ |

> **22 bộ dò nhưng 19 oracle** — ba check (`csrf`, `security-headers`, nhóm `anomaly`) chỉ có tầng phát hiện, vì bản chất chúng là *quan sát cấu hình* chứ không phải *khai thác*, nên không có gì để chứng minh bằng PoC.

---

## 9. Chi tiết Tầng ④ — Báo cáo

```mermaid
flowchart LR
    IN(["ScanResult<br/>findings + refuted + recon"]) --> RP

    subgraph RP ["Reporter — reporter.py"]
        direction TB
        C1["Chấm CVSS v3.1 từ vector mẫu<br/>tính bằng thư viện cvss<br/>chỉ cho verified và observed"]
        C2["Dựng PoC: lệnh cURL tái hiện được"]
        C3["Gắn CWE + WSTG"]
        C4["Gộp cảnh báo ZAP và phát hiện Recon<br/>vào cùng danh sách, GIỮ trường source"]
    end

    RP --> LLMB

    subgraph LLMB ["LLM viết diễn giải — chạy SAU CÙNG"]
        direction TB
        L1["Tác hại: kẻ tấn công làm được gì"]
        L2["Cách sửa: 4-6 gạch đầu dòng"]
        L3["Tóm tắt điều hành cho quản lý"]
        L4["Phân tích mẫu chung, chuỗi rủi ro"]
    end

    LLMB --> OUT

    subgraph OUT ["Đầu ra"]
        direction TB
        J["output/results.json<br/>đầy đủ, có cặp request/response"]
        H["output/results.html<br/>bản để đọc và nộp"]
        D[("output/webproof.db<br/>SQLite: tra cứu, so sánh lịch sử")]
        E["output/evidence/ — ảnh chụp màn hình"]
    end

    OUT --> DASH["Dashboard :5001<br/>bảng phát hiện · biểu đồ · lịch sử · chi tiết từng lỗi"]

    style LLMB fill:#f3e8fd,stroke:#a142f4
    style RP fill:#e6f4ea,stroke:#34a853
```

**Nguyên tắc với CVSS:** điểm được tính **bằng thư viện `cvss` từ vector chuẩn**, không dùng công thức nội suy theo số lần xuất hiện như bài báo gốc. **LLM không chấm điểm này.** Trường `cvss_score` để `NULL` được — "chưa tính CVSS" và "CVSS bằng 0" là hai điều khác hẳn nhau.

**Nguyên tắc với LLM:** mọi lần gọi đều kèm một system prompt chung, nhiệt độ 0,3 cho ít ngẫu nhiên. Nếu Ollama không chạy được, công cụ dùng câu mẫu viết sẵn — **báo cáo vẫn được tạo**, không hỏng cả lần quét.

---

## 10. Cổng ra mạng — ScopeGuard

Toàn bộ nằm trong `http_client.py`. Đây là **chỗ duy nhất** gói tin rời khỏi máy.

```mermaid
sequenceDiagram
    participant M as Module<br/>Recon/Auth/Detector/Verifier
    participant G as ScopeGuard
    participant T as Mục tiêu

    M->>G: guard.request(method, url, ...)

    Note over G: 1. CHẶN PHẠM VI
    G->>G: so host VÀ cổng với scope_hosts
    alt ngoài phạm vi
        G--xM: OutOfScopeError — gói tin KHÔNG rời máy
    end

    Note over G: 2. GIỚI HẠN NHỊP
    G->>G: rate_limit req/giây + trần request đồng thời
    Note over G: 3. BACK-OFF thích ứng
    G->>G: bị chặn/timeout nhiều → nhân hệ số chờ 1.5x, trần 8x

    G->>T: gửi request thật
    T-->>G: response

    Note over G: 4. KIỂM TỪNG BƯỚC REDIRECT
    G->>G: Location dị dạng → dừng theo redirect, trả chính response đó
    G->>G: redirect ra ngoài phạm vi → chặn

    Note over G: 5. PHẢN ỨNG KHI BỊ CHẶN
    G->>G: ≥50% bị chặn → cảnh báo mềm, quét chậm lại
    G->>G: ≥85% → DỪNG CỨNG, tránh bị ban
    G->>G: 70%/50 request gần nhất là 5xx → DỪNG KHẨN CẤP

    G->>G: 6. Ghi nhật ký ĐÃ CHE BÍ MẬT
    G-->>M: response
```

| Bước | Cơ chế | Vì sao cần |
|---|---|---|
| 1 | So **cả host lẫn cổng** với `scope_hosts`, kiểm lại ở **từng bước** redirect, không cờ nào bypass được | Ràng buộc pháp lý: quét ngoài phạm vi cho phép là vi phạm |
| 2 | `rate_limit` req/giây **và** trần số request bay đồng thời (hai thứ độc lập) | Không làm sập mục tiêu |
| 3 | Back-off thích ứng, co lại khi mục tiêu khoẻ trở lại | Bị chặn thì chậm lại, đừng cố đấm |
| 4 | Tự xử lý redirect thay vì để thư viện làm | Trang open-redirect hay dội payload vào `Location`, làm thư viện ném lỗi và **bỏ cả check** (nhật ký lỗi #45) |
| 5 | Hai mức: cảnh báo mềm → dừng cứng | Tránh bị ban IP, và tránh tự gây DoS |
| 6 | Redact URL trước khi ghi; secret đọc từ **biến môi trường** | Không để mật khẩu/khoá API lọt vào nhật ký hay kho mã |

> Chromium của oracle XSS tự mở kết nối riêng, nên **được truyền ScopeGuard vào** để vẫn chịu kiểm phạm vi.

---

## 11. Mô hình dữ liệu trong bộ nhớ

Tất cả là `dataclass` trong `models.py` — đây là **hợp đồng dữ liệu** giữa mọi module.

```mermaid
classDiagram
    class ScanConfig {
        +str target
        +list~str~ scope_hosts
        +list~str~ enabled_checks
        +str scan_mode
        +float rate_limit
        +int detect_concurrency
        +bool use_llm
        +str llm_model
        +dict zap
        +AuthConfig auth
    }

    class AuthConfig {
        +str login_url
        +str method
        +str username
        +str password
        +str logged_in_indicator
        +str csrf_field
        +dict extra_cookies
        +str post_login_url
    }

    class Session {
        +dict cookies
        +dict headers
        +str csrf_token
        +Callable logged_in_check
    }

    class InjectionPoint {
        +str url
        +str method
        +str param
        +dict params
        +str source
        +str body
        +str content_type
        +bool is_body_point
    }

    class Finding {
        +str vuln_type
        +str subtype
        +str check_id
        +str url
        +str method
        +str param
        +str payload
        +str status
        +str severity
        +str evidence
        +str source
        +dict verification
        +dict exchange
        +str screenshot
    }

    class ScanResult {
        +str target
        +str started_at
        +float duration_sec
        +int urls_crawled
        +int injection_points
        +int requests_sent
        +list~Finding~ findings
        +list~dict~ refuted
        +dict recon_summary
    }

    ScanConfig "1" *-- "0..1" AuthConfig : cấu hình đăng nhập
    AuthConfig ..> Session : auth.py tạo ra
    ScanConfig ..> InjectionPoint : crawler sinh ra
    InjectionPoint ..> Finding : detector/verifier sinh ra
    ScanResult "1" *-- "n" Finding : gói kết quả
```

Hai trường đáng chú ý trên `Finding`:

- **`verification`** — kết quả oracle: tên oracle, nonce, số lần lặp. Đây là thứ phân biệt "đã chứng minh" với "đoán".
- **`exchange`** — cặp request/response đầy đủ làm bằng chứng (tối đa 256 KB mỗi chiều). Vì nặng nên **không** vào CSDL, chỉ nằm trong file JSON.

---

## 12. Sơ đồ ERD — cơ sở dữ liệu

SQLite, tệp `output/webproof.db`, định nghĩa trong `db.py`. Bật chế độ WAL nên dashboard vẫn đọc được trong khi một lần quét đang ghi.

```mermaid
erDiagram
    SCANS ||--o{ FINDINGS : "có nhiều"
    SCANS ||--o{ COVERAGE_URLS : "đã bò qua"
    SCANS ||--o{ COVERAGE_POINTS : "đã thử"
    SCANS ||--o{ REFUTED : "đã loại"

    SCANS {
        INTEGER id PK "AUTOINCREMENT"
        TEXT target "địa chỉ đã quét"
        TEXT scan_mode "passive|safe|moderate|full|aggressive"
        TEXT started_at UK "cùng target tạo khoá tự nhiên"
        TEXT finished_at
        REAL duration_sec
        INTEGER urls_crawled
        INTEGER injection_points
        INTEGER requests_sent
        INTEGER total_findings "đếm sẵn cho trang lịch sử"
        INTEGER verified_findings "đếm sẵn cho trang lịch sử"
        TEXT report_path "trỏ tới file JSON gốc"
        TEXT metadata_json
        TEXT recon_json
        TEXT imported_at
    }

    FINDINGS {
        INTEGER id PK "AUTOINCREMENT"
        INTEGER scan_id FK "ON DELETE CASCADE"
        INTEGER idx UK "vị trí trong mảng findings của JSON"
        TEXT vuln_type "vd SQL Injection"
        TEXT subtype
        TEXT check_id "vd sqli, xss"
        TEXT url
        TEXT method
        TEXT param
        TEXT payload
        TEXT status "verified|observed|suspected|unconfirmed|refuted"
        TEXT source "webproof-detector|zap-alert|recon"
        TEXT evidence
        TEXT detected_at
        REAL cvss_score "NULL = chưa tính, KHÁC 0"
        TEXT cvss_severity
        TEXT cvss_vector
        TEXT cwe
        TEXT wstg
        TEXT impact "LLM viết"
        TEXT remediation "LLM viết"
        TEXT verification_json "kết quả oracle"
        INTEGER has_exchange "1 = JSON có request/response"
        TEXT screenshot
    }

    COVERAGE_URLS {
        INTEGER scan_id FK "ON DELETE CASCADE"
        TEXT url
        INTEGER from_spider "1 = ZAP Spider tìm ra"
    }

    COVERAGE_POINTS {
        INTEGER scan_id FK "ON DELETE CASCADE"
        TEXT url
        TEXT method
        TEXT param
        TEXT source
    }

    REFUTED {
        INTEGER scan_id FK "ON DELETE CASCADE"
        TEXT vuln_type
        TEXT url
        TEXT param
        TEXT reason "vì sao bị loại"
    }

    SCHEMA_INFO {
        INTEGER version "phiên bản schema trong file DB"
        TEXT applied_at
    }
```

### Giải thích thiết kế

**① Ranh giới: cái gì vào CSDL, cái gì không** — đây là quyết định quan trọng nhất của phần này.

| Dữ liệu | Nơi lưu | Vì sao |
|---|---|---|
| Thông tin lần quét, phát hiện, CVSS, độ phủ | **SQLite** | Có cấu trúc, cần lọc và đếm |
| Thân request/response từng phát hiện | file JSON | Khối lượng lớn (tới 256 KB/chiều), chỉ xem từng cái một |
| Ảnh chụp màn hình | `output/evidence/` | Tệp nhị phân |
| Báo cáo HTML | `output/*.html` | Sản phẩm để nộp, không phải dữ liệu |

**Sợi dây nối hai bên:** mỗi lần quét lưu `report_path` trỏ tới file JSON; mỗi phát hiện lưu `idx` là vị trí của nó trong mảng `findings` của file đó. Từ một dòng trong CSDL luôn tìm lại được bằng chứng đầy đủ.

**② `UNIQUE (target, started_at)` trên `scans`.** Một mục tiêu chỉ có thể bắt đầu quét một lần tại một thời điểm, nên cặp này là **khoá tự nhiên**. Nhờ nó, nhập lại cùng một báo cáo sẽ **ghi đè** bản cũ thay vì đẻ bản sao — script nhập hàng loạt chạy lại bao nhiêu lần cũng không làm bẩn dữ liệu.

**③ Bảng `refuted` tồn tại để chứng minh tính trung thực.** Giữ lại các ứng viên đã bị loại kèm lý do — vừa chứng minh công cụ không im lặng vứt bỏ kết quả, vừa để dò xem bộ lọc có đang quá tay không.

**④ `total_findings` và `verified_findings` là dữ liệu lặp có chủ đích.** Trang lịch sử liệt kê hàng chục lần quét và chỉ cần hai con số này, nên để sẵn thay vì `COUNT` qua bảng `findings` cho từng dòng.

**⑤ Mọi khoá ngoại đều `ON DELETE CASCADE`** — xoá một lần quét là sạch toàn bộ dữ liệu con. Lưu ý `PRAGMA foreign_keys` phải **bật** thì cascade mới chạy; `db.py::connect()` lo việc đó.

**⑥ Vì sao SQLite chứ không phải PostgreSQL:** WebProof là công cụ một người dùng chạy trên máy cá nhân, mỗi lúc chỉ một lần quét đang ghi. Vế yếu của SQLite (nhiều phiên ghi đồng thời) không chạm tới ta; còn vế mạnh (không thêm container, thư viện có sẵn trong Python, sao lưu bằng một lệnh copy) thì chạm đúng.

**⑦ Ghi CSDL được bọc `try/except`.** Báo cáo JSON ghi xong trước và đã đầy đủ, nên CSDL hỏng chỉ mất chỗ tra cứu, **không được làm hỏng một lần quét vừa chạy hàng giờ**.

---

## 13. Vòng đời một phát hiện

Ghép tất cả lại: theo chân **một ô nhập liệu** từ lúc được tìm thấy đến lúc lên báo cáo.

```mermaid
stateDiagram-v2
    [*] --> DiemChen: Crawler tìm ra ô nhập liệu

    DiemChen: Điểm chèn (URL, method, tham số)

    DiemChen --> Suspected: Detector bơm probe rẻ, thấy DẤU HIỆU bất thường
    DiemChen --> Observed: Quan sát trực tiếp (thiếu header, cookie thiếu cờ)
    DiemChen --> [*]: không có dấu hiệu gì

    Suspected: suspected — nghi ngờ, chưa kết luận

    Suspected --> Verified: Oracle chứng minh được + lặp lại ổn định
    Suspected --> Unconfirmed: Oracle chạy nhưng không đủ cơ sở
    Suspected --> Refuted: Oracle chứng minh ngược lại

    Verified: verified ★ — có bằng chứng request/response
    Observed: observed
    Unconfirmed: unconfirmed
    Refuted: refuted (kèm lý do)

    Verified --> BaoCao: chấm CVSS + LLM viết tác hại/cách sửa
    Observed --> BaoCao: chấm CVSS nếu có mẫu
    Suspected --> BaoCao: ghi nhận, KHÔNG chấm CVSS
    Unconfirmed --> BaoCao: ghi nhận, KHÔNG chấm CVSS
    Refuted --> BangRefuted: vào bảng refuted

    BaoCao: results.json + report.html + SQLite
    BangRefuted: chứng minh không vứt bỏ kết quả im lặng

    BaoCao --> [*]
    BangRefuted --> [*]
```

> **Một nhánh không vẽ trên sơ đồ cho đỡ rối:** với loại lỗi **chưa có oracle** (như CSRF),
> phát hiện **ở nguyên trạng thái `suspected`** và đi thẳng sang báo cáo — được ghi nhận
> nhưng không chấm CVSS và không bao giờ được gọi là `verified`.

### Ví dụ cụ thể — ô `name` trên trang XSS của DVWA

| Bước | Việc xảy ra | Trạng thái |
|---|---|---|
| 1 | ZAP Client Spider tìm ra trang; `url_discovery` đọc form, ghi nhận điểm chèn `name` | — |
| 2 | Detector gửi một chuỗi đánh dấu vô hại, thấy nó bị **in lại** trên trang | `suspected` |
| 3 | Verifier mở **Chromium thật**, nạp trang, chèn payload có `window.<nonce>` | — |
| 4 | Đọc `window` trong trình duyệt: **nonce có ở đó** → JavaScript đã thực thi | `verified` |
| 5 | Lưu cặp request/response + ảnh chụp màn hình làm bằng chứng | — |
| 6 | Chấm CVSS từ vector; LLM viết tác hại và cách sửa | → báo cáo |

Nếu ở bước 4 nonce **không** có trong `window` — nghĩa là chuỗi chỉ bị in ra dưới dạng văn bản, đã được trang web escape đúng cách — thì kết quả là `unconfirmed`, **không** phải `verified`. Đây chính là chỗ tầng xác minh loại báo động giả.

---

## 14. Ranh giới an toàn

Đây là **điều kiện tiên quyết**, không phải tính năng phụ. Vi phạm bất kỳ mục nào là sai phạm, không phải lỗi kỹ thuật.

| # | Ràng buộc | Thực thi ở đâu |
|---|---|---|
| 1 | `scope_hosts` rỗng → Engine **từ chối chạy** | `engine.py` |
| 2 | Chỉ quét host/URL **trong** scope; kiểm lại ở từng bước redirect, không cờ nào bypass | `http_client.py::ScopeGuard` |
| 3 | Payload **chỉ đọc / thăm dò**. Bộ lọc loại payload ghi/xoá/DoS (`DROP`, `DELETE`, `UPDATE`, `rm`, `shutdown`…) **trước khi gửi**, kể cả payload do LLM sinh | `payloads.py::Safety Filter` |
| 4 | Không tự vượt CAPTCHA/MFA, không tự tạo tài khoản, không đổi mật khẩu | `auth.py` — loại form đổi mật khẩu khỏi phạm vi bò |
| 5 | Mục tiêu chặn >85% → **tự dừng** và nói rõ lý do | `ScopeGuard` |
| 6 | Secret (mật khẩu, khoá ZAP) đọc từ **biến môi trường**; không vào tệp cấu hình, không vào kho mã | `config_loader.py` |
| 7 | **Không port-forward** các cổng 5001/8090/11434/8080/8081/8082 ra internet | Vận hành |
| 8 | Chỉ chạy trên lab huấn luyện hoặc hệ thống **có văn bản cho phép** | `consent.py` — bắt xác nhận trước khi quét |

**Nguyên tắc báo cáo trung thực:** báo cáo phải nói cả phần **thiếu** — độ phủ thấp, bị chặn giữa chừng, WAF can thiệp đều được ghi lại.

> Một lần quét sót trang mà **im lặng** còn nguy hiểm hơn là không quét, vì nó tạo cảm giác an toàn giả.

---

## 15. Bảng tra nhanh

### 22 bộ dò, chia theo nhóm

| Nhóm | Các check |
|---|---|
| **Chèn mã** | `sqli` · `xss` · `cmdi` · `ssti` · `nosqli` · `xxe` |
| **Đọc file / tài nguyên** | `path-traversal` · `lfi` · `rfi` · `ssrf` |
| **Logic và phiên** | `idor` · `open-redirect` · `jwt` · `deserialization` |
| **Mức endpoint** (chạy 1 lần/URL) | `csrf` · `session-fixation` · `cors` · `host-header` · `http-smuggling` · `websocket` |
| **Cấu hình** | `security-headers` |
| **Thống kê** | `anomaly` (heuristic + so baseline) |

### 5 chế độ quét

| Chế độ | Bật gì |
|---|---|
| `passive` | Chỉ quan sát, **không bơm payload** |
| `safe` | Probe cơ bản, không evasion, không time-based |
| `moderate` | Thêm fuzzer, dò sâu hơn |
| `full` | Đủ 22 check, bật evasion, OOB, time-based |
| `aggressive` | Như `full` nhưng nới trần request |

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

| Cần gì | Mở file |
|---|---|
| Nhật ký lỗi khi chạy thật + cách sửa + test bảo vệ | [`14-nhat-ky-loi-va-sua.md`](14-nhat-ky-loi-va-sua.md) |
| Chi tiết thuật toán phát hiện + oracle từng mục | [`07-verifier-20-muc.md`](07-verifier-20-muc.md) |
| Danh mục kiểm thử đối chiếu OWASP Top 10 | [`04-danh-muc-kiem-thu.md`](04-danh-muc-kiem-thu.md) |
| Đăng nhập và quản lý phiên | [`11-auth.md`](11-auth.md) |
| Yêu cầu để dùng trong engagement thật | [`12-tu-lab-ra-thuc-te.md`](12-tu-lab-ra-thuc-te.md) |
| Chấm CVSS và cấu trúc báo cáo | [`13-reporter-va-cvss.md`](13-reporter-va-cvss.md) |
| Dựng hệ thống trên máy mới | [`16-thiet-lap-may-pc-o-nha.md`](16-thiet-lap-may-pc-o-nha.md) |
| Tài liệu giai đoạn thiết kế (lưu trữ) | [`archive/`](archive/) |
