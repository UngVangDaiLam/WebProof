<!--
  SLIDE BÁO CÁO — chiếu bằng Marp / reveal.js / VS Code Markdown Preview.
  Dấu "---" ngăn giữa các slide. Sơ đồ Mermaid cần trình chiếu hỗ trợ Mermaid.
  Chi tiết kiến trúc (12 sơ đồ, bảng cạm bẫy oracle): docs/02-kien-truc-he-thong.md
-->

# WebProof

### Kiểm thử xâm nhập web có tầng **xác minh**

Xây từ phê bình · Kaya, Dagdogen, Ozdem & Das (2026)
*Expert Systems With Applications* 298, mã bài 129623

---

# Bài báo gốc làm gì

```mermaid
flowchart LR
    A["Gọi OWASP ZAP<br/>qua Python API"]:::b --> B["Phân tích<br/>dữ liệu quét"]:::b --> C["Báo cáo<br/>CVSS · PDF/HTML"]:::g
    classDef b fill:#4285f433,stroke:#4285f4
    classDef g fill:#34a85333,stroke:#34a853
```

Tự động hoá pentest web · giao diện + báo cáo

**Kết quả họ công bố:** đếm được bao nhiêu lỗ hổng

---

# Hạn chế — họ tự nêu

| Yếu ở | |
|---|---|
| Xác thực nhiều bước | CAPTCHA |
| Kiểm phân quyền | Chiếm phiên |
| Payload bị làm rối | XXE, tràn bộ đệm |

### Hướng mở rộng họ đề ra

> *"phân tích truy vấn động · heuristic ·* **giảm false positive**"

---

# Hạn chế — mình nhận ra

## ① Chỉ ĐẾM, không kiểm đúng/sai

```mermaid
flowchart LR
    S["Scanner"]:::b --> N["<b>38 phát hiện</b>"]:::b --> Q{"Bao nhiêu cái<br/>ĐÚNG?"}:::r --> X["Bài báo:<br/>không trả lời"]:::p
    classDef b fill:#4285f433,stroke:#4285f4
    classDef r fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef p fill:#9aa0a622,stroke:#9aa0a6
```

Không precision · không recall · không tỉ lệ báo nhầm

**Nghịch lý:** chính họ viết *"SQLi dễ cho nhiều false positive"* — biết vấn đề, **không đo**

---

# Hạn chế — mình nhận ra (tiếp)

## ② Không công bố mục tiêu test

"Test Page 1", "Test Page 2", "ứng dụng nhỏ/vừa/lớn"

→ **Không ai tái lập được**

## ③ Không công bố mã nguồn

---

# Khoảng trống → Ý tưởng

```mermaid
flowchart LR
    D["<b>Detector</b><br/>thấy dấu hiệu"]:::b -->|"suspected"| V["<b>Verifier</b><br/>oracle kiểm chứng"]:::r -->|"verified"| R["Báo cáo"]:::g
    D -.->|"KHÔNG được<br/>tự kết luận"| X(("✕")):::p
    classDef b fill:#4285f433,stroke:#4285f4
    classDef r fill:#ea433533,stroke:#ea4335,stroke-width:3px
    classDef g fill:#34a85333,stroke:#34a853
    classDef p fill:#9aa0a622,stroke:#9aa0a6
```

### Tách **thẩm quyền kết luận** khỏi khâu phát hiện

Chỉ oracle mới được gán `verified`

---

# Kiến trúc — 4 tầng

```mermaid
flowchart TD
    U["Dashboard :5001 · CLI"]:::plain
    subgraph NET ["Mọi request đi qua ScopeGuard"]
        T1["<b>① THU THẬP</b><br/><i>Có chỗ nào để tấn công?</i>"]:::t1
        T2["<b>② PHÁT HIỆN</b> · 22 bộ dò<br/><i>Có dấu hiệu lỗi không?</i>"]:::t2
        T3["<b>③ XÁC MINH ★</b> · 19 oracle<br/><i>Lỗi đó có THẬT không?</i>"]:::t3
    end
    T4["<b>④ BÁO CÁO</b> · CVSS · PoC"]:::t4
    LLM["LLM cục bộ<br/>Ollama"]:::llm

    U --> NET
    T1 -->|"điểm chèn"| T2
    T2 -->|"suspected"| T3
    T3 -->|"verified · refuted"| T4
    T2 -->|"observed"| T4
    T4 -.-> LLM -.-> T4

    style NET fill:none,stroke:#9aa0a6,stroke-width:2px
    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t1 fill:#f9ab0033,stroke:#f9ab00
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:3px
    classDef t4 fill:#34a85333,stroke:#34a853
    classDef llm fill:#a142f433,stroke:#a142f4
```

---

# Lõi đề tài — Tầng xác minh

```mermaid
flowchart TD
    IN(["suspected"]):::plain --> V["chọn 1 trong<br/><b>19 oracle</b>"]:::t2 --> RUN["chạy thử · thu bằng chứng"]:::t2 --> J{"Bằng chứng này<br/><b>CHỈ lỗ hổng thật</b><br/>mới tạo ra?"}:::t3
    J -->|"có · lặp lại ổn định"| VER["<b>verified</b><br/>+ nonce + req/res"]:::t4
    J -->|"chưa đủ cơ sở"| UNC["unconfirmed"]:::plain
    J -->|"chứng minh ngược"| REF["<b>refuted</b> + lý do"]:::plain

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef t2 fill:#4285f433,stroke:#4285f4
    classDef t3 fill:#ea433533,stroke:#ea4335,stroke-width:3px
    classDef t4 fill:#34a85333,stroke:#34a853
```

---

# Oracle đòi bằng chứng gì

| Lỗi | Bằng chứng |
|---|---|
| **XSS** | Chromium **thật** chạy JS, ghi nonce vào `window` |
| **SQLi** | DB **tự tính** giá trị · độ trễ ổn định |
| **CmdI** | nonce do **shell hệ điều hành** sinh |
| **LFI** | nội dung `/etc/passwd` do **hệ thống tệp** trả |
| **SSRF · XXE mù** | mục tiêu **tự gọi về** listener OOB |

### Quy tắc vàng

> Payload xuất hiện lại trong phản hồi **không phải** bằng chứng

---

# Năm trạng thái

```mermaid
flowchart LR
    A["<b>verified</b><br/>đã chứng minh"]:::g
    B["<b>suspected</b><br/>nghi, chưa chứng minh"]:::y
    C["<b>observed</b><br/>quan sát được"]:::b
    D["<b>unconfirmed</b><br/>không kết luận được"]:::p
    E["<b>refuted</b><br/>đã thử và BÁC BỎ"]:::r
    classDef g fill:#34a85333,stroke:#34a853,stroke-width:2px
    classDef y fill:#f9ab0033,stroke:#f9ab00
    classDef b fill:#4285f433,stroke:#4285f4
    classDef p fill:#9aa0a622,stroke:#9aa0a6
    classDef r fill:#ea433533,stroke:#ea4335
```

`refuted` — **không công cụ nào trong bài báo có**

Với dev, *"đã kiểm, không có lỗi"* cũng là thông tin

---

# An toàn tự áp

```mermaid
flowchart LR
    P["Payload"]:::b --> SG{"<b>ScopeGuard</b>"}:::r
    SG -->|"trong scope"| T["Mục tiêu"]:::t
    SG -->|"ngoài scope"| X(("✕ chặn")):::p
    classDef b fill:#4285f433,stroke:#4285f4
    classDef r fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef t fill:#f9ab0033,stroke:#f9ab00
    classDef p fill:#9aa0a622,stroke:#9aa0a6
```

Payload **chỉ đọc** · rate-limit + back-off · emergency stop

**OOB listener tự dựng** — callback về máy mình, không mượn miền bên thứ ba

---

# Phương pháp đánh giá

### Không được chấm trên web đã dùng để sửa

```mermaid
flowchart LR
    A["DVWA · bWAPP<br/>Juice Shop"]:::y -->|"dùng để PHÁT TRIỂN"| B["sửa hàng chục lỗi"]:::b
    B -.->|"chấm ở đây<br/>= số liệu giả"| X(("✕")):::p
    C["<b>WackoPicko</b>"]:::r -->|"GIỮ RIÊNG<br/>chưa từng dùng"| D["chấm ở đây"]:::g
    classDef y fill:#f9ab0033,stroke:#f9ab00
    classDef b fill:#4285f433,stroke:#4285f4
    classDef r fill:#ea433533,stroke:#ea4335,stroke-width:2px
    classDef g fill:#34a85333,stroke:#34a853
    classDef p fill:#9aa0a622,stroke:#9aa0a6
```

WackoPicko — benchmark học thuật, **có đăng nhập** (đúng chỗ họ tự nhận yếu)

---

# Bố trí đo — công bằng

```mermaid
flowchart TD
    subgraph S ["Cùng điều kiện cho cả 6"]
        R["App vừa RESET sạch"]:::y
        K["Cùng 1 cookie phiên"]:::y
        L["--cpus 8 · --memory 2g"]:::y
        Q["Chạy TUẦN TỰ"]:::y
    end
    S --> W["WebProof"]:::g
    S --> Z["ZAP · Wapiti"]:::b
    S --> N["Nuclei · Nikto"]:::b
    S --> Q2["sqlmap"]:::b
    style S fill:none,stroke:#9aa0a6,stroke-width:2px
    classDef y fill:#f9ab0033,stroke:#f9ab00
    classDef g fill:#34a85333,stroke:#34a853,stroke-width:2px
    classDef b fill:#4285f433,stroke:#4285f4
```

---

# Ground-truth: **20 lỗ hổng**

Đọc 49 file PHP · truy mọi chỗ đọc `$_GET/$_POST/$_FILES`

| Mức | Số | Ví dụ |
|---|---|---|
| **Nghiêm trọng** | **8** | SQLi `login·username` · CmdI `passcheck·password` · CmdI bậc hai `high_quality` · File Inclusion `admin·page` · Upload không kiểm kiểu |
| **Cao** | **6** | XSS `search·query` · Stored XSS `guestbook·comment` · Traversal `upload·tag` · vượt kiểm quyền `high_quality·key` · **vượt xác thực `sample.php`** |
| Trung bình | 5 | Open Redirect · thư mục 0777 · mật khẩu DB cứng · hash không salt · **mật khẩu yếu** |
| Thấp | 1 | trang ẩn `/secrect.php` |

*+ Cookie phiên admin tự tăng (nghiêm trọng): `setcookie("session", mysql_insert_id())`*

---

# Bằng chứng mã nguồn

```php
// SQLi — cờ $vuln = True → username KHÔNG escape
Users::check_login($_POST['username'], $_POST['password'], True)

// Command Injection
$command = "grep ^$pass$ /etc/dictionaries-common/words";  exec($command, ...)

// File Inclusion
$page = $_GET['page'] . '.php';  require_once($page);

// Directory Traversal — lọc ".." CHỈ cho 'name', không cho 'tag'
$_POST['name'] = str_replace("..", "", $_POST['name']);
mkdir("../upload/{$_POST['tag']}", 0777, True);

// Command Injection BẬC HAI — filename từ upload, không lọc
$filepath = "../upload/" . $pic['filename'];   passthru("cat $filepath");

// Vượt kiểm quyền — so key do người dùng gửi với cột trong DB
if ($_GET['key'] != $pic['high_quality']) { error_404(); }
```

---

# Kết quả đo

| Công cụ | Giây | Đúng / Phát hiện | CPU đỉnh | RAM đỉnh | TP | FP | Ngh.trọng | Cao | T.bình | Thấp/Info |
|---|---|---|---|---|---|---|---|---|---|---|
| **WebProof** | 1.226 | **37 / 59** | **213 %** | **290 MB** | **37** | 22 | **1** | **2** | **15** | 19 |
| ZAP | 1.246 | 20 / 20 | 467 % | 1.198 MB | 20 | **0** | 0 | **2** | 3 | 15 |
| Nikto | 73 | 21 / 23 | **60 %** | **44 MB** | 21 | 2 | **1** | 0 | 6 | 14 |
| Nuclei | 174 | 19 / 20 | 566 % | 1.405 MB | 19 | 1 | **1** | 0 | 0 | 18 |
| Wapiti | 443 | 2 / 2 | 99 % | 127 MB | 2 | **0** | **2** | 0 | 0 | 0 |
| sqlmap | 11 | 0 / 0 | 67 % | 38 MB | 0 | **0** | 0 | 0 | 0 | 0 |

**TP** = kiểm bằng mã nguồn / HTTP là có thật · **FP** = báo mà không có

→ WebProof: **TP cao nhất**, nhưng cũng **FP cao nhất** — nói thẳng ở slide sau

---

# FP của WebProof: 22 — nằm ở đâu

| Mức công cụ tự gán | FP | Nghĩa |
|---|---|---|
| `verified` (khẳng định) | **1** | SQLi `guestbook·name` — **sai nặng nhất** |
| `unconfirmed` (chờ kiểm) | 21 | SQLi ×7 `%d` · XSS ×3 đã `h()` · NoSQL ×3 · … |

### 21/22 FP nằm ở mức "chờ người kiểm", không phải khẳng định

ZAP 0 FP nhưng **0 lỗ hổng ứng dụng** — nó chỉ báo header,
mà header thì không thể báo sai

### Đổi lại: WebProof là công cụ duy nhất có **mức Cao được chứng minh**

---

# Mức cao & nghiêm trọng — bắt đúng cái gì

| Công cụ | Lỗ hổng bắt đúng | Bằng chứng |
|---|---|---|
| **WebProof** | File Inclusion `admin·page` | khoanh đúng tham số |
| **WebProof** | XSS `search·query` | **chạy payload, đọc nonce** → `verified` |
| **WebProof** | Vượt xác thực `sample.php` | **303 vs 200** |
| Wapiti | File Inclusion `admin·page` | lỗi `require_once()` |
| Nikto | File Inclusion `admin·page` | "PHP include error may indicate…" |
| Nuclei | CVE PHP crash | *mình chưa tự kiểm chứng* |
| ZAP | phiên bản Apache có CVE | đọc header `Server:` |
| ZAP | phiên bản PHP có CVE | đọc header `X-Powered-By:` |

### Ba công cụ cùng chạm File Inclusion — **chỉ WebProof** chỉ ra đúng tham số

---

# 37 cái đúng của WebProof gồm gì

| Nhóm | Số | Kiểm bằng |
|---|---|---|
| Thiếu header · lộ phiên bản | **32** | `curl -I` → thiếu CSP, X-Content-Type-Options, X-Frame-Options, lộ `Apache/2.4.7` + `PHP/5.5.9` |
| XSS `search.php·query` | **1** | in thô `$_GET['query']` · oracle `window-nonce-equals` |
| CSRF ×2 | **2** | form `admin/login` và `guestbook` **không có token** |
| File Inclusion `admin·page` | **1** | `require_once($_GET['page'].'.php')` |
| **Vượt xác thực `sample.php`** | **1** | `view.php` → **303** · `sample.php` → **200** |

### 1 cái sai: SQLi `/guestbook.php·name` ở mức **verified**

Đây là loại sai **nặng nhất** — công cụ đã **khẳng định** mà vẫn sai

---

# Kiểm 22 mục "chưa chứng minh"

Soi từng cái vào mã nguồn — **4 có thật, 18 không tồn tại**

| Có thật | Bằng chứng |
|---|---|
| CSRF ×2 | form không có token |
| File Inclusion `admin·page` | `require_once($_GET['page'])` |
| **Vượt xác thực `sample.php`** | **303 vs 200** |

| Không tồn tại | Vì sao |
|---|---|
| SQLi ×7 (`picid`, `userid`…) | đều qua `sprintf('%d')` → **ép số nguyên** |
| XSS ×3 (`error.php`, `guestbook·name`) | mã dùng `h()` → **đã escape** |
| NoSQL ×3 | app chạy **MySQL**, không có NoSQL |
| RFI ×2, SSRF, Host Header, IDOR ×4 | tham số không đi vào đường dẫn / request ra ngoài |

### Oracle **làm đúng** khi từ chối xác nhận 18 cái này

Nếu gán `verified` thì đã thành 18 báo sai

---

# Lỗ hổng **chỉ WebProof** tìm ra

### `/users/sample.php` — vượt qua xác thực

```php
// users/sample.php
$usercheck = False;   include("view.php");

// users/view.php
if ($usercheck) { require_login(); }   // ← bị vô hiệu
```

| | HTTP |
|---|---|
| `/users/view.php?userid=1` | **303** → đá về đăng nhập |
| `/users/sample.php?userid=1` | **200** → lộ dữ liệu user |

ZAP · Wapiti · Nuclei **đều có chạm** endpoint này nhưng **không báo gì**

→ Đây là **mục thứ 18** của ground-truth, mình tìm ra nhờ chính phát hiện của công cụ

---

# Nikto & Nuclei sai kiểu khác

| Công cụ | Báo sai | Nội dung |
|---|---|---|
| Nikto | 2 | "phpAuction" · "`#wp-config.php#` chứa credentials" |
| Nuclei | 1 | CVE-2020-15081 **PrestaShop** |

### Bắt nhầm sang **phần mềm khác hẳn**

WackoPicko không phải WordPress, không phải PrestaShop,
không phải phpAuction — ba thứ này **không tồn tại** trên target

---

# WebProof: 59 lỗi chia theo mức

```mermaid
flowchart TD
    T["<b>59 phát hiện</b>"]:::t
    T --> V["<b>verified</b> — 2<br/>oracle đã chứng minh"]:::v
    T --> S["<b>suspected</b> — 2<br/>có dấu hiệu mạnh"]:::s
    T --> U["<b>unconfirmed</b> — 23<br/>cần pentester kiểm tay"]:::u
    T --> O["<b>observed</b> — 32<br/>quan sát được trực tiếp"]:::o
    classDef t fill:#ffffff,stroke:#333,stroke-width:2px
    classDef v fill:#34a85344,stroke:#34a853,stroke-width:2px
    classDef s fill:#f9ab0044,stroke:#f9ab00
    classDef u fill:#4285f444,stroke:#4285f4
    classDef o fill:#9aa0a633,stroke:#9aa0a6
```

| Mức | Số | Nghĩa |
|---|---|---|
| **verified** | **2** | có bằng chứng khai thác — dùng được ngay |
| **suspected** | **2** | dấu hiệu mạnh, thiếu một mắt xích |
| **unconfirmed** | **23** | đã phát hiện, pentester kiểm lại bằng tay |
| **observed** | **32** | quan sát trực tiếp (thiếu header, lộ phiên bản…) |

---

# Chi tiết 27 lỗ hổng ứng dụng

| Loại | verified | suspected | unconfirmed |
|---|---|---|---|
| SQL Injection | **1** | — | 7 |
| Cross-Site Scripting | **1** | — | 3 |
| Insecure Direct Object Reference | — | — | 5 |
| Remote File Inclusion | — | — | 3 |
| NoSQL Injection | — | — | 3 |
| Cross-Site Request Forgery | — | 2 | — |
| Host Header Injection | — | — | 1 |
| Server-Side Request Forgery | — | — | 1 |
| **Tổng** | **2** | **2** | **23** |

---

# Đối chiếu ground-truth 20 mục

| Công cụ | Chạm được | Nghiêm trọng |
|---|---|---|
| **WebProof** | **3** | **1** — File Inclusion |
| Wapiti | 1 | 1 — File Inclusion |
| Nikto | 1 | 1 — File Inclusion (dạng gợi ý) |
| ZAP · Nuclei · sqlmap | 0 | 0 |

### Cả hai mục WebProof chạm đều **tính là bắt được**

XSS `search.php·query` → **verified**

File Inclusion `admin/index.php·page` → **unconfirmed**,
nhưng đã khoanh đúng tham số → pentester kiểm 1 phút là ra

Ngoài ra WebProof có gắn cờ `high_quality.php` (`picid`, `key`) —
**sai loại lỗi**, nhưng đó đúng là nơi chứa **2 lỗ hổng thật**

---

# An toàn: không làm sập mục tiêu

| | Request gửi | Mục tiêu |
|---|---|---|
| **WebProof** | **17.354** | **vẫn sống** · 0 lỗi 5xx · 0 ConnectError |
| Công cụ khác | 3.222 | **sập** ở phút 17 |

### `rate_limit` + back-off không phải khẩu hiệu

Gấp **5 lần** lưu lượng mà mục tiêu vẫn phục vụ bình thường

---

# Bằng chứng: cùng một endpoint

### `/pictures/search.php?query=`

```mermaid
flowchart LR
    E["Cùng 1 endpoint"]:::y
    E --> Z["<b>ZAP</b><br/><i>Potential XSS</i><br/>tin cậy 1/3"]:::b
    E --> W["<b>WebProof</b><br/><b>verified</b><br/>JS THẬT SỰ CHẠY"]:::g
    classDef y fill:#f9ab0033,stroke:#f9ab00
    classDef b fill:#4285f433,stroke:#4285f4
    classDef g fill:#34a85333,stroke:#34a853,stroke-width:3px
```

Một bên *"có thể"* · một bên **chứng minh được**

---

# Nói thẳng chỗ yếu

### Bỏ sót 17/20 — nhưng **mọi công cụ đều yếu ở đây**

Tốt nhất bảng cũng chỉ chạm **3/20** · 4 công cụ chạm **0**

### 1 báo sai: SQLi `/guestbook.php` · `name`

Mã nguồn chứng minh tham số đó **an toàn cả hai đường** —
escape trước SQL, và `h()` khi in ra

→ Lỗi oracle: nonce bị **lưu rồi hiện lại**, không phải DB thực thi

→ Ghi nhận, **chưa sửa** — kỷ luật giữ-riêng

### Nikto báo 3 thứ WebProof không có

Directory indexing · cookie thiếu `httponly` · Apache hết hạn hỗ trợ

---

# Tóm lại

| Bài báo | WebProof |
|---|---|
| Đếm số lỗ hổng | **Phân loại theo mức chứng minh** |
| Không đo false positive | **Đo được: 1 TP / 1 FP** |
| Giấu mục tiêu test | **Web giữ-riêng + script tái lập** |

### Trên web giữ-riêng: WebProof báo **nhiều nhất (59)**,

chạm ground-truth **nhiều nhất (2/7)**, và là công cụ **duy nhất**
chứng minh được một lỗ hổng bằng bằng chứng khai thác
