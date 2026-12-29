<!--
  SLIDE BÁO CÁO: chiếu bằng Marp / reveal.js / VS Code Markdown Preview (cần hỗ trợ Mermaid).
  Dấu "---" ngăn giữa các slide. Ghi chú "NÓI:" là lời dẫn, không hiện khi chiếu.
  Số liệu đo chi tiết: 19b-ket-qua-do-chi-tiet.md
  Kiến trúc đầy đủ: 02-kien-truc-he-thong.md
-->

# WebProof

### Công cụ kiểm thử xâm nhập web tự động có lớp **xác minh**

Phát triển từ thiết kế của Kaya và cộng sự (2026), *Expert Systems With Applications* 298, 129623

Nhóm thực hiện: Hiệp · Lâm

---

# Cấu trúc hệ thống

```mermaid
flowchart LR
    U["Địa chỉ web<br/>được phép quét"]:::plain
    T1["<b>Lớp 1: Thu thập</b><br/>Có chỗ nào<br/>để kiểm tra?"]:::base
    T2["<b>Lớp 2: Phát hiện</b><br/>Có dấu hiệu<br/>lỗi không?"]:::base
    T3["<b>Lớp 3: Xác minh</b><br/>Lỗi đó<br/>có thật không?"]:::new
    T4["<b>Lớp 4: Báo cáo</b><br/>Nặng cỡ nào,<br/>sửa ra sao?"]:::base
    LLM["<b>LLM cục bộ</b>"]:::new

    U --> T1 --> T2 -->|"lỗi chưa xác minh"| T3 -->|"kèm bằng chứng"| T4
    LLM -.->|"gợi ý payload"| T2
    LLM -.->|"viết ảnh hưởng,<br/>đề xuất cách sửa lỗi"| T4

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef base fill:#4285f433,stroke:#4285f4
    classDef new fill:#ea433533,stroke:#ea4335,stroke-width:3px
```

**Xanh:** kế thừa khung của bài báo · **Đỏ:** phần nhóm thêm vào

<!--
NÓI: Từ những hạn chế và hướng mở rộng tác giả đề cập trong chính bài của họ, em và Lâm
đã dựng lại hệ thống dựa trên thiết kế gốc của bài báo, nhưng có thêm vài điểm mới, đó là...
(chuyển slide)
-->

---

# Điểm mới so với thiết kế gốc

| Tác giả nêu trong bài (mục 5, 6) | Nhóm làm |
|---|---|
| Cần giảm false positive | **1. Lớp xác minh:** 19 oracle, có bằng chứng mới kết luận |
| Hướng tới tích hợp AI | **2. LLM chạy cục bộ:** gợi ý payload, viết ảnh hưởng và đề xuất cách sửa lỗi, không được kết luận lỗi |
| Đăng nhập nhiều bước là khó | **3. Quản lý phiên:** tự đăng nhập, giữ phiên, tự đăng nhập lại |
| Heuristic, payload bị mã hoá, XXE | **4. Mở rộng phát hiện:** 22 bộ dò, có heuristic, biến thể payload và XXE |


<!--
NÓI: Bốn điểm này đều xuất phát từ mục 5 và 6 của bài. Điểm quan trọng nhất là lớp xác minh,
nên em sẽ đi nhanh các lớp khác và dành thời gian cho lớp này.
-->

---

# Lớp 1: Thu thập

**Vào:** địa chỉ web · **Ra:** danh sách điểm chèn (URL + tham số)

- **Recon:** cổng, công nghệ, TLS, đường dẫn ẩn
- **Đăng nhập:** form, JWT hoặc Basic
- **OWASP ZAP:** duyệt trang, kể cả trang dựng bằng JavaScript

> Tham số gồm ô nhập trong form và giá trị trên URL, ví dụ `id` trong `?id=5`

<!-- NÓI: Phần này giữ ý tưởng dùng ZAP của bài gốc, nhưng ZAP chỉ tìm trang và quét thụ động. -->

---

# Lớp 2: Phát hiện

**Vào:** điểm chèn (URL + tham số) · **Ra:** danh sách **lỗi chưa xác minh**

- 22 bộ dò: SQLi, XSS, Command Injection, đọc file, SSRF, IDOR…
- Payload lấy từ kho có sẵn, LLM chỉ gợi ý thêm khi chưa thấy gì
- Được phép nhạy và báo dư, vì lớp 3 sẽ kiểm lại

<!-- NÓI: Giống khâu sàng lọc: thà báo dư còn hơn bỏ sót. -->

---

# Lớp 3: Xác minh (trọng tâm đề tài)

```mermaid
flowchart LR
    IN["Lỗi chưa xác minh<br/>từ lớp 2"]:::base --> O["Chọn oracle<br/>theo loại lỗi"]:::base --> R["Thử lại bằng<br/>payload của oracle"]:::base --> J{"Có bằng chứng<br/>chỉ lỗi thật<br/>mới tạo ra?"}:::new
    J -->|"có"| V["<b>verified</b><br/>kèm bằng chứng"]:::ok
    J -->|"không"| U["<b>unconfirmed</b><br/>cần người kiểm lại"]:::plain

    classDef plain fill:#9aa0a622,stroke:#9aa0a6
    classDef base fill:#4285f433,stroke:#4285f4
    classDef new fill:#ea433533,stroke:#ea4335,stroke-width:3px
    classDef ok fill:#34a85333,stroke:#34a853
```

**Oracle** là quy tắc quyết định một lỗi có đủ bằng chứng hay không

> Payload được in lại trên trang **không phải** là bằng chứng

<!--
NÓI: unconfirmed nghĩa là chưa chứng minh được, không có nghĩa là trang an toàn.
-->

---

# Lớp 3 kiểm tra từng loại lỗi thế nào

| Lỗi | Gửi gì | Thấy gì thì kết luận có lỗi |
|---|---|---|
| **XSS** | Một đoạn JavaScript | Mở bằng Chromium, đoạn mã **chạy thật** |
| **SQL Injection** | Điều kiện đúng `1=1` và sai `1=2` | Hai trang trả về **khác nhau**, thử lại vẫn vậy |
| **Command Injection** | Lệnh `echo ABC123` | Trang hiện `ABC123`, **không kèm** chữ `echo` |
| **Đọc file trái phép** | Đường dẫn tới `/etc/passwd` | Trang hiện **nội dung** file đó |
| **SSRF** | Địa chỉ máy của nhóm | Máy chủ web **tự gọi tới** địa chỉ đó |

<!--
NÓI: Ví dụ Command Injection: nếu trang hiện nguyên "echo ABC123" thì nó chỉ in lại chữ mình gõ.
Nếu chỉ hiện "ABC123" thì máy chủ đã chạy lệnh echo thật, tức là có lỗi.
SQL Injection còn cách khác là UNION và đo thời gian phản hồi, bảng chỉ ghi cách dễ hiểu nhất.
-->

---

# Ví dụ: kiểm tra XSS ở ô tìm kiếm

| Bước | Việc xảy ra | Trạng thái |
|---|---|---|
| 1 | Tìm thấy tham số `query` | điểm chèn |
| 2 | Gửi chuỗi đánh dấu, thấy trang in lại | `suspected` |
| 3 | Mở Chromium, kiểm tra mã **có chạy** không | `verified` |
| 4 | Chấm CVSS, lưu bằng chứng, viết cách sửa | vào báo cáo |

Nếu trang chỉ in ra dạng chữ, mã không chạy → `unconfirmed`

---

# Lớp 4: Báo cáo

**Vào:** danh sách lỗi kèm trạng thái và bằng chứng · **Ra:** báo cáo HTML, JSON

| Phần trong báo cáo | Ai làm |
|---|---|
| Trạng thái của lỗi, bằng chứng | **Code** (lấy từ lớp 2 và 3) |
| Điểm CVSS v3.1 | **Code** |
| Lệnh cURL để kiểm tra lại | **Code** |
| Ảnh hưởng của lỗi `verified` | **LLM** viết |
| Đề xuất cách sửa lỗi `verified` | **LLM** viết |
| Tóm tắt chung cho cả lần quét | **LLM** viết |

> LLM chỉ **viết lời giải thích** từ kết quả đã có, không quyết định lỗi có thật hay không và không chấm điểm

<!--
NÓI: LLM là qwen2.5:3b, chạy ngay trên máy bằng Ollama nên dữ liệu quét không gửi ra ngoài.
LLM không chạy được thì báo cáo vẫn được tạo, dùng câu mẫu viết sẵn.
Ngoài lớp 4, LLM còn gợi ý thêm payload cho lớp 2 khi kho có sẵn chưa tìm thấy gì.
-->

---

# Bốn trạng thái trong báo cáo

| Trạng thái | Nghĩa |
|---|---|
| `verified` | Đã chứng minh, có bằng chứng |
| `observed` | Thấy trực tiếp, ví dụ thiếu header |
| `suspected` | Có dấu hiệu, lớp 3 **chưa có cách** chứng minh |
| `unconfirmed` | Lớp 3 **đã thử** nhưng không thấy bằng chứng |

---

# Cách đánh giá

- **Phát triển trên:** DVWA, bWAPP, Juice Shop
- **Đo trên:** WackoPicko, web không dùng khi phát triển
- **Đáp án:** đọc mã nguồn, lập danh sách 20 lỗ hổng
- **So với:** ZAP, Wapiti, Nikto, Nuclei, sqlmap, trong cùng điều kiện

---

# Kết quả bước đầu

*Số liệu tạm, nhóm đang rà lại*

| Công cụ | Giây | Đúng / Phát hiện | CPU đỉnh (nhân) | RAM đỉnh | TP | FP | Ngh.trọng | Cao | T.bình | Thấp/Info |
|---|---|---|---|---|---|---|---|---|---|---|
| **WebProof** | 1.226 | **37 / 59** | 2,1 | 290 MB | **37** | 22 | **1** | **2** | **15** | 19 |
| ZAP | 1.246 | 20 / 20 | 4,7 | 1.198 MB | 20 | **0** | 0 | **2** | 3 | 15 |
| Nikto | 73 | 21 / 23 | 0,6 | 44 MB | 21 | 2 | **1** | 0 | 6 | 14 |
| Nuclei | 174 | 19 / 20 | 5,7 | 1.405 MB | 19 | 1 | **1** | 0 | 0 | 18 |
| Wapiti | 443 | 2 / 2 | 1,0 | 127 MB | 2 | **0** | **2** | 0 | 0 | 0 |
| sqlmap | 11 | 0 / 0 | 0,7 | 38 MB | 0 | **0** | 0 | 0 | 0 | 0 |

<!--
GHI CHÚ (không hiện khi chiếu), dùng khi thầy hỏi:
TP là phát hiện đúng, FP là báo sai, bốn cột mức độ chỉ tính trên TP.
CPU đỉnh: số nhân CPU dùng lúc cao nhất, tối đa 8. WebProof chưa tính ZAP và Ollama gọi thêm.
Wapiti bị dừng giữa chừng, cần đo lại.
37 TP của WebProof: 32 lỗi cấu hình + 5 lỗi ứng dụng (XSS, File Inclusion, vượt xác thực, CSRF x2).
So với 20 lỗ hổng trong mã nguồn: WebProof 3, Wapiti 1, Nikto 1, còn lại 0.
-->

---

# 22 báo sai nằm ở đâu, vì sao

| Nguyên nhân | Số | Loại lỗi bị báo |
|---|---|---|
| Trang **đổi nội dung** khi nhận giá trị lạ, lớp 2 coi đó là dấu hiệu lỗi | 10 | SQLi ×7, NoSQL ×2, RFI |
| Trang `guestbook.php` **lưu lại** payload cũ rồi hiện ra ở lần sau | 5 | SQLi, SSRF, NoSQL, RFI, Host Header |
| **Đổi `id`** ra trang khác, nhưng đó là hoạt động bình thường | 4 | IDOR ×4 |
| Trang **in lại chữ** đã nhập, nhưng mã không chạy | 3 | XSS ×3 |

- **21 mục** được lớp 3 giữ ở `unconfirmed`: chưa kết luận, để người kiểm thử xem lại
- **1 mục** bị ghi nhầm `verified`: SQLi ở `guestbook.php`

<!--
NÓI: WebProof là công cụ hỗ trợ. Kết quả ra rồi thì dev hoặc pentester vẫn phải kiểm lại.
Lớp 3 giúp họ biết nên xem mục nào trước: verified trước, unconfirmed sau.
Mục verified sai: oracle gửi nhiều payload dùng chung một mã. Trang lưu các payload cũ rồi hiện ra,
oracle thấy mã đó và tưởng cơ sở dữ liệu trả về.
-->

---

# Hạn chế và cách khắc phục

| Lỗi báo sai | Vì sao sai | Cách khắc phục |
|---|---|---|
| **SQLi** (8) | Thêm dấu `'` thấy trang đổi là báo | Gửi thêm một chữ bình thường, trang cũng đổi y vậy thì **không báo** |
| **NoSQL** (3) | Gửi `[$ne]` thấy trang đổi là báo | Nhận diện web dùng MySQL thì **bỏ qua** NoSQL |
| **IDOR** (4) | Đổi `id` ra trang khác là báo | Dùng **hai tài khoản**: A xem được dữ liệu riêng của B mới là lỗi |
| **XSS** (3) | Thấy trang in lại chữ là báo | Gửi thử `<` `>`, trang đổi thành `&lt;` `&gt;` thì **không báo** |
| **RFI, SSRF, Host Header** (4) | Trang đổi, hoặc hiện lại payload cũ đã lưu | Mỗi lần gửi dùng **một mã riêng**, chỉ nhận mã của lần đó |

<!--
NÓI: Phần lớn báo sai là SQLi và NoSQL, 11 trên 22. Nguyên nhân chung là lớp 2 thấy trang thay đổi
thì báo, trong khi trang có thể đổi vì lý do khác.
SQLi có 1 mục bị ghi nhầm verified ở guestbook.php, mục này cũng khắc phục bằng mã riêng cho mỗi lần gửi.
Ngoài báo sai, công cụ còn sót lỗi: mới tìm được 3 trong 20 lỗ hổng có trong mã nguồn.
-->

---

# Đề xuất: chấm điểm và sắp xếp để dễ kiểm tra lại

**Hiện tại:** chỉ `verified` và `observed` có điểm CVSS, danh sách xếp theo **trạng thái** trước

**Đề xuất:** chấm thêm **điểm dự kiến** cho `suspected` và `unconfirmed`, rồi xếp theo **điểm** từ cao xuống thấp

| Thứ tự | Lỗi (ví dụ) | Trạng thái | Điểm | Việc cần làm |
|---|---|---|---|---|
| 1 | SQL Injection | `verified` | 9.8 | Sửa ngay |
| 2 | Remote File Inclusion | `unconfirmed` | 9.8 (dự kiến) | Kiểm tra lại trước |
| 3 | XSS | `verified` | 6.1 | Sửa |
| 4 | CSRF | `suspected` | 4.3 (dự kiến) | Kiểm tra lại |
| 5 | Thiếu header | `observed` | 3.1 | Sửa sau |

Cùng điểm thì `verified` xếp trước

---

# Tóm lại

1. **Giữ khung của bài báo:** thu thập, phát hiện, báo cáo
2. **Thêm lớp xác minh:** có bằng chứng mới kết luận
3. **Dùng LLM có giới hạn:** hỗ trợ, không quyết định

### Em xin nghe góp ý của thầy
