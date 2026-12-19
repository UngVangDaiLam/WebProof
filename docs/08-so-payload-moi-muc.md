# Số payload / request hệ thống bắn ra mỗi mục

> Phân biệt rõ, khác chỗ Kaya mập mờ:
> - **Payload phát hiện (detection):** bắn một loạt để tìm ứng viên. Nhiều, rẻ.
> - **Payload xác minh (verification):** bắn có chủ đích để chứng minh. Ít, nhưng phải khẳng định được.
> Kaya ghi "300 payload SQLi" đều là payload phát hiện, và không có bước xác minh.

## Hiện có trong prototype (đếm từ `payloads.py` + `verifier.py`)

| Phần | Số | Ghi chú |
|---|---|---|
| SQLi — dấu hiệu lỗi (signature) | 12 | để nhận error-based |
| SQLi — probe phá cú pháp | 4 | `'` `"` `)` `;` |
| SQLi — template boolean | 4 | mỗi cái 1 cặp TRUE/FALSE |
| SQLi — UNION xác minh | **120 request/tham số** | tổ hợp: số cột 1–5 × vị trí cột × 2 cú pháp nối chuỗi × 4 tiền tố |
| XSS — template thực thi | 3 | kiểm tra chạy trong trình duyệt |

Prototype đang **ít payload nhưng mạnh về xác minh**, ngược với Kaya (nhiều payload, không xác minh).

## Mục tiêu bán kết — số payload mỗi mục (đề xuất)

Con số là **ước lượng để cân tốc độ với độ phủ**, chưa chốt. "req/điểm" = số request bắn vào một điểm chèn.

| Mục | Payload phát hiện | Payload/oracle xác minh | req/điểm (xấp xỉ) |
|---|---|---|---|
| SQLi | 4 probe + 12 signature | UNION 120 + boolean 4 cặp + time 2–3 | ~130 |
| XSS | 1 marker + ngữ cảnh | 3–6 payload chạy trong trình duyệt | ~10 |
| Command Injection | 5 ký tự nối lệnh | time 2 + OOB 1 | ~8 |
| Traversal / LFI | 8–12 biến thể đường dẫn | so nội dung file (không thêm payload) | ~12 |
| SSTI | 3 cú pháp template | 1 phép nhân nonce | ~4 |
| RFI / XXE | 2–3 | 1 OOB | ~4 |
| Session Fixation / IDOR / Broken Auth | thao tác phiên, không phải payload | so trạng thái | vài request |
| 8 mục ZAP bề mặt | do ZAP quyết | không bắn PoC | — |

## Hai điều phải nhớ khi code
1. **Không bắn mù 300 payload mỗi tham số.** Bắn vài probe rẻ trước; chỉ khi có ứng viên mới bung bộ xác minh nặng (UNION 120 request). Nếu không, một site vài trăm tham số sẽ ra hàng trăm nghìn request.
2. **Số payload không phải thước đo chất lượng.** Thước đo là precision/recall. Nêu số payload chỉ để nói về chi phí (RQ3), đừng khoe như Kaya khoe "300".

---

## Nguồn payload cho bản thật (không viết tay, nạp từ bộ đã kiểm chứng)

Prototype viết tay vài payload chỉ để chạy. Bản bán kết **nạp payload từ file ngoài**, lấy từ các bộ mã nguồn mở được cộng đồng dùng rộng rãi. Mỗi bộ lưu thành file trong thư mục `payloads/`, phân theo loại lỗi.

| Nguồn | License | Dùng cho | Quy mô |
|---|---|---|---|
| **SecLists** (danielmiessler) | MIT | SQLi, XSS, CmdI, Traversal, fuzzing chung | nghìn+ mẫu/loại |
| **PayloadsAllTheThings** (swisskyrepo) | MIT | mọi loại, kèm kỹ thuật và oracle | trăm–nghìn/loại |
| **FuzzDB** | mix (ghi rõ attribution) | fuzzing theo loại tấn công | trăm+/loại |
| **sqlmap** (bộ payload XML) | GPL | SQLi: boolean/union/time/error theo DBMS | ~trăm, có cấu trúc |
| **tplmap** | — | SSTI theo từng template engine | chục/engine |

> Chú ý license: SecLists và PayloadsAllTheThings là MIT nên dùng thoải mái. sqlmap là GPL: dùng *dữ liệu payload* thì ổn, nhưng không copy *code* vào nếu không muốn ràng buộc GPL. Ghi rõ nguồn trong `payloads/README`.

**Số payload ước tính sau khi nạp** (phát hiện / xác minh):

| Mục | Phát hiện (từ bộ ngoài) | Xác minh (oracle tự sinh) |
|---|---|---|
| SQLi | 200–500 | UNION sinh động + boolean + time |
| XSS | 100–300 theo ngữ cảnh | 3–6 payload chạy trong trình duyệt |
| Command Injection | 50–150 | time + OOB |
| Traversal / LFI | 50–150 biến thể đường dẫn | so nội dung file |
| SSTI | 20–40 | 1 phép nhân nonce/engine |
| RFI / XXE | 20–50 | OOB |

**Khác biệt cốt lõi so với Kaya vẫn giữ nguyên:** payload phát hiện nhiều hay ít không quyết định chất lượng. Nhiều payload → recall cao hơn (bớt sót). Precision (bớt báo nhầm) vẫn hoàn toàn do tầng xác minh. Kaya có 300 payload mà đầy FP vì chỉ xem status 200.
