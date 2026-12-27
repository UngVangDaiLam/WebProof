# Lưu trữ — tài liệu giai đoạn thiết kế

Các file trong thư mục này **đã hoàn thành vai trò của nó**: chúng ghi lại quá trình
*quyết định* kiến trúc (16–21/12/2026), còn kiến trúc thì nay đã chốt và được mô tả ở
[`../02-kien-truc-he-thong.md`](../02-kien-truc-he-thong.md).

**Không xoá** vì ba lý do: (1) khoá luận và buổi bảo vệ cần chứng minh *vì sao* chọn phương
án này chứ không phải phương án khác; (2) phần phản biện bài báo Kaya nằm ở đây; (3) kế
hoạch đánh giá precision/recall vẫn là việc phải làm.

| File | Nội dung | Vì sao lưu trữ |
|---|---|---|
| `03-vi-sao-kaya-chia-script-zap.md` | Phân tích cách Kaya et al. chia script/ZAP và chỗ sai | Phản biện bài gốc — dùng khi viết khoá luận |
| `05-so-sanh-crawler-zap-katana.md` | So ZAP vs Katana, chốt dùng ZAP | Quyết định đã chốt, giữ để giải trình |
| `06-ke-hoach-danh-gia.md` | Benchmark, chỉ số, cấu hình C0–C3, số test case mỗi mục | **Chưa thực hiện** — mở lại khi làm phần số liệu |
| `08-so-payload-moi-muc.md` | Số payload mỗi mục, nguồn, cách nạp | Đã triển khai xong; số liệu thật xem `payloads/` |
| `09-dac-ta-module-va-interface.md` | Bản đặc tả module/interface để code theo | Đã code xong; kiến trúc thật xem `02` |
| `10-lo-trinh.md` | Mốc thời gian, chia việc 2 người | Mốc đã qua |
| `BAO-CAO-TONG-QUAN.md` | Báo cáo tổng quan viết 21/12 | Nội dung đã gộp vào `02`, giữ làm ảnh chụp thời điểm |
| `DIEU-PHOI-AGENT.md` | Quy trình "Codex viết code, Claude review" | **Không còn đúng** từ 17/12: Claude viết code, Hiệp và thầy review phần nhạy cảm |

Tài liệu đang dùng nằm ở thư mục cha. Bắt đầu từ
[`../00-README.md`](../00-README.md).
