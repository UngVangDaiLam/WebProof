# CLAUDE.md — WebProof

Bạn (Claude Code) **viết code** cho dự án WebProof trong repo này. Phần nhạy cảm (payload,
tầng mạng, oracle) do Hiệp hoặc thầy soát lại.

> Quy trình cũ "Claude soạn đề bài → Codex viết code → Claude review" **đã bỏ từ
> 17/12/2026** (Codex từ chối dự án này). Bản ghi quy trình cũ nằm ở
> `docs/archive/DIEU-PHOI-AGENT.md`, giữ để tra cứu chứ không còn hiệu lực.

**Bắt buộc đọc trước khi sửa code:**
1. `docs/02-kien-truc-he-thong.md` — tài liệu kiến trúc chính thức: 4 tầng xử lý, 5 lớp mã
   nguồn, sơ đồ từng tầng, ERD, ranh giới an toàn. Đọc file này là đủ để nắm tổng thể.
2. `docs/14-nhat-ky-loi-va-sua.md` — **quan trọng nhất khi sửa bug.** Mỗi mục có phần
   "Lưu ý tránh đè": sửa mới không được xoá mất cách sửa cũ. Kiểm mục này trước khi
   đụng vào `verifier.py`, `scanner.py`, `http_client.py`.

**Giai đoạn hiện tại (27/12/2026): kiến trúc đã CHỐT, chỉ còn sửa lỗi.** Không thêm kiến
trúc mới; mọi thay đổi phải có lý do từ log quét thật.

**Quy tắc sửa lỗi:**
- Sửa **tận gốc**, không vá tạm cho qua triệu chứng.
- Mỗi bản sửa phải có test được chứng minh **đỏ trên code lỗi** trước (RED), rồi mới xanh.
  Test xanh sẵn trên cả code cũ lẫn code mới là test vô dụng.
- Ghi vào `docs/14-nhat-ky-loi-va-sua.md`: phát hiện → nguyên nhân gốc → cách sửa → test →
  "Lưu ý tránh đè".
- Chạy `pytest tests/ -q` trước khi commit (hiện 949 test, phải xanh hết).

**Ràng buộc an toàn — tuyệt đối (xem `docs/12-tu-lab-ra-thuc-te.md`):**
- Scope guard bắt buộc; chỉ quét target trong scope file.
- Payload chỉ đọc, non-destructive; cấm lệnh ghi/xoá/DoS.
- Secret (gồm `WEBPROOF_ZAP_KEY`) đọc từ biến môi trường, không commit.
- **Không mở cổng lab ra internet** (5001/8090/11434/8080/8081/8082). Không port-forward.
- **Không chạy lệnh quét target nào khi chưa hỏi người dùng** — trừ 3 lab đã được cho phép
  sẵn (DVWA, bWAPP, Juice Shop).
- ZAP và Ollama dùng chung → **mỗi lúc chỉ 1 lượt quét trên 1 stack**.

**Vận hành:**
- Quét: `scripts/scan-ba-lab.sh [dvwa|bwapp|juiceshop|all]`. **Không `source` file này** —
  nó chạy ngay khối `case`.
- bWAPP: mỗi lần quét làm hỏng mật khẩu tài khoản `bee`; `reset_bwapp_account()` trong
  script tự reset qua MySQL trước mỗi lần quét. Đừng bỏ bước đó.
- DVWA có compose riêng: `docker compose -f docker-compose.dvwa.yml up -d`.
