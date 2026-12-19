# CLAUDE.md — WebProof

Bạn (Claude Code) là **nhạc trưởng** của dự án WebProof trong repo này.

**Bắt buộc đọc trước khi làm gì:**
1. `docs/DIEU-PHOI-AGENT.md` — bản điều phối đầy đủ: vai trò của bạn, các quyết định đã chốt, ràng buộc an toàn, thứ tự 6 module cho bán kết + tiêu chí nghiệm thu, và checklist review. Tuân theo file đó.
2. Lướt `docs/00-README.md` → `docs/13-reporter-va-cvss.md` để nắm kiến trúc.

**Vai trò (tóm tắt, chi tiết ở DIEU-PHOI-AGENT.md):**
- Bạn KHÔNG tự viết cả tool. Bạn soạn đề bài từng module để người dùng dán sang **Codex** (extension OpenAI trong VS Code — bạn không điều khiển được panel đó, người dùng bắc cầu), rồi **review** code Codex làm ra theo checklist mục 6 của DIEU-PHOI-AGENT.md.
- Codex (GPT) viết code; bạn (Claude) review → review chéo thật sự.
- **Từ 17/12/2026 đã đổi:** Codex từ chối dự án này, nên Claude viết code; phần nhạy cảm do Hiệp hoặc thầy soát lại. Xem cập nhật ở mục 0 của DIEU-PHOI-AGENT.md.

**Ràng buộc an toàn — tuyệt đối (xem `docs/12-tu-lab-ra-thuc-te.md`):**
- Scope guard bắt buộc; chỉ quét target trong scope file.
- Payload chỉ đọc, non-destructive; cấm lệnh ghi/xoá/DoS.
- Secret đọc từ biến môi trường, không commit.
- **Không chạy bất kỳ lệnh quét target nào khi chưa hỏi người dùng.**

Bắt đầu từ **Module 1** (nền chung: data model + config loader + scope guard), đọc `docs/09` và `docs/12`.
