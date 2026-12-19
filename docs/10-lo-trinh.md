# Lộ trình và chia việc (2 người)

> Mốc: hôm nay 17/12. Bán kết 25–31/12. Chung kết 08/01. Mục tiêu bán kết: **SQLi + XSS chạy sâu, có số liệu**; phần còn lại ở mức khung + độ phủ.
> Đội 2 người, đặt tên **Người A** và **Người B** (tự gán). Chia theo ranh giới module để ít đụng nhau.

---

## 1. Việc nền, làm chung trước (ngày 17–18/12)
Phải xong trước mới chạy song song được:
1. Dựng khung project theo `09` mục 5 (thư mục, `models.py`, `config.yaml`, `run_scan.py` rỗng).
2. Dựng target bằng Docker: DVWA, Juice Shop, OWASP Benchmark. Kiểm tra truy cập được.
3. Dựng ZAP daemon (Docker) + thử gọi API từ Python (`zap_client.crawl` trả ra điểm chèn trên DVWA).
4. Thống nhất `models.py` (hợp đồng dữ liệu) — **quan trọng nhất**, vì mọi module dựa vào nó.

## 2. Chia việc song song (18–24/12)

**Người A — nhánh phát hiện + crawl + hạ tầng:**
- `zap_client.py`: crawl (spider + client spider), lấy điểm chèn, lấy alert bề mặt, tắt rule SQLi/XSS.
- `auth.py`: đăng nhập DVWA/Juice Shop.
- `http_client.py`: Scope Guard (allowlist, rate limit, log).
- `scanner.py`: Detector SQLi + XSS.
- `payloads.py`: nạp bộ payload ngoài.

**Người B — nhánh xác minh + báo cáo + đánh giá:**
- `verifier.py`: oracle SQLi (union/boolean/time) + XSS (headless browser). Đây là lõi novelty.
- `reporter.py`: results.json + CVSS chuẩn + (chỗ cắm LLM).
- `eval/`: script chạy C0–C3, tính precision/recall trên Benchmark.
- Dashboard: cập nhật hiển thị refuted + evidence.

**Ranh giới chạm nhau:** `models.py` (thống nhất trước), và điểm Engine ghép detect→verify. Engine để một người giữ (gợi ý: Người B, vì verify là bước cuối).

## 3. Mốc kiểm tra
- **20/12:** crawl ra điểm chèn trên DVWA + Detector SQLi sinh ứng viên. Verifier SQLi union chạy trên app bia.
- **23/12:** SQLi + XSS đủ detect→verify, chạy được trên DVWA và Juice Shop. XSS verify bằng browser.
- **24/12:** chạy `eval/` ra bảng C0–C3 cho SQLi/XSS trên Benchmark. Có số thật.
- **25/12:** chốt số liệu + ảnh cho bài nộp bán kết.

## 4. Thứ tự ưu tiên (nếu thiếu thời gian, cắt từ dưới lên)
1. SQLi detect + verify (union, boolean) — **bắt buộc**.
2. XSS detect + verify (browser) — **bắt buộc**.
3. Đánh giá C0/C1/C2 trên Benchmark — **bắt buộc** (đây là thứ chứng minh novelty).
4. C3 (alert ZAP qua Verifier) — rất nên có, rẻ.
5. SQLi time-based, Scope Guard hoàn chỉnh — nên có.
6. 8 mục ZAP bề mặt (bật rule) — rẻ, thêm độ phủ.
7. LLM, OOB, 9 mục sâu còn lại, Recon — **sau bán kết**.

## 5. Quyết định còn mở cần chốt khi bắt đầu code
| Việc | Lựa chọn | Gợi ý |
|---|---|---|
| Headless browser | Playwright / Selenium | Selenium nếu muốn dùng chung với ZAP Client Spider |
| LLM | API / local / tắt ở bán kết | Tắt ở bán kết cho gọn, bật ở chung kết |
| OOB listener | tự viết / interactsh | Sau bán kết |

## 6. Nhắc an toàn (ghi để cả đội nhớ)
- Chỉ quét lab được phép: app bia, DVWA, Juice Shop, Benchmark. Không quét hệ thống thật.
- Scope Guard phải chặn host ngoài allowlist trước khi chạy bất kỳ bộ payload lớn nào.
- Payload chỉ đọc/thăm dò. Safety Filter cấm ghi/xóa/sập. Không chạy DoS, Billion Laughs.
