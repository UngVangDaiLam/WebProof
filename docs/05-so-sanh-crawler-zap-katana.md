# So sánh crawler: ZAP và Katana

> Kết luận trước: **ZAP có trước không có nghĩa là công nghệ crawl của ZAP cũ.** Từ bản 2.16.0 ZAP có **Client Spider**, và từ 07/2026 ZAP chính thức khuyến nghị dùng nó cho web hiện đại thay AJAX Spider. Hai tool chưa có số liệu so sánh trực tiếp công khai, nên phải tự đo.

## Bảng so sánh công nghệ

| Tiêu chí | ZAP (Spider thường + Client Spider) | Katana (ProjectDiscovery) |
|---|---|---|
| Ra đời | 2010 (fork từ Paros). Client Spider: bản 2.16.0 | Repo 2021, công bố 2022 |
| Crawl HTML tĩnh | Spider thường: parse HTML | Standard mode: Go HTTP, rất nhanh |
| Xử lý SPA/JS | **Client Spider:** mở trình duyệt thật, gắn ZAP Browser Extension vào để stream các sự kiện DOM về ZAP, dựng "Client Map" theo dõi trạng thái app, kiểm tra trạng thái và style của element trước khi click | **Headless/hybrid** (còn experimental): chạy trong Chrome, phân tích cả response gốc lẫn DOM đã render |
| Đọc file JS tìm endpoint | Không có tính năng riêng | **Có** (`-jc`), đây là điểm mạnh |
| Tự điền form | Có (spider và client spider) | `-aff`, còn experimental |
| Đăng nhập | **Có sẵn:** context, user, các phương thức xác thực | Không. Phải tự login rồi truyền cookie/header |
| Nối với khâu quét | **Dùng chung site tree** với active/passive scan, không cần code nối | Phải parse JSONL rồi đẩy URL vào ZAP |
| Đầu ra | API (`core`, `params`, `clientSpider`) | JSONL: method, endpoint, request thô |
| Tốc độ | Client Spider có thể chậm hơn trên app lớn | Standard mode rất nhanh; headless chậm hơn |
| Benchmark công khai | ZAP tự công bố Client Spider "luôn điểm cao hơn" AJAX Spider trên Crawlground và Google Security Crawl Maze, nhưng không so với Katana | Không có số liệu |

## ĐÃ CHỐT (16/12): chỉ dùng ZAP
- Chỉ dùng **ZAP**: Spider thường + Client Spider, đều là chế độ có sẵn trong ZAP. **Không dùng Katana, không thêm nguồn URL phụ.**
- Chấp nhận đánh đổi: có thể sót những endpoint nằm trong JS mà không bao giờ được gọi khi thao tác. Nhóm này chủ yếu thuộc lỗi access control, đã xếp sau bán kết. Muốn bù thì dùng các cách có sẵn trong ZAP: robots.txt/sitemap, forced browsing, import OpenAPI.
- Vẫn nên ghi lại số endpoint và số điểm chèn ZAP tìm được trên Juice Shop và DVWA, để đưa vào báo cáo kiểm thử.

Nguồn: [ZAP blog: Client Spider now recommended](https://www.zaproxy.org/blog/2026-07-06-client-spider-now-recommended/) · [ZAP Client Spider docs](https://www.zaproxy.org/docs/desktop/addons/client-side-integration/spider/) · [Katana README](https://github.com/projectdiscovery/katana) · [Katana intro](https://projectdiscovery.io/blog/introducing-katana-the-best-cli-web-crawler)
