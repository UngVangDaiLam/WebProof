# Vì sao Kaya chia "Python script" và "ZAP"

> Nguồn: Kaya 2026 Fig. 4 (trang 8), mục 1.2, 3.2, 3.3, 6; Akhilesh 2022 (bài Kaya kế thừa, open access). Samgir 2024 (ZAP + Metasploit) vẫn chưa đọc được vì paywall.

## 1. Fig. 4 chia 16 mục thế nào

| Ai làm | Mục |
|---|---|
| Recon (Nmap) | Port Scanning |
| **Python script** (8) | SQLi, XSS, IDOR, Command Injection, Directory Traversal, Broken Authentication, RFI, LFI |
| **ZAP** (5) | XXE, CSRF, Privilege Escalation, Session Fixation, MitM |
| Python script riêng | DDoS |
| **Không có trong Fig. 4** | Buffer Overflow (có trong Table 3 và mục 3.2.5 nhưng không gán cho ai) |

## 2. Lý do tác giả đưa ra
- Mục 1.2: mục tiêu là *"hybrid approach that combines the high-speed scanning capabilities of vulnerability scanners with in-depth security analysis"*. Nghĩa là **ZAP để quét nhanh, diện rộng; script để phân tích sâu từng loại lỗi**.
- Mục 6: *"automatically applies vulnerability types with Python scripts. In addition ... OWASP ZAP API integration"*.
- Bài **không** giải thích vì sao mục nào vào nhóm nào.

## 3. Kế thừa từ đâu (phần bài không ghi)
- **Akhilesh 2022** (tiền thân trực tiếp): **không có script riêng cho lỗi web**. SQLi/XSS giao hết cho ZAP (qua zap-cli); Medusa brute-force cho lỗi xác thực; Nmap/tshark cho mạng. Kết quả Table 1 của Akhilesh: ZAP **không ra lỗi web nào** trên thiết bị.
- Kaya giữ khung "Python điều phối + ZAP" của Akhilesh và **thêm script riêng** cho nhóm lỗi injection/file/auth. Ví dụ Broken Auth trong Fig. 4 vẽ `usernames.txt/passwords.txt`, tức brute-force kiểu Medusa của Akhilesh.
- *Suy luận của tao, bài không nói:* Kaya thêm script vì ZAP một mình bắt kém (Akhilesh ra 0 lỗi web; Shah 2020 đo ZAP TPR thấp trên OWASP Benchmark).

## 4. Chỗ vô lý trong cách chia
1. **Chồng lấn nhưng vẽ như tách rời.** Mục 3.3 tự viết ZAP spider + scan phát hiện *"SQL injection, XSS, and command injection"*, tức ZAP vẫn quét 3 mục đã giao cho script. Fig. 4 vẽ như mỗi mục chỉ một bên làm.
2. **Giao cho ZAP những thứ ZAP không có rule.** ZAP không có rule Privilege Escalation hay MitM ([danh sách alert ZAP](https://www.zaproxy.org/docs/alerts)). Session Fixation chỉ có rule beta. CSRF chỉ có rule báo "thiếu anti-CSRF token".
3. **Script "sâu" thực ra nông.** Alg. 1 kết luận SQLi khi status 200; Alg. 2 chỉ xem payload có xuất hiện. 6 mục còn lại giao cho script thì không có thuật toán.
4. **Buffer Overflow bị bỏ rơi** khỏi luồng.

## 5. Hệ quả cho WebProof
Ý tưởng "ZAP rộng + script sâu" của Kaya **là hợp lý, giữ lại**. Chỗ sai nằm ở cách làm:
- Không chia mục độc quyền. **ZAP và Detector riêng cùng chạy, ứng viên gộp lại**, vì ZAP vốn đã quét SQLi/XSS.
- "Sâu" không nằm ở tầng phát hiện mà ở **tầng xác minh**: mọi ứng viên, dù từ ZAP hay từ script, đều qua Verifier.
- Mục nào chưa có oracle thì ghi rõ "chưa hỗ trợ xác minh", không vẽ như đã xử lý.
