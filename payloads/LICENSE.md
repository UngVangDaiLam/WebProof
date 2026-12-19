# Payload Corpus — Nguồn và Giấy phép

Các file payload trong thư mục này được tổng hợp từ nhiều nguồn công khai
phục vụ mục đích kiểm thử bảo mật (authorized security testing).

## Danh sách Payload Files

| File | Vuln Type | CWE | WSTG |
|---|---|---|---|
| `sqli.txt` | SQL Injection | CWE-89 | WSTG-INPV-05 |
| `xss.txt` | Cross-Site Scripting | CWE-79 | WSTG-INPV-01/02 |
| `cmdi.txt` | Command Injection | CWE-78 | WSTG-INPV-12 |
| `xxe.txt` | XML External Entity | CWE-611 | WSTG-INPV-07 |
| `path-traversal.txt` | Path Traversal | CWE-22 | WSTG-ATHZ-01 |
| `lfi.txt` | Local File Inclusion | CWE-98 | WSTG-ATHZ-01 |
| `rfi.txt` | Remote File Inclusion | CWE-98 | WSTG-INPV-11 |
| `open-redirect.txt` | Open Redirect | CWE-601 | WSTG-CLNT-04 |
| `idor.txt` | Insecure Direct Object Ref | CWE-639 | WSTG-ATHZ-04 |
| `csrf.txt` | Cross-Site Request Forgery | CWE-352 | WSTG-SESS-05 |
| `session-fixation.txt` | Session Fixation | CWE-384 | WSTG-SESS-03 |
| `security-headers.txt` | Security Headers | CWE-693 | WSTG-CONF-07 |
| `ssti.txt` | Server-Side Template Injection | CWE-1336 | WSTG-INPV-18 |

## Nguồn tham khảo

1. **OWASP Testing Guide v4.2**
   - https://owasp.org/www-project-web-security-testing-guide/
   - Giấy phép: CC BY-SA 4.0

2. **PayloadsAllTheThings** (swisskyrepo)
   - https://github.com/swisskyrepo/PayloadsAllTheThings
   - Giấy phép: MIT License

3. **SecLists** (danielmiessler)
   - https://github.com/danielmiessler/SecLists
   - Giấy phép: MIT License

4. **FuzzDB** (fuzzdb-project)
   - https://github.com/fuzzdb-project/fuzzdb
   - Giấy phép: BSD License

5. **PortSwigger Web Security Academy**
   - https://portswigger.net/web-security
   - Tài liệu giáo dục công khai

6. **HackTricks** (carlospolop)
   - https://book.hacktricks.wiki/
   - Tham khảo kỹ thuật

7. **sqlmap** (Bernardo Damele A.G. & Miroslav Stampar)
   - https://github.com/sqlmapproject/sqlmap
   - Giấy phép: GPLv2
   - Chỉ tham khảo kỹ thuật, không copy code

8. **nuclei-templates** (projectdiscovery)
   - https://github.com/projectdiscovery/nuclei-templates
   - Giấy phép: MIT License

## Lưu ý

- Các payload chỉ dùng cho mục đích phát hiện (detection probe), **không**
  chứa lệnh ghi, xóa hoặc gây DoS.
- Mọi payload đều đi qua `webproof.payloads.safety_filter()` trước khi sử dụng.
- Chỉ sử dụng trên hệ thống được phép quét (lab hoặc có văn bản cho phép).
- Một số file (xxe, csrf, session-fixation, security-headers) chứa
  patterns/checklists thay vì injection strings đơn thuần.
