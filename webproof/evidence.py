"""Dịch chuỗi `evidence`, `impact` và `remediation` sang ngôn ngữ hiển thị.

Vì sao làm ở tầng hiển thị chứ không sửa engine: evidence được sinh ở 56 điểm
rải khắp scanner/verifier/anomaly/engine, và quan trọng hơn — nó đã nằm sẵn
trong các báo cáo cũ dưới dạng chuỗi. Dịch lúc hiển thị giúp báo cáo lưu từ
trước cũng đổi ngôn ngữ theo nút VI/EN, không phải quét lại.

`impact` / `remediation` dùng chung bộ máy này vì cùng một bài toán: câu mẫu có
chỗ trống, đã nằm sẵn trong báo cáo cũ dưới dạng chuỗi tiếng Anh. Mẫu gốc ở
`webproof/reporter.py`; LLM chỉ viết lại cho phát hiện `verified`, nên 409/427
phát hiện của một lần quét thật vẫn là chuỗi mẫu — không dịch ở đây thì người
dùng chọn tiếng Việt vẫn đọc tiếng Anh.

KHÔNG dịch evidence của ZAP (`source="zap-alert"`): đó không phải câu văn mà là
đoạn trích nguyên văn từ response của mục tiêu (`Set-Cookie: PHPSESSID`,
`<title>Index of /vulnerabilities</title>`). Dịch nó là làm sai lệch bằng chứng.

Mỗi mục trong CATALOG là một câu ở cả hai ngôn ngữ. Regex được sinh tự động từ
chính các câu đó, nên dịch được cả hai chiều: chuỗi tiếng Việt lưu trong báo cáo
vẫn hiện ra tiếng Anh khi người dùng bấm EN, và ngược lại.
"""

from __future__ import annotations

import re

LANGUAGES = ("vi", "en")
DEFAULT_LANG = "vi"

# Đặt câu cụ thể lên trước câu tổng quát: regex khớp theo thứ tự.
CATALOG: list[dict[str, str]] = [
    # --- scanner.py: phát hiện theo payload ---
    {"en": "command output signature='{sig}' found in response",
     "vi": "dấu hiệu kết quả lệnh '{sig}' xuất hiện trong response"},
    {"en": "echo marker '{marker}' reflected — command executed",
     "vi": "dấu hiệu echo '{marker}' phản chiếu — lệnh đã được thực thi"},
    {"en": "template expression '{probe}' evaluated to '{expected}'",
     "vi": "biểu thức template '{probe}' được tính ra '{expected}'"},
    {"en": "file content signature='{sig}' in response after path traversal",
     "vi": "dấu hiệu nội dung file '{sig}' trong response sau khi path traversal"},
    {"en": "file signature='{sig}'", "vi": "dấu hiệu file '{sig}'"},
    {"en": "base64 file content", "vi": "nội dung file dạng base64"},
    {"en": "LFI indicator: {detail}", "vi": "dấu hiệu LFI: {detail}"},
    {"en": "XXE response contains '{sig}' indicating file read",
     "vi": "response XXE chứa '{sig}', cho thấy đã đọc được file"},
    {"en": "XXE probe changed the XML parser response",
     "vi": "probe XXE làm thay đổi response của bộ phân tích XML"},
    {"en": "remote content from '{probe}' included in response",
     "vi": "nội dung từ xa '{probe}' được nhúng vào response"},
    {"en": "remote content from '{probe}' changed response",
     "vi": "nội dung từ xa '{probe}' làm thay đổi response"},
    {"en": "redirect to external domain 'example.com' via {method}",
     "vi": "chuyển hướng sang tên miền ngoài 'example.com' qua {method}"},
    {"en": "response contains meta refresh to external domain 'example.com'",
     "vi": "response có meta refresh sang tên miền ngoài 'example.com'"},
    {"en": "POST form at {url} has no CSRF token field",
     "vi": "form POST tại {url} không có trường CSRF token"},
    {"en": "server accepted attacker-supplied session ID '{pair}'",
     "vi": "máy chủ chấp nhận session ID do kẻ tấn công đưa vào '{pair}'"},
    {"en": "missing security header: {header}",
     "vi": "thiếu security header: {header}"},
    {"en": "param '{param}' changed from '{original}' to '{probe}' returned different valid response",
     "vi": "tham số '{param}' đổi từ '{original}' thành '{probe}' trả về response hợp lệ nhưng khác"},
    {"en": "SSRF signature '{hit}' returned", "vi": "trả về dấu hiệu SSRF '{hit}'"},
    {"en": "ACAO={origin}", "vi": "ACAO={origin}"},
    {"en": "CRLF injected header reflected",
     "vi": "header chèn bằng CRLF được phản chiếu"},
    {"en": "Injected header {marker} reflected",
     "vi": "header chèn vào {marker} được phản chiếu"},
    {"en": "{name}={value} reflected in Location",
     "vi": "{name}={value} phản chiếu trong Location"},
    {"en": "{name}={value} reflected in body",
     "vi": "{name}={value} phản chiếu trong body"},
    {"en": "{name} reflected in Location header",
     "vi": "{name} phản chiếu trong header Location"},
    {"en": "{name} reflected in body", "vi": "{name} phản chiếu trong body"},
    {"en": "JWT alg=none accepted", "vi": "JWT với alg=none được chấp nhận"},
    {"en": "malformed JWT accepted", "vi": "JWT sai định dạng vẫn được chấp nhận"},
    {"en": "NoSQL operator changed response",
     "vi": "toán tử NoSQL làm thay đổi response"},
    {"en": "NoSQL: true/false operators produced a stable difference in the response",
     "vi": "NoSQL: toán tử true/false tạo khác biệt ổn định trong phản hồi"},
    {"en": "CORS: server reflects an arbitrary Origin",
     "vi": "CORS: máy chủ phản chiếu Origin tùy ý"},
    {"en": "CORS: server reflects an arbitrary Origin with Allow-Credentials true",
     "vi": "CORS: máy chủ phản chiếu Origin tùy ý kèm Allow-Credentials true"},
    {"en": "CORS: Access-Control-Allow-Origin = * (wildcard, not Origin reflection)",
     "vi": "CORS: Access-Control-Allow-Origin = * (wildcard, không phải phản chiếu Origin)"},
    # Câu dài hơn thay cho câu trên từ lỗi #56: '*' chỉ còn là 'observed', nên câu bằng
    # chứng phải nói rõ vì sao nó chưa chứng minh được gì.
    {"en": "CORS: Access-Control-Allow-Origin = * (wildcard, not Origin reflection; "
           "browsers reject '*' together with credentials, so reading session data is "
           "not proven)",
     "vi": "CORS: Access-Control-Allow-Origin = * (wildcard, không phải phản chiếu "
           "Origin; trình duyệt chặn '*' kèm credentials nên chưa chứng minh đọc được "
           "dữ liệu có phiên)"},
    # IDOR — lỗi #57: chỉ là dấu hiệu, chưa phải bằng chứng phân quyền.
    {"en": "Changing {param}='{original}' to '{probe}' returned different, stable "
           "content — only a SIGNAL, not proof of IDOR: two accounts are needed to show "
           "the object belongs to someone else",
     "vi": "Đổi {param}='{original}' thành '{probe}' trả về nội dung khác và ổn định — "
           "mới là DẤU HIỆU, chưa phải bằng chứng IDOR: cần hai tài khoản để chứng minh "
           "object thuộc về người khác"},
    # Host header — lỗi #58: ba mức, theo chỗ marker xuất hiện.
    {"en": "Host header injection: Location is built from the {header} header we sent",
     "vi": "Host header injection: Location dựng từ header {header} ta gửi"},
    {"en": "Host header injection: server builds an absolute URL from the {header} "
           "header we sent",
     "vi": "Host header injection: máy chủ dựng URL tuyệt đối từ header {header} ta gửi"},
    {"en": "Host header is echoed in the page but NOT inside any URL — poisoning a link "
           "or a cache is not proven",
     "vi": "Host header được in lại trong trang nhưng KHÔNG nằm trong URL nào — chưa "
           "chứng minh đầu độc được link hay cache"},
    {"en": "deserialization signature '{hit}'",
     "vi": "dấu hiệu deserialization '{hit}'"},
    {"en": "ambiguous framing caused server error",
     "vi": "framing nhập nhằng gây lỗi phía máy chủ"},
    {"en": "TE.TE obfuscation '{header}' caused server error",
     "vi": "làm rối TE.TE '{header}' gây lỗi phía máy chủ"},
    {"en": "WebSocket endpoint detected", "vi": "phát hiện endpoint WebSocket"},
    {"en": "LLM-suggested payload changed response (check_id={check_id})",
     "vi": "payload do LLM gợi ý làm thay đổi response (check_id={check_id})"},
    {"en": "Statistical anomaly: {anomaly}", "vi": "Bất thường thống kê: {anomaly}"},

    # --- scanner.py: lý do ghép bằng "; " ---
    {"en": "database error signature={sig}", "vi": "dấu hiệu lỗi cơ sở dữ liệu={sig}"},
    {"en": "response differs from baseline", "vi": "response khác với baseline"},
    {"en": "status changed {before}->{after}",
     "vi": "mã trạng thái đổi {before}->{after}"},

    # --- scanner.py: XSS (gốc tiếng Việt) ---
    {"en": "unique marker reflected in response; context={context}; needs browser-exec verifier",
     "vi": "unique marker phản chiếu trong response; context={context}; cần browser-exec verifier"},

    # --- anomaly.py ---
    {"en": "Server header reveals version: '{server}'",
     "vi": "Header Server để lộ phiên bản: '{server}'"},
    {"en": "Header '{name}' reveals: '{value}'",
     "vi": "Header '{name}' để lộ: '{value}'"},
    {"en": "error message pattern found: '{match}'",
     "vi": "tìm thấy mẫu thông báo lỗi: '{match}'"},
    {"en": "server path leaked: '{match}'", "vi": "lộ đường dẫn trên máy chủ: '{match}'"},
    {"en": "software version exposed: '{match}'",
     "vi": "lộ phiên bản phần mềm: '{match}'"},
    {"en": "debug information found: '{match}'",
     "vi": "tìm thấy thông tin debug: '{match}'"},

    # --- engine.py: recon ---
    {"en": "Port {port} ({service}) exposed to network",
     "vi": "Cổng {port} ({service}) mở ra ngoài mạng"},
    {"en": "missing Secure flag", "vi": "thiếu cờ Secure"},
    {"en": "missing HttpOnly flag", "vi": "thiếu cờ HttpOnly"},
    {"en": "Cookie '{name}': {issues}", "vi": "Cookie '{name}': {issues}"},

    # --- recon.py: mã định danh issue của TLS/HSTS, engine đưa thẳng vào evidence ---
    {"en": "HSTS header missing", "vi": "thiếu header HSTS"},
    {"en": "HSTS without includeSubDomains",
     "vi": "HSTS không có includeSubDomains"},
    {"en": "certificate expired", "vi": "chứng chỉ đã hết hạn"},
    {"en": "self-signed certificate", "vi": "chứng chỉ tự ký"},

    # --- Chuỗi của bản cũ: giữ lại để báo cáo lưu trữ vẫn dịch được. ---
    {"en": "Open redirect: server redirect to external domain {domain}",
     "vi": "Open redirect: server redirect đến external domain {domain}"},

    # --- verifier.py (gốc tiếng Việt) ---
    {"en": "Command injection: echo marker appeared intact in response",
     "vi": "Command injection: echo marker xuất hiện nguyên vẹn trong response"},
    {"en": "SSTI: expression {expr} appeared in response",
     "vi": "SSTI: expression {expr} xuất hiện trong response"},
    {"en": "Path traversal: read system file contents via directory traversal",
     "vi": "Path traversal: đọc được nội dung file hệ thống qua directory traversal"},
    {"en": "Path traversal: read win.ini via directory traversal",
     "vi": "Path traversal: đọc được nội dung win.ini qua directory traversal"},
    {"en": "LFI: PHP filter decoded the contents of /etc/passwd",
     "vi": "LFI: PHP filter giải mã được nội dung /etc/passwd"},
    {"en": "LFI: response contains system file contents",
     "vi": "LFI: response chứa nội dung file hệ thống"},
    {"en": "XXE: entity expansion read the contents of {target}",
     "vi": "XXE: entity expansion đọc được nội dung {target}"},
    {"en": "XXE-SSRF: entity expansion reached internal resource {url}",
     "vi": "XXE-SSRF: entity expansion truy cập được internal resource {url}"},
    {"en": "Blind XXE: OOB callback confirms the server parses external entities",
     "vi": "Blind XXE: OOB callback xác nhận server parse external entity"},
    {"en": "Blind XXE: parameter entity OOB callback confirms XXE",
     "vi": "Blind XXE: parameter entity OOB callback xác nhận XXE"},
    {"en": "RFI: data URI content included and displayed in response",
     "vi": "RFI: data URI content included và hiển thị trong response"},
    {"en": "Open redirect: server redirect (HTTP {status}) to external domain {domain}",
     "vi": "Open redirect: server redirect (HTTP {status}) đến external domain {domain}"},
    {"en": "IDOR: changing {param}='{original}' to '{probe}' returned a different valid object",
     "vi": "IDOR: thay {param}='{original}' thành '{probe}' trả về object khác hợp lệ"},
    {"en": "SQLi union marker appeared intact in response",
     "vi": "SQLi union marker xuất hiện nguyên vẹn trong response"},
    {"en": "SQLi boolean produced a stable difference between true and false conditions",
     "vi": "SQLi boolean tạo khác biệt ổn định giữa điều kiện true và false"},
    {"en": "SQLi time-based produced a stable delay matching the payload",
     "vi": "SQLi time-based tạo độ trễ ổn định theo payload"},
    {"en": "JavaScript executed and wrote the correct nonce into window",
     "vi": "JavaScript thực thi và ghi đúng nonce vào window"},

    # --- reporter.py: câu mô tả TÁC ĐỘNG theo loại lỗ hổng ---------------
    # Chỉ phát hiện `verified` mới được LLM viết lại; phần còn lại dùng
    # đúng các câu mẫu này, nên không dịch ở đây là người dùng chọn
    # tiếng Việt vẫn đọc tiếng Anh.
    {"en": "An attacker can inject SQL queries via the '{param}' parameter at {url}, potentially reading, modifying or deleting database contents including user credentials and sensitive records.",
     "vi": "Kẻ tấn công có thể chèn câu lệnh SQL qua tham số '{param}' tại {url}, từ đó đọc, sửa hoặc xoá dữ liệu trong cơ sở dữ liệu, kể cả thông tin đăng nhập và hồ sơ nhạy cảm."},
    {"en": "An attacker can inject malicious scripts via the '{param}' parameter at {url}, enabling session hijacking, credential theft, and defacement for any user visiting the affected page.",
     "vi": "Kẻ tấn công có thể chèn mã script qua tham số '{param}' tại {url}, dẫn tới chiếm phiên đăng nhập, lấy cắp thông tin đăng nhập và thay đổi nội dung trang đối với mọi người dùng truy cập."},
    {"en": "An attacker can execute arbitrary operating system commands via the '{param}' parameter at {url}, potentially gaining full control of the server.",
     "vi": "Kẻ tấn công có thể thực thi lệnh hệ điều hành tuỳ ý qua tham số '{param}' tại {url}, từ đó chiếm toàn quyền máy chủ."},
    {"en": "An attacker can inject template expressions via the '{param}' parameter at {url}, potentially achieving remote code execution on the server.",
     "vi": "Kẻ tấn công có thể chèn biểu thức template qua tham số '{param}' tại {url}, từ đó thực thi mã từ xa trên máy chủ."},
    {"en": 'An attacker can read server-side files and potentially perform SSRF via XML entity injection at {url}, exposing sensitive configuration files and internal services.',
     "vi": 'Kẻ tấn công có thể đọc file trên máy chủ và thực hiện SSRF bằng cách chèn thực thể XML tại {url}, làm lộ file cấu hình nhạy cảm và các dịch vụ nội bộ.'},
    {"en": "An attacker can read arbitrary files from the server via the '{param}' parameter at {url}, exposing source code, configuration files, and credentials.",
     "vi": "Kẻ tấn công có thể đọc file bất kỳ trên máy chủ qua tham số '{param}' tại {url}, làm lộ mã nguồn, file cấu hình và thông tin đăng nhập."},
    {"en": "An attacker can include local files via the '{param}' parameter at {url}, potentially reading sensitive files or achieving code execution through log poisoning.",
     "vi": "Kẻ tấn công có thể nhúng file cục bộ qua tham số '{param}' tại {url}, từ đó đọc file nhạy cảm hoặc thực thi mã bằng cách đầu độc log."},
    {"en": "An attacker can include remote files via the '{param}' parameter at {url}, enabling remote code execution on the server.",
     "vi": "Kẻ tấn công có thể nhúng file từ xa qua tham số '{param}' tại {url}, dẫn tới thực thi mã từ xa trên máy chủ."},
    {"en": "An attacker can redirect users to malicious sites via the '{param}' parameter at {url}, facilitating phishing attacks and credential theft.",
     "vi": "Kẻ tấn công có thể chuyển hướng người dùng sang trang độc hại qua tham số '{param}' tại {url}, tạo điều kiện cho tấn công lừa đảo và lấy cắp thông tin đăng nhập."},
    {"en": "An attacker can access other users' resources by manipulating the '{param}' parameter at {url}, bypassing authorization controls.",
     "vi": "Kẻ tấn công có thể truy cập tài nguyên của người dùng khác bằng cách sửa tham số '{param}' tại {url}, vượt qua kiểm soát phân quyền."},
    {"en": 'An attacker can forge requests on behalf of authenticated users at {url}, performing unauthorized state-changing actions such as password changes or fund transfers.',
     "vi": 'Kẻ tấn công có thể giả mạo request nhân danh người dùng đã đăng nhập tại {url}, thực hiện các thao tác thay đổi trạng thái trái phép như đổi mật khẩu hoặc chuyển tiền.'},
    {"en": 'An attacker can fixate session identifiers at {url}, hijacking user sessions after authentication to gain unauthorized access.',
     "vi": 'Kẻ tấn công có thể ấn định trước mã phiên tại {url}, rồi chiếm phiên của người dùng sau khi họ đăng nhập để truy cập trái phép.'},
    {"en": 'Missing security headers at {url} leave users vulnerable to clickjacking, MIME type confusion, and other client-side attacks.',
     "vi": 'Thiếu security header tại {url} khiến người dùng phơi nhiễm trước clickjacking, nhầm lẫn kiểu MIME và các tấn công phía trình duyệt khác.'},
    {"en": "An attacker can make the server issue requests to internal services via the '{param}' parameter at {url}, potentially accessing cloud metadata, internal APIs, and sensitive infrastructure.",
     "vi": "Kẻ tấn công có thể khiến máy chủ tự gửi request tới dịch vụ nội bộ qua tham số '{param}' tại {url}, từ đó chạm tới metadata đám mây, API nội bộ và hạ tầng nhạy cảm."},
    {"en": 'Misconfigured CORS at {url} allows unauthorized origins to read sensitive API responses, enabling cross-origin data theft from authenticated users.',
     "vi": 'Cấu hình CORS sai tại {url} cho phép nguồn gốc trái phép đọc được response API nhạy cảm, dẫn tới đánh cắp dữ liệu liên nguồn gốc từ người dùng đã đăng nhập.'},
    {"en": "An attacker can inject HTTP headers via the '{param}' parameter at {url}, enabling response splitting, cache poisoning, and session fixation.",
     "vi": "Kẻ tấn công có thể chèn header HTTP qua tham số '{param}' tại {url}, dẫn tới tách response, đầu độc bộ đệm và cố định phiên."},
    {"en": 'An attacker can manipulate the Host header at {url} to poison password reset links, cache entries, or redirect users to malicious sites.',
     "vi": 'Kẻ tấn công có thể thao túng header Host tại {url} để đầu độc link đặt lại mật khẩu, đầu độc bộ đệm, hoặc chuyển hướng người dùng sang trang độc hại.'},
    {"en": "The JWT implementation at {url} accepts tokens with the 'none' algorithm or malformed signatures, allowing an attacker to forge authentication tokens and impersonate any user.",
     "vi": "Phần xử lý JWT tại {url} chấp nhận token dùng thuật toán 'none' hoặc chữ ký sai định dạng, cho phép kẻ tấn công giả mạo token xác thực và mạo danh bất kỳ người dùng nào."},
    {"en": "An attacker can inject NoSQL operators via the '{param}' parameter at {url}, potentially bypassing authentication or extracting database contents.",
     "vi": "Kẻ tấn công có thể chèn toán tử NoSQL qua tham số '{param}' tại {url}, từ đó vượt qua xác thực hoặc moi dữ liệu trong cơ sở dữ liệu."},
    {"en": "An attacker can supply malicious serialized data via the '{param}' parameter at {url}, potentially achieving remote code execution through unsafe deserialization.",
     "vi": "Kẻ tấn công có thể đưa dữ liệu tuần tự hoá độc hại qua tham số '{param}' tại {url}, dẫn tới thực thi mã từ xa do giải tuần tự hoá không an toàn."},
    {"en": 'HTTP request smuggling is possible at {url} due to parsing discrepancies, enabling request hijacking, cache poisoning, and bypassing security controls.',
     "vi": 'Có thể lén lút request HTTP tại {url} do khác biệt cách phân tích request, cho phép chiếm quyền request, đầu độc bộ đệm và vượt qua kiểm soát an ninh.'},
    {"en": 'A WebSocket endpoint was detected at {url}. Without proper origin validation and input sanitization, it may be vulnerable to cross-site WebSocket hijacking and injection attacks.',
     "vi": 'Phát hiện một điểm cuối WebSocket tại {url}. Nếu không kiểm tra origin và làm sạch dữ liệu đầu vào đúng cách, nó có thể bị chiếm quyền WebSocket liên trang và bị chèn dữ liệu độc hại.'},

    # --- reporter.py: câu KHẮC PHỤC theo loại lỗ hổng ---------------------
    {"en": 'Use prepared statements or parameterized queries and validate input types.',
     "vi": 'Dùng prepared statement hoặc truy vấn tham số hoá, và kiểm tra kiểu dữ liệu đầu vào.'},
    {"en": 'Encode output for its context and apply an appropriate Content Security Policy.',
     "vi": 'Mã hoá dữ liệu đầu ra theo đúng ngữ cảnh và áp dụng Content Security Policy phù hợp.'},
    {"en": 'Use safe API calls instead of shell commands. Validate and whitelist allowed input.',
     "vi": 'Dùng lời gọi API an toàn thay cho lệnh shell. Kiểm tra và chỉ cho phép đầu vào trong danh sách trắng.'},
    {"en": 'Avoid passing user input into template engines. Use sandboxed templates.',
     "vi": 'Không đưa dữ liệu người dùng vào template engine. Dùng template chạy trong môi trường cách ly.'},
    {"en": 'Disable external entity processing in XML parsers. Use JSON instead of XML where possible.',
     "vi": 'Tắt xử lý thực thể ngoài trong bộ phân tích XML. Dùng JSON thay XML ở những chỗ có thể.'},
    {"en": 'Validate and canonicalize file paths. Use a whitelist of allowed directories.',
     "vi": 'Kiểm tra và chuẩn hoá đường dẫn file. Dùng danh sách trắng các thư mục được phép.'},
    {"en": 'Avoid file inclusion based on user input. Use a whitelist of allowed files.',
     "vi": 'Không nhúng file dựa trên dữ liệu người dùng. Dùng danh sách trắng các file được phép.'},
    {"en": 'Disable remote file inclusion in PHP (allow_url_include=Off). Validate input strictly.',
     "vi": 'Tắt nhúng file từ xa trong PHP (allow_url_include=Off). Kiểm tra đầu vào chặt chẽ.'},
    {"en": 'Validate redirect URLs against a whitelist of allowed domains.',
     "vi": 'Kiểm tra URL chuyển hướng theo danh sách trắng các tên miền được phép.'},
    {"en": 'Implement proper authorization checks for every object access. Use indirect references.',
     "vi": 'Kiểm tra phân quyền cho mọi lượt truy cập đối tượng. Dùng tham chiếu gián tiếp.'},
    {"en": 'Implement anti-CSRF tokens for all state-changing operations.',
     "vi": 'Áp dụng anti-CSRF token cho mọi thao tác làm thay đổi trạng thái.'},
    {"en": 'Regenerate session ID after authentication. Use secure cookie attributes.',
     "vi": 'Sinh lại mã phiên sau khi xác thực. Dùng thuộc tính cookie an toàn.'},
    {"en": 'Add recommended security headers: CSP, X-Frame-Options, HSTS, X-Content-Type-Options.',
     "vi": 'Thêm các security header được khuyến nghị: CSP, X-Frame-Options, HSTS, X-Content-Type-Options.'},
    {"en": 'Validate and whitelist allowed URLs/domains. Block internal IP ranges and cloud metadata endpoints.',
     "vi": 'Kiểm tra và chỉ cho phép URL/tên miền trong danh sách trắng. Chặn dải IP nội bộ và điểm cuối metadata đám mây.'},
    {"en": 'Whitelist trusted origins and never combine credentials with a wildcard origin.',
     "vi": 'Chỉ cho phép các origin tin cậy, và tuyệt đối không kết hợp credentials với origin ký tự đại diện.'},
    {"en": 'Strip or encode CR/LF characters before including user input in HTTP headers.',
     "vi": 'Loại bỏ hoặc mã hoá ký tự CR/LF trước khi đưa dữ liệu người dùng vào header HTTP.'},
    {"en": 'Use a server-side canonical hostname and ignore untrusted Host overrides.',
     "vi": 'Dùng tên máy chủ chuẩn cố định ở phía máy chủ và bỏ qua Host do bên ngoài ghi đè.'},
    {"en": 'Verify JWT signatures server-side and reject the none algorithm.',
     "vi": 'Xác thực chữ ký JWT ở phía máy chủ và từ chối thuật toán none.'},
    {"en": 'Use parameterized NoSQL queries and validate operator characters.',
     "vi": 'Dùng truy vấn NoSQL tham số hoá và kiểm tra các ký tự toán tử.'},
    {"en": 'Avoid deserializing untrusted data; use safe formats such as JSON.',
     "vi": 'Không giải tuần tự hoá dữ liệu không tin cậy; dùng định dạng an toàn như JSON.'},
    {"en": 'Normalize request parsing between front-end and back-end servers.',
     "vi": 'Chuẩn hoá cách phân tích request giữa máy chủ đầu vào và máy chủ xử lý.'},
    {"en": 'Validate WebSocket origins, authenticate connections, and sanitize frame data.',
     "vi": 'Kiểm tra origin của WebSocket, xác thực kết nối, và làm sạch dữ liệu trong từng khung truyền.'},

    # --- reporter.py: câu dự phòng khi không khớp mẫu nào ----------------
    {"en": "Finding is not fully verified and requires manual review to confirm exploitability.",
     "vi": "Phát hiện chưa được xác minh đầy đủ, cần người kiểm lại để khẳng định có khai thác được hay không."},
    {"en": "Apply remediation appropriate to the recorded CWE.",
     "vi": "Áp dụng biện pháp khắc phục phù hợp với mã CWE đã ghi nhận."},
    {"en": "{vuln} was confirmed at {url} via the '{param}' parameter.",
     "vi": "Đã xác nhận {vuln} tại {url} qua tham số '{param}'."},
]

_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def _compile(template: str) -> re.Pattern:
    """Biến một câu mẫu thành regex, mỗi {tên} thành một nhóm bắt."""
    out, seen = [], set()
    pos = 0
    for m in _PLACEHOLDER.finditer(template):
        out.append(re.escape(template[pos:m.start()]))
        name = m.group(1)
        if name in seen:
            # Cùng một tên xuất hiện hai lần: lần sau phải khớp y hệt lần đầu.
            out.append(f"(?P={name})")
        else:
            seen.add(name)
            out.append(f"(?P<{name}>.*?)")
        pos = m.end()
    out.append(re.escape(template[pos:]))
    return re.compile("^" + "".join(out) + "$", re.S)


_COMPILED: list[tuple[list[re.Pattern], dict[str, str]]] = [
    ([_compile(entry[lang]) for lang in LANGUAGES if entry.get(lang)], entry)
    for entry in CATALOG
]


def _match(text: str):
    for patterns, entry in _COMPILED:
        for rx in patterns:
            m = rx.match(text)
            if m:
                return m, entry
    return None, None


def _join_parts(text: str, sep: str, lang: str, depth: int):
    """Dịch một chuỗi ghép, chỉ khi MỌI phần đều nhận ra được.
    Nếu có phần lạ thì trả None để không cắt nhầm câu văn bình thường."""
    parts = text.split(sep)
    if len(parts) < 2:
        return None
    done = []
    for part in parts:
        m, entry = _match(part.strip())
        if not m:
            return None
        done.append(_fill(m, entry, lang, depth))
    return sep.join(done)


def _fill(m: re.Match, entry: dict, lang: str, depth: int) -> str:
    args = {k: render(v, lang, depth - 1) for k, v in m.groupdict().items()}
    template = entry.get(lang) or entry.get(DEFAULT_LANG) or m.group(0)
    try:
        return template.format(**args)
    except (KeyError, IndexError):
        return m.group(0)


# recon.py phát ra mã định danh trần (ví dụ "hsts_missing") và engine đưa thẳng
# chuỗi đó vào evidence, nên trang hiển thị đúng cái mã. Quy nó về câu tiếng Anh
# trong CATALOG rồi mới dịch.
_TOKENS = {
    "hsts_missing": "HSTS header missing",
    "hsts_no_includesubdomains": "HSTS without includeSubDomains",
    "cert_expired": "certificate expired",
    "self_signed": "self-signed certificate",
    "self_signed_cert": "self-signed certificate",
}


def render(text, lang: str = DEFAULT_LANG, depth: int = 3) -> str:
    """Dịch một chuỗi evidence. Không nhận ra thì trả nguyên văn."""
    if not text or depth <= 0:
        return text
    raw = str(text)
    stripped = _TOKENS.get(raw.strip(), raw.strip())
    if not stripped:
        return raw

    for sep in ("; ", ", "):
        joined = _join_parts(stripped, sep, lang, depth)
        if joined is not None:
            return joined

    m, entry = _match(stripped)
    if m:
        return _fill(m, entry, lang, depth)
    return raw


def is_known(text) -> bool:
    """Catalog có nhận ra chuỗi này không.

    Khác với so sánh render() != text: một số câu có bản vi trùng en
    (ACAO=..., Cookie '...': ...), nhận ra được nhưng dịch xong vẫn y nguyên.
    """
    if not text:
        return False
    stripped = _TOKENS.get(str(text).strip(), str(text).strip())
    if not stripped:
        return False
    if _match(stripped)[0] is not None:
        return True
    for sep in ("; ", ", "):
        parts = stripped.split(sep)
        if len(parts) > 1 and all(_match(p.strip())[0] is not None for p in parts):
            return True
    return False
