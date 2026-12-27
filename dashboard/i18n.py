"""Bảng dịch giao diện dashboard (vi/en).

Cố ý dùng dict phẳng thay vì gettext: không cần biên dịch .po, không thêm
dependency, và toàn bộ chuỗi nằm ở một chỗ để soát lại khi viết báo cáo.

Khoá đặt theo dạng <trang>.<thành phần>. Thiếu khoá thì trả về chính khoá đó —
hỏng kiểu nhìn thấy ngay trên màn hình, không ném exception giữa lúc demo.
"""

from __future__ import annotations

from webproof.models import DEFAULT_LLM_MODEL

LANGUAGES = ("vi", "en")
DEFAULT_LANG = "vi"
LANG_NAMES = {"vi": "Tiếng Việt", "en": "English"}


def normalize(lang: str | None) -> str:
    return lang if lang in LANGUAGES else DEFAULT_LANG


TRANSLATIONS: dict[str, dict[str, str]] = {
    # --- Chrome: nav, footer, nhãn dùng chung ---
    "nav.tagline": {"vi": "kiểm thử web dựa trên bằng chứng", "en": "evidence-based web pentest"},
    "nav.skip": {"vi": "Bỏ qua điều hướng", "en": "Skip to content"},
    # Panel trinh sát — bản chi tiết
    "recon.ip_list": {"vi": "Địa chỉ IP", "en": "IP addresses"},
    "recon.paths": {"vi": "Đường dẫn tìm được", "en": "Discovered paths"},
    "recon.robots": {"vi": "Đường dẫn trong robots.txt", "en": "Paths in robots.txt"},
    "recon.sitemap": {"vi": "URL trong sitemap", "en": "URLs in sitemap"},
    "recon.web_services": {"vi": "Dịch vụ web", "en": "Web services"},
    "recon.cookies": {"vi": "Cookie", "en": "Cookies"},
    "recon.path": {"vi": "Đường dẫn", "en": "Path"},
    "recon.status": {"vi": "Mã", "en": "Status"},
    "recon.size": {"vi": "Kích thước", "en": "Size"},
    "recon.redirect": {"vi": "Chuyển hướng tới", "en": "Redirects to"},
    "recon.title": {"vi": "Tiêu đề", "en": "Title"},
    "recon.server": {"vi": "Máy chủ", "en": "Server"},
    "recon.secure": {"vi": "Secure", "en": "Secure"},
    "recon.httponly": {"vi": "HttpOnly", "en": "HttpOnly"},
    "recon.yes": {"vi": "có", "en": "yes"},
    "recon.no": {"vi": "không", "en": "no"},
    "recon.hsts": {"vi": "HSTS", "en": "HSTS"},
    "recon.hsts_present": {"vi": "Có bật HSTS", "en": "HSTS enabled"},
    "recon.hsts_missing": {"vi": "Không có HSTS", "en": "No HSTS"},
    "recon.none_found": {"vi": "Không tìm thấy", "en": "None found"},
    "recon.perf": {"vi": "Hiệu năng", "en": "Performance"},
    "recon.perf_avg": {"vi": "Trung bình", "en": "Average"},
    "recon.perf_min": {"vi": "Nhanh nhất", "en": "Fastest"},
    "recon.perf_max": {"vi": "Chậm nhất", "en": "Slowest"},
    "recon.perf_p95": {"vi": "P95", "en": "P95"},
    "recon.perf_speed": {"vi": "Tốc độ tải", "en": "Download speed"},
    "recon.perf_samples": {"vi": "Số mẫu đo", "en": "Samples"},
    # --- Trang Kiến trúc ---
    "arch.overview": {"vi": "Sơ đồ khối tổng thể", "en": "System block diagram"},
    "arch.overview_cap": {"vi": "Dữ liệu chảy từ trên xuống", "en": "Data flows top to bottom"},
    "arch.pipeline": {"vi": "Luồng một lần quét", "en": "What one scan does"},
    "arch.pipeline_cap": {"vi": "Chín giai đoạn, vào gì ra gì",
                          "en": "Nine phases, with inputs and outputs"},
    "arch.in": {"vi": "Vào", "en": "In"},
    "arch.out": {"vi": "Ra", "en": "Out"},
    "arch.blocks": {"vi": "Chi tiết từng khối", "en": "Each block in detail"},
    "arch.checks": {"vi": "22 bộ dò", "en": "The 22 checks"},
    "arch.checks_cap": {"vi": "Mã check dùng trong cấu hình và trong báo cáo",
                        "en": "The check ids used in config and in reports"},
    "arch.modes": {"vi": "Năm chế độ quét", "en": "The five scan modes"},
    "arch.modes_cap": {"vi": "Bảng này đọc thẳng từ mã nguồn, không chép tay",
                       "en": "Read straight from the source, not copied by hand"},
    "arch.mode": {"vi": "Chế độ", "en": "Mode"},
    "arch.probes": {"vi": "Payload tối đa mỗi check", "en": "Max payloads per check"},
    "arch.statuses": {"vi": "Năm trạng thái của một phát hiện",
                      "en": "The five states of a finding"},
    "arch.safety": {"vi": "Ranh giới an toàn", "en": "Safety boundaries"},
    "arch.stack": {"vi": "Hạ tầng", "en": "Infrastructure"},
    "arch.file": {"vi": "Mã nguồn", "en": "Source"},

    # --- Trang chi tiết phát hiện ---
    "fd.payload": {"vi": "Payload đã tiêm", "en": "Payload injected"},
    "fd.payload_none": {"vi": "Check này không tiêm payload nào vào tham số.",
                        "en": "This check injects no payload into a parameter."},
    "fd.source": {"vi": "Nguồn phát hiện", "en": "Found by"},
    "fd.cvss_vector": {"vi": "Phân tích vector CVSS 3.1", "en": "CVSS 3.1 vector breakdown"},
    "fd.no_cvss": {"vi": "Loại phát hiện này chưa có mẫu CVSS nên không chấm điểm.",
                   "en": "This finding type has no CVSS template, so it carries no score."},
    "fd.refs_hint": {"vi": "Mở trang gốc để đọc mô tả đầy đủ",
                     "en": "Open the source page for the full description"},
    "fd.screenshot": {"vi": "Ảnh chụp trang", "en": "Page screenshot"},
    "fd.screenshot_note": {
        "vi": "Chụp sau khi oracle đã chứng minh, bằng trình duyệt thật với phiên đăng nhập của lần quét. Ảnh cho thấy trang trông ra sao; thứ kiểm chứng được vẫn là cặp request/response ở trên.",
        "en": "Taken after the oracle proved the finding, in a real browser using the scan's session. The image shows how the page looked; the verifiable evidence is still the request/response pair above."},
    "fd.exchange": {"vi": "Request đã gửi và response nhận về",
                    "en": "Request sent and response received"},
    "fd.request": {"vi": "Request đã gửi", "en": "Request sent"},
    "fd.response": {"vi": "Response nhận về", "en": "Response received"},
    "fd.headers": {"vi": "Header", "en": "Headers"},
    "fd.body": {"vi": "Nội dung", "en": "Body"},
    "fd.status": {"vi": "Mã trạng thái", "en": "Status"},
    "fd.size": {"vi": "Kích thước", "en": "Size"},
    "fd.time": {"vi": "Thời gian", "en": "Time"},
    "fd.baseline_cmp": {"vi": "So với baseline", "en": "Compared with baseline"},
    "fd.baseline": {"vi": "Baseline", "en": "Baseline"},
    "fd.with_payload": {"vi": "Có payload", "en": "With payload"},
    "fd.similarity": {"vi": "Độ giống nhau", "en": "Similarity"},
    "fd.delta": {"vi": "Chênh lệch", "en": "Difference"},
    "fd.snippet": {"vi": "Trích đoạn quanh dấu hiệu", "en": "Excerpt around the match"},
    "fd.full_body": {"vi": "Xem toàn bộ nội dung response",
                     "en": "View the full response body"},
    "fd.clipped": {"vi": "Đã cắt bớt: chỉ lưu {n} đầu tiên.",
                   "en": "Clipped: only the first {n} was stored."},
    "fd.curl": {"vi": "Tái lập bằng curl", "en": "Reproduce with curl"},
    "fd.redacted_note": {
        "vi": "Giá trị cookie phiên và header xác thực bị ẩn trong báo cáo. Lệnh curl để chỗ trống, phải tự điền thì mới chạy lại được.",
        "en": "Session cookie and auth header values are hidden in the report. The curl command leaves a placeholder you must fill in before it will run."},
    "fd.no_exchange": {
        "vi": "Lần quét này không ghi lại được request và response cho phát hiện trên. Báo cáo lưu trước khi có tính năng đó, hoặc check này không đi qua một response cụ thể nào. Quét lại sẽ có.",
        "en": "This scan recorded no request or response for the finding above. Either the report predates the feature, or the check does not go through one specific response. A re-scan will capture it."},
    "fsrc.webproof-detector": {"vi": "Bộ dò WebProof", "en": "WebProof detector"},
    "fsrc.script": {"vi": "Bộ dò WebProof", "en": "WebProof detector"},  # alias báo cáo cũ (slug cũ: "script")
    "fsrc.zap-alert": {"vi": "ZAP — quét bề mặt", "en": "ZAP — surface scan"},
    "fsrc.recon": {"vi": "Trinh sát (Recon)", "en": "Recon"},
    "fsrc.js-xhr": {"vi": "Thân qua JS (XHR/fetch)", "en": "JS body (XHR/fetch)"},
    "fsrc.zap-request": {"vi": "Thân request (ZAP ghi)", "en": "Request body (ZAP-recorded)"},
    # --- Độ phủ quét & công cụ (panel "Phạm vi đã quét") ---
    "cov.title": {"vi": "Phạm vi đã quét", "en": "Scan coverage"},
    "cov.caption": {"vi": "Công cụ nào chạm tới đâu", "en": "Which tool reached what"},
    "cov.tools": {"vi": "Công cụ tham gia", "en": "Tools involved"},
    "cov.zap": {"vi": "OWASP ZAP", "en": "OWASP ZAP"},
    "cov.zap_used": {"vi": "Có chạy ZAP", "en": "ZAP ran"},
    "cov.zap_not_used": {"vi": "Không dùng ZAP", "en": "ZAP not used"},
    "cov.zap_unknown": {"vi": "Báo cáo chưa ghi có chạy ZAP hay không", "en": "Report does not record whether ZAP ran"},
    "cov.zap_version": {"vi": "Phiên bản ZAP", "en": "ZAP version"},
    "cov.spider_urls": {"vi": "URL do Spider tìm", "en": "URLs found by Spider"},
    "cov.alerts": {"vi": "Cảnh báo ZAP đưa vào báo cáo", "en": "ZAP alerts in report"},
    "cov.crawled": {"vi": "URL đã quét", "en": "URLs scanned"},
    "cov.points": {"vi": "Điểm chèn", "en": "Injection points"},
    "cov.by_source": {"vi": "Điểm chèn theo nguồn", "en": "Injection points by source"},
    "cov.src_zap_spider": {"vi": "ZAP Spider", "en": "ZAP Spider"},
    "cov.src_zap_client": {"vi": "ZAP AJAX Spider", "en": "ZAP AJAX Spider"},
    "cov.src_zap_alert": {"vi": "Cảnh báo ZAP", "en": "ZAP alert"},
    "cov.src_script": {"vi": "Crawler nội bộ", "en": "Built-in crawler"},
    "cov.url_list": {"vi": "Danh sách URL", "en": "URL list"},
    "cov.point_list": {"vi": "Danh sách điểm chèn", "en": "Injection point list"},
    "cov.param": {"vi": "Tham số", "en": "Parameter"},
    "cov.source": {"vi": "Nguồn", "en": "Source"},
    "cov.state": {"vi": "Trạng thái", "en": "Status"},
    "cov.scanned": {"vi": "Đã quét", "en": "Scanned"},
    "cov.partial": {"vi": "Dở dang", "en": "Partial"},
    "cov.pending": {"vi": "Chưa quét", "en": "Not scanned"},
    "cov.url": {"vi": "URL", "en": "URL"},
    "cov.no_data": {
        "vi": "Báo cáo này lưu từ bản cũ nên chỉ có số lượng, chưa có danh sách URL và điểm chèn. Quét lại sẽ ghi đầy đủ.",
        "en": "This report was saved by an older version and stores counts only, with no URL or injection-point list. Re-scan to record them in full."},
    "cov.truncated": {"vi": "Hiện {n} dòng đầu", "en": "Showing the first {n} rows"},
    "recon.legacy_counts": {
        "vi": "Báo cáo này lưu từ bản cũ nên chỉ có số lượng, không có danh sách đường dẫn. Quét lại sẽ ghi đầy đủ.",
        "en": "This report was saved by an older version and stores counts only, not the path list. Re-scan to record them in full."},
    # Tên chế độ giữ nguyên tiếng Anh vì đó cũng là giá trị gửi lên server
    # (passive/safe/...), đổi tên hiển thị sẽ khiến người dùng khó đối chiếu log.
    # Chỉ dịch phần mô tả và nhãn tính năng.
    "mode.passive": {"vi": "Passive", "en": "Passive"},
    "mode.safe": {"vi": "Safe", "en": "Safe"},
    "mode.moderate": {"vi": "Moderate", "en": "Moderate"},
    "mode.full": {"vi": "Full", "en": "Full"},
    "mode.aggressive": {"vi": "Aggressive", "en": "Aggressive"},
    "mode.passive_desc": {
        "vi": "Chỉ quan sát — không gửi payload tấn công. An toàn cho môi trường thật.",
        "en": "Observe only — no attack payloads sent. Safe for production."},
    "mode.safe_desc": {
        "vi": "Payload cơ bản, dấu vết tối thiểu. Hợp với môi trường staging.",
        "en": "Basic payloads, minimal footprint. Suitable for staging environments."},
    "mode.moderate_desc": {
        "vi": "Thêm né WAF. Cân bằng giữa độ sâu và độ an toàn.",
        "en": "Adds WAF bypass evasion. Good balance of depth and safety."},
    "mode.full_desc": {
        "vi": "Bật mọi tính năng — né WAF, fuzzer, trinh sát sâu, LLM, OOB, dựa trên thời gian.",
        "en": "All features enabled — evasion, fuzzer, deep recon, LLM, OOB, time-based."},
    "mode.aggressive_desc": {
        "vi": "Như Full nhưng sâu hơn — nhiều biến thể, chờ lâu hơn, lặp nhiều lần hơn.",
        "en": "Full + extended depth — more variants, longer delays, more repetitions."},
    "feat.heuristic": {"vi": "Quét heuristic", "en": "Heuristic scan"},
    "feat.probes": {"vi": "Probe chủ động", "en": "Active probes"},
    "feat.evasion": {"vi": "Né WAF", "en": "WAF evasion"},
    "feat.fuzzer": {"vi": "Fuzzer đột biến", "en": "Mutation fuzzer"},
    "feat.deep_recon": {"vi": "Trinh sát sâu", "en": "Deep recon"},
    "feat.llm": {"vi": "Detector bằng LLM", "en": "LLM detector"},
    "feat.oob": {"vi": "Bộ lắng nghe OOB", "en": "OOB listener"},
    "feat.traffic_sim": {"vi": "Giả lập lưu lượng", "en": "Traffic simulation"},
    "feat.time_based": {"vi": "Blind dựa trên thời gian", "en": "Time-based blind"},
    "scan.findings_in": {"vi": "phát hiện trong", "en": "findings in"},
    # Khóa trong dict `verification` do engine sinh ra. Dịch sang nhãn người đọc
    # được; khóa nào chưa có ở đây thì verif_label() trả lại nguyên dạng.
    "verif.oracle": {"vi": "Phép kiểm chứng", "en": "Oracle"},
    "verif.method": {"vi": "Phương pháp", "en": "Method"},
    "verif.nonce": {"vi": "Chuỗi đánh dấu", "en": "Nonce"},
    "verif.original_id": {"vi": "ID gốc", "en": "Original ID"},
    "verif.swapped_id": {"vi": "ID thay thế", "en": "Swapped ID"},
    "verif.similarity": {"vi": "Độ tương đồng", "en": "Similarity"},
    "verif.columns": {"vi": "Số cột", "en": "Columns"},
    "verif.marker_position": {"vi": "Vị trí dấu hiệu", "en": "Marker position"},
    "verif.template": {"vi": "Mẫu dựng", "en": "Template"},
    "verif.status_code": {"vi": "Mã trạng thái", "en": "Status code"},
    "verif.marker_domain": {"vi": "Tên miền đánh dấu", "en": "Marker domain"},
    "verif.error": {"vi": "Lỗi", "en": "Error"},
    "verif.header": {"vi": "Header", "en": "Header"},
    "verif.payload_template": {"vi": "Mẫu payload", "en": "Payload template"},
    # Các trường bằng chứng thêm trong đợt sửa oracle 27/12 (#47, #50, #51, #57, #58).
    # Không có nhãn thì trang chi tiết in trơ tên khóa máy, người đọc báo cáo không hiểu.
    "verif.delay_seconds": {"vi": "Độ trễ tiêm (giây)", "en": "Injected delay (s)"},
    "verif.observed_min_delta": {"vi": "Độ trễ đo được nhỏ nhất (giây)",
                                 "en": "Smallest observed delay (s)"},
    "verif.baseline_samples": {"vi": "Mẫu đo nền (giây)", "en": "Baseline samples (s)"},
    "verif.payload_samples": {"vi": "Mẫu đo khi tiêm (giây)", "en": "Payload samples (s)"},
    "verif.confirm_payload_samples": {"vi": "Mẫu đo khi tiêm — vòng xác nhận (giây)",
                                      "en": "Payload samples, confirm round (s)"},
    "verif.confirm_control_samples": {"vi": "Mẫu đối chứng vô hại — vòng xác nhận (giây)",
                                      "en": "Benign control samples, confirm round (s)"},
    "verif.probe_samples": {"vi": "Mẫu đo probe (giây)", "en": "Probe samples (s)"},
    "verif.control_samples": {"vi": "Mẫu đo đối chứng (giây)", "en": "Control samples (s)"},
    "verif.threshold_seconds": {"vi": "Ngưỡng coi là chậm (giây)", "en": "Slow threshold (s)"},
    "verif.slow_count": {"vi": "Số lần chậm", "en": "Slow count"},
    "verif.probe_scheme": {"vi": "Scheme của probe", "en": "Probe scheme"},
    "verif.similarity_vs_baseline": {"vi": "Độ tương đồng so với nền",
                                     "en": "Similarity vs baseline"},
    "verif.repeatability": {"vi": "Độ lặp lại giữa hai lần gửi",
                            "en": "Repeatability across two sends"},
    "verif.can_hai_tai_khoan": {"vi": "Cần hai tài khoản mới chứng minh được",
                                "en": "Needs two accounts to prove"},
    "verif.where": {"vi": "Dấu hiệu nằm ở đâu", "en": "Where the marker appeared"},
    "verif.snippet": {"vi": "Trích đoạn bằng chứng", "en": "Evidence snippet"},
    "verif.acao": {"vi": "Access-Control-Allow-Origin", "en": "Access-Control-Allow-Origin"},
    "verif.allow_credentials": {"vi": "Cho phép gửi kèm credentials",
                                "en": "Allow-Credentials"},
    "verif.repetitions": {"vi": "Số lần lặp", "en": "Repetitions"},
    "verif.file": {"vi": "Tệp đã đọc được", "en": "File read"},
    "verif.token": {"vi": "Token gọi ngược (OOB)", "en": "OOB token"},
    "index.unrated_one": {"vi": "còn {n} phát hiện chưa có điểm CVSS",
                          "en": "{n} more finding carries no CVSS score yet"},
    "index.unrated_many": {"vi": "còn {n} phát hiện chưa có điểm CVSS",
                           "en": "{n} more findings carry no CVSS score yet"},
    "nav.dashboard": {"vi": "Bảng điều khiển", "en": "Dashboard"},
    "nav.new_scan": {"vi": "Quét mới", "en": "New scan"},
    "nav.history": {"vi": "Lịch sử", "en": "History"},
    "nav.compare": {"vi": "So sánh", "en": "Compare"},
    "nav.about": {"vi": "Kiến trúc", "en": "Architecture"},
    "footer.motto": {
        "vi": "phát hiện rồi xác minh — mỗi phát hiện đều kèm bằng chứng",
        "en": "detect, then verify — every finding carries its proof",
    },
    "common.verified": {"vi": "đã xác minh", "en": "verified"},
    "common.suspected": {"vi": "nghi ngờ", "en": "suspected"},
    "common.observed": {"vi": "ghi nhận", "en": "observed"},
    "common.unconfirmed": {"vi": "chưa rõ", "en": "unconfirmed"},
    "common.refuted": {"vi": "đã bác bỏ", "en": "refuted"},
    "common.status": {"vi": "Trạng thái", "en": "Status"},
    "common.severity": {"vi": "Mức độ", "en": "Severity"},
    "common.type": {"vi": "Loại lỗi", "en": "Type"},
    "common.location": {"vi": "Vị trí", "en": "Location"},
    "common.param": {"vi": "Tham số", "en": "Param"},
    "common.payload": {"vi": "Payload", "en": "Payload"},
    "common.method": {"vi": "Phương thức", "en": "Method"},
    "common.open": {"vi": "Xem", "en": "Open"},
    "common.clear": {"vi": "Xoá lọc", "en": "Clear"},
    "common.scans": {"vi": "lần quét", "en": "scans"},
    "common.checks": {"vi": "hạng mục", "en": "checks"},
    "common.seconds_short": {"vi": "giây", "en": "s"},
    "common.launch_scan": {"vi": "Bắt đầu quét", "en": "Launch a scan"},
    # Mức độ: khoá khớp đúng chuỗi severity trong dữ liệu, để template tra thẳng.
    "sev.Critical": {"vi": "Nghiêm trọng", "en": "Critical"},
    "sev.High": {"vi": "Cao", "en": "High"},
    "sev.Medium": {"vi": "Trung bình", "en": "Medium"},
    "sev.Low": {"vi": "Thấp", "en": "Low"},
    "sev.Unrated": {"vi": "Chưa chấm", "en": "Unrated"},

    # --- Dashboard ---
    "index.title": {"vi": "WebProof · Bảng điều khiển", "en": "WebProof · Dashboard"},
    "index.verdict": {
        "vi": "{verified} trong {total} phát hiện đã được chứng minh",
        "en": "{verified} of {total} findings proven",
    },
    "index.verdict_none": {"vi": "Không có phát hiện nào", "en": "No findings"},
    "index.verdict_held": {"vi": "mục tiêu đứng vững", "en": "target held"},
    "index.fp_filtered": {
        "vi": "đã loại {n} dương tính giả",
        "en": "{n} false positives filtered",
    },
    "index.html_report": {"vi": "Báo cáo HTML", "en": "HTML report"},
    "index.exec_summary": {"vi": "Tóm tắt điều hành", "en": "Executive summary"},
    "index.exec_caption": {
        "vi": f"do LLM chạy cục bộ sinh ({DEFAULT_LLM_MODEL})",
        "en": f"generated by local LLM ({DEFAULT_LLM_MODEL})",
    },
    "index.urls_crawled": {"vi": "URL đã duyệt", "en": "URLs crawled"},
    "index.injection_points": {"vi": "Điểm tiêm", "en": "Injection points"},
    "index.requests_sent": {"vi": "Request đã gửi", "en": "Requests sent"},
    "index.archived_note": {
        "vi": "Bạn đang xem một lần quét đã lưu, không phải lần mới nhất.",
        "en": "You are reading an archived scan, not the latest one.",
    },
    "index.archived_back": {"vi": "Về lần quét mới nhất", "en": "Back to the latest scan"},
    "index.recon": {"vi": "Trinh sát", "en": "Recon summary"},
    "index.recon_caption": {"vi": "thông tin mục tiêu", "en": "target intelligence"},
    "index.ip_addresses": {"vi": "Địa chỉ IP", "en": "IP addresses"},
    "index.open_ports": {"vi": "Cổng mở", "en": "Open ports"},
    "index.web_services": {"vi": "Dịch vụ web", "en": "Web services"},
    "index.paths_found": {"vi": "Đường dẫn tìm được", "en": "Paths found"},
    "index.cookies": {"vi": "Cookie", "en": "Cookies"},
    "index.technologies": {"vi": "Công nghệ", "en": "Technologies"},
    "index.performance": {"vi": "Hiệu năng", "en": "Performance"},
    "index.days_remaining": {"vi": "còn {n} ngày", "en": "{n}d remaining"},
    "index.feat_evasion": {"vi": "Né WAF", "en": "WAF evasion"},
    "index.feat_fuzzer": {"vi": "Fuzzer", "en": "Fuzzer"},
    "index.feat_deep_recon": {"vi": "Trinh sát sâu", "en": "Deep recon"},
    "index.feat_llm": {"vi": "LLM", "en": "LLM"},
    "index.feat_oob": {"vi": "OOB", "en": "OOB"},
    "index.feat_traffic": {"vi": "Giả lập lưu lượng", "en": "Traffic simulation"},
    "index.feat_timing": {"vi": "Dựa trên thời gian", "en": "Time-based"},
    "index.scan_config": {"vi": "Cấu hình quét", "en": "Scan configuration"},
    "index.mode": {"vi": "chế độ", "en": "mode"},
    "index.coverage": {"vi": "Độ phủ", "en": "Coverage"},
    "index.chart_status": {"vi": "Phân bố trạng thái", "en": "Status distribution"},
    "index.chart_severity": {"vi": "Mức độ nghiêm trọng", "en": "Severity"},
    "index.chart_types": {"vi": "Loại lỗ hổng", "en": "Vulnerability types"},
    "index.proven": {"vi": "Đã chứng minh", "en": "Proven"},
    "index.strip_note": {"vi": "Mỗi vạch là một phát hiện, cao theo điểm CVSS. Bấm một trạng thái để lọc bảng.",
                         "en": "Each bar is one finding, taller for a higher CVSS score. Pick a status to filter the table."},
    "index.next_proof": {"vi": "Lỗi tiếp theo", "en": "Next finding"},
    "index.see_detail": {"vi": "Xem chi tiết", "en": "See details"},
    "index.no_result": {"vi": "Không có phát hiện nào khớp bộ lọc.", "en": "No finding matches these filters."},
    "index.page_prev": {"vi": "Trước", "en": "Previous"},
    "index.page_next": {"vi": "Sau", "en": "Next"},
    "index.page_info": {"vi": "{from}–{to} trong {total}", "en": "{from}–{to} of {total}"},
    "common.copied": {"vi": "Đã chép", "en": "Copied"},
    "proof.sent": {"vi": "WebProof gửi", "en": "WebProof sent"},
    "proof.got": {"vi": "Trang web trả về", "en": "The site returned"},
    "proof.none": {"vi": "Lần quét này chưa ghi lại bằng chứng.", "en": "This scan did not record the evidence."},
    "proof.swap_got": {"vi": "Một đối tượng khác, vẫn hợp lệ", "en": "A different object, still valid"},
    "proof.swap_same": {"vi": "Gửi lại lần hai, hai kết quả giống nhau {n}%.", "en": "Sent a second time, the two results match {n}%."},
    "proof.host_note": {"vi": "Tên máy chủ giả xuất hiện trong nội dung trang trả về.", "en": "The fake host name appears in the returned page."},
    "proof.data_uri": {"vi": "data URI mang mã {nonce}", "en": "data URI carrying the marker {nonce}"},
    "index.proven_method": {"vi": "Cách xác minh", "en": "Verified by"},
    "index.proven_no_method": {"vi": "báo cáo chưa ghi phương pháp", "en": "method not recorded in this report"},
    "index.proven_all": {"vi": "Lọc bảng: {n} phát hiện đã xác minh", "en": "Filter table: {n} verified findings"},
    "index.proven_none": {
        "vi": "Báo cáo này chưa có phát hiện nào được chứng minh.",
        "en": "No finding in this report has been proven."},
    "index.ledger": {"vi": "Sổ bằng chứng", "en": "Evidence ledger"},
    "index.kbd_search": {"vi": "tìm", "en": "search"},
    "index.kbd_navigate": {"vi": "di chuyển", "en": "navigate"},
    "index.search_placeholder": {
        "vi": "Tìm URL, tham số, loại lỗi...",
        "en": "Search URL, parameter, type...",
    },
    "index.all_status": {"vi": "Mọi trạng thái", "en": "All status"},
    "index.all_severity": {"vi": "Mọi mức độ", "en": "All severity"},
    "index.all_types": {"vi": "Mọi loại lỗi", "en": "All types"},

    # --- Lịch sử ---
    "history.title": {"vi": "Lịch sử quét · WebProof", "en": "Scan history · WebProof"},
    "history.heading": {"vi": "Lịch sử quét", "en": "Scan history"},
    "history.lead": {
        "vi": "Mọi lần quét đã lưu, nhóm theo trang đã quét. Mở một lần để xem lại toàn bộ bảng điều khiển của lần đó.",
        "en": "Every archived scan, grouped by the site it ran against. Open one to read its full dashboard.",
    },
    "history.empty": {"vi": "Chưa có lần quét nào được lưu.", "en": "No archived scans yet."},
    "history.empty_hint": {
        "vi": "Mỗi lần quét đều tự động lưu lại ở đây, để bạn mở lại hoặc so sánh với lần sau.",
        "en": "Each scan you launch is saved here automatically, so you can reopen it or compare it with a later run.",
    },
    "history.started": {"vi": "Bắt đầu", "en": "Started"},
    "history.mode": {"vi": "Chế độ", "en": "Mode"},
    "history.findings": {"vi": "Phát hiện", "en": "Findings"},
    "history.urls": {"vi": "URL", "en": "URLs"},
    "history.requests": {"vi": "Request", "en": "Requests"},
    "history.duration": {"vi": "Thời lượng", "en": "Duration"},
    "history.latest": {"vi": "mới nhất", "en": "latest"},
    "history.compare_recent": {
        "vi": "So sánh hai lần gần nhất", "en": "Compare the two most recent",
    },

    # --- So sánh ---
    "compare.title": {"vi": "So sánh lần quét · WebProof", "en": "Compare scans · WebProof"},
    "compare.heading": {"vi": "So sánh lần quét", "en": "Compare scans"},
    "compare.lead": {
        "vi": "Đặt hai lần quét của cùng một trang cạnh nhau để thấy việc sửa lỗi đã thay đổi được gì: lỗi nào đã hết, lỗi nào mới, lỗi nào vẫn còn.",
        "en": "Put two scans of the same site side by side to see what a fix actually changed: which findings are gone, which are new, and which are still there.",
    },
    "compare.mismatch_title": {
        "vi": "Hai lần quét đó chạy trên hai trang khác nhau.",
        "en": "Those two scans ran against different sites.",
    },
    "compare.mismatch_body": {
        "vi": "So sánh chỉ có nghĩa khi cả hai lần quét cùng một mục tiêu — nếu khác, mọi phát hiện sẽ bị tính là mất ở bên này và mới ở bên kia. Hãy chọn hai lần quét của cùng một trang bên dưới.",
        "en": "A diff only means something when both scans cover the same target — otherwise every finding counts as removed on one side and added on the other. Pick two scans of one site below.",
    },
    "compare.empty": {
        "vi": "Chưa trang nào có đủ hai lần quét được lưu.",
        "en": "No site has two archived scans yet.",
    },
    "compare.empty_hint": {
        "vi": "Quét cùng một mục tiêu hai lần — trước và sau khi vá, hoặc ở hai chế độ khác nhau — thì mục so sánh sẽ dùng được.",
        "en": "Run the same target twice — before and after a fix, or in two different modes — and the comparison becomes available here.",
    },
    "compare.site": {"vi": "Trang", "en": "Site"},
    "compare.before": {"vi": "Trước", "en": "Before"},
    "compare.after": {"vi": "Sau", "en": "After"},
    "compare.submit": {"vi": "So sánh", "en": "Compare"},
    "compare.verified_of": {"vi": "đã xác minh / {total}", "en": "verified of {total}"},
    "compare.what_changed": {"vi": "Những gì đã thay đổi", "en": "What changed"},
    "compare.gone": {"vi": "không còn thấy", "en": "no longer found"},
    "compare.new": {"vi": "mới xuất hiện", "en": "newly found"},
    "compare.still": {"vi": "vẫn còn", "en": "still present"},
    "compare.match_note": {
        "vi": "Các phát hiện được đối chiếu theo hạng mục kiểm tra, URL và tham số, nên cùng một tham số mà payload khác thì không bị tính là lỗi mới.",
        "en": "Findings are matched by check, URL and parameter, so a different payload on the same parameter is not counted as a new finding.",
    },
    "compare.gone_heading": {"vi": "Không còn thấy", "en": "No longer found"},
    "compare.gone_caption": {"vi": "có trước, mất sau", "en": "present before, absent after"},
    "compare.gone_empty": {
        "vi": "Không có phát hiện nào biến mất giữa hai lần quét.",
        "en": "Nothing dropped off between these two scans.",
    },
    "compare.new_heading": {"vi": "Mới xuất hiện", "en": "Newly found"},
    "compare.new_caption": {"vi": "không có trước, có sau", "en": "absent before, present after"},
    "compare.new_empty": {"vi": "Không có phát hiện mới nào.", "en": "No new findings appeared."},
    "compare.still_heading": {"vi": "Vẫn còn", "en": "Still present"},
    "compare.still_caption": {"vi": "có ở cả hai lần quét", "en": "found in both scans"},
    "compare.still_changed": {"vi": "{n} đổi mức tin cậy", "en": "{n} changed confidence"},
    "compare.still_empty": {
        "vi": "Hai lần quét không có phát hiện nào chung.",
        "en": "The two scans share no findings.",
    },
    "compare.status_both": {
        "vi": "Trạng thái trước và sau", "en": "Status before and after",
    },
    "compare.pick": {
        "vi": "Hãy chọn một lần quét “trước” và một lần “sau” ở trên.",
        "en": "Pick a “before” and an “after” scan above.",
    },
    "compare.no_change": {"vi": "không đổi", "en": "no change"},
    "compare.total_findings": {"vi": "Tổng phát hiện", "en": "Total findings"},
    "compare.checks_enabled": {"vi": "Hạng mục đã bật", "en": "Checks enabled"},
    # --- Trang quét ---
    "scan.title": {"vi": "Quét mới · WebProof", "en": "New scan · WebProof"},
    "scan.lead": {
        "vi": "Khai báo mục tiêu, đăng nhập, hạng mục kiểm tra và cường độ quét.",
        "en": "Configure target, authentication, checks, and scan intensity.",
    },
    "scan.running": {"vi": "Đang quét...", "en": "Scan running..."},
    "scan.initializing": {"vi": "Đang khởi tạo", "en": "Initializing"},
    "scan.stop": {"vi": "Dừng", "en": "Stop"},
    "scan.last_error": {"vi": "Lỗi lần quét trước:", "en": "Last scan error:"},
    "scan.target": {"vi": "Mục tiêu", "en": "Target"},
    "scan.target_url": {"vi": "URL mục tiêu", "en": "Target URL"},
    "scan.scope_hosts": {"vi": "Host trong phạm vi", "en": "Scope hosts"},
    "scan.scope_hint": {
        "vi": "(cách nhau bằng dấu phẩy, bỏ trống thì tự suy ra)",
        "en": "(comma separated, auto-derived if empty)",
    },
    "scan.auth": {"vi": "Đăng nhập", "en": "Authentication"},
    "scan.requires_login": {"vi": "Cần đăng nhập", "en": "Requires login"},
    "scan.method": {"vi": "Phương thức", "en": "Method"},
    "scan.m_form": {"vi": "Qua form", "en": "Form-based"},
    "scan.m_json": {"vi": "JSON / API", "en": "JSON / API"},
    "scan.m_basic": {"vi": "HTTP Basic", "en": "HTTP Basic"},
    "scan.m_oauth": {"vi": "OAuth2", "en": "OAuth2"},
    "scan.login_url": {"vi": "URL đăng nhập", "en": "Login URL"},
    "scan.username": {"vi": "Tên đăng nhập", "en": "Username"},
    "scan.password": {"vi": "Mật khẩu", "en": "Password"},
    "scan.show": {"vi": "Hiện", "en": "Show"},
    "scan.hide": {"vi": "Ẩn", "en": "Hide"},
    "scan.show_password": {"vi": "Hiện mật khẩu", "en": "Show password"},
    "scan.hide_password": {"vi": "Ẩn mật khẩu", "en": "Hide password"},
    "scan.indicator": {"vi": "Dấu hiệu đã đăng nhập", "en": "Logged-in indicator"},
    "scan.indicator_hint": {
        "vi": "(chuỗi chỉ thấy sau khi đăng nhập)", "en": "(text visible after login)",
    },
    "scan.username_field": {"vi": "Tên trường username", "en": "Username field name"},
    "scan.password_field": {"vi": "Tên trường password", "en": "Password field name"},
    "scan.csrf_field": {"vi": "Tên trường CSRF", "en": "CSRF field name"},
    "scan.csrf_hint": {"vi": "(bỏ trống nếu không có)", "en": "(leave empty if absent)"},
    "scan.extra_params": {"vi": "Tham số đăng nhập thêm", "en": "Extra login params"},
    "scan.extra_hint": {
        "vi": "(trường ẩn / nút submit / tham số gửi kèm — dạng <code>key=value</code>, cách nhau bằng dấu phẩy)",
        "en": "(hidden fields / submit button / extra parameters — as <code>key=value</code>, comma separated)",
    },
    "scan.extra_example": {
        "vi": "VD bWAPP: <code>security_level=0, form=submit</code> — nhiều app cần gửi kèm giá trị nút submit hoặc trường ẩn thì login mới thành công.",
        "en": "bWAPP example: <code>security_level=0, form=submit</code> — many apps only accept a login when the submit button value or a hidden field is sent too.",
    },
    "scan.intensity": {"vi": "Cường độ quét", "en": "Scan intensity"},
    "scan.rate_limit": {"vi": "Giới hạn tốc độ (req/giây)", "en": "Rate limit (req/s)"},
    "scan.llm_enrich": {"vi": "LLM phân tích bổ sung", "en": "LLM enrichment"},
    "scan.llm_hint": {
        "vi": f"LLM chạy bằng Ollama ngay trên máy ({DEFAULT_LLM_MODEL}). Dữ liệu quét không rời khỏi máy bạn.",
        "en": f"LLM uses Ollama locally ({DEFAULT_LLM_MODEL}). No scan data leaves your machine.",
    },
    "scan.checks": {"vi": "Hạng mục kiểm tra", "en": "Checks to run"},
    "scan.select_all": {"vi": "Chọn hết", "en": "Select all"},
    "scan.deselect_all": {"vi": "Bỏ chọn hết", "en": "Deselect all"},
    "scan.g_injection": {"vi": "Tiêm mã", "en": "Injection"},
    "scan.g_file": {"vi": "Tệp & đường dẫn", "en": "File & path"},
    "scan.g_server": {"vi": "Phía máy chủ", "en": "Server-side"},
    "scan.g_client": {"vi": "Phía trình duyệt & phiên", "en": "Client-side & session"},
    "scan.g_config": {"vi": "Cấu hình & xác thực", "en": "Configuration & auth"},
    "scan.submit": {"vi": "Bắt đầu quét", "en": "Launch scan"},
    "scan.progress": {"vi": "Tiến trình quét", "en": "Scan progress"},
    "scan.p_recon": {"vi": "Trinh sát", "en": "Recon"},
    "scan.p_auth": {"vi": "Đăng nhập", "en": "Auth"},
    "scan.p_spider": {"vi": "Dò URL", "en": "Spider"},
    "scan.p_detect": {"vi": "Phát hiện", "en": "Detect"},
    "scan.p_report": {"vi": "Báo cáo", "en": "Report"},
    "scan.preparing": {"vi": "Đang chuẩn bị...", "en": "Preparing..."},
    "scan.stat_points": {"vi": "Điểm tiêm:", "en": "Injection points:"},
    "scan.stat_requests": {"vi": "Request:", "en": "Requests:"},
    "scan.stat_findings": {"vi": "Phát hiện:", "en": "Findings:"},
    "scan.stat_duration": {"vi": "Thời lượng:", "en": "Duration:"},
    "scan.complete": {"vi": "Quét xong", "en": "Scan complete"},
    "scan.view_dashboard": {"vi": "Xem bảng điều khiển", "en": "View dashboard"},
    "scan.dismiss": {"vi": "Đóng", "en": "Dismiss"},
    "scan.live_feed": {"vi": "Nhật ký trực tiếp", "en": "Live feed"},
    "scan.confirm": {
        "vi": "Xác nhận bạn được phép quét {target}?",
        "en": "Confirm authorized scan of {target}?",
    },
    "scan.stopping": {
        "vi": "Đang dừng: làm nốt các điểm đang dở rồi tạo báo cáo...",
        "en": "Stopping: finishing in-flight points, then building the report...",
    },
    "scan.done_msg": {"vi": "Quét hoàn tất!", "en": "Scan complete!"},
    "scan.failed": {"vi": "Quét thất bại:", "en": "Scan failed:"},
    "scan.unknown_error": {"vi": "không rõ nguyên nhân", "en": "unknown cause"},
    "scan.interrupted": {
        "vi": "Mất dấu lần quét, có thể máy chủ đã khởi động lại.",
        "en": "Lost track of the scan. The server may have restarted.",
    },
    "scan.partial_hint": {
        "vi": "Nếu đã quét được một phần, kết quả nằm trong",
        "en": "If part of the scan finished, its results are in the",
    },
    "scan.partial_link": {"vi": "lịch sử quét", "en": "scan history"},
    "scan.reconnecting": {"vi": "Đang kết nối lại", "en": "Reconnecting"},
    "scan.feature": {"vi": "Tính năng", "en": "Feature"},
    "scan.on": {"vi": "Bật", "en": "On"},
    "scan.off": {"vi": "Tắt", "en": "Off"},

    # --- Trang chi tiết phát hiện ---
    "finding.back": {"vi": "Về danh sách phát hiện", "en": "Back to findings"},
    "finding.previous": {"vi": "Trước", "en": "Previous"},
    "finding.next": {"vi": "Sau", "en": "Next"},
    "finding.ref": {"vi": "Phát hiện #{n}", "en": "Finding #{n}"},
    "finding.cvss_vector": {"vi": "Phân rã vector CVSS", "en": "CVSS vector breakdown"},
    "finding.location": {"vi": "Vị trí", "en": "Location"},
    "finding.detected": {"vi": "Thời điểm phát hiện", "en": "Detected"},
    "finding.evidence": {"vi": "Bằng chứng", "en": "Evidence"},
    "finding.oracle": {"vi": "Cách xác minh", "en": "Verification oracle"},
    "finding.impact": {"vi": "Tác động", "en": "Impact"},
    "finding.remediation": {"vi": "Cách khắc phục", "en": "Remediation"},
    "finding.poc": {"vi": "Request minh chứng", "en": "PoC request"},
    "finding.copy": {"vi": "Sao chép", "en": "Copy"},
    "finding.refs": {"vi": "Tham chiếu", "en": "References"},

    # --- Trang kiến trúc ---
    "about.title": {"vi": "Kiến trúc · WebProof", "en": "Architecture · WebProof"},
    "about.heading": {"vi": "Bằng chứng trước, kết luận sau.", "en": "Evidence before certainty."},
    "about.lead": {
        "vi": "WebProof kết hợp khám phá diện rộng với bước xác minh thận trọng bằng oracle, nhằm giảm dương tính giả.",
        "en": "WebProof combines broad discovery with conservative, oracle-based verification to reduce false positives.",
    },
    "about.warning": {
        "vi": "Chỉ dùng trên lab huấn luyện nội bộ hoặc hệ thống có văn bản cho phép.",
        "en": "Use only against local training labs or systems covered by written authorization.",
    },

    "compare.coverage_warning": {
        "vi": "Hai lần quét không chạy cùng một bộ hạng mục kiểm tra, nên một phần khác biệt bên dưới đến từ độ phủ chứ không phải do trang thay đổi.",
        "en": "The two scans did not run the same set of checks, so part of the difference below comes from coverage rather than from the site changing.",
    },
}


def translate(key: str, lang: str, **kw) -> str:
    entry = TRANSLATIONS.get(key)
    if entry is None:
        return key
    text = entry.get(lang) or entry.get(DEFAULT_LANG) or key
    if kw:
        try:
            return text.format(**kw)
        except (KeyError, IndexError):
            return text
    return text


def verif_label(key: str, lang: str) -> str:
    """Nhãn người đọc được cho một khóa trong dict `verification`.
    Khóa lạ (check mới thêm) trả về nguyên dạng thay vì chuỗi "verif.xxx"."""
    entry = TRANSLATIONS.get("verif." + key)
    if entry is None:
        return key
    return entry.get(lang) or entry.get(DEFAULT_LANG) or key


# --- Vector CVSS 3.1 ---------------------------------------------------------
# Trang chi tiết in vector dạng "AV:N" thì người đọc phải tra bảng mới hiểu.
# Bảng này đổi từng cặp metric:value thành chữ đọc được ở cả hai ngôn ngữ.
CVSS_METRICS: dict[str, dict] = {
    "AV": {"name": {"vi": "Vectơ tấn công", "en": "Attack vector"},
           "values": {"N": {"vi": "Qua mạng", "en": "Network"},
                      "A": {"vi": "Mạng kề", "en": "Adjacent"},
                      "L": {"vi": "Cục bộ", "en": "Local"},
                      "P": {"vi": "Vật lý", "en": "Physical"}}},
    "AC": {"name": {"vi": "Độ phức tạp", "en": "Attack complexity"},
           "values": {"L": {"vi": "Thấp", "en": "Low"},
                      "H": {"vi": "Cao", "en": "High"}}},
    "PR": {"name": {"vi": "Quyền cần có", "en": "Privileges required"},
           "values": {"N": {"vi": "Không cần", "en": "None"},
                      "L": {"vi": "Thấp", "en": "Low"},
                      "H": {"vi": "Cao", "en": "High"}}},
    "UI": {"name": {"vi": "Tương tác người dùng", "en": "User interaction"},
           "values": {"N": {"vi": "Không cần", "en": "None"},
                      "R": {"vi": "Cần", "en": "Required"}}},
    "S": {"name": {"vi": "Phạm vi ảnh hưởng", "en": "Scope"},
          "values": {"U": {"vi": "Không đổi", "en": "Unchanged"},
                     "C": {"vi": "Lan sang hệ khác", "en": "Changed"}}},
    "C": {"name": {"vi": "Tính bí mật", "en": "Confidentiality"},
          "values": {"H": {"vi": "Cao", "en": "High"},
                     "L": {"vi": "Thấp", "en": "Low"},
                     "N": {"vi": "Không ảnh hưởng", "en": "None"}}},
    "I": {"name": {"vi": "Tính toàn vẹn", "en": "Integrity"},
          "values": {"H": {"vi": "Cao", "en": "High"},
                     "L": {"vi": "Thấp", "en": "Low"},
                     "N": {"vi": "Không ảnh hưởng", "en": "None"}}},
    "A": {"name": {"vi": "Tính sẵn sàng", "en": "Availability"},
          "values": {"H": {"vi": "Cao", "en": "High"},
                     "L": {"vi": "Thấp", "en": "Low"},
                     "N": {"vi": "Không ảnh hưởng", "en": "None"}}},
}


def cvss_parts(vector: str, lang: str = DEFAULT_LANG) -> list[dict]:
    """Tách "CVSS:3.1/AV:N/AC:L/..." thành danh sách cặp đã dịch.

    Metric lạ (CVSS phiên bản khác, hoặc metric môi trường) vẫn được trả về
    nguyên dạng thay vì bị bỏ im lặng — người đọc thấy có thứ chưa giải nghĩa
    còn hơn tưởng vector chỉ có bấy nhiêu.
    """
    out: list[dict] = []
    if not vector:
        return out
    for chunk in str(vector).split("/"):
        if ":" not in chunk:
            continue
        key, _, val = chunk.partition(":")
        if key == "CVSS":
            continue
        spec = CVSS_METRICS.get(key)
        if spec is None:
            out.append({"code": chunk, "name": key, "value": val, "known": False})
            continue
        value = spec["values"].get(val)
        out.append({
            "code": chunk,
            "name": spec["name"].get(lang) or spec["name"][DEFAULT_LANG],
            "value": (value.get(lang) or value[DEFAULT_LANG]) if value else val,
            "known": value is not None,
        })
    return out


# --- Link tra cứu tham chiếu -------------------------------------------------
# CWE-89 / WSTG-INPV-05 in ra dạng chữ thì phải tự đi tìm. Dựng link thẳng.
def ref_url(key: str, value: str) -> str:
    """URL tra cứu cho một tham chiếu; không nhận ra thì trả chuỗi rỗng."""
    raw = str(value or "").strip()
    low = str(key or "").strip().lower()
    if low == "cwe" and raw.upper().startswith("CWE-") and raw[4:].isdigit():
        return f"https://cwe.mitre.org/data/definitions/{raw[4:]}.html"
    if low == "wstg" and raw:
        return ("https://owasp.org/www-project-web-security-testing-guide/"
                f"stable/4-Web_Application_Security_Testing/#{raw.lower()}")
    return ""
