# 15 — Cơ sở dữ liệu (SQLite)

> Chốt ngày 23/12/2026. Code: [`webproof/db.py`](../webproof/db.py),
> script nhập: [`scripts/import_reports.py`](../scripts/import_reports.py),
> test: [`tests/test_db.py`](../tests/test_db.py).

## 1. Vì sao cần

Trước đây mỗi lần quét đẻ ra một file JSON trong `output/`. Việc đó đủ dùng khi
báo cáo còn nhỏ, nhưng sinh ra ba vấn đề:

1. **Không truy vấn được.** Câu hỏi "lần quét nào tìm ra nhiều SQL injection đã
   xác minh nhất" phải mở từng file và duyệt tay.
2. **Trang lịch sử chậm dần.** Nó mở và parse *tất cả* file JSON mỗi lần có
   người bấm vào. 21 lần quét đã là vài MB.
3. **File phình to.** Từ khi mỗi phát hiện mang theo cả cặp request/response
   (tối đa 256 KB mỗi cái), một báo cáo 427 phát hiện có thể lên hàng trăm MB.

## 2. Ranh giới: cái gì vào DB, cái gì không

Đây là quyết định thiết kế quan trọng nhất của phần này.

| Dữ liệu | Nơi lưu | Vì sao |
|---|---|---|
| Thông tin lần quét, phát hiện, CVSS, phạm vi quét | **SQLite** | Có cấu trúc, cần lọc và đếm |
| Thân request/response của từng phát hiện | File JSON | Khối lượng lớn, chỉ xem từng cái một |
| Ảnh chụp màn hình | `output/evidence/` | File nhị phân |
| Báo cáo HTML | `output/*.html` | Sản phẩm để nộp, không phải dữ liệu |

Sợi dây nối hai bên: mỗi lần quét lưu `report_path` trỏ tới file JSON gốc, mỗi
phát hiện lưu `idx` là vị trí của nó trong mảng `findings` của file đó. Từ một
dòng trong DB luôn tìm lại được bằng chứng đầy đủ.

**Đánh đổi, nói thẳng:** DB nhỏ, mở nhanh, sao lưu bằng một lệnh copy. Đổi lại
không thể dùng SQL để tìm trong nội dung trang trả về. Nếu sau này cần, thêm
một bảng `exchanges` là đủ, không phải sửa những bảng đang có.

## 3. Vì sao SQLite chứ không phải PostgreSQL

| | SQLite | PostgreSQL |
|---|---|---|
| Thêm container | Không | Có (~250 MB RAM) |
| Thư viện | `sqlite3` có sẵn trong Python | Cần `psycopg` |
| Sao lưu | Copy một file | `pg_dump` |
| Nhiều phiên ghi cùng lúc | Kém | Tốt |

WebProof là công cụ một người dùng chạy trên máy cá nhân, mỗi lúc chỉ có một
lần quét đang ghi. Vế yếu của SQLite không chạm tới ta, còn vế mạnh thì chạm
đúng. Chế độ WAL được bật nên dashboard vẫn đọc được trong khi một lần quét
đang ghi.

## 4. Sơ đồ quan hệ

```
                    ┌──────────────────────────┐
                    │          scans           │
                    │──────────────────────────│
                    │ id            PK         │
                    │ target                   │
                    │ scan_mode                │
                    │ started_at    ┐ UNIQUE   │
                    │ finished_at   ┘          │
                    │ duration_sec             │
                    │ urls_crawled             │
                    │ injection_points         │
                    │ requests_sent            │
                    │ total_findings     (đếm sẵn)
                    │ verified_findings  (đếm sẵn)
                    │ report_path  → file JSON │
                    │ metadata_json            │
                    │ recon_json               │
                    │ imported_at              │
                    └────────────┬─────────────┘
                                 │ 1
             ┌───────────────────┼───────────────────┬──────────────────┐
             │ n                 │ n                 │ n                │ n
   ┌─────────▼────────┐ ┌────────▼───────┐ ┌─────────▼────────┐ ┌───────▼──────┐
   │    findings      │ │ coverage_urls  │ │ coverage_points  │ │   refuted    │
   │──────────────────│ │────────────────│ │──────────────────│ │──────────────│
   │ id          PK   │ │ scan_id    FK  │ │ scan_id     FK   │ │ scan_id  FK  │
   │ scan_id     FK   │ │ url            │ │ url              │ │ vuln_type    │
   │ idx → JSON       │ │ from_spider    │ │ method           │ │ url          │
   │ vuln_type        │ └────────────────┘ │ param            │ │ param        │
   │ subtype          │                    │ source           │ │ reason       │
   │ check_id         │                    └──────────────────┘ └──────────────┘
   │ url / method     │
   │ param / payload  │      Mọi khoá ngoại đều ON DELETE CASCADE.
   │ status           │      PRAGMA foreign_keys phải BẬT thì cascade
   │ source           │      mới chạy — webproof/db.py:connect() lo việc đó.
   │ evidence         │
   │ detected_at      │
   │ cvss_score       │  NULL = chưa tính, khác hẳn 0.
   │ cvss_severity    │  CVSS chỉ tính cho verified và observed.
   │ cvss_vector      │
   │ cwe / wstg       │
   │ impact           │
   │ remediation      │
   │ verification_json│
   │ has_exchange     │  1 = file JSON có cặp request/response cho dòng này
   │ screenshot       │
   └──────────────────┘
```

## 5. Vài điểm trong schema đáng giải thích

**`UNIQUE (target, started_at)` trên `scans`.** Một target chỉ có thể bắt đầu
quét một lần tại một thời điểm, nên cặp này là khoá tự nhiên. Nhờ nó,
`save_report` nhập lại cùng một báo cáo sẽ ghi đè bản cũ thay vì đẻ bản sao —
script nhập hàng loạt chạy lại bao nhiêu lần cũng không làm bẩn dữ liệu.

**`cvss_score` để NULL được.** "Chưa tính CVSS" và "CVSS bằng 0" là hai điều
khác hẳn nhau. Báo cáo thật có 363/427 phát hiện không có CVSS (chỉ `verified`
và `observed` mới được tính), nên nhầm hai thứ này sẽ làm mọi thống kê sai.

**`total_findings` và `verified_findings` đếm sẵn.** Lặp dữ liệu có chủ đích:
trang lịch sử liệt kê hàng chục lần quét và chỉ cần hai con số này, nên để sẵn
thay vì `COUNT` qua bảng `findings` mỗi dòng.

**Một giao dịch cho cả báo cáo.** `save_report` gói toàn bộ việc ghi trong một
`with conn`. Đứt giữa chừng thì không có lần quét nào bị lưu dở với một nửa số
phát hiện.

## 6. Dùng

```bash
# Nhập các báo cáo JSON đã có (chạy lại được, không sinh bản sao)
python scripts/import_reports.py
python scripts/import_reports.py --dry-run          # chỉ xem sẽ nhập gì
python scripts/import_reports.py output/a.json      # chỉ vài file
```

Từ Python:

```python
from webproof import db

with db.open_db() as conn:                  # mặc định output/webproof.db
    for s in db.list_scans(conn, limit=10):
        print(s["started_at"], s["target"], s["total_findings"])

    findings = db.get_findings(conn, scan_id=3, status="verified")
    cov      = db.get_coverage(conn, scan_id=3)
    diễn_biến = db.trend(conn, target="http://bwapp:80")
```

`get_findings` sắp xếp sẵn theo thứ tự người đọc cần: đã xác minh lên trước,
rồi điểm CVSS giảm dần.

## 7. Dashboard dùng DB tới đâu

| Trang | Nguồn |
|---|---|
| `/history` | **DB**, quay về đọc file nếu DB trống hoặc lỗi |
| `/` và `/finding/<i>` | File JSON — cần `exchange` và ảnh, vốn không có trong DB |
| Sau mỗi lần quét | Ghi vào cả file JSON và DB |

Ghi DB được bọc `try/except`: báo cáo JSON ghi xong trước và đã đầy đủ, nên
hỏng DB chỉ mất chỗ tra cứu, không được làm hỏng một lần quét vừa chạy hàng giờ.

## 8. Đổi schema về sau

Tăng `SCHEMA_VERSION` trong `webproof/db.py` và thêm bước nâng cấp trong
`init_schema`. Bảng `schema_info` giữ phiên bản đang nằm trong file DB, nên
biết được có phải nâng cấp hay không mà không phải đoán qua sự tồn tại của bảng.
