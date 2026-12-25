# 17. Mở rộng bề mặt tấn công: điểm chèn THÂN (XML & JSON) và kiểm thử trên ba lab

> Báo cáo phần việc tiếp nối tài liệu [02 — Kiến trúc](02-kien-truc-he-thong.md) và
> [14 — Nhật ký lỗi và sửa](14-nhat-ky-loi-va-sua.md) (mục #29). Mục tiêu: lấp khoảng
> trống bề mặt tấn công mà bộ dò cũ không chạm tới, và chuẩn bị ba target để kiểm thử chéo.

---

## 1. Vấn đề: 14/22 hạng mục cho 0 ca `verified`

Sau lần quét full bWAPP (24–25/12/2026), 14 trong 22 hạng mục không có ca nào được
`verified`. Đáng chú ý nhất: **`xxe`, `nosqli`, `deserialization` chưa bao giờ được thử
thật** — không phải vì web sạch, mà vì **bề mặt không được mô hình hoá**.

Nguyên nhân gốc: `InjectionPoint` cũ chỉ dựng từ **hai nguồn**:

1. tham số query trên URL (`?id=1`), và
2. field trong form HTML (`<input name=...>`).

Nhưng nhiều ứng dụng gửi dữ liệu trong **thân request có cấu trúc** — XML hoặc JSON —
không qua field form. Những bề mặt này bị bỏ sót hoàn toàn:

| Ứng dụng | Cách gửi dữ liệu | Bộ dò cũ có thấy? |
|---|---|---|
| bWAPP `xxe-1.php` | XHR gửi **XML** `<reset><login>…</login>…</reset>` tới `xxe-2.php` | ❌ không |
| API SPA (Juice Shop) | `fetch`/XHR gửi **JSON** `{"email":…,"password":…}` dựng bằng `JSON.stringify` | ❌ không |

→ XXE và NoSQL "0 verified" là vì **chưa từng được tiêm**, không phải vì an toàn.

---

## 2. Giải pháp: khung "điểm chèn thân" (body injection point)

### 2.1. Mô hình dữ liệu

`InjectionPoint` được bổ sung ba thứ ([webproof/models.py](../webproof/models.py)):

- hằng `BODY_MARKER = "__WP_INJECT__"` — chỗ sẽ thay bằng payload;
- trường `body` (khuôn thân thô, có marker) và `content_type`;
- thuộc tính `is_body_point` (= `body is not None`).

Điểm chèn cũ (query/form) không có `body` nên `is_body_point == False` → mọi hành vi cũ
giữ nguyên.

### 2.2. Gửi đi: `request_kwargs` ([webproof/scan_helpers.py](../webproof/scan_helpers.py))

Khi là điểm chèn thân, gửi `content=` (thân thô, marker đã thay bằng payload) kèm đúng
`Content-Type`, **không** gói vào `params/data` urlencoded. Sửa kèm một **lỗi đè header**
ở cả `scanner._request` và `verifier._request`: trước đây gán đè
`kwargs["headers"] = session.headers` làm mất `Content-Type` của thân → đổi thành **gộp**
`{**session.headers, **kwargs.get("headers", {})}`.

### 2.3. Phân luồng bộ dò ([webproof/scanner.py](../webproof/scanner.py))

`find_candidates` chặn các bộ dò theo-param (sqli/xss/… reflect giá trị param) chạy trên
điểm chèn thân — chúng chỉ sinh nhiễu/FP. Chỉ nhóm hiểu thân có cấu trúc được chạy:

```
_BODY_AWARE_CHECKS = {"xxe", "nosqli"}
```

Mỗi bộ dò còn tự kiểm content-type: `xxe` chỉ chạy trên thân XML, `nosqli` chỉ chạy trên
thân JSON. Anomaly/LLM theo-param cũng bỏ qua điểm chèn thân.

---

## 3. XXE: chèn vào KHUÔN thật, không dùng payload chung

**Phát hiện then chốt (đo 25/12/2026):** bWAPP `xxe-2.php` chỉ **phản chiếu phần tử
`<login>`** trong khuôn `<reset><login>…</login><secret>…</secret></reset>`. Bộ dò cũ tự
dựng `<foo>{nonce}&xxe;</foo>` chung chung → `<foo>` không nằm trong khuôn nên **không
được phản chiếu**, oracle không bao giờ thấy nội dung file → luôn `unconfirmed`.

**Cách sửa:** helper `xxe_body_payload` giữ nguyên khuôn thật, chỉ (1) thêm `DOCTYPE` với
tên gốc khớp phần tử gốc, (2) thay marker bằng `&entity;` đúng chỗ được phản chiếu:

```
<?xml version="1.0"?><!DOCTYPE reset [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<reset><login>NONCE&xxe;</login><secret>Any bugs?</secret></reset>
```

Verifier (`_verify_xxe`) có 4 tầng: entity-expansion đọc file → SSRF qua entity → blind
OOB (general + parameter entity). Trích nội dung sau nonce bằng `_content_after_nonce`
(không gắn cứng thẻ đóng `</foo>` — khuôn thật đóng bằng `</login>`).

**Nguồn phát hiện điểm chèn XML:** `parse_xhr_bodies`
([webproof/url_discovery.py](../webproof/url_discovery.py)) đọc `XMLHttpRequest`/`fetch`
**literal** trong HTML/JS (`.send("<reset>…")`), tạo điểm chèn `source="js-xhr"`.

---

## 4. NoSQL: chèn toán tử thành JSON HỢP LỆ

### 4.1. Vì sao không thể thay marker như chuỗi thường

`body_injection_variants` đặt marker *trong* nháy: `{"user":"__WP_INJECT__"}`. Thay thẳng
toán tử vào đó cho ra `{"user":"{"$ne":""}"}` → **JSON vỡ**; toán tử kẹt trong nháy thành
chuỗi literal, không phải object Mongo. Đây là khác biệt **bản chất** so với chèn chuỗi.

Helper `json_operator_body` thay **cả token có nháy** `"__WP_INJECT__"` → `{"$ne":""}`:

```
{"user":"__WP_INJECT__","pass":"x"}   →   {"user":{"$ne":""},"pass":"x"}   ✅ hợp lệ
```

### 4.2. Hai hướng chèn + oracle

- **Field-level:** toán tử `$ne/$gt/$gte/$lt/$lte/$regex/$in/$nin/$exists/$not` vào giá trị
  một field.
- **Whole-body:** object đủ field hoặc `$where` gửi làm cả thân. **Giữ `$where`** (toán tử
  truy vấn read-only, đã qua `safety_filter`).

Oracle xác minh (`_verify_nosqli`) dùng cặp true/false là object toán tử hợp lệ:
field-level `{"$ne":nonce}` vs `{"$eq":nonce}`, rồi whole-body `{"$where":"return true"}`
vs `"return false"`. `verified` khi chênh độ dài phản hồi > 50, status < 400, và không dính
dấu hiệu SQL-engine (tránh nhầm backend SQL thành NoSQL).

---

## 5. Xử lý JSON cho API thật: nguồn `zap-request`

Parser JS-literal ở §3 chỉ bắt được `.send("<literal>")` như bWAPP. App thật
(Angular/React như **OWASP Juice Shop**) dựng thân JSON **động** bằng `JSON.stringify(obj)`
— không có literal trong HTML để parse.

**Nhưng** AJAX/Client Spider của ZAP **chạy** app rồi gửi XHR/fetch thật, và ZAP **ghi lại**
request đó (`requestHeader` + `requestBody`). Trước đây code đọc `core.messages` nhưng chỉ
lấy `responseBody`, **bỏ hẳn `requestBody`**.

Đã thêm ([webproof/zap_client.py](../webproof/zap_client.py)):

- `_parse_zap_request_message`: từ một message ZAP → `(method, url, content_type, body)`
  (ghép Host nếu dòng request ở dạng origin-form `/path`).
- `_scrape_json_bodies_from_messages`: lọc POST/PUT/PATCH có thân JSON hợp lệ, trong scope →
  sinh điểm chèn thân `source="zap-request"`. Gọi ở bước 1b của `_extract_injection_points`.

→ Đây là mắt xích để bề mặt JSON của app thật biến thành điểm chèn, rồi đi tiếp qua bộ dò
NoSQL ở §4. **Lưu ý ranh giới:** ZAP chỉ làm nhiệm vụ *crawl + ghi lại request*; việc chèn
payload và kết luận vẫn do WebProof (ScopeGuard là cổng ra duy nhất).

---

## 6. Ba lab để kiểm thử chéo

Mỗi ứng dụng bày ra một kiểu bề mặt khác nhau → test đủ cả form, thân XML, thân JSON:

| Lab | Config | Cổng host | Bề mặt đặc trưng | Xác thực |
|---|---|---|---|---|
| **DVWA** | [config.docker.yaml](../config.docker.yaml) | 8080 | Form HTML cổ điển | form + cookie `security` |
| **bWAPP** | [config.bwapp.yaml](../config.bwapp.yaml) | 8081 | Form + **XML qua XHR** (XXE) | form (`bee/bug`), security level 0 |
| **Juice Shop** | [config.juiceshop.yaml](../config.juiceshop.yaml) | 8082 | SPA + **thân JSON** (REST) | JWT → quét **không đăng nhập** |

Compose: [docker-compose.dvwa.yml](../docker-compose.dvwa.yml),
[docker-compose.bwapp.yml](../docker-compose.bwapp.yml),
[docker-compose.juiceshop.yml](../docker-compose.juiceshop.yml) — mỗi target chạy riêng,
dùng chung mạng `webproof-net`.

### Lệnh dựng (chạy khi người dùng chủ động)

```bash
docker network create webproof-net                                  # nếu chưa có
docker compose -f docker-compose.dvwa.yml      up -d                 # DVWA  :8080
docker compose -f docker-compose.bwapp.yml     up -d                 # bWAPP :8081
curl -s "http://localhost:8081/install.php?install=yes" >/dev/null   # init bWAPP DB (1 lần)
docker compose -f docker-compose.juiceshop.yml up -d                 # Juice :8082
```

Quét (chọn config tương ứng) chạy trong stack như thường lệ — **việc quét do người dùng kích
hoạt**, không tự động.

---

## 7. Kiểm thử và bằng chứng

Toàn bộ **849 test đạt**. Các test đáng chú ý tuân thủ quy tắc **"đỏ-trên-bản-lỗi"** (chứng
minh test thật sự bắt được lỗi, không phải trang trí):

- **XXE:** ép mọi điểm về non-body (dùng `<foo>` chung) trên mock bWAPP chỉ phản chiếu
  `<login>` → `unconfirmed`; bản sửa (chèn khuôn thật) → `verified`.
- **NoSQL:** ép `json_operator_body` về thay-marker-ngây-thơ trên mock Mongo **không có
  `$where`** (để `$where` không che đường field-level) → `unconfirmed`; bản sửa → `verified`.
  Thêm test trực tiếp: substitution ngây thơ làm JSON vỡ → backend trả 400.
- **Nguồn `zap-request`:** mock message ZAP (POST JSON) → sinh đúng điểm chèn thân; GET và
  thân không-JSON bị bỏ; URL ngoài scope bị bỏ.

---

## 8. Giới hạn trung thực (chưa kiểm chứng end-to-end)

- **bWAPP là MySQL, không có MongoDB**, và chỉ gửi một thân XHR là XML → **0 điểm chèn
  JSON-body** trên lab này. Đường NoSQL/JSON **không chạy** khi quét bWAPP.
- **NoSQL-body** mới chỉ kiểm chứng bằng **mock**; kiểm chứng trên app thật phụ thuộc Juice
  Shop (chạy khi người dùng kích hoạt).
- Oracle NoSQL là boolean-differential theo độ dài (yếu hơn oracle đọc-file của XXE); giữ
  ngưỡng > 50 byte + cổng SQL-engine để hạn chế FP.

**Việc còn lại:** rebuild container (code mới nằm trong image) rồi quét lại — bWAPP để xác
nhận **XXE** ra `verified`, Juice Shop để xác nhận nguồn **thân JSON** + NoSQL end-to-end.

---

## 9. Danh sách thay đổi (tệp)

| Tệp | Thay đổi |
|---|---|
| `webproof/models.py` | `BODY_MARKER`, `body`/`content_type`/`is_body_point` |
| `webproof/scan_helpers.py` | `request_kwargs` gửi thân; helper `xxe_body_payload`, `json_operator_body`; sửa đè header |
| `webproof/url_discovery.py` | `parse_xhr_bodies`, `body_injection_variants` |
| `webproof/zap_client.py` | nguồn `js-xhr` + `zap-request`; dedupe không gộp nhầm điểm thân |
| `webproof/scanner.py` | `_BODY_AWARE_CHECKS`; nhánh body + cổng content-type cho `_detect_xxe`/`_detect_nosqli` |
| `webproof/verifier.py` | nhánh body cho `_verify_xxe`/`_verify_nosqli`; `_content_after_nonce`; `_SQL_ENGINE_RE` |
| `webproof/evidence.py` | chuỗi evidence NoSQL (song ngữ) |
| `dashboard/i18n.py` | nhãn nguồn `fsrc.js-xhr`, `fsrc.zap-request` |
| `config.juiceshop.yaml`, `docker-compose.juiceshop.yml` | lab Juice Shop (mới) |

Chi tiết lỗi/nguyên nhân/cách sửa: xem [14 — Nhật ký lỗi và sửa](14-nhat-ky-loi-va-sua.md)
mục #29.
