#!/usr/bin/env bash
# =============================================================================
#  CHẤM 6 CÔNG CỤ TRÊN WACKOPICKO  —  thu thập càng nhiều chỉ số càng tốt
# =============================================================================
#  Mục đích: so sánh WebProof với 5 công cụ quét khác trên MỘT mục tiêu
#  giữ-riêng (held-out) là WackoPicko, đo CẢ hai trục:
#     (1) chất lượng phát hiện : số phát hiện, TP/FP, precision/recall
#     (2) hiệu năng            : thời gian, CPU, RAM, I/O mạng, số request
#
#  VÌ SAO CẦN: bài báo gốc (Kaya et al., 2026) chỉ ĐẾM số lỗ hổng, KHÔNG kiểm
#  đúng/sai và KHÔNG đưa precision/recall; lại giấu luôn mục tiêu test. Script
#  này sinh ra đúng phần dữ liệu họ thiếu.
#
#  ╔═══════════════════════════════════════════════════════════════════════╗
#  ║ KỶ LUẬT HELD-OUT: KHÔNG sửa code WebProof dựa trên kết quả chạy ở đây. ║
#  ║ Thấy lỗi thì GHI NHẬN, rồi tái lập trên DVWA/bWAPP/Juice Shop và sửa   ║
#  ║ ở đó. Sửa theo WackoPicko là mất tính held-out và phép đo mất giá trị. ║
#  ╚═══════════════════════════════════════════════════════════════════════╝
#
#  CÁCH DÙNG:
#     bash scripts/cham-6-cong-cu.sh                 # chạy cả 6 công cụ
#     bash scripts/cham-6-cong-cu.sh nuclei          # chạy riêng 1 công cụ
#     bash scripts/cham-6-cong-cu.sh nikto nuclei     # chạy vài công cụ
#     KHONG_RESET=1 bash scripts/cham-6-cong-cu.sh nuclei   # không reset app
#
#  CÔNG BẰNG — các ràng buộc script này tự áp:
#   · Mỗi công cụ chạy trên MỘT WackoPicko VỪA RESET (scanner làm hỏng dữ liệu
#     của nhau — bài học bWAPP).
#   · Mọi công cụ nhận CÙNG một cookie phiên của CÙNG một tài khoản.
#   · Mọi công cụ bị giới hạn CÙNG tài nguyên (--cpus/--memory) đúng bằng mức
#     container webproof đang bị giới hạn, để không ai được lợi.
#   · Chạy TUẦN TỰ, không song song (chạy song song làm sai số đo thời gian).
# =============================================================================

set -uo pipefail          # CỐ Ý không dùng -e: một công cụ lỗi không được làm
                          # hỏng cả lượt chấm; mỗi công cụ tự ghi exit code.

# ----------------------------------------------------------------------------
# TỰ SAO CHÉP RỒI CHẠY BẢN SAO  —  ĐỪNG XOÁ KHỐI NÀY
#
#   SỰ CỐ CÓ THẬT (28/12/2026, lượt 15:54): bash KHÔNG nạp cả script vào bộ nhớ
#   mà đọc dần theo VỊ TRÍ BYTE. Lượt đó chạy hơn 2 tiếng; giữa chừng mình sửa
#   file này (vá cờ nikto, thêm hàm mới) → mọi byte phía sau bị dịch chỗ → tới
#   cuối lượt bash nhảy vào giữa một câu lệnh, script chết lặng lẽ ngay trước
#   bước tổng hợp. Mất trắng bảng tổng hợp của một lượt 2 tiếng, dù 6 file
#   chi-so.json đều còn (phải dựng lại tay).
#
#   Chạy từ một BẢN SAO thì sửa file gốc bao nhiêu cũng không đụng tới lượt
#   đang chạy — đây là cách duy nhất chắc chắn, vì không thể trông chờ mình
#   nhớ "đừng sửa file khi đang chạy" giữa lúc đang gỡ lỗi.
# ----------------------------------------------------------------------------
if [ "${CHAM6_BAN_SAO:-0}" != "1" ]; then
  _goc="${BASH_SOURCE[0]}"
  # Ghi nhớ thư mục repo TRƯỚC khi exec, rồi truyền qua biến môi trường.
  #   Bắt buộc: bản sao nằm trong thư mục tạm, nên nó KHÔNG thể tự suy ra repo
  #   từ đường dẫn của chính nó. Thiếu dòng này thì REPO_DIR trỏ vào thư mục
  #   tạm, "cd" thất bại và script thoát IM LẶNG không in một chữ nào (đã dính
  #   đúng lỗi đó lúc 18:4x ngày 28/12 — mất 1 phút mới hiểu vì sao không có gì).
  CHAM6_REPO_DIR="$(cd "$(dirname "$_goc")/.." && pwd)" || { echo "Không xác định được thư mục repo"; exit 1; }
  export CHAM6_REPO_DIR
  _sao="$(mktemp -t cham6-XXXXXX)" || { echo "Không tạo được bản sao tạm"; exit 1; }
  cp "$_goc" "$_sao" || { echo "Không chép được script"; exit 1; }
  export CHAM6_BAN_SAO=1
  export CHAM6_DUONG_DAN_SAO="$_sao"
  # exec: thay hẳn tiến trình, giữ nguyên thư mục hiện tại và tham số dòng lệnh
  exec bash "$_sao" "$@"
fi

# ----------------------------------------------------------------------------
# Tham số chung
# ----------------------------------------------------------------------------
# Ưu tiên giá trị bản gốc truyền sang (xem khối TỰ SAO CHÉP ở trên).
REPO_DIR="${CHAM6_REPO_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
# KHÔNG được "exit 1" trần ở đây: thoát không lời nhắn là kiểu lỗi tốn thời gian
# nhất để truy, vì nhìn bên ngoài y hệt "script không hề chạy".
cd "$REPO_DIR" || { echo "LỖI: không vào được thư mục repo '$REPO_DIR'" >&2; exit 1; }

# ----------------------------------------------------------------------------
# KIỂM REPO_DIR CÓ THẬT LÀ REPO KHÔNG  —  ĐỪNG BỎ KHỐI NÀY
#
#   SỰ CỐ CÓ THẬT (28/12/2026, 18:17): bản tự-sao-chép đầu tiên thiếu dòng
#   truyền CHAM6_REPO_DIR, nên bản sao ở /tmp tự tính:
#        dirname(/tmp/cham6-okUh95)/..  =  /tmp/..  =  /
#   Và "cd /" THÀNH CÔNG. Chốt chặn "cd ... || exit 1" vô dụng hoàn toàn: script
#   chạy ngon lành từ thư mục gốc hệ thống, đẻ ra /output/danh-gia-wackopicko/...
#   ngoài repo. Nhìn từ repo thì tưởng script chết im lặng, nên mình chạy tiếp
#   bản thứ hai → HAI LƯỢT CHẤM QUÉT CHỒNG LÊN CÙNG MỘT TARGET.
#
#   Bài học: kiểm "cd có chạy không" là SAI. Phải kiểm "đã tới ĐÚNG CHỖ chưa"
#   bằng cách tìm những file chỉ repo này mới có.
# ----------------------------------------------------------------------------
for _dau_hieu in docker-compose.wackopicko.yml config.wackopicko.yaml run_scan.py; do
  if [ ! -e "$_dau_hieu" ]; then
    echo "LỖI: '$REPO_DIR' không phải thư mục repo WebProof (thiếu '$_dau_hieu')." >&2
    echo "     Đang đứng ở: $(pwd)" >&2
    exit 1
  fi
done

TARGET_HOST="wackopicko"                   # tên host trên mạng webproof-net
TARGET_URL="http://${TARGET_HOST}"
TARGET_PORT_HOST="127.0.0.1:8083"          # cổng loopback để tạo tài khoản/login
NET="webproof-net"
COMPOSE_APP="docker-compose.wackopicko.yml"
WEBPROOF_CONTAINER="webproof-webproof-1"

# Giới hạn tài nguyên — PHẢI khớp với limits của service webproof trong
# docker-compose.yml (cpus "8", memory 2G), nếu không là so sánh không công bằng.
CAP_CPUS="8"
CAP_MEM="2g"

# Tài khoản test (khớp config.wackopicko.yaml). Không phải secret.
WP_USER="webproof"
WP_PASS="webproof2026"

SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-2}"    # giây giữa 2 lần lấy mẫu CPU/RAM
KHONG_RESET="${KHONG_RESET:-0}"

# Đồng hồ canh cho mỗi công cụ (xem khối giải thích ở chay_container_do_dac).
# GIOI_HAN_GIAY  : chặn trên cứng. 2400s = 40 phút, rộng rãi cho một app nhỏ
#                  như WackoPicko; webproof chỉ cần ~20 phút.
# NGUONG_DUNG_IM : coi là treo nếu lưu lượng mạng không đổi suốt ngần này giây.
#                  420s = 7 phút, đủ dài để không cắt nhầm lúc công cụ đang nghĩ
#                  hoặc đang ghi báo cáo, đủ ngắn để không phí gần một tiếng như
#                  lần wapiti treo.
#   ĐÃ NÂNG 2400 -> 5400 (28/12, 19:0x): đặt 40 phút thì ZAP bị cắt đúng lúc
#   chưa kịp ghi báo cáo. zap-full-scan.py chỉ xuất JSON/HTML Ở CUỐI, nên bị
#   cắt giữa chừng = MẤT TRẮNG, báo "0 phát hiện" trong khi nó đã quét 40 phút
#   thật. Cắt ZAP ở 40 phút trong khi nikto/sqlmap xong trong 1-2 phút là
#   tước luôn cơ hội có kết quả của nó, không phải là đo công bằng.
#   Chặn trên là ràng buộc MÔI TRƯỜNG, áp chung cho cả 6 công cụ; nới rộng
#   không hề tiếp sức riêng ai, vì các công cụ khác đều xong từ rất sớm.
GIOI_HAN_GIAY="${GIOI_HAN_GIAY:-5400}"
NGUONG_DUNG_IM="${NGUONG_DUNG_IM:-420}"

# Ngân sách thời gian riêng cho ZAP (xem khối giải thích dài ở tool_zap).
#   Mặc định 5 phút là để KIỂM NHANH xem đường ống có thông, có ra báo cáo không.
#   KHI CHẠY LẤY SỐ CHO BÁO CÁO: đặt ZAP_PHUT_QUET=20 cho tương đương thời gian
#   WebProof dùng, ví dụ:
#     ZAP_PHUT_QUET=20 ZAP_PHUT_SPIDER=5 bash scripts/cham-6-cong-cu.sh zap
ZAP_PHUT_SPIDER="${ZAP_PHUT_SPIDER:-2}"
ZAP_PHUT_QUET="${ZAP_PHUT_QUET:-5}"
ZAP_PHUT_MOI_LUAT="${ZAP_PHUT_MOI_LUAT:-2}"

STAMP="$(date +%Y%m%d-%H%M%S)"
OUT_ROOT="output/danh-gia-wackopicko/${STAMP}"
mkdir -p "$OUT_ROOT"

# ----------------------------------------------------------------------------
# KHOÁ CHỐNG CHẠY CHỒNG — BẮT BUỘC, ĐỪNG GỠ
#   Hai bản script chạy cùng lúc sẽ PHÁ NHAU rất kín tiếng: cả hai cùng
#   "down -v" trên CÙNG một WackoPicko, nên app bị xoá ngay giữa lúc bản kia
#   đang quét → hàng loạt "Connection refused", và cùng tranh tên container
#   cham-* → "name already in use".
#   Đã xảy ra thật ngày 28/12: lượt 15:37 còn sống trong khi lượt 15:42 khởi
#   động, chồng nhau 15:42:28–15:43:46, làm HỎNG TOÀN BỘ cả lượt chấm (webproof
#   chết sau 8,5s, zap/sqlmap không khởi động được, nuclei 46 lỗi mạng).
#   Nguy hiểm ở chỗ nó KHÔNG báo lỗi rõ ràng mà cho ra số liệu rác trông như
#   thật — đúng loại lỗi có thể làm sai cả bài báo cáo.
# ----------------------------------------------------------------------------
# ĐƯỜNG DẪN TUYỆT ĐỐI — BẮT BUỘC, ĐỪNG ĐỔI VỀ TƯƠNG ĐỐI.
#   Khoá tương đối thì hai bản chạy ở hai thư mục khác nhau sẽ khoá HAI FILE
#   KHÁC NHAU, nên không hề va nhau. Đúng chuyện đã xảy ra 28/12 lúc 18:21:
#   bản chạy nhầm từ "/" giữ khoá /output/.../lock, bản chạy đúng giữ khoá
#   <repo>/output/.../lock → cả hai cùng chạy, cùng quét một target, hỏng cả
#   hai phép đo. Khoá chống chạy chồng mà lại thất bại đúng lúc cần nhất.
LOCK_FILE="$REPO_DIR/output/danh-gia-wackopicko/.dang-chay.lock"
if [ -f "$LOCK_FILE" ]; then
  old_pid="$(cat "$LOCK_FILE" 2>/dev/null)"
  if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
    echo "!! ĐANG CÓ MỘT LƯỢT CHẤM KHÁC CHẠY (PID $old_pid)."
    echo "   Chạy chồng sẽ phá hỏng cả hai lượt. Hãy chờ nó xong, hoặc dừng bằng:"
    echo "     kill $old_pid"
    echo "   Nếu chắc chắn tiến trình đó đã chết, xoá khoá: rm $LOCK_FILE"
    exit 1
  fi
  echo "(khoá cũ của PID $old_pid đã chết — dọn và chạy tiếp)"
  rm -f "$LOCK_FILE"
fi
echo $$ > "$LOCK_FILE"

# Dọn khi thoát, kể cả khi bị Ctrl-C hay bị kill: gỡ khoá, tắt bộ lấy mẫu, và
# xoá mọi container cham-* còn sót (nếu không, lượt sau sẽ dính "name in use").
don_dep_khi_thoat() {
  local ma=$?
  [ -n "${SAMPLER_PID:-}" ] && kill "$SAMPLER_PID" 2>/dev/null
  docker rm -f cham-zap cham-nikto cham-nuclei cham-wapiti cham-sqlmap >/dev/null 2>&1
  rm -f "$LOCK_FILE"
  # xoá bản sao tạm của chính script (xem khối TỰ SAO CHÉP ở đầu file);
  # bản sao đang chạy đã nằm trong bộ nhớ nên xoá bây giờ là an toàn
  rm -f "${CHAM6_DUONG_DAN_SAO:-}" 2>/dev/null
  exit "$ma"
}
trap don_dep_khi_thoat EXIT INT TERM

ALL_TOOLS=(webproof zap nikto nuclei wapiti sqlmap)

# ----------------------------------------------------------------------------
# Tiện ích ghi log
# ----------------------------------------------------------------------------
log()  { echo "[$(date +%H:%M:%S)] $*" | tee -a "$OUT_ROOT/chay.log"; }
head2(){ echo ""                         | tee -a "$OUT_ROOT/chay.log"
         echo "=============================================================" | tee -a "$OUT_ROOT/chay.log"
         echo " $*"                       | tee -a "$OUT_ROOT/chay.log"
         echo "=============================================================" | tee -a "$OUT_ROOT/chay.log"; }

# JSON-escape một chuỗi (thoát " và \ và xuống dòng)
json_esc() { python -c "import json,sys;print(json.dumps(sys.stdin.read().rstrip()))" 2>/dev/null || echo '""'; }

# ----------------------------------------------------------------------------
# Ghi lại cấu hình MÁY — bài báo cũng ghi (i5-11400H, 16GB, RTX 3050), cần có
# để người đọc biết số đo thuộc về máy nào.
# ----------------------------------------------------------------------------
ghi_cau_hinh_may() {
  log "Ghi cấu hình máy -> may.json"
  {
    echo "{"
    echo "  \"thoi_diem\": \"$(date -Iseconds)\","
    echo "  \"os\": \"$(uname -s -r 2>/dev/null)\","
    printf '  "cpu_model": %s,\n'  "$(wmic cpu get name /value 2>/dev/null | tr -d '\r' | grep -oE 'Name=.*' | cut -d= -f2- | head -1 | json_esc)"
    printf '  "cpu_cores_logic": %s,\n' "$(nproc 2>/dev/null || echo null)"
    printf '  "ram_total_mb": %s,\n' "$(wmic computersystem get TotalPhysicalMemory /value 2>/dev/null | tr -d '\r' | grep -oE '[0-9]+' | head -1 | awk '{printf "%d", $1/1048576}')"
    printf '  "docker_version": %s,\n' "$(docker version --format '{{.Server.Version}}' 2>/dev/null | json_esc)"
    echo "  \"gioi_han_ap_cho_moi_cong_cu\": {\"cpus\": \"$CAP_CPUS\", \"memory\": \"$CAP_MEM\"}"
    echo "}"
  } > "$OUT_ROOT/may.json"
}

# ----------------------------------------------------------------------------
# Phiên bản từng công cụ — phải ghi lại, kết quả quét phụ thuộc phiên bản
# ----------------------------------------------------------------------------
# Cách lấy version của từng công cụ đã được KIỂM THỬ THẬT (28/12/2026) — đừng
# đổi sang cách "hiển nhiên hơn", vì mấy cách đó cho ra rác:
#   · zap.sh -version  -> in "Found Java version ..." trước, KHÔNG in version ZAP
#     => lấy từ tên file /zap/zap-<ver>.jar, chắc ăn và nhanh.
#   · nikto -Version   -> in cả một BẢNG; dòng đầu chỉ là tiêu đề "Nikto Versions"
#     => lấy đúng dòng "Nikto main   2.1.6".
#   · wapiti --version -> in banner ASCII rồi mới tới số ở dòng riêng.
ghi_phien_ban() {
  log "Ghi phiên bản công cụ -> phien-ban.txt (mất ~1 phút, phải khởi động 5 container)"
  local v_zap v_nikto v_nuclei v_wapiti v_sqlmap v_wp
  v_wp=$(git -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null)
  v_zap=$(docker run --rm --entrypoint sh ghcr.io/zaproxy/zaproxy:stable \
            -c 'ls /zap/zap-*.jar' 2>/dev/null \
          | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  v_nikto=$(docker run --rm alpine/nikto -Version 2>/dev/null \
          | awk '/^Nikto main/{print $3; exit}')
  v_nuclei=$(docker run --rm projectdiscovery/nuclei -version 2>&1 \
          | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1)
  v_wapiti=$(docker run --rm cyberwatch/wapiti --version 2>&1 \
          | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | tail -1)
  v_sqlmap=$(docker run --rm parrotsec/sqlmap --version 2>&1 \
          | grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?#?[a-z]*' | head -1)
  {
    echo "# Phiên bản các công cụ dùng trong lượt chấm $STAMP"
    printf 'webproof : %s (git commit)\n' "${v_wp:-KHONG LAY DUOC}"
    printf 'zap      : %s\n' "${v_zap:-KHONG LAY DUOC}"
    printf 'nikto    : %s\n' "${v_nikto:-KHONG LAY DUOC}"
    printf 'nuclei   : %s\n' "${v_nuclei:-KHONG LAY DUOC}"
    printf 'wapiti   : %s\n' "${v_wapiti:-KHONG LAY DUOC}"
    printf 'sqlmap   : %s\n' "${v_sqlmap:-KHONG LAY DUOC}"
  } > "$OUT_ROOT/phien-ban.txt"
  cat "$OUT_ROOT/phien-ban.txt" | tee -a "$OUT_ROOT/chay.log"
}

# ----------------------------------------------------------------------------
# Reset WackoPicko về trạng thái sạch, rồi tạo lại tài khoản
#   An toàn: compose file có "name: wackopicko" (project riêng) nên "down" KHÔNG
#   đụng tới stack chính. TUYỆT ĐỐI không thêm --remove-orphans vào đây.
# ----------------------------------------------------------------------------
# ----------------------------------------------------------------------------
# NÂNG SỨC CHỊU TẢI CHO WACKOPICKO — chạy sau MỖI lần reset
#
#   VẤN ĐỀ GỐC (đo thật 28/12/2026): image WackoPicko có mâu thuẫn cấu hình
#     · Apache (MPM prefork) : MaxRequestWorkers = 250
#     · MySQL                : max_connections  = 151
#   Mã nguồn WackoPicko dùng mysql_connect() đời cũ, MỞ MỘT KẾT NỐI DB CHO MỖI
#   REQUEST. Nên quá 151 request đồng thời cần DB là MySQL hết chỗ → toàn bộ
#   Apache worker kẹt chờ DB → app treo cứng (container vẫn "Up" nhưng câm).
#   ZAP full-scan làm sập app sau 17 phút: 251 tiến trình Apache, 57 lần
#   "Too many connections", rồi ZAP quay vòng vô ích thêm 38 phút. Bằng chứng:
#     output/danh-gia-wackopicko/20261228-155402/zap/wackopicko-error-log-luc-sap.txt
#
#   VÌ SAO DÙNG "SET GLOBAL" CHỨ KHÔNG MOUNT FILE .cnf (đã thử và THẤT BẠI):
#   Mount một file .cnf vào /etc/mysql/conf.d/ thì MySQL TỪ CHỐI ĐỌC, báo:
#     "World-writable config file ... is ignored"
#   vì bind-mount từ Windows luôn cho quyền 0777, mà MySQL coi file cấu hình
#   ai-cũng-ghi-được là rủi ro bảo mật nên bỏ qua. Đã kiểm trên container thử
#   nghiệm: max_connections vẫn y nguyên 151. SET GLOBAL không đụng tới file
#   nên không dính vấn đề quyền, và hiệu lực ngay. Nó mất khi container khởi
#   động lại — không sao, vì mỗi công cụ đều reset app rồi gọi lại hàm này.
#
#   ĐÂY LÀ SỬA MÔI TRƯỜNG THỬ, áp dụng NHƯ NHAU cho cả 6 công cụ — khác hẳn
#   việc tiếp sức cho một công cụ cụ thể. Target tự sập thì phép đo của MỌI
#   công cụ đều vô nghĩa. PHẢI GHI VÀO BÁO CÁO: đã nâng 151 → 1000.
# ----------------------------------------------------------------------------
MAX_CONN_MONG_MUON=1000
WORKER_MONG_MUON=400
nang_suc_chiu_tai() {
  # --- Tầng 1: MySQL ---
  docker exec wackopicko mysql -u root \
      -e "SET GLOBAL max_connections = ${MAX_CONN_MONG_MUON};" >/dev/null 2>&1
  local thuc_te
  thuc_te=$(docker exec wackopicko mysql -u root -N -B \
      -e "SHOW VARIABLES LIKE 'max_connections';" 2>/dev/null | awk '{print $2}' | tr -d '\r')

  # --- Tầng 2: Apache ---
  #   PHẢI LÀM CẢ TẦNG NÀY. Nâng mỗi MySQL thì nút thắt chỉ dịch lên một tầng:
  #   đo thật 28/12 lúc 19:36 — MySQL 251/1000 kết nối, 0 lỗi "Too many
  #   connections" (tầng 1 đã ổn), nhưng Apache chạm đúng trần 250 worker và
  #   error.log ghi "AH00161: server reached MaxRequestWorkers setting".
  #   Target chết lần hai, ZAP lại quay vòng vô ích.
  #
  #   THỦ PHẠM THẬT là KeepAliveTimeout 5: mỗi kết nối của scanner GIỮ MỘT
  #   WORKER NẰM KHÔNG 5 GIÂY sau mỗi request. Scanner mở nhiều kết nối song
  #   song nên 250 worker bị chiếm hết mà phần lớn đang... chờ. Hạ xuống 2 giây
  #   là đòn hiệu quả nhất, và rẻ: không tốn thêm RAM.
  #
  #   Vì sao 400 worker chứ không phải 1000: prefork sinh MỘT TIẾN TRÌNH cho
  #   mỗi worker, đo được 13 MB/tiến trình → 400 x 13 MB ~ 5,2 GB (chấp nhận
  #   được), còn 1000 x 13 MB ~ 13 GB thì tự làm sập máy, đổi một kiểu hỏng này
  #   lấy một kiểu hỏng khác.
  #
  #   ServerLimit BẮT BUỘC đi kèm MaxRequestWorkers: prefork chặn cứng ở
  #   ServerLimit (mặc định 256), đặt mỗi MaxRequestWorkers 400 là vô nghĩa.
  #
  #   PHẢI DÙNG "supervisorctl restart apache2", TUYỆT ĐỐI KHÔNG "apache2ctl
  #   restart". Lý do, chính Apache ghi vào error.log lúc 28/12 20:27:
  #     AH00179: changing ServerLimit to 400 from original value of 256
  #              not allowed during restart
  #     AH00181: MaxRequestWorkers of 400 exceeds ServerLimit value of 256,
  #              decreasing to match
  #   Tức file cấu hình ghi 400 nhưng máy chủ vẫn chạy 256 — "apache2ctl restart"
  #   không phải khởi động tiến trình mới, mà ServerLimit chỉ đọc được lúc tiến
  #   trình cha khởi sinh. Hậu quả thật: target CHẾT LẠI ở phút 14 của lượt ZAP
  #   20 phút (257 tiến trình = đúng 256+1), và kết luận rút ra từ lượt đó bị
  #   sai lệch vì ZAP chỉ thật sự quét được ~14 phút.
  #   PID 1 của container là supervisord, nên restart qua supervisorctl là khởi
  #   sinh tiến trình Apache MỚI mà không giết container.
  docker exec wackopicko sh -c "
    sed -i 's/MaxRequestWorkers[[:space:]]*250/MaxRequestWorkers ${WORKER_MONG_MUON}/' /etc/apache2/mods-available/mpm_prefork.conf
    grep -q 'ServerLimit' /etc/apache2/mods-available/mpm_prefork.conf || \
      sed -i '/MaxRequestWorkers ${WORKER_MONG_MUON}/i\\\tServerLimit\t\t\t ${WORKER_MONG_MUON}' /etc/apache2/mods-available/mpm_prefork.conf
    sed -i 's/^KeepAliveTimeout.*/KeepAliveTimeout 2/' /etc/apache2/apache2.conf
    apache2ctl -t >/dev/null 2>&1 && supervisorctl restart apache2 >/dev/null 2>&1
  " >/dev/null 2>&1
  sleep 6   # chờ Apache đứng dậy hẳn sau khi supervisord dựng lại

  local worker_tt keep_tt
  worker_tt=$(docker exec wackopicko sh -c \
      "grep -hE '^[[:space:]]*MaxRequestWorkers' /etc/apache2/mods-available/mpm_prefork.conf" 2>/dev/null \
      | awk '{print $2}' | tr -d '\r')
  keep_tt=$(docker exec wackopicko sh -c \
      "grep -h '^KeepAliveTimeout' /etc/apache2/apache2.conf" 2>/dev/null \
      | awk '{print $2}' | tr -d '\r')

  # KIỂM BẰNG CHÍNH LOG CỦA APACHE, không tin file cấu hình.
  #   File ghi 400 mà máy chủ chạy 256 thì nhìn file không thể biết. Apache tự
  #   báo AH00179/AH00181 khi nó TỪ CHỐI nâng ServerLimit — đó mới là sự thật.
  local tu_choi
  tu_choi=$(docker exec wackopicko sh -c \
      "tail -25 /var/log/apache2/error.log | grep -cE 'AH00179|AH00181'" 2>/dev/null | tr -d '\r ')
  if [ "${tu_choi:-0}" != "0" ]; then
    log "  !! APACHE TỪ CHỐI nâng ServerLimit (AH00179/AH00181 trong error.log)"
    log "     Trần thật vẫn là 256 — target sẽ sập lại, SỐ LIỆU LƯỢT NÀY KHÔNG DÙNG ĐƯỢC"
  fi

  # --- Báo cáo & cảnh báo ---
  if [ "$thuc_te" = "$MAX_CONN_MONG_MUON" ] && [ "$worker_tt" = "$WORKER_MONG_MUON" ] \
     && [ "$keep_tt" = "2" ] && [ "${tu_choi:-0}" = "0" ]; then
    log "  Đã nâng sức chịu tải: MySQL 151→$thuc_te, Apache worker 250→$worker_tt, KeepAliveTimeout 5→${keep_tt}s"
  else
    log "  !! NÂNG TẢI KHÔNG TRỌN VẸN (MySQL=$thuc_te/$MAX_CONN_MONG_MUON, worker=$worker_tt/$WORKER_MONG_MUON, keepalive=${keep_tt}s/2s)"
    log "     Target có thể lại sập giữa chừng — số liệu lượt này sẽ KHÔNG đáng tin"
  fi
  # Target còn sống sau khi restart Apache chứ?
  local ma
  ma=$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "http://${TARGET_PORT_HOST}/" 2>/dev/null)
  [ "$ma" = "200" ] || log "  !! Sau khi restart Apache, target trả HTTP $ma (mong đợi 200)"
}

reset_app() {
  if [ "$KHONG_RESET" = "1" ]; then
    log "  (bỏ qua reset theo yêu cầu KHONG_RESET=1)"
    return 0
  fi
  log "  Reset WackoPicko (down -v && up -d)..."
  docker compose -f "$COMPOSE_APP" down -v >/dev/null 2>&1
  docker compose -f "$COMPOSE_APP" up -d   >/dev/null 2>&1

  # chờ Apache + MySQL sẵn sàng
  local i
  for i in $(seq 1 40); do
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' "http://${TARGET_PORT_HOST}/" 2>/dev/null)
    if [ "$code" = "200" ]; then
      log "  App sẵn sàng sau ~$((i*2))s, HTTP 200"
      sleep 3   # cho MySQL ổn định hẳn
      nang_suc_chiu_tai
      return 0
    fi
    sleep 2
  done
  log "  !! App KHÔNG sẵn sàng sau 80s"
  return 1
}

tao_tai_khoan() {
  log "  Tạo lại tài khoản '$WP_USER'..."
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST \
      "http://${TARGET_PORT_HOST}/users/register.php" \
      --form-string "username=$WP_USER"  --form-string "firstname=Web" \
      --form-string "lastname=Proof"     --form-string "password=$WP_PASS" \
      --form-string "againpass=$WP_PASS" 2>/dev/null)
  log "  register.php -> HTTP $code"
}

# Lấy cookie phiên; in ra stdout dạng "PHPSESSID=xxxx"
lay_cookie() {
  local jar="$OUT_ROOT/.cookie.txt"
  rm -f "$jar"
  curl -s -o /dev/null -X POST "http://${TARGET_PORT_HOST}/users/login.php" \
      --form-string "username=$WP_USER" --form-string "password=$WP_PASS" \
      -c "$jar" 2>/dev/null
  local ck
  ck=$(grep -v '^#' "$jar" 2>/dev/null | awk 'NF>=7 && $7!="" {print $6"="$7}' | tr '\n' ';' | sed 's/;$//')
  echo "$ck"
}

# Kiểm chứng cookie THẬT SỰ đã đăng nhập (đối chứng có/không cookie)
kiem_cookie() {
  local ck="$1"
  local co khong
  co=$(curl -s -o /dev/null -w '%{http_code}' -H "Cookie: $ck" \
        "http://${TARGET_PORT_HOST}/pictures/upload.php" 2>/dev/null)
  khong=$(curl -s -o /dev/null -w '%{http_code}' \
        "http://${TARGET_PORT_HOST}/pictures/upload.php" 2>/dev/null)
  log "  Kiểm cookie: upload.php CÓ cookie=$co / KHÔNG cookie=$khong (mong đợi 200/303)"
  [ "$co" = "200" ] && [ "$khong" != "200" ]
}

# ----------------------------------------------------------------------------
# BỘ LẤY MẪU CPU/RAM
#   docker stats chỉ cho giá trị tại một thời điểm, nên phải lấy mẫu liên tục
#   trong lúc công cụ chạy rồi mới tính được đỉnh/trung bình.
# ----------------------------------------------------------------------------
SAMPLER_PID=""
bat_dau_lay_mau() {
  local container="$1" csv="$2"
  echo "thoi_diem,cpu_percent,mem_bytes,mem_percent,net_rx_bytes,net_tx_bytes,block_read_bytes,block_write_bytes,pids" > "$csv"
  (
    while true; do
      local line
      line=$(docker stats --no-stream --format \
        '{{.CPUPerc}};{{.MemUsage}};{{.MemPerc}};{{.NetIO}};{{.BlockIO}};{{.PIDs}}' \
        "$container" 2>/dev/null | tr -d '\r')
      if [ -n "$line" ]; then
        echo "$(date +%s.%N);$line"
      fi
      sleep "$SAMPLE_INTERVAL"
    done
  ) > "${csv}.raw" 2>/dev/null &
  SAMPLER_PID=$!
}

dung_lay_mau() {
  if [ -n "$SAMPLER_PID" ]; then
    kill "$SAMPLER_PID" 2>/dev/null
    wait "$SAMPLER_PID" 2>/dev/null
    SAMPLER_PID=""
  fi
}

# Đổi "12.3MiB / 2GiB" -> bytes; xử lý B/KiB/MiB/GiB/kB/MB/GB
doi_sang_byte() {
  python - "$1" <<'PY' 2>/dev/null || echo 0
import re,sys
s=(sys.argv[1] or "").strip()
m=re.match(r'^([0-9.]+)\s*([A-Za-z]*)$', s)
if not m: print(0); raise SystemExit
v=float(m.group(1)); u=m.group(2).lower()
mul={'':1,'b':1,'kb':1000,'mb':1000**2,'gb':1000**3,'tb':1000**4,
     'kib':1024,'mib':1024**2,'gib':1024**3,'tib':1024**4}
print(int(v*mul.get(u,1)))
PY
}

# Chuyển file .raw thành CSV chuẩn + tính thống kê, in ra JSON fragment
tong_hop_mau() {
  local csv="$1"
  python - "$csv" <<'PY' 2>/dev/null || echo '{"loi_lay_mau": true}'
import sys, re, json
csvf = sys.argv[1]; raw = csvf + ".raw"

def tobytes(s):
    s = (s or "").strip()
    m = re.match(r'^([0-9.]+)\s*([A-Za-z]*)$', s)
    if not m: return 0
    v = float(m.group(1)); u = m.group(2).lower()
    mul = {'':1,'b':1,'kb':1000,'mb':1000**2,'gb':1000**3,'tb':1000**4,
           'kib':1024,'mib':1024**2,'gib':1024**3,'tib':1024**4}
    return int(v * mul.get(u, 1))

rows = []
try:
    with open(raw, encoding='utf8', errors='ignore') as fh:
        for line in fh:
            p = line.rstrip('\n').split(';')
            if len(p) < 7: continue
            ts   = float(p[0])
            cpu  = float(p[1].replace('%','') or 0)
            mem  = tobytes(p[2].split('/')[0])
            memp = float(p[3].replace('%','') or 0)
            net  = p[4].split('/'); blk = p[5].split('/')
            rows.append(dict(ts=ts, cpu=cpu, mem=mem, memp=memp,
                             rx=tobytes(net[0]), tx=tobytes(net[1] if len(net)>1 else '0'),
                             br=tobytes(blk[0]), bw=tobytes(blk[1] if len(blk)>1 else '0'),
                             pids=int(float(p[6] or 0))))
except FileNotFoundError:
    pass

# ghi CSV chuẩn để sau này vẽ biểu đồ
with open(csvf, 'w', encoding='utf8') as fh:
    fh.write("thoi_diem,cpu_percent,mem_bytes,mem_percent,net_rx_bytes,net_tx_bytes,block_read_bytes,block_write_bytes,pids\n")
    for r in rows:
        fh.write(f"{r['ts']:.3f},{r['cpu']},{r['mem']},{r['memp']},{r['rx']},{r['tx']},{r['br']},{r['bw']},{r['pids']}\n")

if not rows:
    print(json.dumps({"so_mau": 0, "ghi_chu": "khong lay duoc mau nao"}))
    raise SystemExit

cpus = [r['cpu'] for r in rows]; mems = [r['mem'] for r in rows]
out = {
  "so_mau": len(rows),
  "cpu_percent_max":  round(max(cpus), 2),
  "cpu_percent_tb":   round(sum(cpus)/len(cpus), 2),
  "ram_bytes_max":    max(mems),
  "ram_mb_max":       round(max(mems)/1048576, 1),
  "ram_mb_tb":        round((sum(mems)/len(mems))/1048576, 1),
  "ram_percent_max":  round(max(r['memp'] for r in rows), 2),
  "net_rx_bytes_cuoi": rows[-1]['rx'],
  "net_tx_bytes_cuoi": rows[-1]['tx'],
  "net_tong_mb":      round((rows[-1]['rx']+rows[-1]['tx'])/1048576, 2),
  "block_read_bytes_cuoi":  rows[-1]['br'],
  "block_write_bytes_cuoi": rows[-1]['bw'],
  "pids_max":         max(r['pids'] for r in rows),
}
print(json.dumps(out, ensure_ascii=False))
PY
}

# ----------------------------------------------------------------------------
# ĐẾM PHÁT HIỆN + BÓC THỐNG KÊ RIÊNG CỦA TỪNG CÔNG CỤ
#   Mỗi công cụ tự báo cáo những số rất đáng giá (số request đã gửi, số lỗi
#   mạng, tốc độ rps, số template chạy...). Bỏ phí thì tiếc, nên bóc hết vào
#   chi-so.json. In ra một JSON fragment.
# ----------------------------------------------------------------------------
boc_thong_ke() {
  local ten="$1" thu_muc="$2"
  python - "$ten" "$thu_muc" <<'PY' 2>/dev/null || echo '{}'
import json, os, re, sys
ten, d = sys.argv[1], sys.argv[2]
out  = {}
so   = os.path.join(d, 'stdout.log')
se   = os.path.join(d, 'stderr.log')
def doc(p):
    try: return open(p, encoding='utf8', errors='ignore').read()
    except Exception: return ''
S, E = doc(so), doc(se)

if ten == 'nuclei':
    # nuclei -stats in JSON thống kê ra stderr; dòng CUỐI là tổng kết
    cuoi = None
    for line in E.splitlines():
        line = line.strip()
        if line.startswith('{') and '"requests"' in line:
            try: cuoi = json.loads(line)
            except Exception: pass
    if cuoi:
        out.update(so_request=int(cuoi.get('requests', 0)),
                   so_loi_mang=int(cuoi.get('errors', 0)),
                   rps=float(cuoi.get('rps', 0) or 0),
                   so_template=int(cuoi.get('templates', 0)),
                   phan_tram_hoan_thanh=int(cuoi.get('percent', 0)),
                   so_khop=int(cuoi.get('matched', 0)))
    out['so_phat_hien'] = sum(1 for l in S.splitlines() if l.strip().startswith('{'))

elif ten == 'zap':
    # zap-full-scan.py in bảng tổng kết PASS/WARN/FAIL
    for k, pat in (('so_fail', r'FAIL-NEW:\s*(\d+)'), ('so_warn', r'WARN-NEW:\s*(\d+)'),
                   ('so_pass', r'PASS:\s*(\d+)'),     ('so_ignore', r'IGNORE:\s*(\d+)')):
        m = re.search(pat, S + E)
        if m: out[k] = int(m.group(1))
    bc = os.path.join(d, 'bao-cao.json')
    if os.path.exists(bc):
        try:
            j = json.load(open(bc, encoding='utf8'))
            alerts = [a for s in j.get('site', []) for a in s.get('alerts', [])]
            out['so_phat_hien'] = len(alerts)
            out['so_instance']  = sum(int(a.get('count', 0) or 0) for a in alerts)
        except Exception: pass
    out.setdefault('so_phat_hien', out.get('so_fail', 0) + out.get('so_warn', 0))

elif ten == 'nikto':
    try:
        j = json.loads(S[S.index('{'):S.rindex('}') + 1])
        v = j.get('vulnerabilities', j if isinstance(j, list) else [])
        out['so_phat_hien'] = len(v)
    except Exception:
        out['so_phat_hien'] = len(re.findall(r'^\+ ', S, re.M))
    m = re.search(r'(\d+)\s+item\(s\) reported', S)
    if m: out['so_muc_bao_cao'] = int(m.group(1))

elif ten == 'wapiti':
    for p in (os.path.join(d, 'wapiti.json'), os.path.join(d, 'bao-cao.json')):
        if os.path.exists(p):
            try:
                j = json.load(open(p, encoding='utf8'))
                vl = j.get('vulnerabilities', {}) or {}
                out['so_phat_hien'] = sum(len(x) for x in vl.values())
                out['theo_loai']    = {k: len(x) for k, x in vl.items() if x}
                an = j.get('anomalies', {}) or {}
                out['so_bat_thuong'] = sum(len(x) for x in an.values())
            except Exception: pass
    m = re.search(r'(\d+)\s+URLs? (?:and|,)', S)
    if m: out['so_url_crawl'] = int(m.group(1))
    out.setdefault('so_phat_hien', len(re.findall(r'^\s*\[\*\]', S, re.M)))

elif ten == 'sqlmap':
    out['so_tham_so_dinh_sqli'] = len(re.findall(r"Parameter:\s", S))
    out['co_tim_thay_sqli']     = bool(re.search(r'is vulnerable|sqlmap identified', S))
    m = re.search(r'ending @ ', S)
    out['chay_den_cuoi'] = bool(m)
    out['so_phat_hien'] = out['so_tham_so_dinh_sqli']

elif ten == 'webproof':
    kq = os.path.join(d, 'ket-qua.json')
    if os.path.exists(kq):
        try:
            j = json.load(open(kq, encoding='utf8'))
            f = j.get('findings', []) or []
            out['so_phat_hien'] = len(f)
            tt = {}
            for x in f: tt[x.get('status', '?')] = tt.get(x.get('status', '?'), 0) + 1
            out['theo_trang_thai'] = tt
            out['so_verified'] = tt.get('verified', 0)
            for k in ('urls_crawled', 'injection_points', 'requests_sent', 'duration_sec'):
                if k in j: out[k] = j[k]
        except Exception: pass

print(json.dumps(out, ensure_ascii=False))
PY
}

# CẢNH BÁO HỎNG-MÀ-TRÔNG-NHƯ-THÀNH-CÔNG
#   Loại lỗi nguy hiểm nhất của script này không phải lỗi báo đỏ, mà là công cụ
#   thoát với exit 0 trong khi chẳng làm gì — số 0 đó trông y như "quét xong,
#   không có lỗ hổng" và sẽ đi thẳng vào báo cáo. Đã dính 2 lần ngày 28/12:
#     · nikto nhận cờ "-H" không tồn tại → in bảng trợ giúp, exit 0, 0,64s
#     · webproof thiếu consent → chết sau 0,61s, rồi bị gán nhầm số của Juice Shop
#   Nên: lượt nào quá nhanh hoặc không gửi được request nào thì HÉT LÊN.
canh_bao_dang_ngo() {
  local ten="$1" thu_muc="$2"
  python - "$thu_muc/chi-so.json" <<'PY' 2>/dev/null | while read -r d; do log "  $d"; done
import json, sys
try: d = json.load(open(sys.argv[1], encoding='utf8'))
except Exception: raise SystemExit
giay = d.get('thoi_gian_giay', 0) or 0
tk   = d.get('thong_ke_cong_cu', {}) or {}
tn   = d.get('tai_nguyen', {}) or {}
ph   = tk.get('so_phat_hien')
req  = tk.get('so_request', tk.get('requests_sent'))
canh = []
if giay < 5:
    canh.append(f"!! NGHI NGỜ: chạy chỉ {giay}s — gần như chắc chắn sai tham số, KHÔNG phải 'quét xong'")
if tn.get('so_mau', 0) == 0:
    canh.append("!! NGHI NGỜ: không lấy được mẫu CPU/RAM nào — container thoát trước khi kịp đo")
if req is not None and req < 10:
    canh.append(f"!! NGHI NGỜ: chỉ gửi {req} request — công cụ gần như không chạm target")
if ph == 0 and giay < 30:
    canh.append("!! NGHI NGỜ: 0 phát hiện sau thời gian rất ngắn — ĐỪNG đọc là 'target sạch'")
if canh:
    canh.append("   => kiểm stdout.log/stderr.log trước khi dùng số này cho báo cáo")
for c in canh: print(c)
PY
}

# Gộp thống kê công cụ vào chi-so.json đã có
gop_thong_ke() {
  local ten="$1" thu_muc="$2"
  local tk; tk=$(boc_thong_ke "$ten" "$thu_muc")
  python - "$thu_muc/chi-so.json" "$tk" <<'PY' 2>/dev/null
import json, sys
path, tk = sys.argv[1], sys.argv[2]
try: d = json.load(open(path, encoding='utf8'))
except Exception: d = {}
try: d['thong_ke_cong_cu'] = json.loads(tk)
except Exception: d['thong_ke_cong_cu'] = {}
json.dump(d, open(path, 'w', encoding='utf8'), ensure_ascii=False, indent=2)
PY
  log "  thống kê: $tk"
  canh_bao_dang_ngo "$ten" "$thu_muc"
}

# ----------------------------------------------------------------------------
# Chạy MỘT công cụ dạng container dùng-một-lần, có đo đạc đầy đủ
#   Chạy detached rồi mới lấy mẫu: cách duy nhất vừa đo được CPU/RAM trong lúc
#   chạy, vừa lấy được exit code sạch qua "docker wait".
# ----------------------------------------------------------------------------
chay_container_do_dac() {
  local ten="$1"; shift
  local thu_muc="$OUT_ROOT/$ten"; mkdir -p "$thu_muc"
  local cname="cham-$ten"
  docker rm -f "$cname" >/dev/null 2>&1

  # ghi lại ĐÚNG lệnh đã chạy — để người khác tái lập được
  printf '%q ' "$@" > "$thu_muc/lenh.txt"; echo >> "$thu_muc/lenh.txt"

  local t0 t1 exit_code
  t0=$(date +%s.%N)
  # PYTHONUNBUFFERED=1 — ĐỪNG BỎ, ĐÂY LÀ THỨ CHO PHÉP THEO DÕI TIẾN TRÌNH
  #   Hầu hết các công cụ này là Python. Khi stdout là MỘT ỐNG (docker, không
  #   phải terminal) thì Python đệm output trong bộ nhớ thay vì xả ra ngay.
  #   Hậu quả đo được 28/12: zap-full-scan.py có 48 lệnh print và KHÔNG CÓ cái
  #   nào flush=True, image cũng không đặt biến này → "docker logs cham-zap"
  #   trả về ĐÚNG 0 BYTE suốt cả lượt quét. Mù hoàn toàn: không biết nó đang
  #   chạy, đang treo, hay đã xong, phải đi đếm log Apache của target để đoán.
  #   Tệ hơn: "docker kill" làm MẤT LUÔN cả bộ đệm, nên hai lượt quét thật 40
  #   và 57 phút đều cho stdout.log 0 byte — không vớt được một chữ.
  #   Đặt biến này thì vừa xem được tiến trình trực tiếp, vừa giữ được phần đã
  #   in ra nếu buộc phải cắt giữa chừng.
  if ! docker run -d --name "$cname" -e PYTHONUNBUFFERED=1 "$@" >/dev/null 2>"$thu_muc/loi-khoi-dong.txt"; then
    log "  !! không khởi động được container $cname"
    cat "$thu_muc/loi-khoi-dong.txt" | tee -a "$OUT_ROOT/chay.log"
    echo '{"loi":"khong khoi dong duoc"}' > "$thu_muc/chi-so.json"
    return 1
  fi

  bat_dau_lay_mau "$cname" "$thu_muc/tai-nguyen.csv"

  # ĐỒNG HỒ CANH — thay cho "docker wait" trần.
  #   Lý do có thật: "docker wait" chờ VÔ HẠN, nên một công cụ treo sẽ ngốn sạch
  #   thời gian mà chẳng thu được gì. Đã mất 2 lần trong ngày 28/12:
  #     · ZAP   : làm sập target lúc phút 17 rồi quay vòng vô ích thêm 38 phút
  #     · wapiti: đứng im từ phút ~8, mình để nó chạy tới 53 phút mới phát hiện
  #   Canh HAI điều kiện:
  #     1. quá GIOI_HAN_GIAY  → cắt (chặn trên cứng)
  #     2. ĐỨNG IM: lưu lượng mạng không nhúc nhích suốt NGUONG_DUNG_IM giây
  #        → cắt sớm, khỏi phải chờ hết chặn trên. Dùng luôn dữ liệu bộ lấy mẫu.
  local han_chot stall_nen qua_gio=0 dung_im=0 vong=0 t_bat_dau
  han_chot=$(( $(date +%s) + GIOI_HAN_GIAY ))
  t_bat_dau=$(date +%s)
  while docker ps -q --filter "name=^${cname}$" 2>/dev/null | grep -q .; do
    # NHỊP BÁO TIẾN TRÌNH mỗi 2 phút, ghi thẳng vào chay.log.
    #   Có cái này thì chỉ cần đọc chay.log là biết công cụ đang ở đâu, thay vì
    #   phải vào đếm /var/log/apache2/access.log của target để đoán (đúng cái
    #   mình đã phải làm cả buổi 28/12 vì "docker logs" rỗng).
    #   Đếm request từ PHÍA TARGET, vì đó là thước đo trung thực nhất: nó nói
    #   công cụ có thật sự chạm vào ứng dụng hay không.
    vong=$((vong+1))
    if [ $((vong % 12)) -eq 1 ]; then
      local tn_cpu tn_net so_req
      tn_cpu=$(docker stats --no-stream --format '{{.CPUPerc}}' "$cname" 2>/dev/null | tr -d '\r')
      tn_net=$(docker stats --no-stream --format '{{.NetIO}}'   "$cname" 2>/dev/null | tr -d '\r')
      so_req=$(docker exec wackopicko sh -c 'wc -l < /var/log/apache2/access.log' 2>/dev/null | tr -d '\r ')
      log "  [$(( ($(date +%s)-t_bat_dau)/60 ))ph] $ten: CPU ${tn_cpu:-?}, mạng ${tn_net:-?}, target đã nhận ${so_req:-?} request"
    fi
    if [ "$(date +%s)" -ge "$han_chot" ]; then
      log "  !! $ten vượt chặn trên ${GIOI_HAN_GIAY}s — CẮT"
      docker kill "$cname" >/dev/null 2>&1; qua_gio=1; break
    fi
    # đứng im? so byte mạng của mẫu mới nhất với mẫu cách đây NGUONG_DUNG_IM giây
    stall_nen=$(python - "$thu_muc/tai-nguyen.csv.raw" "$NGUONG_DUNG_IM" <<'PY' 2>/dev/null
import sys, re
# ĐỌC NetIO THÀNH SỐ BYTE, KHÔNG SO CHUỖI.
#   Lỗi đã bắt được 28/12 lúc 18:36: "docker stats" in NetIO chỉ 3 chữ số có
#   nghĩa, nên 132.0MB và 132.4MB đều hiện là "132MB". ZAP lúc đó đang quét
#   thật (app nhận thêm 33 request/20s, đang fuzz /calendar.php?date=) nhưng
#   chuỗi NetIO y hệt nhau → so chuỗi sẽ kết luận "đứng im" và GIẾT NHẦM một
#   công cụ đang làm việc. Mất cả lượt chấm mà tưởng là công cụ treo.
#
#   Nên đòi CẢ HAI dấu hiệu, vì một mình byte mạng không đủ tin:
#     · byte mạng gần như không tăng  (< NGUONG_BYTE)
#     · VÀ CPU gần như bằng 0 suốt cả cửa sổ  (< NGUONG_CPU)
#   Đúng chữ ký lần wapiti treo thật: CPU 0.00% liên tục. Còn ZAP đang chạy có
#   CPU 1.42% nên sẽ KHÔNG bị cắt nhầm.
NGUONG_BYTE = 512 * 1024      # 512 KB trong cả cửa sổ
NGUONG_CPU  = 1.0             # phần trăm

def ra_byte(s):
    m = re.match(r'\s*([0-9.]+)\s*([kKMGT]?i?B)', s)
    if not m: return None
    so = float(m.group(1)); dv = m.group(2).lower().rstrip('b').rstrip('i')
    return so * {'':1,'k':1e3,'m':1e6,'g':1e9,'t':1e12}.get(dv, 1)

try:
    rows=[l.split(';') for l in open(sys.argv[1],encoding='utf8',errors='ignore') if l.count(';')>=6]
except Exception: print(0); raise SystemExit
nguong=float(sys.argv[2])
if len(rows)<4: print(0); raise SystemExit
t_cuoi=float(rows[-1][0])
cua_so=[r for r in rows if t_cuoi-float(r[0])<=nguong]
cu=[r for r in rows if t_cuoi-float(r[0])>=nguong]
if not cu or len(cua_so)<3: print(0); raise SystemExit

# 1) byte mạng (tổng rx+tx) có tăng đáng kể không
def tong_net(r):
    phan=r[4].split('/')
    if len(phan)!=2: return None
    a,b=ra_byte(phan[0]), ra_byte(phan[1])
    return None if a is None or b is None else a+b
moi, xua = tong_net(rows[-1]), tong_net(cu[-1])
if moi is None or xua is None: print(0); raise SystemExit
net_dung = (moi - xua) < NGUONG_BYTE

# 2) CPU có gần bằng 0 suốt cửa sổ không
dinh_cpu = 0.0
for r in cua_so:
    try: dinh_cpu = max(dinh_cpu, float(r[1].strip().rstrip('%')))
    except Exception: pass
cpu_dung = dinh_cpu < NGUONG_CPU

print(1 if (net_dung and cpu_dung) else 0)
PY
)
    if [ "${stall_nen:-0}" = "1" ]; then
      log "  !! $ten ĐỨNG IM >${NGUONG_DUNG_IM}s (lưu lượng mạng không đổi) — CẮT"
      docker kill "$cname" >/dev/null 2>&1; dung_im=1; break
    fi
    sleep 10
  done
  exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$cname" 2>/dev/null | tr -d '\r')
  [ -z "$exit_code" ] && exit_code=-1
  dung_lay_mau
  t1=$(date +%s.%N)

  docker logs "$cname" > "$thu_muc/stdout.log" 2>"$thu_muc/stderr.log"
  docker rm -f "$cname" >/dev/null 2>&1

  local giay
  giay=$(python -c "print(round($t1-$t0,2))" 2>/dev/null || echo 0)
  local tn
  tn=$(tong_hop_mau "$thu_muc/tai-nguyen.csv")

  python - "$thu_muc/chi-so.json" "$ten" "$giay" "$exit_code" "$tn" <<'PY'
import json,sys
path,ten,giay,ec,tn = sys.argv[1:6]
try: tai_nguyen=json.loads(tn)
except Exception: tai_nguyen={"loi_phan_tich":True}
json.dump({"cong_cu":ten,"thoi_gian_giay":float(giay),"exit_code":int(ec),
           "tai_nguyen":tai_nguyen}, open(path,'w',encoding='utf8'),
          ensure_ascii=False, indent=2)
PY
  log "  -> $ten xong: ${giay}s, exit=$exit_code"
  gop_thong_ke "$ten" "$thu_muc"
  return 0
}

# ----------------------------------------------------------------------------
#  CÁC CÔNG CỤ
# ----------------------------------------------------------------------------

# 1) WebProof — công cụ của đề tài. Tự đăng nhập bằng config, không cần cookie.
#    Chạy trong container SẴN CÓ nên đo đạc theo container đó.
tool_webproof() {
  local thu_muc="$OUT_ROOT/webproof"; mkdir -p "$thu_muc"
  log "  WebProof tự đăng nhập qua config.wackopicko.yaml (không dùng cookie chung)"

  # Cảnh báo nếu image cũ hơn code (cùng tinh thần chốt chặn #52)
  # PHẢI bọc trong sh -c '...': để trần, Git Bash (MSYS) đổi /app/... thành
  # đường dẫn Windows "C:/Program Files/Git/app/..." làm test -f luôn sai, và
  # WebProof bị bỏ qua im lặng. Đã dính đúng lỗi này lượt chạy 15:35 ngày 28/12.
  if ! docker exec "$WEBPROOF_CONTAINER" sh -c 'test -f /app/config.wackopicko.yaml' 2>/dev/null; then
    log "  !! Container CHƯA có config.wackopicko.yaml -> cần rebuild image:"
    log "     docker compose build webproof && docker compose up -d --force-recreate webproof"
    echo '{"loi":"thieu config trong image, chua rebuild"}' > "$thu_muc/chi-so.json"
    return 1
  fi

  # Hai thứ BẮT BUỘC, theo đúng quy ước scripts/scan-ba-lab.sh:
  #  1) "docker compose exec -T" (KHÔNG phải "docker exec -T": docker exec không
  #     có cờ -T, chạy sẽ lỗi "unknown shorthand flag") và "echo yes |" cấp
  #     consent. Engine CỐ TÌNH chặn quét
  #     khi chưa gõ "yes" (webproof/consent.py) — đây là rào an toàn, KHÔNG được
  #     gỡ hay thêm đường tắt trong code. Thiếu nó: ConsentRequiredError, scan
  #     chết sau 0,6s (đã dính đúng lỗi này lượt 15:37 ngày 28/12).
  #  2) "--output" ĐƯỜNG DẪN RIÊNG cho lượt chấm này. Trước đây script chép
  #     "results_*.json mới nhất", nên khi scan chết nó lặng lẽ chép nhầm báo
  #     cáo Juice Shop cũ và gán 540 phát hiện cho WackoPicko — loại lỗi đủ sức
  #     làm hỏng toàn bộ phép đánh giá. Giờ chép đúng một file đã chỉ định.
  local ketqua_trong_container="/app/output/cham-wackopicko-${STAMP}.json"
  local lenh="echo yes | python run_scan.py --config config.wackopicko.yaml --output output/cham-wackopicko-${STAMP}.json"
  echo "docker compose exec -T webproof sh -c \"$lenh\"" > "$thu_muc/lenh.txt"

  local t0 t1 ec giay tn
  t0=$(date +%s.%N)
  bat_dau_lay_mau "$WEBPROOF_CONTAINER" "$thu_muc/tai-nguyen.csv"
  docker compose exec -T webproof sh -c "$lenh" \
      > "$thu_muc/stdout.log" 2> "$thu_muc/stderr.log"
  ec=$?
  dung_lay_mau
  t1=$(date +%s.%N)
  giay=$(python -c "print(round($t1-$t0,2))" 2>/dev/null || echo 0)
  tn=$(tong_hop_mau "$thu_muc/tai-nguyen.csv")

  # Chép ĐÚNG file của lượt này; không có thì để trống còn hơn gán nhầm số liệu.
  if docker exec "$WEBPROOF_CONTAINER" sh -c "test -f $ketqua_trong_container" 2>/dev/null; then
    MSYS_NO_PATHCONV=1 docker cp "$WEBPROOF_CONTAINER:$ketqua_trong_container" \
        "$thu_muc/ket-qua.json" 2>/dev/null
  else
    log "  !! không thấy $ketqua_trong_container — scan hỏng, KHÔNG chép báo cáo cũ thay thế"
  fi

  python - "$thu_muc/chi-so.json" "$giay" "$ec" "$tn" <<'PY'
import json,sys
path,giay,ec,tn = sys.argv[1:5]
try: tai_nguyen=json.loads(tn)
except Exception: tai_nguyen={"loi_phan_tich":True}
json.dump({"cong_cu":"webproof","thoi_gian_giay":float(giay),"exit_code":int(ec),
           "ghi_chu":"thoi gian NAY gom ca LLM viet bao cao; xem ket-qua.json de tach",
           "tai_nguyen":tai_nguyen}, open(path,'w',encoding='utf8'),
          ensure_ascii=False, indent=2)
PY
  log "  -> webproof xong: ${giay}s, exit=$ec"
  gop_thong_ke webproof "$thu_muc"
}

# 2) OWASP ZAP — PHẢI là instance RIÊNG, không dùng container zap của stack
#    (container đó là bộ phận BÊN TRONG WebProof; dùng chung sẽ lẫn lộn
#     "ZAP của tool mình" với "ZAP độc lập", lại phạm luật 1-lượt-1-lúc).
tool_zap() {
  local ck="$1"
  local thu_muc="$OUT_ROOT/zap"; mkdir -p "$thu_muc"
  local wrk; wrk="$(pwd -W 2>/dev/null || pwd)/${OUT_ROOT}/zap"
  # tiêm cookie qua cơ chế replacer của ZAP
  local zopt="-config replacer.full_list(0).description=cookie \
-config replacer.full_list(0).enabled=true \
-config replacer.full_list(0).matchtype=REQ_HEADER \
-config replacer.full_list(0).matchstr=Cookie \
-config replacer.full_list(0).regex=false \
-config replacer.full_list(0).replacement=${ck}"

  # ---- NGÂN SÁCH THỜI GIAN CHO ZAP — bắt buộc, nếu không thì KHÔNG CÓ KẾT QUẢ ----
  #   Vấn đề: zap-full-scan.py chỉ ghi báo cáo JSON/HTML Ở CUỐI. Cắt giữa chừng
  #   bằng "docker kill" là mất trắng: hai lượt 28/12 quét thật 40 và 57 phút mà
  #   báo cáo đều 0 byte, bảng tổng hợp ghi "0 phát hiện" — một SỐ 0 GIẢ.
  #   Nhịp đo được chỉ ~1,55 req/s (WebProof 14,2 req/s, nhanh gấp 9 lần), nên
  #   ZAP không quét xong nổi WackoPicko trong khung thời gian hợp lý.
  #
  #   Cách đúng là bảo CHÍNH ZAP tự dừng đúng hạn rồi XUẤT BÁO CÁO, thay vì giết
  #   nó từ bên ngoài:
  #     -m <phút>                         : chặn pha spider
  #     scanner.maxScanDurationInMins     : chặn pha active scan
  #
  #   TÊN KHOÁ ĐÃ KIỂM THỬ THẬT, ĐỪNG ĐOÁN LẠI: dựng một ZAP daemon rồi truyền
  #   song song "scanner.maxScanDurationInMins=5" và "ascan.maxScanDurationInMins=7",
  #   đọc ngược API ra 5 → tiền tố đúng là "scanner.", KHÔNG phải "ascan."
  #   (API view thì lại nằm dưới /JSON/ascan/ — chính chỗ dễ nhầm).
  #
  #   PHẢI GHI VÀO BÁO CÁO: ZAP chạy với ngân sách thời gian, các công cụ khác
  #   chạy tới khi tự xong. Muốn so sòng phẳng thì đặt ZAP_PHUT_QUET xấp xỉ thời
  #   gian WebProof dùng (~20 phút), đừng để 5 rồi kết luận "ZAP tìm được ít".
  local zthoigian="-config scanner.maxScanDurationInMins=${ZAP_PHUT_QUET} \
-config scanner.maxRuleDurationInMins=${ZAP_PHUT_MOI_LUAT}"

  log "  Ngân sách ZAP: spider ${ZAP_PHUT_SPIDER} phút, active scan ${ZAP_PHUT_QUET} phút"
  MSYS_NO_PATHCONV=1 chay_container_do_dac zap \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    -v "${wrk}:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-full-scan.py -t "$TARGET_URL" -J bao-cao.json -r bao-cao.html -I \
                     -m "$ZAP_PHUT_SPIDER" -z "$zopt $zthoigian"
}

# 3) Nikto — quét cấu hình/máy chủ.
#    CỜ ĐÃ KIỂM THỬ THẬT (28/12) — đừng đổi theo trực giác, Nikto 2.1.6 rất kén:
#      · KHÔNG CÓ cờ "-H" để gửi header. Dùng "-H" làm Nikto in nguyên bảng trợ
#        giúp rồi thoát với exit 0 — tức là HỎNG MÀ TRÔNG NHƯ THÀNH CÔNG
#        (lượt 17:12 ngày 28/12: "xong 0.64s, exit=0, 0 phát hiện").
#        Cách đúng: "-Option" ghi đè tuỳ chọn nikto.conf → STATIC-COOKIE.
#      · "-maxtime" BẮT BUỘC có đơn vị ("30m"), số trần (1800) không hợp lệ.
#      · "-Format json" thì Nikto 2.1.6 CÓ hỗ trợ (đã kiểm), khỏi lo.
tool_nikto() {
  local ck="$1"
  MSYS_NO_PATHCONV=1 chay_container_do_dac nikto \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    alpine/nikto -h "$TARGET_URL" -Format json -output /dev/stdout \
                 -Option "STATIC-COOKIE=$ck" -maxtime 30m
}

# 4) Nuclei — template-based. Cookie qua -H, xuất JSONL, -stats để lấy số request.
#    !! HẠN CHẾ ĐÃ ĐO (28/12): nuclei KHÔNG tự crawl. Lượt thử gửi 8164 request
#    nhưng toàn bộ vào trang gốc, không chạm /users/login.php, /guestbook.php...
#    => KHÔNG so tổng số phát hiện với zap/wapiti/webproof (vốn CÓ crawl).
#    QUYẾT ĐỊNH ĐÃ CHỐT (28/12): KHÔNG đưa danh sách URL cho nuclei. Tự crawl
#    rồi đem danh sách đi tiếp sức cho công cụ khác là THIÊN VỊ NGƯỢC: crawl là
#    chức năng WebProof tự xây, còn nuclei vốn không có. Nuclei nằm cuối dây
#    chuyền subfinder -> httpx -> katana -> nuclei; thiếu crawl là đặc tính của
#    nó, không phải thiệt thòi do mình gây ra. Cứ chạy đúng như nhà sản xuất
#    định, rồi BÁO CÁO TRUNG THỰC rằng độ phủ không bằng nhau.
#    Dấu "/" cuối URL là cố ý: thiếu nó nuclei in path dị dạng "/http://wackopicko".
tool_nuclei() {
  local ck="$1"
  MSYS_NO_PATHCONV=1 chay_container_do_dac nuclei \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    projectdiscovery/nuclei -u "${TARGET_URL}/" -H "Cookie: $ck" \
                 -jsonl -silent -stats -timeout 10
}

# 5) Wapiti — scanner web có crawl. Cookie qua -H.
#    GHI BÁO CÁO RA THƯ MỤC ĐƯỢC MOUNT, KHÔNG PHẢI /tmp TRONG CONTAINER:
#    lần 28/12 đặt "-o /tmp/wapiti.json" nên báo cáo nằm trong container; wapiti
#    treo, mình giết container → MẤT TRẮNG báo cáo của 55 phút quét, chỉ vớt
#    được 4 phát hiện bằng cách đọc log. Mount ra ngoài thì dù bị cắt giữa
#    chừng, những gì wapiti đã kịp ghi vẫn còn trên đĩa.
tool_wapiti() {
  local ck="$1"
  mkdir -p "$OUT_ROOT/wapiti"
  MSYS_NO_PATHCONV=1 chay_container_do_dac wapiti \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    -v "$(pwd -W)/$OUT_ROOT/wapiti:/ketqua" \
    cyberwatch/wapiti -u "$TARGET_URL" -H "Cookie: $ck" \
                 -f json -o /ketqua/bao-cao.json --flush-session --max-scan-time 1800
}

# 6) sqlmap — CHỈ tìm SQLi, nên chỉ so ở hạng mục SQLi, không so tổng số lỗ hổng.
#    --batch: không hỏi gì (script không có người ngồi trả lời).
#    KHÔNG dùng --os-shell/--file-write: payload phải chỉ-đọc, không phá hoại.
tool_sqlmap() {
  local ck="$1"
  MSYS_NO_PATHCONV=1 chay_container_do_dac sqlmap \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    parrotsec/sqlmap -u "$TARGET_URL" --cookie="$ck" --batch \
                 --crawl=2 --forms --level=2 --risk=1 --technique=BEUST \
                 --time-sec=2 --disable-coloring
}

# ----------------------------------------------------------------------------
#  CHẠY CHÍNH
# ----------------------------------------------------------------------------
TOOLS=("$@")
if [ ${#TOOLS[@]} -eq 0 ]; then TOOLS=("${ALL_TOOLS[@]}"); fi

head2 "CHẤM 6 CÔNG CỤ TRÊN WACKOPICKO — lượt $STAMP"
log "Thư mục kết quả : $OUT_ROOT"
log "Công cụ sẽ chạy  : ${TOOLS[*]}"
log "Giới hạn tài nguyên mỗi công cụ: cpus=$CAP_CPUS memory=$CAP_MEM"
log "Lấy mẫu CPU/RAM mỗi ${SAMPLE_INTERVAL}s"

# mạng phải có sẵn (do stack chính tạo)
if ! docker network inspect "$NET" >/dev/null 2>&1; then
  log "!! Chưa có mạng $NET — chạy trước: docker compose up -d"
  exit 1
fi

ghi_cau_hinh_may
ghi_phien_ban

for t in "${TOOLS[@]}"; do
  head2 "CÔNG CỤ: $t"

  reset_app || { log "  bỏ qua $t vì app không lên được"; continue; }
  tao_tai_khoan
  COOKIE="$(lay_cookie)"
  if [ -z "$COOKIE" ]; then
    log "  !! không lấy được cookie — vẫn chạy nhưng sẽ là quét KHÔNG đăng nhập"
    COOKIE="PHPSESSID=none"
  else
    log "  Cookie dùng chung: $COOKIE"
    kiem_cookie "$COOKIE" || log "  !! CẢNH BÁO: cookie có vẻ KHÔNG đăng nhập được"
  fi
  echo "$COOKIE" > "$OUT_ROOT/$t-cookie-da-dung.txt" 2>/dev/null || true

  case "$t" in
    webproof) tool_webproof ;;
    zap)      tool_zap    "$COOKIE" ;;
    nikto)    tool_nikto  "$COOKIE" ;;
    nuclei)   tool_nuclei "$COOKIE" ;;
    wapiti)   tool_wapiti "$COOKIE" ;;
    sqlmap)   tool_sqlmap "$COOKIE" ;;
    *) log "  !! không biết công cụ '$t'" ;;
  esac
done

# ----------------------------------------------------------------------------
#  TỔNG HỢP
# ----------------------------------------------------------------------------
head2 "TỔNG HỢP"
python - "$OUT_ROOT" <<'PY'
import json, os, sys, glob
# Console Windows mặc định cp1252 -> print() tiếng Việt sẽ ném UnicodeEncodeError
# và giết luôn phần tổng hợp (đã dính đúng lỗi này lần chạy thử đầu 28/12).
# errors='replace': thà hiện dấu ? còn hơn mất cả bảng.
try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass
root = sys.argv[1]
rows = []
for f in sorted(glob.glob(os.path.join(root, '*', 'chi-so.json'))):
    try: rows.append(json.load(open(f, encoding='utf8')))
    except Exception: pass
json.dump(rows, open(os.path.join(root, 'tong-hop.json'), 'w', encoding='utf8'),
          ensure_ascii=False, indent=2)

dong = []
dong.append(f"{'CÔNG CỤ':<11}{'GIÂY':>8}{'PHÁT HIỆN':>11}{'REQUEST':>10}"
            f"{'CPU%':>8}{'RAM MB':>9}{'MẠNG MB':>9}{'EXIT':>6}")
dong.append("-" * 72)
for r in rows:
    tn = r.get('tai_nguyen', {}) or {}
    tk = r.get('thong_ke_cong_cu', {}) or {}
    req = tk.get('so_request', tk.get('requests_sent', '-'))
    dong.append(f"{r.get('cong_cu',''):<11}"
                f"{r.get('thoi_gian_giay',0):>8.1f}"
                f"{tk.get('so_phat_hien','-'):>11}"
                f"{req:>10}"
                f"{tn.get('cpu_percent_max','-'):>8}"
                f"{tn.get('ram_mb_max','-'):>9}"
                f"{tn.get('net_tong_mb','-'):>9}"
                f"{r.get('exit_code','-'):>6}")
dong += [
  "",
  "LƯU Ý khi đọc bảng này:",
  " · Thời gian của webproof GỒM CẢ LLM viết báo cáo — các công cụ khác không",
  "   viết văn, nên đừng so thẳng; tách riêng trước khi kết luận.",
  " · sqlmap CHỈ tìm SQLi -> chỉ so ở hạng mục SQLi, không so tổng số lỗ hổng.",
  " · Nhanh hơn KHÔNG có nghĩa là tốt hơn: phải ghép với TP/FP. Chỉ số đáng",
  "   dùng là 'giây cho mỗi true positive đã xác minh'.",
  " · ĐỘ PHỦ KHÔNG BẰNG NHAU — phải nói rõ khi báo cáo: webproof/zap/wapiti CÓ",
  "   crawl (tự đi hết site); nuclei/nikto chỉ bắn vào URL được đưa. Đo thật",
  "   28/12: nuclei thử 7574 đường dẫn nhưng chỉ 5 request chạm trang có lỗ",
  "   hổng thật; phần còn lại là /wp-admin/, /graphql... của phần mềm KHÁC.",
  "   KHÔNG cào bằng bằng cách đưa danh sách URL cho nuclei/nikto: crawl là",
  "   chức năng WebProof tự tích hợp, thiếu crawl là đặc tính vốn có của chúng.",
  "   Cách đúng là CHIA NHÓM khi so, và nói rõ giới hạn:",
  "     A. crawl+fuzz tham số : webproof, zap, wapiti",
  "     B. dò thứ đã biết     : nuclei, nikto",
  "     C. chuyên một loại    : sqlmap (chỉ SQLi)",
]
bang = "\n".join(dong)
# Ghi ra file UTF-8 trước: console có thể bóp méo dấu, file thì không.
with open(os.path.join(root, 'tong-hop.txt'), 'w', encoding='utf8') as fh:
    fh.write(bang + "\n")
print(bang)
PY

log ""
log "XONG. Kết quả: $OUT_ROOT"
log "  tong-hop.json     — bảng chỉ số gộp"
log "  may.json          — cấu hình máy đo"
log "  phien-ban.txt     — phiên bản từng công cụ"
log "  <tool>/chi-so.json    — thời gian + CPU/RAM/mạng/IO"
log "  <tool>/tai-nguyen.csv — chuỗi mẫu theo thời gian (vẽ biểu đồ được)"
log "  <tool>/stdout.log     — kết quả thô của công cụ"
log "  <tool>/lenh.txt       — đúng lệnh đã chạy (để tái lập)"
log ""
log "CHƯA LÀM (bước sau): đối chiếu phát hiện với ground-truth của WackoPicko"
log "để tính TP/FP/precision/recall. Script này mới thu thập dữ liệu thô."
