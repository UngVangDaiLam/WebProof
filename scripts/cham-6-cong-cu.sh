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
# Tham số chung
# ----------------------------------------------------------------------------
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR" || exit 1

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

STAMP="$(date +%Y%m%d-%H%M%S)"
OUT_ROOT="output/danh-gia-wackopicko/${STAMP}"
mkdir -p "$OUT_ROOT"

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
  if ! docker run -d --name "$cname" "$@" >/dev/null 2>"$thu_muc/loi-khoi-dong.txt"; then
    log "  !! không khởi động được container $cname"
    cat "$thu_muc/loi-khoi-dong.txt" | tee -a "$OUT_ROOT/chay.log"
    echo '{"loi":"khong khoi dong duoc"}' > "$thu_muc/chi-so.json"
    return 1
  fi

  bat_dau_lay_mau "$cname" "$thu_muc/tai-nguyen.csv"
  exit_code=$(docker wait "$cname" 2>/dev/null || echo "-1")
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
  if ! docker exec "$WEBPROOF_CONTAINER" test -f /app/config.wackopicko.yaml 2>/dev/null; then
    log "  !! Container CHƯA có config.wackopicko.yaml -> cần rebuild image:"
    log "     docker compose build webproof && docker compose up -d --force-recreate webproof"
    echo '{"loi":"thieu config trong image, chua rebuild"}' > "$thu_muc/chi-so.json"
    return 1
  fi

  echo "docker exec $WEBPROOF_CONTAINER python run_scan.py --config config.wackopicko.yaml" > "$thu_muc/lenh.txt"
  local t0 t1 ec giay tn
  t0=$(date +%s.%N)
  bat_dau_lay_mau "$WEBPROOF_CONTAINER" "$thu_muc/tai-nguyen.csv"
  docker exec "$WEBPROOF_CONTAINER" python run_scan.py --config config.wackopicko.yaml \
      > "$thu_muc/stdout.log" 2> "$thu_muc/stderr.log"
  ec=$?
  dung_lay_mau
  t1=$(date +%s.%N)
  giay=$(python -c "print(round($t1-$t0,2))" 2>/dev/null || echo 0)
  tn=$(tong_hop_mau "$thu_muc/tai-nguyen.csv")

  # chép báo cáo JSON mới nhất ra thư mục kết quả
  docker exec "$WEBPROOF_CONTAINER" sh -c 'ls -t /app/output/results_*.json 2>/dev/null | head -1' \
    | tr -d '\r' | while read -r f; do
        [ -n "$f" ] && docker cp "$WEBPROOF_CONTAINER:$f" "$thu_muc/ket-qua.json" 2>/dev/null
      done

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
  MSYS_NO_PATHCONV=1 chay_container_do_dac zap \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    -v "${wrk}:/zap/wrk:rw" \
    ghcr.io/zaproxy/zaproxy:stable \
    zap-full-scan.py -t "$TARGET_URL" -J bao-cao.json -r bao-cao.html -I -z "$zopt"
}

# 3) Nikto — quét cấu hình/máy chủ. Cookie truyền qua -H.
tool_nikto() {
  local ck="$1"
  MSYS_NO_PATHCONV=1 chay_container_do_dac nikto \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    alpine/nikto -h "$TARGET_URL" -Format json -output /dev/stdout \
                 -H "Cookie: $ck" -maxtime 1800
}

# 4) Nuclei — template-based. Cookie qua -H, xuất JSONL.
tool_nuclei() {
  local ck="$1"
  MSYS_NO_PATHCONV=1 chay_container_do_dac nuclei \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    projectdiscovery/nuclei -u "$TARGET_URL" -H "Cookie: $ck" \
                 -jsonl -silent -stats -timeout 10
}

# 5) Wapiti — scanner web có crawl. Cookie qua -H.
tool_wapiti() {
  local ck="$1"
  MSYS_NO_PATHCONV=1 chay_container_do_dac wapiti \
    --network "$NET" --cpus "$CAP_CPUS" --memory "$CAP_MEM" \
    cyberwatch/wapiti -u "$TARGET_URL" -H "Cookie: $ck" \
                 -f json -o /tmp/wapiti.json --flush-session --max-scan-time 1800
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

print(f"{'CÔNG CỤ':<12}{'GIÂY':>10}{'CPU% đỉnh':>12}{'RAM MB đỉnh':>13}{'MẠNG MB':>10}{'EXIT':>6}")
print("-" * 63)
for r in rows:
    tn = r.get('tai_nguyen', {}) or {}
    print(f"{r.get('cong_cu',''):<12}"
          f"{r.get('thoi_gian_giay',0):>10.1f}"
          f"{tn.get('cpu_percent_max','-'):>12}"
          f"{tn.get('ram_mb_max','-'):>13}"
          f"{tn.get('net_tong_mb','-'):>10}"
          f"{r.get('exit_code','-'):>6}")
print()
print("LƯU Ý khi đọc bảng này:")
print(" · Thời gian của webproof GỒM CẢ LLM viết báo cáo — các công cụ khác không")
print("   viết văn, nên đừng so thẳng; tách riêng trước khi kết luận.")
print(" · sqlmap CHỈ tìm SQLi -> chỉ so ở hạng mục SQLi, không so tổng số lỗ hổng.")
print(" · Nhanh hơn KHÔNG có nghĩa là tốt hơn: phải ghép với TP/FP. Chỉ số đáng")
print("   dùng là 'giây cho mỗi true positive đã xác minh'.")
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
