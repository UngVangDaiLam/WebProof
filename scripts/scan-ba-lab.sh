#!/usr/bin/env bash
# Quét TUẦN TỰ ba lab: DVWA → bWAPP → Juice Shop.
#
# VÌ SAO TUẦN TỰ (không quét 3 cùng lúc): cả stack chỉ có MỘT ZAP (cổng 8090) và
# MỘT Ollama (NUM_PARALLEL=1), lại dùng chung tên context "webproof". Chạy song song
# → 3 lần quét dẫm chân nhau trên ZAP (site tree/messages/context trộn lẫn) và nghẽn
# Ollama. Ba target (3 container, 3 cổng) không đụng nhau; chỉ ZAP/Ollama/webproof là
# dùng chung. Quét tuần tự KHÔNG cần restart ZAP: mọi trích xuất đều lọc theo
# baseurl=target + ScopeGuard, context tự xoá/tạo lại mỗi lần crawl.
#
# DÙNG:  chạy từ thư mục dự án, SAU KHI đã rebuild + dựng 3 target (xem README phía dưới).
#   bash scripts/scan-ba-lab.sh              # quét cả 3
#   bash scripts/scan-ba-lab.sh bwapp        # chỉ 1 lab: dvwa | bwapp | juiceshop
#
# Mỗi lần quét ra 2 file trong output/: results-<lab>.json và results-<lab>.html.
# -T tắt cấp TTY để pipe `echo yes` (consent) chạy được; không dùng -d để lệnh CHỜ
# xong mới sang lab kế → tuần tự tự nhiên.
#
# LƯU Ý máy ngủ: scan qua CLI KHÔNG được PCWatch bảo vệ (nó chỉ thấy scan chạy qua
# dashboard). Giữ phiên remote, hoặc quét qua dashboard, kẻo máy ngủ giữa chừng.
set -u

# ---------------------------------------------------------------------------
# CHẶN QUÉT TRÊN CODE CŨ. Dockerfile dùng `COPY . .` và compose chỉ mount
# ./output:/app/output, nên CODE NẰM TRONG IMAGE: sửa file trên host mà không
# `docker compose build` thì container vẫn chạy bản cũ — lần quét trông như chạy
# bình thường nhưng KHÔNG hề kiểm bản sửa nào.
# Đã dính 27/12/2026: quét trọn một lượt 3 lab để "xác nhận" fix #46–#49 trong khi
# image build từ 07:43 không chứa fix nào; mọi con số y hệt lượt trước, suýt kết
# luận nhầm là "sửa không ăn". Ghi chú suông ở phần DÙNG không đủ — phải chặn cứng.
kiem_image_moi_hon_code() {
  local img_ts src_ts newest
  img_ts=$(docker image inspect webproof-webproof --format '{{.Created}}' 2>/dev/null) || return 0
  [ -n "$img_ts" ] || return 0
  img_ts=$(date -d "$img_ts" +%s 2>/dev/null) || return 0
  # File nguồn mới nhất (chỉ thứ được COPY vào image và ảnh hưởng hành vi quét).
  newest=$(find webproof scripts payloads requirements.txt Dockerfile -type f \
             \( -name '*.py' -o -name '*.txt' -o -name 'Dockerfile' \) -printf '%T@\n' \
             2>/dev/null | sort -rn | head -1)
  [ -n "$newest" ] || return 0
  src_ts=${newest%.*}
  if [ "$src_ts" -gt "$img_ts" ]; then
    echo "DUNG: image 'webproof-webproof' CŨ HƠN mã nguồn." >&2
    echo "  image build : $(date -d @"$img_ts" '+%Y-%m-%d %H:%M:%S')" >&2
    echo "  code sửa lúc: $(date -d @"$src_ts" '+%Y-%m-%d %H:%M:%S')" >&2
    echo "" >&2
    echo "Code nằm TRONG image (Dockerfile: COPY . .), nên quét bây giờ sẽ chạy bản" >&2
    echo "CŨ và không kiểm được bản sửa nào. Rebuild trước:" >&2
    echo "    docker compose build webproof && docker compose up -d webproof" >&2
    echo "" >&2
    echo "Nếu CỐ Ý quét bản cũ (vd so sánh đối chứng): WEBPROOF_BO_QUA_KIEM_IMAGE=1" >&2
    exit 2
  fi
}
if [ "${WEBPROOF_BO_QUA_KIEM_IMAGE:-0}" != "1" ]; then
  kiem_image_moi_hon_code
fi

# Mỗi lần quét bWAPP tự làm hỏng tài khoản 'bee' (crawler đi qua form đổi mật khẩu
# → hash password khác SHA1('bug')). Hệ quả: re-login giữa lần quét fail, và lần quét
# bWAPP KẾ TIẾP crash ngay ở _login (AuthFailed). install.php?install=yes KHÔNG sửa
# được ("database already exists"). Vì vậy reset 'bee' về mặc định TRƯỚC mỗi lần quét.
# MySQL nằm trong chính container bWAPP (raesene/bwapp), user root không mật khẩu.
reset_bwapp_account() {
  local cid
  cid=$(docker ps --filter ancestor=raesene/bwapp --format '{{.Names}}' | head -1)
  [ -z "$cid" ] && cid="webproof-bwapp-1"
  echo ">>> Reset tài khoản bee của bWAPP ($cid) về mặc định trước khi quét..."
  if docker exec "$cid" mysql -uroot -e \
      "UPDATE bWAPP.users SET password=SHA1('bug'), activated=1, reset_code=NULL WHERE login='bee'; DELETE FROM bWAPP.users WHERE login='ZAP';" 2>/dev/null; then
    echo ">>> Reset bee OK (password=SHA1('bug'), activated=1)."
  else
    echo ">>> CẢNH BÁO: reset bee THẤT BẠI (container '$cid' chưa sẵn sàng hoặc MySQL chưa lên?)." >&2
    echo ">>> Vẫn tiếp tục — nếu login fail, chạy lại sau khi bWAPP sẵn sàng." >&2
  fi
}

run_one() {
  local name="$1" config="$2"
  [ "$name" = "bwapp" ] && reset_bwapp_account
  # Ghi log TỪNG lần quét vào logs/ (thư mục ĐƯỢC git track) với timestamp để không
  # đè nhau → commit + push log lên git, bên kia pull về đọc/phân tích biết cần làm gì.
  mkdir -p logs
  local ts logfile
  ts=$(date '+%Y%m%d-%H%M%S')
  logfile="logs/scan-${name}-${ts}.log"
  {
    echo "==================================================================="
    echo ">>> QUÉT: $name   (config=$config)   $(date '+%F %T')"
    echo "==================================================================="
    docker compose exec -T webproof sh -c \
      "echo yes | python run_scan.py --config $config --output output/results-$name.json"
  } 2>&1 | tee "$logfile"
  echo ">>> XONG: $name   → output/results-$name.{json,html}   | LOG: $logfile"
  echo ">>> Nhớ: git add $logfile && git commit && git push  (để bên kia pull về phân tích)"
  echo
}

case "${1:-all}" in
  dvwa)      run_one dvwa      config.docker.yaml ;;
  bwapp)     run_one bwapp     config.bwapp.yaml ;;
  juiceshop) run_one juiceshop config.juiceshop.yaml ;;
  all)
    run_one dvwa      config.docker.yaml
    run_one bwapp     config.bwapp.yaml
    run_one juiceshop config.juiceshop.yaml
    ;;
  *) echo "Tham số không hợp lệ: ${1}. Dùng: dvwa | bwapp | juiceshop | all"; exit 1 ;;
esac

echo "Tất cả xong. Báo cáo trong ./output/ (results-*.json / results-*.html)."
