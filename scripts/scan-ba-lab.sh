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

# ZAP nhớ trang đã thấy: quét lần hai trên cùng phiên thì Client Spider dừng ngay sau trang
# chủ (mất điểm chèn) và cảnh báo của lần trước lẫn vào báo cáo. Mỗi lần quét một phiên
# riêng có tên; phiên cũ vẫn nằm trong container ZAP (/home/zap/.ZAP/session).
new_zap_session() {
  if docker compose exec -T -e ZAP_SESSION="$1" webproof python -c '
import os
from zapv2 import ZAPv2
p = "http://zap:8090"
z = ZAPv2(apikey=os.environ["WEBPROOF_ZAP_KEY"], proxies={"http": p, "https": p})
assert z.core.new_session(name=os.environ["ZAP_SESSION"], overwrite="false") == "OK"
' 2>/dev/null; then
    echo ">>> Phiên ZAP mới: $1"
  else
    echo ">>> CẢNH BÁO: không mở được phiên ZAP mới, kết quả có thể lẫn lần quét trước." >&2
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
  new_zap_session "webproof-${name}-${ts}"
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
