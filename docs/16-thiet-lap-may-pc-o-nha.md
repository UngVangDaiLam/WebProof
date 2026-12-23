# 16 — Thiết lập máy PC ở nhà để chạy WebProof

> Viết cho: chính mình, lúc ngồi trước máy PC ở nhà còn trống trơn.
> Mô hình làm việc: **sửa code trên laptop → push → PC pull → chạy test trên PC**,
> điều khiển PC qua remote desktop.
>
> Repo: `https://github.com/UngVangDaiLam/WebProof.git`

## Cấu hình máy PC

| | |
|---|---|
| CPU | Intel Core **i5-11400F** — 6 nhân / **12 luồng** |
| Mainboard | Asus H510M-K Prime |
| RAM | **32 GB** DDR4-3200 (2×16, đã nâng từ 2×8) |
| GPU | ASUS TUF **GTX 1660 Super 6 GB** |
| SSD | M.2 NVMe Gen3 **256 GB** |
| Nguồn | 550W |

Ba con số quyết định mọi thiết lập bên dưới: **12 luồng**, **6 GB VRAM**,
**256 GB ổ cứng**.

## Lộ trình

Làm đúng thứ tự này, mỗi bước xong mới sang bước sau:

| # | Việc | Mục | Thời gian |
|---|---|---|---|
| 1 | Cài Git, Python, Docker, VS Code, Tailscale bằng `winget` | [1.1](#11-cài-tất-cả-bằng-một-lệnh) | ~15 phút |
| 2 | Bật WSL2, khởi động lại máy | [1.2](#12-bật-wsl2) | ~10 phút |
| 3 | Cài driver NVIDIA, khai báo Git, mở Docker Desktop lần đầu | [1.3](#13-thiết-lập-sau-khi-cài) | ~15 phút |
| 4 | Tạo `.wslconfig`, `wsl --shutdown` | [2](#2-cấu-hình-ramcpu-cho-máy-ảo-wsl2) | ~5 phút |
| 5 | `git clone`, `pip install`, dựng stack, khởi tạo bWAPP | [3](#3-lấy-code-về-và-dựng-stack) | **30–60 phút** (tải 5,4 GB model) |
| 6 | Chọn model LLM cho card 6 GB | [4](#4-gpu-6-gb-và-chọn-model) | tuỳ |
| 7 | Cài Tailscale, bật Remote Desktop | [7](#7-remote-desktop) | ~15 phút |
| 8 | Chạy checklist nghiệm thu | [8](#8-checklist-nghiệm-thu) | ~5 phút |

Tổng khoảng **2 tiếng**, phần lớn là ngồi đợi tải.

---

## 0. Đọc cái này trước — ba điểm dễ vướng nhất

**(1) GPU 6 GB là đủ — vì repo đã chuyển sang model 3B.** GTX 1660 Super có
CUDA Compute Capability 7.5, Ollama hỗ trợ tốt, nên **không phải sửa khối
`nvidia` trong `docker-compose.yml`** — cứ để nguyên. Model đang dùng là
`qwen2.5:3b` (~1,9 GB), nằm **trọn** trong 6 GB VRAM nên không offload lớp nào
sang CPU. Model cũ `gemma2:9b` (5,4 GB) thì không vừa — lý do đổi và cách quay
lại ở [mục 4](#4-gpu-6-gb-và-chọn-model).

**(2) SSD 256 GB khá chật.** Stack này ăn khoảng **16 GB** chỉ riêng image và
model, chưa kể báo cáo sinh ra sau mỗi lần quét. Xem
[mục 1.5](#15-dung-lượng-ổ-đĩa) để biết phải dọn gì.

**(3) KHÔNG mở các cổng này ra internet.** `bwapp` và `dvwa` là ứng dụng cố ý
chứa lỗ hổng RCE/command injection. Mở ra internet là biếu không máy ở nhà cho
người khác. Remote desktop phải đi qua VPN riêng (mục 7), tuyệt đối không
port-forward 8081/8080/5001/8090/3389 trên router.

---

## 1. Cài phần mềm — máy trống trơn, làm từ số 0

### 1.0 Kiểm tra Windows trước khi làm gì

Mở **PowerShell** (bấm `Win`, gõ `powershell`, Enter):

```powershell
winver                                              # phải là Windows 11
(Get-CimInstance Win32_OperatingSystem).Caption     # Pro hay Home?
winget --version                                    # phải ra số phiên bản
```

Hai điều cần biết từ đây:

- **Pro hay Home** quyết định cách remote desktop ở [mục 7](#7-remote-desktop).
  Windows Home **không có** máy chủ Remote Desktop, phải dùng phần mềm khác.
- **`winget`** là trình cài đặt có sẵn của Windows 11. Nếu lệnh báo không tìm
  thấy, mở Microsoft Store cài **App Installer** rồi mở lại PowerShell.

### 1.1 Cài tất cả bằng một lệnh

Mở PowerShell **quyền Administrator** (bấm `Win`, gõ `powershell`, chuột phải →
*Run as administrator*), dán nguyên khối này:

```powershell
winget install --id Git.Git                    -e --accept-package-agreements --accept-source-agreements
winget install --id Python.Python.3.12         -e --accept-package-agreements --accept-source-agreements
winget install --id Docker.DockerDesktop       -e --accept-package-agreements --accept-source-agreements
winget install --id Microsoft.VisualStudioCode -e --accept-package-agreements --accept-source-agreements
winget install --id Tailscale.Tailscale        -e --accept-package-agreements --accept-source-agreements
```

| Gói | Vì sao cần |
|---|---|
| `Git.Git` | `git clone` / `git pull`, và **Git Bash** — terminal để chạy các lệnh trong tài liệu dự án |
| `Python.Python.3.12` | Chạy `pytest` và các script trên host, ngoài container. winget tự thêm vào PATH |
| `Docker.DockerDesktop` | Chạy toàn bộ stack |
| `Microsoft.VisualStudioCode` | Xem và sửa code khi đang remote |
| `Tailscale.Tailscale` | Mạng riêng để remote desktop mà **không phải mở cổng router** |

Tuỳ chọn, cài thêm nếu muốn:

```powershell
winget install --id Anthropic.ClaudeCode -e    # Claude Code (CLI) — xem 1.4
winget install --id Anthropic.Claude     -e    # Claude Desktop (app chat)
```

**Khởi động lại máy** sau khi cài xong.

### 1.2 Bật WSL2

Docker Desktop cần WSL2. Nó thường tự bật, nhưng làm tay cho chắc — PowerShell
**quyền Administrator**:

```powershell
wsl --install --no-distribution
wsl --set-default-version 2
```

Khởi động lại máy. Kiểm tra:

```powershell
wsl --status
```

> `--no-distribution` là cố ý: Docker Desktop tự tạo máy ảo riêng của nó
> (`docker-desktop`), không cần cài thêm Ubuntu. Cài Ubuntu cũng không sao,
> chỉ tốn thêm vài GB ổ cứng vốn đã chật.

### 1.3 Thiết lập sau khi cài

**Docker Desktop** — mở lần đầu, rồi vào `Settings → General`, bảo đảm
**"Use the WSL 2 based engine"** được tích. Đợi góc dưới bên trái chuyển sang
*Engine running*.

**Git** — khai báo danh tính, nếu không `git commit` sẽ từ chối chạy. Mở
**Git Bash**:

```bash
# Điền đúng tên và email đã dùng trên laptop, xem bằng:
#   git config --global --list | grep user
git config --global user.name  "<tên của bạn>"
git config --global user.email "<email của bạn>"
git config --global core.autocrlf true
```

> `core.autocrlf true` cho Windows: repo lưu LF, máy làm việc dùng CRLF. Không
> đặt thì mọi file sẽ hiện là "đã sửa toàn bộ" dù chưa động vào dòng nào.

**Python** — kiểm tra và cài thư viện để chạy `pytest` ngoài container:

```bash
python --version          # phải ra 3.12.x
pip install -r requirements.txt
```

(chạy lệnh `pip` này sau khi đã clone repo ở [mục 3](#3-lấy-code-về-và-dựng-stack))

**Driver NVIDIA** — winget không lo khoản này. Tải tay từ
`nvidia.com/drivers`, chọn **GeForce GTX 1660 SUPER**. Game Ready hay Studio
đều được. Kiểm tra sau khi cài:

```powershell
nvidia-smi
```

Phải thấy tên card và dung lượng 6144 MiB. Không cần cài CUDA Toolkit, và
**không cài driver bên trong WSL** — driver Windows là đủ.

### 1.4 Nhờ Claude cài hộ được không?

Phân biệt hai thứ khác hẳn nhau:

| | Chạy lệnh được trên máy? |
|---|---|
| **Claude Desktop** (app chat) | **Không.** Nó chỉ trò chuyện. Có thể hướng dẫn từng bước, nhưng không tự tải hay cài gì |
| **Claude Code** (CLI, chạy trong terminal) | **Có.** Đây là thứ đang làm việc trên laptop |

Nên trình tự thực tế là: **tự chạy `winget` ở bước 1.1 trước** — năm dòng lệnh,
nhanh hơn mọi cách khác. Sau khi máy đã có Git và Docker, nếu muốn có Claude
Code trên PC để nhờ nó dựng tiếp và gỡ lỗi:

```powershell
winget install --id Anthropic.ClaudeCode -e
```

rồi mở **Git Bash**, vào thư mục repo và gõ `claude`.

> Không có đường vòng nào tránh được bước `winget` đầu tiên: máy trống trơn thì
> chưa có thứ gì để chạy lệnh hộ mình cả.

### 1.5 Dung lượng ổ đĩa

SSD chỉ 256 GB nên phải tính trước.

| Thứ | Dung lượng |
|---|---|
| Model `qwen2.5:3b` (Ollama tự tải lần đầu) | **1,9 GB** |
| Image `zaproxy/zaproxy:stable` | ~1,5 GB |
| Image `ollama/ollama` | ~1,5 GB |
| Image `webproof` (có Chromium) | ~1,2 GB |
| Image `raesene/bwapp` + `vulnerables/web-dvwa` | ~1,5 GB |
| Swap của WSL2 (`swap=16GB` ở mục 2) | **16 GB** |
| Báo cáo, ảnh chụp, SQLite trong `output/` | vài GB, tăng dần |

Cộng cả swap thì khoảng **30 GB**. Windows 11 ăn thêm 40–60 GB. Vẫn đủ, nhưng
đừng để ổ gần đầy: WSL2 ghi file ảo `ext4.vhdx` **phình ra mà không tự co lại**,
kể cả sau khi xoá image.

Dọn khi cần:

```bash
docker system prune -a --volumes       # xoá image/volume không dùng. CẨN THẬN:
                                        # --volumes xoá cả ollama-data → phải
                                        # tải lại model 5,4 GB
docker system df                        # xem Docker đang chiếm bao nhiêu
```

Ép WSL trả lại chỗ trống cho Windows (chạy PowerShell **quyền admin**):

```powershell
wsl --shutdown
Optimize-VHD -Path "$env:LOCALAPPDATA\Docker\wsl\disk\docker_data.vhdx" -Mode Full
```

`Optimize-VHD` cần Hyper-V module. Không có thì dùng `diskpart` với lệnh
`compact vdisk`, hoặc bỏ qua — chỉ là tiếc chỗ, không ảnh hưởng chạy.

Nếu thấy chật quá, bỏ DVWA đi là tiết kiệm ngay ~0,8 GB: chỉ cần không chạy
`docker-compose.dvwa.yml`. bWAPP là target chính.

---

## 2. Cấu hình RAM/CPU cho máy ảo WSL2

Tạo file `C:\Users\<tên-user>\.wslconfig`. Máy 32 GB thì dùng cấu hình này
(file trong repo đang để cho máy 15,7 GB, nhớ đổi):

```ini
[wsl2]
# 24/32 GB cho WSL, chừa 8 GB cho Windows.
memory=24GB
# i5-11400F có 12 luồng. Để 10, chừa 2 luồng cho Windows và remote desktop —
# nếu lấy hết 12 thì lúc quét chạy hết công suất, phiên remote sẽ giật.
processors=10
swap=16GB
autoMemoryReclaim=gradual
```

Vì sao phải có file này: **không có nó, WSL2 chỉ lấy mặc định 50% RAM và swap
rất nhỏ**. Trên máy laptop 15,7 GB, mặc định đó làm swap đầy 99,6% ngay khi
Ollama nạp model, khiến mỗi request của scanner chậm từ 3 ms lên 161 ms — gấp
53 lần. Chi tiết xem comment trong `.wslconfig` của repo.

Kiểm tra lại số luồng cho chắc (phải ra 12):

```powershell
(Get-CimInstance Win32_Processor).NumberOfLogicalProcessors
```

### Trần CPU trong docker-compose.yml — đã chỉnh sẵn, không phải sửa

> **Cập nhật 24/12/2026: repo đã đổi sẵn sang bộ số cho máy PC.** Trước đây
> mục này bảo bạn tự sửa; giờ không cần nữa, và cũng không nên — sửa file
> này sẽ gây conflict mỗi lần `git pull`.

| Service | Trần CPU | Trần RAM |
|---|---|---|
| `webproof` | `cpus: "8"` | `2G` |
| `ollama` | `cpus: "4"` | `4G` |
| `zap` | `cpus: "4"` | `1536M` |
| `bwapp` | `cpus: "4"` | `768M` |

Và `OLLAMA_NUM_THREADS` đã là `"4"`.

**Vì sao mọi trần CPU đều ≤ 10:** `processors=10` ở trên nghĩa là máy ảo WSL
chỉ thấy 10 nhân. Đặt trần cao hơn số đó thì Docker **từ chối khởi động**
container — báo `Range of CPUs is from 0.01 to 10.00` — và vì `webproof` khai
báo `depends_on: ollama: condition: service_healthy` nên cả stack không lên
được. Đây là lý do con số `cpus: "16"` cũ phải bỏ, không chỉ là "vô nghĩa".

Đây là **trần**, không phải phần đặt trước — tổng 20 nhân trên máy 10 nhân
không sao, container chỉ lấy đúng phần nó cần.
Sửa xong **phải** chạy `wsl --shutdown` rồi mở lại Docker Desktop. Kiểm tra đã
ăn chưa:

```bash
docker info --format "CPU={{.NCPU}} RAM={{.MemTotal}}"
```

---

## 3. Lấy code về và dựng stack

Tất cả lệnh dưới đây chạy trong **Git Bash** (chuột phải trong thư mục →
*Open Git Bash here*), không phải PowerShell.

### 3.1 Clone và cài thư viện Python

```bash
# Repo là public nên không cần đăng nhập GitHub
cd /d                      # hoặc ổ nào tuỳ ý, ví dụ: cd ~/Documents
git clone https://github.com/UngVangDaiLam/WebProof.git
cd WebProof

# Thư viện cho pytest và script chạy trên host (ngoài container)
pip install -r requirements.txt
```

Kiểm tra đã clone đúng:

```bash
git log --oneline -3
ls docker-compose.yml config.bwapp.yaml webproof/db.py
```

### 3.2 Chỉnh cấu hình cho máy PC

Trước khi dựng, sửa ba thứ trong repo cho khớp máy này:

1. **`~/.wslconfig`** — đã làm ở [mục 2](#2-cấu-hình-ramcpu-cho-máy-ảo-wsl2).
2. **Trần CPU trong `docker-compose.yml`** — [mục 2](#trần-cpu-trong-docker-composeyml-cũng-cần-hạ).
3. **Model LLM**, nếu định dùng model nhỏ hơn — [mục 4](#đổi-model-sửa-đúng-hai-chỗ).

Làm luôn ở đây để khỏi phải dựng lại stack hai lần.

### 3.3 Dựng

```bash
# Mạng dùng chung giữa các compose file, phải tạo tay một lần
docker network create webproof-net

# Target (bWAPP). KHỞI TẠO DATABASE — bắt buộc, container mới là phải làm lại
docker compose -f docker-compose.bwapp.yml up -d
sleep 10
curl -s "http://localhost:8081/install.php?install=yes" > /dev/null

# Stack chính. Lần đầu sẽ tải 5,4 GB model — có thể 30-60 phút tuỳ mạng.
# Lệnh này sẽ "treo" ở dòng ollama Waiting cho tới khi model tải xong.
docker compose up -d
```

Muốn xem nó đang tải tới đâu, mở **cửa sổ Git Bash thứ hai**:

```bash
docker compose logs -f ollama
```

Xong thì mở `http://localhost:5001`.

### 3.4 Kiểm tra

```bash
docker compose ps                       # cả 4 phải Up, ollama và zap phải healthy
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:5001   # mong đợi 200
curl -s http://localhost:8081/login.php | grep -o "<title>.*</title>"
docker compose exec ollama ollama list  # phải thấy model đã khai báo
```

Nếu `login.php` trả `Unknown database` → chưa chạy `install.php`, quay lại 3.3.

### 3.5 Nhập dữ liệu quét cũ (tuỳ chọn)

Database SQLite và các file báo cáo **không đi theo git**. Máy PC bắt đầu với DB
rỗng — điều đó bình thường, lần quét đầu trên máy sẽ tự tạo.

Nếu muốn mang lịch sử quét từ laptop sang: copy các file `output/*.json` qua
rồi chạy

```bash
python scripts/import_reports.py
```

Script chạy lại được nhiều lần mà không sinh bản trùng. Chi tiết:
[`15-co-so-du-lieu.md`](15-co-so-du-lieu.md).

### Cổng dùng

| Cổng | Của ai |
|---|---|
| 5001 | Dashboard WebProof |
| 8090 | ZAP API |
| 8081 | bWAPP (target) |
| 8080 | DVWA (target, chạy riêng bằng `docker-compose.dvwa.yml`) |
| 11434 | Ollama |

---

## 4. GPU 6 GB và chọn model

GTX 1660 Super có CUDA Compute Capability 7.5, Ollama hỗ trợ tốt. **Không phải
sửa khối `nvidia` trong `docker-compose.yml`.** Chỉ cần driver NVIDIA mới trên
Windows — không cài driver bên trong WSL, và không cần CUDA Toolkit.

Kiểm tra GPU có được nhận không:

```powershell
nvidia-smi
```

```bash
docker compose logs ollama | grep -iE "cuda|gpu|offload"
```

### Vì sao đã bỏ `gemma2:9b`

> **Chốt 24/12/2026: repo đã chuyển sang `qwen2.5:3b`.** Phần dưới giữ lại
> số đo để giải thích lý do, và để quay về model lớn nếu tiếng Việt không đạt.

`gemma2:9b` nặng 5,4 GB chỉ riêng trọng số. Còn phải cộng bộ nhớ ngữ cảnh
(KV cache) và vùng đệm tính toán. Trên laptop RTX 4060 **8 GB**, log đo được
KV cache tốn `608 MiB + 576 MiB` ở ngữ cảnh 4096 — và kết quả là model **vẫn
phải offload một phần sang CPU**, Ollama ngốn 712% CPU và 3,94 GB RAM. Card 6 GB
sẽ offload nhiều hơn nữa.

**Đã xử lý sẵn một phần trong repo:** `docker-compose.yml` giờ đặt
`OLLAMA_CONTEXT_LENGTH: "2048"`. Prompt thật của WebProof đo được 443–471 token,
nên 4096 là thừa gấp bốn. Cắt còn 2048 tiết kiệm khoảng 600 MB VRAM, đủ để thêm
vài lớp model chạy trên GPU.

### Dùng model nhỏ hơn

Model 3B nằm **trọn trong 6 GB VRAM**, không offload lớp nào — đây là khác biệt
lớn nhất, không phải chuyện nhanh hơn vài phần trăm.

| Model | Dung lượng (Q4) | Vừa 6 GB? | Ghi chú |
|---|---|---|---|
| `qwen2.5:3b` **(đang dùng)** | ~1,9 GB | Thừa sức | Qwen đa ngữ tốt nhất trong nhóm 3B |
| `qwen2.5:7b` | ~4,7 GB | Vừa, sát nút | Đường lùi thứ nhất nếu tiếng Việt chưa đạt |
| `gemma2:9b` *(đã bỏ)* | 5,4 GB | **Không trọn** | Viết tiếng Việt tốt nhất, nhưng phải offload sang CPU |
| `llama3.2:3b` | ~2,0 GB | Thừa sức | Tiếng Việt yếu hơn Qwen |
| `gemma2:2b` | ~1,6 GB | Thừa sức | Nhỏ nhất, chỉ dùng khi máy không có card rời |

> Dung lượng là **xấp xỉ**, lấy theo bản quantize mặc định của Ollama. Số thật
> xem bằng `docker compose exec ollama ollama list` sau khi tải.

**Đánh đổi thật sự không phải tốc độ mà là chất lượng tiếng Việt.** WebProof
dùng LLM để viết phần *impact* và *cách khắc phục* bằng tiếng Việt
(`llm_lang: "vi"`). Model 3B viết được, nhưng câu cụt và dễ lặp hơn. Chỉ có
cách tự đọc output rồi quyết định — không ai nói hộ được là "đủ tốt" hay chưa.

Nếu `qwen2.5:3b` viết tiếng Việt không đạt, leo dần chứ đừng nhảy thẳng về 9B:
1. `qwen2.5:7b` (4,7 GB) — vẫn vừa 6 GB VRAM, chất lượng gần `gemma2:9b` hơn hẳn 3B.
2. `gemma2:9b` — chỉ khi 7B vẫn chưa đạt, và chấp nhận offload sang CPU.

Cách đọc output để quyết định: mở `/finding/<n>` trên dashboard, đọc phần
*Tác động* và *Cách khắc phục* của vài lỗ hổng khác loại nhau (SQLi, XSS,
một lỗi cấu hình). Nếu câu cụt, lặp ý, hoặc lẫn tiếng Anh thì chưa đạt.

### Đổi model: sửa đúng ba chỗ

```yaml
# docker-compose.yml, service ollama
    environment:
      OLLAMA_MODEL: qwen2.5:3b
```

```yaml
# config.bwapp.yaml  (và config.docker.yaml)
llm_model: "qwen2.5:3b"
```

```python
# webproof/models.py — nguồn cho MỌI chữ hiện trên giao diện
DEFAULT_LLM_MODEL = "qwen2.5:3b"
```

> Quên chỗ thứ ba thì tool chạy model mới nhưng trang chủ, trang quét và
> trang kiến trúc vẫn khoe tên model cũ — người chấm đọc sẽ thấy sai.

Rồi dựng lại — entrypoint tự `ollama pull`:

```bash
docker compose up -d ollama
docker compose logs -f ollama          # xem nó tải xong chưa
docker compose exec ollama ollama list # xác nhận model đã có
```

> Healthcheck **tự bám theo `OLLAMA_MODEL`**, không phải sửa. Trước đây nó ghi
> cứng `grep -q gemma2`, nên đổi model là healthcheck fail vĩnh viễn và cả stack
> không bao giờ lên — đã sửa trong repo.

Nếu muốn giữ `config.bwapp.yaml` nguyên vẹn, có thể đè bằng biến môi trường
`WEBPROOF_LLM_MODEL` thay vì sửa file.

### Đo xem model có vừa VRAM không

Sau khi dựng, chạy một lần quét rồi xem:

```bash
docker compose logs ollama | grep -iE "offload|layers|buffer size"
nvidia-smi                              # xem VRAM đang dùng bao nhiêu
docker stats --no-stream                # Ollama ăn bao nhiêu CPU?
```

Dấu hiệu model nằm **trọn** trong GPU: log báo offload toàn bộ lớp, và
`docker stats` cho thấy Ollama chỉ dùng vài chục phần trăm CPU lúc đang sinh
chữ. Nếu thấy Ollama ngốn hàng trăm phần trăm CPU thì nó đang chạy một phần
bằng CPU — model còn to so với card.

### Phương án dự phòng: GPU không được nhận

Nếu `nvidia-smi` không chạy, hoặc Docker báo
`could not select device driver "nvidia" with capabilities: [[gpu]]`, thì
`webproof` sẽ không khởi động vì nó `depends_on: ollama: condition: service_healthy`.
Khi đó bỏ khối GPU trong `docker-compose.yml`, giữ lại phần `limits`:

```yaml
    deploy:
      resources:
        limits:
          cpus: "4"
          memory: 4G
```

(xoá phần `reservations: devices:` bên dưới). Ollama chạy hoàn toàn bằng CPU —
lúc đó model 3B gần như là bắt buộc.

## 5. Luồng làm việc hằng ngày

**Trên laptop** (sửa code):

```bash
git add -A
git commit -m "mô tả thay đổi"
git push
```

**Trên PC** (chạy test):

```bash
git pull
python -m pytest -q                 # 634 test, khoảng 4 phút
docker compose build webproof       # BẮT BUỘC nếu code Python đổi
docker compose up -d webproof
```

> `docker compose build` là bước hay quên nhất. Image dùng `COPY . .` nên code
> được **nướng vào image**, không phải mount. Không build lại thì container vẫn
> chạy code cũ và sẽ ngồi gỡ lỗi một thứ đã sửa rồi.
>
> Muốn thử nhanh một file mà chưa build lại cả image:
> ```bash
> docker compose cp webproof/engine.py webproof:/app/webproof/engine.py
> docker compose restart webproof
> ```
> Cách này mất khi container được tạo lại, chỉ dùng để thử.

### Khi git pull báo conflict ở docker-compose.yml

Máy PC cần trần CPU thấp hơn laptop ([mục 2](#trần-cpu-trong-docker-composeyml-cũng-cần-hạ))
và có thể cần model khác ([mục 4](#đổi-model-sửa-đúng-hai-chỗ)). Những sửa đổi
đó nằm trong file mà laptop cũng đụng tới, nên sẽ đụng độ. Hai cách:

**Cách nhanh** — tạm cất thay đổi local, kéo về, trả lại:

```bash
git stash
git pull
git stash pop        # có thể phải xử lý conflict bằng tay
```

**Cách gọn hơn nếu phải làm thường xuyên** — nhánh riêng cho máy PC:

```bash
git checkout -b pc-nha          # làm một lần
# mỗi lần đồng bộ:
git fetch origin
git merge origin/main
```

Nhánh `pc-nha` giữ cấu hình riêng của máy, chỉ nuốt code mới từ `main`. Xung đột
vẫn xảy ra ở `docker-compose.yml` nhưng chỉ ở đúng vài dòng đã biết trước, và
không bao giờ phải nhớ `stash`.

### Kết quả quét KHÔNG đi theo git

`.gitignore` loại `output/results*.json`, `output/webproof.db`,
`output/evidence/`. Nghĩa là **báo cáo và database nằm lại trên máy nào chạy
quét**. Muốn mang kết quả từ PC về laptop xem thì copy tay, ví dụ:

```bash
# chạy trên laptop, kéo cả thư mục output về (cần Tailscale hoặc cùng LAN)
scp -r <user>@<ip-pc>:/d/.../WebProof/output/webproof.db ./output/
```

Hoặc đơn giản là xem luôn trên PC qua remote desktop — mục đích chính của việc
dựng máy này.

---

## 6. Để PC không ngủ giữa lúc quét

Một lần quét bWAPP mất **1–2 tiếng**. PC ngủ là mất trắng.

```
Settings → System → Power & battery → Screen and sleep
    → "When plugged in, put my device to sleep after"  →  Never
```

Thêm: `Settings → System → Power → Power mode → Best performance`.

Màn hình tắt thì không sao, chỉ **sleep** mới giết tiến trình.

Nếu muốn bật PC từ xa khi nó đang tắt: bật **Wake-on-LAN** trong BIOS và trong
Device Manager của card mạng. Việc này chỉ hoạt động trong cùng LAN, qua
internet thì cần thiết bị khác trong nhà gửi gói đánh thức hộ.

---

## 7. Remote desktop

### Chọn đường nào

Hai cách, giải quyết hai bài toán hơi khác nhau. **Không xung đột, cài cả hai được.**

| | RustDesk | Tailscale + RDP |
|---|---|---|
| Cần Windows **Pro** trên PC? | **Không** | **Có** |
| Cần tài khoản? | Không (ID tự sinh) | Có |
| Cài đặt | 1 app, nhập ID là xong | Cài + đăng nhập trên 2 máy |
| Điều khiển màn hình | Có | Có, mượt hơn |
| **Mở `http://...:5001` trên trình duyệt laptop** | **Không** | **Có** |
| Copy file về bằng `scp` | Không | Có |
| Đường truyền | Qua relay công cộng của RustDesk | P2P, mã hoá WireGuard |

Khác biệt đáng kể nhất là dòng in đậm. Một lần quét mất **1–2 tiếng** nên sẽ
thỉnh thoảng muốn liếc xem tới đâu — với Tailscale chỉ là mở một tab trình
duyệt, với RustDesk phải mở nguyên phiên điều khiển màn hình.

**Khuyến nghị:** cài cả hai. Tailscale để xem dashboard và truy cập mạng,
RustDesk làm dự phòng khi cần nhìn màn hình thật hoặc khi RDP không vào được.

### Máy nào cần cài gì

| | Máy PC (bị điều khiển) | Laptop (điều khiển) |
|---|---|---|
| Tailscale | cần cài | cần cài |
| RustDesk | cần cài | cần cài |
| Remote Desktop **server** | cần, chỉ Windows **Pro** mới có | không cần |
| Remote Desktop **client** (`mstsc`) | không cần | **có sẵn** ở mọi bản Windows, kể cả Home |

Edition Windows của **laptop** không quan trọng — client RDP có sẵn ở mọi bản.
Chỉ edition của **PC** mới quyết định, vì nó là máy bị điều khiển.

### Cách A — RustDesk (đơn giản nhất, không cần Pro)

**Không có trên winget**, phải tải tay — cài trên **cả hai** máy:

- `https://rustdesk.com/` → nút Download
- hoặc `https://github.com/rustdesk/rustdesk/releases` → file `.exe` cho Windows

Trên **PC**:

1. Mở RustDesk, ghi lại **ID** (9 chữ số) hiện ở màn hình chính.
2. Đặt mật khẩu cố định: `Settings → Security → Unattended access` →
   bật **Enable direct IP access** không bắt buộc, nhưng **phải** đặt
   *Permanent password*. Không đặt thì mỗi lần kết nối nó sinh mật khẩu mới mà
   không ai ngồi đó để đọc hộ.
3. `Settings → General` → bật **Start on boot**, để PC khởi động lại là vẫn vào được.

Trên **laptop**: mở RustDesk, gõ ID của PC, nhập mật khẩu cố định.

> Lưu lượng đi qua **máy chủ relay công cộng của RustDesk**. Nội dung được mã
> hoá đầu cuối, nhưng nếu không thích phụ thuộc bên thứ ba thì RustDesk cho
> phép tự dựng server riêng — ngoài phạm vi tài liệu này.

### Cách B — Tailscale + Remote Desktop của Windows

Tailscale dựng một mạng riêng giữa laptop và PC. **Không phải mở cổng nào trên
router**, nên không có chuyện bWAPP lọt ra internet.

```powershell
winget install --id Tailscale.Tailscale -e
```

1. Cài trên **cả hai** máy, đăng nhập **cùng một tài khoản**.
2. Trên PC, xem địa chỉ: `tailscale ip -4` (dạng `100.x.y.z`).
3. Bật Remote Desktop trên PC: `Settings → System → Remote Desktop → bật`.
4. Trên laptop mở `mstsc.exe`, gõ `100.x.y.z`.

> **Remote Desktop server chỉ có trên Windows Pro/Enterprise.** Kiểm tra bằng
> `winver`, hoặc `Settings → System → About → Edition`. Nếu PC là Home thì
> bước 3–4 không làm được — dùng cách A.

Phần giá trị nhất của Tailscale không phải RDP mà là **truy cập mạng**: từ
laptop mở thẳng `http://100.x.y.z:5001` để xem dashboard, không cần mở phiên
điều khiển màn hình nào.

### Các lựa chọn khác

| Công cụ | Cài bằng | Ghi chú |
|---|---|---|
| **Chrome Remote Desktop** | trình duyệt | Dễ nhất, chỉ cần tài khoản Google |
| **AnyDesk** | `winget install --id AnyDesk.AnyDesk -e` | Miễn phí cho cá nhân, nhanh |
| **Parsec** | `winget install --id Parsec.Parsec -e` | Mượt nhất, vốn làm cho game |

### Đừng làm

- **Đừng** port-forward 3389 (RDP) ra internet. Cổng đó bị quét và brute-force
  liên tục, đây là một trong những đường vào ransomware phổ biến nhất.
- **Đừng** port-forward 8081, 8080, 5001, 8090. bWAPP và DVWA cố ý có lỗ hổng
  RCE — mở ra là mất máy.

---

## 8. Checklist nghiệm thu

Làm xong, chạy hết các dòng này. Mỗi dòng có kết quả mong đợi ghi bên cạnh.

**Trên PC, trong PowerShell:**

```powershell
winver                                           # Windows 11
(Get-CimInstance Win32_OperatingSystem).Caption  # Pro hay Home (quyết định cách remote)
(Get-CimInstance Win32_Processor).NumberOfLogicalProcessors   # 12
nvidia-smi                                       # thấy GTX 1660 SUPER, 6144 MiB
wsl --status                                     # Default Version: 2
```

**Trên PC, trong Git Bash:**

```bash
git --version                                    # có số phiên bản
python --version                                 # 3.12.x
docker info --format "CPU={{.NCPU}} RAM={{.MemTotal}}"   # CPU=10, RAM ~24 GB
docker compose ps                                # 4 container Up, ollama+zap healthy
curl -s -o /dev/null -w "dashboard %{http_code}\n" http://localhost:5001   # 200
curl -s http://localhost:8081/login.php | grep -c "bWAPP - Login"          # 1
docker compose exec -T ollama ollama list        # thấy đúng model đã khai báo
python -m pytest -q                              # 634 passed
```

**Trên laptop, sau khi cả hai máy đã cài Tailscale** (PowerShell):

```powershell
& 'C:\Program Files\Tailscale\tailscale.exe' status        # thấy cả hai máy
& 'C:\Program Files\Tailscale\tailscale.exe' ping <ip-pc>  # mong đợi: pong

# Cổng nào đã mở trên PC
foreach ($p in @(3389,5001,8081)) {
  $r = Test-NetConnection <ip-pc> -Port $p -WarningAction SilentlyContinue -InformationLevel Quiet
  Write-Output "$p -> $(if ($r) {'MO'} else {'dong'})"
}
```

| Cổng | Đóng nghĩa là |
|---|---|
| 3389 | Chưa bật Remote Desktop trên PC, hoặc PC là Windows Home |
| 5001 | Stack WebProof chưa chạy |
| 8081 | bWAPP chưa chạy |

> Dòng `pong ... via 192.168.x.x` nghĩa là hai máy đang **cùng mạng LAN** nên
> nối thẳng. Khi mang laptop ra khỏi nhà, Tailscale vẫn chạy nhưng đi qua
> internet — chậm hơn, và lúc đó mới biết chắc đường từ xa có thông không.

Tất cả xanh thì bấm "Quét mới" trên dashboard là chạy được.

> Một lần quét bWAPP đầy đủ mất **1–2 tiếng**. Trước khi bấm, kiểm tra lại
> [mục 6](#6-để-pc-không-ngủ-giữa-lúc-quét) — PC ngủ giữa chừng là mất trắng.

---

## 9. Gặp lỗi thì xem đâu

| Triệu chứng | Nguyên nhân thường gặp |
|---|---|
| `could not select device driver "nvidia"` | Driver NVIDIA chưa cài hoặc quá cũ → [mục 4](#phương-án-dự-phòng-gpu-không-được-nhận) |
| Ollama `unhealthy` sau khi **đổi model** | Model chưa tải xong, xem `docker compose logs -f ollama`. Healthcheck đã tự bám theo `OLLAMA_MODEL` nên không phải sửa |
| LLM viết tiếng Việt cụt, lặp | Model 3B hơi nhỏ cho việc này → thử `qwen2.5:7b` ([mục 4](#dùng-model-nhỏ-hơn)) |
| Ollama ngốn hàng trăm % CPU dù có GPU | Model to hơn VRAM nên offload một phần → đổi model nhỏ hơn |
| Ollama `unhealthy` mãi lần đầu dựng | Đang tải 5,4 GB model. Xem `docker compose logs -f ollama` |
| bWAPP báo `Unknown database` | Chưa chạy `install.php` sau khi container được tạo mới |
| Dashboard 200 nhưng sửa code không thấy đổi | Quên `docker compose build webproof` |
| Quét chậm bất thường | Xem swap: `wsl -d docker-desktop -e free -m`. Swap đầy = thiếu RAM |
| `network webproof-net not found` | Chưa chạy `docker network create webproof-net` |
| Container bị OOM-kill | Trần RAM trong `docker-compose.yml` thấp hơn nhu cầu thật |
| **Lỗi lúc cài đặt** | |
| `winget` không tìm thấy lệnh | Cài **App Installer** từ Microsoft Store, mở lại PowerShell |
| `docker` không tìm thấy lệnh | Docker Desktop chưa mở, hoặc chưa khởi động lại máy sau khi cài |
| Docker Desktop báo lỗi WSL lúc mở | Chạy `wsl --install --no-distribution` rồi khởi động lại máy |
| `pip` không tìm thấy lệnh | Python cài chưa vào PATH. Cài lại bằng `winget install --id Python.Python.3.12 -e` |
| `git commit` từ chối chạy | Chưa khai báo `user.name` / `user.email` → [mục 1.3](#13-thiết-lập-sau-khi-cài) |
| Mọi file hiện là "đã sửa" dù chưa động vào | Thiếu `git config --global core.autocrlf true` |
| `.wslconfig` sửa rồi mà không ăn | Thiếu `wsl --shutdown`, hoặc file đặt sai chỗ — phải là `C:\Users\<tên-user>\.wslconfig` |
| Không `mstsc` vào được PC | Windows Home không có Remote Desktop server → dùng RustDesk, [mục 7](#chọn-đường-nào) |

Tài liệu liên quan: [`15-co-so-du-lieu.md`](15-co-so-du-lieu.md) về SQLite,
[`12-tu-lab-ra-thuc-te.md`](12-tu-lab-ra-thuc-te.md) về ràng buộc an toàn.
