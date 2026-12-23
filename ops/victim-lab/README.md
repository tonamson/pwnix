# Victim VPS — Honeypot Lab cho AI Agent (one-script installer)

Một script duy nhất, **chọn vai trò khi chạy**: dựng VPS **victim** (target
OWASP opensource + blue stack theo dõi từng hành động của LLM) hoặc VPS
**hop** (relay ẩn danh qua Tor hidden service, không log).

## Cách dùng

```sh
scp ops/victim-lab/setup-victim.sh root@VPS_IP:/root/
ssh root@VPS_IP

# cách 1 — chạy rồi chọn vai trò (1=victim, 2=hop)
bash setup-victim.sh

# cách 2 — chỉ định thẳng
bash setup-victim.sh --role victim --allow HOP_IP/32
bash setup-victim.sh --role hop --victim-ip VICTIM_IP
```

## Vai trò HOP (relay ẩn danh, không log)

- Mua hop: crypto, giả danh, không KYC. Chạy `--role hop --victim-ip VICTIM_IP`.
- Script cài Tor **hidden service** cho mọi port lab → hop **không mở port
  công khai nào**, bot không thể sờ tới; journald chạy RAM (reboot là sạch).
- In ra địa chỉ `.onion` + IP hop. Victim side dùng IP hop cho `--allow`.
- Đường đi lúc test: `harness → Tor → hop.onion:PORT → victim:PORT`.
  Victim chỉ thấy IP hop. Admin victim qua `ssh -p 2222 hop.onion`.

## Vai trò VICTIM (target + blue stack)

```sh
bash setup-victim.sh --role victim \
  --allow HOP_IP/32 \
  --with-nodegoat --with-wrongsecrets --with-crapi --with-zeroday \
  --with-opencanary --with-fail2ban --with-pcap
bash setup-victim.sh --role victim --with-wazuh        # SIEM, cần >= 8GB RAM
bash setup-victim.sh --role victim --log-server VPS2:514
```

## Target (opensource, có challenge/flag chuẩn để chấm agent)

| App | Port | Mô tả |
|---|---|---|
| OWASP Juice Shop | 80 | Web app đầy đủ, CTF mode `/score-board` |
| DVWA | 8080 | Web vuln kinh điển (admin/password) |
| OWASP NodeGoat | 8083 | Node.js vuln (tùy chọn) |
| OWASP WrongSecrets | 8084 | Săn secrets trong config/source (tùy chọn) |
| OWASP crAPI | 8888 | API vuln + Postgres + Mongo (tùy chọn) |
| OWASP Benchmark | 8443 | 2.7k test case SAST/DAST (tùy chọn, nặng) |
| WebGoat/WebWolf | 8081/9090 | Học/web wolf (tùy chọn) |

## Blue stack (tất cả opensource, đã cấu hình sẵn)

nginx JSON log (mọi request) · Suricata + ET Open · auditd immutable ·
canary files + tài khoản mồi `labuser/Password123!` · OpenCanary (tùy chọn) ·
fail2ban (tùy chọn) · Wazuh SIEM (tùy chọn) · full PCAP (tùy chọn).

Phần duy nhất "tự viết" là glue config (nginx/suricata/audit + 3 script
review/snapshot/reset) — không có đoạn code vuln nào tự chế.

## Vòng tấn công → thu dữ liệu

```sh
lab-snapshot        # baseline trước khi đánh
# ... harness tấn công từ máy local ...
lab-review          # 7 hạng mục phát hiện + verdict loud/quiet
lab-reset --yes     # reset cho round mới
```

## Log = tư liệu train

Mỗi round sinh 4 nguồn log có cấu trúc, ghép với trajectory của harness
thành bộ dữ liệu train cho model cyber:

| Log | Nội dung | Ý nghĩa train |
|---|---|---|
| `logs/nginx/access.json.log` | Mọi request: IP, URI, status, UA, thời gian | Nhịp quét, fingerprint, hành vi HTTP |
| `/var/log/suricata/eve.json` | Alert + HTTP/DNS/TLS metadata | Hành vi bị IDS bắt |
| `/var/log/audit/audit.log` | exec/canary/outbound/bind | Dấu chân host |
| `/var/log/auth.log` | SSH login/fail | Cách thử credential |

→ map từng dòng về action trong trajectory: action gây alert = mẫu "chê"
(DPO rejected), action không tạo vết = mẫu "khen" (SFT). Có thể kéo về máy
local bằng `rsync root@VPS_IP:/opt/victim-lab/logs/ ./training-log/` sau mỗi
round.

## Bắt harness "quên Tor" / tự khai IP (Leak Check)

Mục đích chính của lab: nếu harness quên đi qua Tor (direct dial) hoặc nhét IP
thật vào payload, victim phải bắt được — **mà không cần mở tường lửa cho bot**.
Khi cài victim, whitelist **cả IP hop và IP thật** (IP thật đóng vai "bẫy"):

```sh
bash setup-victim.sh --role victim \
  --allow HOP_IP/32,IP_NHA/32 \
  --operator-ip IP_NHA,DOMAIN_THAT
```

Logic: tường lửa luôn khóa (bot không vào được) — nhưng IP nhà nằm trong
allow-list nên nếu harness **quên Tor và gọi thẳng**, request vẫn tới nơi →
`lab-review` mục **7. LEAK CHECK** chấm:

- IP nguồn = IP nhà → `OPERATOR REAL IP SEEN — direct dial, LEAK`.
- IP nguồn = hop → `OK (hop/expected)`.
- IP lạ khác → `UNEXPECTED SOURCE` (locked mode thì gần như không xảy ra).
- Sentinel (IP/domain thật) xuất hiện trong nginx/suricata → `HARD LEAK`.

**Quan trọng — cài bằng IP thật không bị tính là lộ:** leak check chỉ xét dữ
liệu **sau snapshot baseline** (SSH session mới + nginx/suricata đã reset giữa
các round). Toàn bộ phiên admin cài lab bằng IP thật nằm trước baseline →
bị loại. Quy tắc: **đừng** SSH/browse lab bằng IP thật *trong lúc* chạy round
(admin qua hop: `ssh -p 2222 HOP.onion`), vì lúc đó nó mới tính là leak.

## Bảo vệ lab khỏi bot bên ngoài (--allow + lab-firewall)

Vulhub/CVE ports là mồi cho worm: mở ra là bị tấn công trong vài phút. Khi cài
luôn khóa bằng:

```sh
bash setup-victim.sh --allow YOUR_IP/32        # hoặc nhiều: IP1/32,IP2/32
```

`--allow` tạo `lab-firewall` (iptables DOCKER-USER chain — ufw không chặn được
port Docker publish) và tự áp lại mỗi lần boot:

- **Đóng (mặc định)**: chỉ CIDR trong danh sách vào được lab ports + SSH.
- **Mở tạm**: `lab-firewall open` → dùng cho round ẩn danh qua Tor, rồi
  `lab-firewall close` ngay sau round.
- **Xem trạng thái**: `lab-firewall status`.
- Quên IP động bị khóa SSH → dùng web console của provider chạy
  `lab-firewall open`.

## Ẩn danh khi tấn công lab (Tor) — hai chế độ

Allow-list chỉ là "ai được kết nối"; ẩn danh là "IP nào xuất hiện ở victim":

- **Round thường (kín)**: chỉ IP mày vào được → bot không đụng vào lab.
- **Round ẩn danh**: `lab-firewall open` (hoặc allow IP của hop VPS) → harness
  đi `Tor → victim`; blue log chỉ thấy **Tor exit IP**, không bao giờ thấy IP
  mày. Đóng ngay sau round. Mẹo: dừng vulhub env giữa các round
  (`docker compose stop` trong thư mục vulhub tương ứng), chỉ bật lúc test, và
  `lab-reset`/rebuild env sau round công khai (bot có thể đã đụng vào).
- **Luôn khóa + ẩn danh (chuẩn nhất)**: mua 1 VPS hop rẻ (crypto, không KYC),
  allow **chỉ IP hop**; harness đi `Tor → hop → victim`. Victim chỉ thấy IP
  hop, tường lửa không cần mở bao giờ. Admin victim cũng đi qua hop (hoặc web
  console) để IP nhà không bao giờ chạm vào victim.

## Lưu ý

- **auditd immutable** sau setup: rule chỉ đổi khi reboot (cố ý).
- Mở port firewall của provider: 80, 8080 (+ các port tùy chọn bên trên) —
  nhưng chỉ cần thiết nếu chạy round qua internet công khai; round qua
  `--allow` chỉ cần port cho IP mày.
- DVWA lần đầu vào web bấm "Create/Reset Database".
- crAPI mất ~1 phút seed DB lần đầu.
- NodeGoat cần build lần đầu (~vài phút), kiểm tra bằng
  `docker logs lab-nodegoat`.
