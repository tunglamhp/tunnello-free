# Cài đặt Tunnello (một lệnh, verify checksum trước)

> **Trạng thái: lab/preview `v0.1.0-lab.27`, chưa phát hành chính thức.**
> Tài liệu này mô tả cơ chế đóng gói/cài đặt đã test staging trong sandbox
> (xem mục "Bằng chứng"). Lab.27 chưa merge/chưa có prerelease
> (lab.26 đã có GitHub prerelease PR #37, main `7bae731`,
> CI 4/4 gồm ARM64 qemu; gói chưa ký số
> `signed=0 signed2=0`), chưa ký số production, chưa cài systemd thật trên máy sạch. Những phần chưa chứng minh ghi rõ ở cuối — không suy diễn
> thành "đã production".

## Nguyên tắc an toàn của trình cài

1. **Checksum trước, code sau.** `install.sh` tải tarball + `SHA256SUMS`
   (hoặc file `.sha256` riêng) và verify SHA-256 của tarball **trước khi
   giải nén và trước khi chạy bất kỳ code nào trong gói**. Checksum sai
   hoặc thiếu → từ chối, exit khác 0, **không ghi gì vào prefix** (thư mục
   prefix còn không được tạo).
2. **Không `curl | bash` mù.** Cách cài khuyến nghị: tải `install.sh` và
   `SHA256SUMS` về, verify chính `install.sh` bằng `sha256sum -c`, đọc
   script nếu muốn, rồi mới chạy. Script tự verify tarball như mục 1.
3. **Ký đôi minisign (hook đã sẵn, khoá thật BLOCK).** Chân
   **Ed25519** `.minisig` là bắt buộc; chân **SLH-DSA** hậu lượng tử
   `.minisig2` (minisign ≥ 2.0) là tuỳ chọn khi phát hành nhưng
   **fail-closed** khi tiêu thụ. Khi có pubkey Ed25519
   (`--minisign-pubkey` / `TUNNELLO_MINISIGN_PUBKEY`), chữ ký
   `SHA256SUMS.minisig` được verify **trước khi** tin checksum;
   `--require-signature` từ chối cài khi thiếu pubkey/chữ ký/công cụ.
   Có pubkey SLH-DSA (`--minisign2-pubkey` /
   `TUNNELLO_MINISIGN2_PUBKEY`) hoặc cờ `--require-signature2` thì
   `.minisig2` thành bắt buộc: thiếu/không verify được (kể cả minisign
   quá cũ không hỗ trợ SLH-DSA) đều từ chối — không tụt lặng lẽ xuống
   chỉ-Ed25519. Ngược lại gói có `.minisig2` mà không cấu hình pubkey
   SLH-DSA cũng bị từ chối: chữ ký không verify được không bao giờ bị
   bỏ qua. Chân SLH-DSA không bao giờ đứng một mình (thiếu pubkey
   Ed25519 là từ chối), và tiền tố thuật toán được ghim (pubkey
   Ed25519 `RW…`/chữ ký `R[UW]…`, SLH-DSA `U0…`) nên hoán đổi hai chân
   bị từ chối trước khi verify. Trình cài cũ (trước lab.8) và minisign
   cũ (≤ 0.12) vẫn verify được chân Ed25519 của gói ký đôi — đó là lý
   do Ed25519 là chân bắt buộc; lab.9 đã chứng minh bằng minisign
   0.11 thật (`scripts/minisign-lab.sh`): verify chân Ed của gói ký
   đôi khoá TEST, tamper bị từ chối, chân SLH-DSA không verify được
   bằng công cụ cũ (đúng kỳ vọng), trình cài hiện tại chỉ ghim pubkey
   Ed thì từ chối gói ký đôi, và gói bỏ `.minisig2` (hình dạng trước
   lab.8) cài được qua minisign cũ với `--require-signature`.
   **Chưa có khoá ký production**: khoá phải do operator tạo **offline**
   (máy không nối mạng), pubkey ghim vào tài liệu/phát hành. Trình cài và
   trình đóng gói không bao giờ tự sinh khoá. Cho tới lúc đó, checksum chỉ
   chứng minh file không hỏng/không bị sửa sau khi `SHA256SUMS` được tạo —
   không chứng minh `SHA256SUMS` đến từ đúng người phát hành. Đó là lý do
   `--require-signature` tồn tại và là BLOCK phát hành, không phải chi
   tiết trang trí.
   - Vì sao minisign chứ không cosign: minisign đơn giản, verify offline
     bằng một pubkey ngắn ghim sẵn, không cần tài khoản/OIDC. Cosign
     keyless mạnh khi có CI + OIDC (chữ ký gắn với workflow phát hành),
     nhưng thêm phụ thuộc hạ tầng; khi có CI phát hành thật có thể bổ
     sung cosign bên cạnh, không thay minisign ngay.
4. **Tarball bị kiểm cấu trúc**: đường dẫn tuyệt đối, `..`, symlink,
   hardlink, device/fifo đều bị từ chối. Sau giải nén, hash từng file
   trong `MANIFEST` được verify lại trước khi symlink `current` đổi hoặc
   binary nào được chạy; file thừa không liệt kê trong `MANIFEST`, đường
   dẫn trong `MANIFEST` là tuyệt đối/chứa `..`, và `MANIFEST` tự liệt kê
   chính nó cũng bị từ chối.
5. **Upgrade không ghi đè config/data.** Bản mới cài cạnh bản cũ
   (`versions/<version>/`), symlink `current` đổi nguyên tử bằng rename,
   bản cũ giữ ở symlink `previous` để rollback. Config đã sửa giữ nguyên
   (bản mẫu mới ghi cạnh bên dạng `.example`), data không bị chạm.
   Config mode `600`; nếu mode bị lệch, trình cài siết lại 600 và báo rõ.
6. **Sandbox `--prefix` không cần root/systemd** và không ghi ra ngoài
   prefix. Unit systemd chỉ được copy khi có cờ tường minh
   `--install-systemd`; trình cài không tự enable/start dịch vụ.

## Đóng gói (người phát hành)

```bash
bash scripts/package.sh                 # gói production (không echo)
bash scripts/package.sh --include-echo  # gói test/playbook (có tunnello-echo)
```

- Build release `tunnello-broker + tunnello-client + tunnello-acme`
  (echo chỉ khi `--include-echo`; gói production mặc định **không** chứa
  origin echo mẫu). Kỷ luật build: chờ `load1 < 6`, `flock -w` có timeout
  trên `/tmp/tunnello-build.lock` (mặc định chờ 600 giây, đổi bằng
  `TUNNELLO_BUILD_LOCK_WAIT_SECS`; hết hạn thì báo lỗi rõ và dừng, không
  treo vô hạn — và không bọc `package.sh` trong cùng flock từ ngoài vì
  flock không tái nhập), `nice -n 10`, `CARGO_BUILD_JOBS=2`.
- Đầu ra trong `dist/`: `tunnello-<version>-<target>.tar.gz`,
  `SHA256SUMS` (gồm tarball + `install.sh` + `uninstall.sh`),
  `tunnello-<version>-<target>.tar.gz.sha256`, và bản copy
  `install.sh`/`uninstall.sh` để phát hành kèm. Tarball deterministic
  (tên sắp xếp, owner 0, mtime cố định, `gzip -n`) và chứa `MANIFEST`
  với SHA-256 từng file.
- Ký đôi: chỉ khi `TUNNELLO_MINISIGN_SECRET_KEY` trỏ tới khoá
  **Ed25519** có sẵn do operator cấp từ ngoài (sinh offline bằng
  `minisign -G -E` — minisign 2.x `-G` không cờ mặc định sinh SLH-DSA,
  đặt nhầm khoá SLH-DSA vào biến này bị từ chối trước khi build) và
  máy có `minisign`; khi đó sinh `SHA256SUMS.minisig` +
  `<tarball>.sha256.minisig` (trình cài ưu tiên file `.sha256`, cả hai
  đều phải verify được) và in `signed=1`. Thêm
  `TUNNELLO_MINISIGN2_SECRET_KEY` trỏ tới khoá **SLH-DSA** (minisign
  ≥ 2.0 phía ký) thì sinh thêm `SHA256SUMS.minisig2` +
  `<tarball>.sha256.minisig2`, in `signed2=1`; biến này đặt một mình
  (không có chân Ed25519) bị từ chối. Không có biến Ed25519, gói
  **không ký** (`signed=0 signed2=0`) và script in cảnh báo rõ. Chữ ký
  cũ trong thư mục đầu ra dùng lại bị xoá trước khi ký. Không tự sinh
  khoá, không commit khoá riêng.

## Cài đặt

### Từ GitHub release (bản lab `v0.1.0-lab.27` khi phát hành; bản chính thức chưa)

```bash
# Tải installer + checksum, verify installer trước khi chạy:
curl -fsSLO https://github.com/tunglamhp/tunnello-free/releases/download/v0.1.0-lab.27/install.sh
curl -fsSLO https://github.com/tunglamhp/tunnello-free/releases/download/v0.1.0-lab.27/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing   # install.sh phải OK
bash install.sh --version 0.1.0-lab.27 --repo tunglamhp/tunnello-free
```

Repo không hard-code trong script: `--repo` hoặc biến `TUNNELLO_REPO`
bắt buộc với `--version`, URL suy ra dạng
`https://github.com/<repo>/releases/download/v<v>/tunnello-<v>-<target>.tar.gz`.

### Từ URL hoặc file local

```bash
bash install.sh --url https://example.com/tunnello-0.1.0-x86_64-unknown-linux-gnu.tar.gz
bash install.sh --tarball ./tunnello-0.1.0-x86_64-unknown-linux-gnu.tar.gz
bash install.sh --tarball file:///path/to/tunnello-0.1.0-x86_64-unknown-linux-gnu.tar.gz
```

Checksum tự tìm theo thứ tự `<tarball>.sha256` rồi `SHA256SUMS` cạnh
tarball; ghi đè bằng `--checksum <file|url>`. HTTP thường chỉ được phép
cho loopback (test staging); non-loopback phải HTTPS, trừ khi operator
tường minh `--allow-insecure-http` và chấp nhận rủi ro. Nguồn `https://`
bị ghim `--proto '=https' --proto-redir '=https'`: redirect từ https xuống
http bị curl từ chối, không vòng qua được kiểm tra URL ban đầu. Đánh đổi
đã ghi rõ: nguồn `http://` (loopback staging, hoặc non-loopback khi có
`--allow-insecure-http`) được phép redirect trong http/https vì server
staging thường làm vậy — trên đường đó, thứ bảo vệ nội dung là checksum
bắt buộc (và chữ ký khi có khoá), không phải kênh truyền; vì vậy http
non-loopback vẫn là lựa chọn rủi ro tường minh của operator, không phải
mặc định. `file://`/file local không qua mạng nên không chịu các giới hạn
này.

Ký số khi đã có khoá (ký đôi: ghim cả hai pubkey):

```bash
bash install.sh --version <version> --repo <owner>/<repo> \
  --minisign-pubkey <pubkey-file|RW...> \
  --minisign2-pubkey <pubkey2-file|U0...> --require-signature2
```

Bản chính thức (khi hết BLOCK) ký bằng minisign 2.0.1 phía phát hành;
người dùng verify chân Ed25519 bằng minisign ≥ 0.11, chân SLH-DSA cần
minisign ≥ 2.0. Gói ký đôi cài bằng trình cài này mà chỉ ghim pubkey
Ed25519 sẽ bị từ chối (`.minisig2` không verify được không bị bỏ qua)
— ghim thêm pubkey SLH-DSA như trên.

### Bố cục thư mục

Mặc định hệ thống (chạy root): prefix `/opt/tunnello`, config
`/etc/tunnello/`, data broker `/var/lib/tunnello/`, state ACME
`/var/lib/tunnello-acme/`, cert export `/var/lib/tunnello-certs/`,
symlink `/usr/local/bin/tunnello-{broker,client,acme}`.
Sandbox: `--prefix <dir>` đặt mọi thứ dưới `<dir>`
(`etc/tunnello`, `var/lib/tunnello`, …), không root, không systemd,
không tạo user. Ghi đè từng thư mục bằng `--config-dir`, `--data-dir`,
`--acme-data-dir`, `--cert-dir`; bố cục đã cài được ghi vào
`<prefix>/.tunnello-install` để doctor/uninstall/rollback dùng lại.

```text
<prefix>/
  versions/<version>/bin/… packaging/… scripts/… docs/… MANIFEST
  current  -> versions/<version>     (đổi nguyên tử khi upgrade/rollback)
  previous -> versions/<version cũ>  (đích rollback)
  bin/tunnello-* -> ../current/bin/tunnello-*
```

### Sau khi cài: doctor

Trình cài tự chạy doctor sau cài; chạy lại bất cứ lúc nào:

```bash
bash install.sh --doctor --prefix /opt/tunnello   # hoặc --prefix <sandbox>
```

Doctor kiểm: `current` hợp lệ; `tunnello-broker/client --help` exit 0
(`tunnello-acme --help` in usage và exit 2 theo thiết kế CLI hiện tại);
config tồn tại mode 600 và không chứa token thô; unit đủ directive
hardening; `systemd-analyze verify` nếu có (trong sandbox chỉ là cảnh
báo tư vấn vì đường dẫn/user trong unit mô tả bố cục hệ thống); thư mục
data tồn tại. Cảnh báo (WARN) cho config còn `example.invalid` hoặc chưa
có cert — đó là việc operator phải làm tiếp, không phải lỗi cài đặt.

## Cấu hình và chạy dịch vụ (systemd)

Unit mẫu trong `packaging/systemd/`, config mẫu trong
`packaging/config/*.env.example` (cài thành `/etc/tunnello/*.env`,
mode 600, **không chứa secret**). Copy unit tường minh:

```bash
sudo bash install.sh --version <version> --repo <owner>/<repo> --install-systemd
# sửa /etc/tunnello/broker.env, acme.env trước khi enable bất cứ thứ gì
sudo systemctl enable --now tunnello-acme.timer   # sau khi ACME config đúng
sudo systemctl enable --now tunnello-broker       # sau khi có cert export
```

Trình cài tạo user hệ thống `tunnello` + `tunnello-acme` khi chạy root
ở bố cục hệ thống (tắt bằng `--no-create-users`), nhưng **không** tự
enable/start dịch vụ: config mẫu dùng `example.invalid` và sẽ không phục
vụ domain thật cho tới khi operator sửa.

### Hardening từng directive (broker; client/ACME tương tự, chặt hơn)

| Directive | Ý nghĩa |
|---|---|
| `User=tunnello` / `User=tunnello-acme` / client `DynamicUser=yes` | Không chạy root; ACME tách user riêng vì chỉ nó giữ DNS token |
| `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` + `AmbientCapabilities=…` | Broker bind 80/443 không cần root, và không có capability nào khác. Client/ACME: `CapabilityBoundingSet=` rỗng |
| `ProtectSystem=strict` | Toàn bộ filesystem read-only trừ đường dẫn ghi tường minh |
| `ReadWritePaths=/var/lib/tunnello` + `StateDirectory` | Chỉ ghi token store (hash) + slug-freeze trong data dir của mình |
| `ReadOnlyPaths=/var/lib/tunnello-certs` | Broker đọc cặp cert đã export; không thấy state ACME/DNS token |
| `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes` | Không home, /tmp riêng, không device thật |
| `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes` | Không leo quyền qua exec/setuid |
| `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | Không sửa kernel/sysctl/cgroup/giờ/hostname |
| `ProtectProc=invisible`, `ProcSubset=pid` | /proc tối thiểu, không thấy tiến trình user khác |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | Chỉ socket mạng cần thiết |
| `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`, `RemoveIPC=yes` | Thu hẹp bề mặt kernel/IPC |
| `SystemCallFilter=@system-service`, `SystemCallErrorNumber=EPERM` | Chỉ syscall của dịch vụ hệ thống thông thường |
| `UMask=0077`, `LimitNOFILE=65536`, `Restart=on-failure` | File tạo ra riêng tư, đủ fd cho nhiều tunnel, tự khởi động lại khi lỗi |

Client nhận token qua `LoadCredential=client.token:/etc/tunnello/client.token`:
file token mode 600 của root, systemd cấp vào thư mục credential riêng;
token không nằm trong argv/env/config. Đặt token bằng
`install -m 600 /dev/null /etc/tunnello/client.token` rồi ghi token vào
(không dán token vào chat/repo). Broker tạo token bằng
`tunnello-broker token create --store /var/lib/tunnello/tokens.json
--slug <slug> --scope http,tcp [--ttl 30d] [--bandwidth-bps <n>]`;
token thô chỉ in một lần, store chỉ lưu hash.

### ACME và cert cho broker

`tunnello-acme` (timer 12 giờ, oneshot) là tiến trình duy nhất giữ DNS
token; điều kiện token hẹp/uỷ quyền challenge zone là **BLOCK B3** —
đọc `docs/acme.md` trước khi cấp token. State ACME 0700, cert/key 0600
của user `tunnello-acme`; broker user khác nên không đọc trực tiếp được
và **không nới mode lặng lẽ**. Cơ chế đã chốt ở tầng đóng gói: reload
hook `packaging/acme-export-cert.sh` (chạy dưới user ACME sau khi swap
generation nguyên tử) copy **chỉ** `fullchain.pem` + `privkey.pem` sang
`/var/lib/tunnello-certs/` (owner `tunnello-acme`, group `tunnello`,
2750; file 640) bằng temp-file + rename. Broker mount thư mục đó
read-only và đọc cert từ đó. DNS token/account credential không bao giờ
vào thư mục export.

Từ lab.13 broker **nạp nóng cert khi đang chạy**: poll file
cert/key (mặc định 30 giây), ứng viên phải ổn định qua hai lần
poll rồi qua kiểm parse/khớp key/còn hạn/SAN mới swap cho bắt tay
mới, kết nối đang mở không bị cắt; ứng viên hỏng/hết hạn/lệch
key/sai SAN bị từ chối, cert cũ vẫn phục vụ, lỗi hiện ở
log/doctor/metrics/dashboard. Lab.14 lane A thêm **SIGHUP +
ack**: export xong gửi SIGHUP (hook đặt `TUNNELLO_BROKER_RELOAD=1`
tự gửi `systemctl reload`, unit mẫu
có `ExecReload`) thì broker nạp ngay không chờ poll, ack dòng log
`SIGHUP cert reload ack: ... generation=<n>` + gauge
`tunnello_cert_generation`; ứng viên hỏng ack `rejected`, cert cũ
vẫn phục vụ. Từ lab.15 đặt thêm
`TUNNELLO_BROKER_RELOAD_ACK_URL=http://127.0.0.1:<admin-port>/metrics`
trong `/etc/tunnello/acme.env` (cần `--admin-bind` loopback +
`curl`) thì hook tự scrape generation trước export, gửi reload và
chỉ exit `0` khi generation tăng trong
`TUNNELLO_BROKER_RELOAD_ACK_TIMEOUT_SECS` (mặc định 10, trần 20);
timeout/reload lỗi/baseline scrape lỗi đều exit khác `0` rõ ràng,
không tuyên bố thành công giả. Không đặt URL ack thì hành vi cũ
giữ nguyên (chỉ yêu cầu reload, ack chưa xác minh). Giới hạn:
gauge tổng mọi slot, export lại cặp unchanged sẽ timeout
fail-closed, `/metrics` không token nên URL bắt buộc loopback —
chi tiết ở [acme.md](acme.md). Chưa có control socket. Export vẫn chỉ atomic **từng file**
(temp-file + rename), không atomic theo cặp: crash giữa hai lần
rename để lại cặp cert/key lệch trong thư mục export; broker đang
chạy giữ cặp cũ trong bộ nhớ và từ chối ứng viên lệch, còn
restart đúng lúc đó sẽ fail-closed (không nạp được cặp không
khớp) — chạy lại hook/ensure để export cặp khớp.

### Vận hành cert/gia hạn ở trạng thái hiện tại (nạp nóng lab.13)

Có hai loại cert, cảnh báo hết hạn khác nhau — đừng trộn:

- **Wildcard ACME** (`domain` + `*.domain`, tiến trình
  `tunnello-acme`): timer chạy `ensure` 12 giờ/lần; mặc định gia
  hạn khi còn < 30 ngày, cảnh báo khi còn < 45 ngày. Cảnh báo chỉ
  là dòng `warning:` trên stderr của `ensure`/`doctor` và outcome
  trong log — **chưa có email/webhook**, và `ensure` khi cert còn
  trong cửa sổ cảnh báo nhưng chưa tới hạn gia hạn vẫn exit `0`.
  Monitoring phải đọc stderr/log hoặc chạy `doctor` định kỳ, không
  chỉ nhìn exit code; exit `3` nghĩa là gia hạn đã thử và lỗi
  nhưng cert cũ còn hạn (phải báo động ngay), exit `1` là lỗi/
  doctor unhealthy, exit `2` là lỗi cấu hình. ACME thật
  (LE staging/production) vẫn BLOCK chưa chạy — cơ chế trên mới
  chứng minh bằng mock + Pebble lab local.
- **Cert tên miền riêng** (file `--custom-domain-tls` người vận
  hành tự cấp): broker **không tự gia hạn** các file này, nhưng từ
  lab.13 nạp nóng khi thay file và cảnh báo hết hạn ngưỡng
  45/14/3 ngày qua doctor/`/metrics`/health/dashboard/log (cùng
  kênh với mọi listener TLS, theo cert hết hạn sớm nhất). Người
  vận hành vẫn tự cấp/gia hạn file và sao lưu cert/key; cert hết
  hạn sẽ bị client/trình duyệt từ chối ở bắt tay TLS.

Quy trình thay cert (cả hai loại, nạp nóng lab.13):

1. Chuẩn bị cặp cert/key mới khớp nhau, đúng SAN, còn hạn; với
   wildcard ACME để `ensure` + hook export xong trước, kiểm tra
   thư mục export là cặp khớp (export chỉ atomic từng file — xem
   giới hạn ở trên; nghi lệch cặp thì chạy lại hook/`ensure`).
   Giữ cặp cũ để quay lui.
2. Thay file cert/key (ghi temp + rename như hook export). Broker
   poll mặc định 30 giây, ứng viên ổn định qua hai lần poll mới
   được kiểm và swap — chờ tối đa hai chu kỳ poll, không restart,
   kết nối đang mở không bị cắt. Ứng viên hỏng/hết hạn/lệch
   key/sai SAN bị từ chối và cert cũ vẫn phục vụ; xem
   log/doctor/metrics (`tunnello_cert_reloads_total`) để biết kết
   quả nạp.
3. Kiểm chứng: bắt tay HTTPS với SNI đúng tên (apex/slug và từng
   tên miền riêng) trình cert mới còn hạn; SNI lạ vẫn phải bị huỷ
   bắt tay; doctor/health không còn cảnh báo nạp lỗi. Chưa kiểm
   chứng bước này thì chưa tính gia hạn xong.

## Upgrade, rollback, uninstall

```bash
# Upgrade: cài version mới (giữ config/data, previous = bản cũ)
bash install.sh --version <version-mới> --repo <owner>/<repo>

# Rollback: đổi current <-> previous rồi chạy doctor; không xoá gì.
# Chạy lại --rollback là roll forward.
bash uninstall.sh --rollback                    # hệ thống
bash uninstall.sh --rollback --prefix <sandbox>

# Uninstall: gỡ binary/version/symlink/unit, GIỮ config + data (in đường dẫn)
bash uninstall.sh --prefix <sandbox>
sudo bash uninstall.sh                          # hệ thống (gỡ cả unit thật)

# Purge: xoá thêm config + data (hỏi xác nhận; non-interactive cần --yes)
bash uninstall.sh --prefix <sandbox> --purge --yes
```

Uninstall từ chối đường dẫn nguy hiểm (`/`, `/usr`, `/etc`, `/var`,
`/opt`, home, rỗng) và từ chối prefix không có marker
`.tunnello-install` trừ khi `--force` tường minh. Unit systemd chỉ bị
chạm khi `--systemd-dir` tường minh, hoặc uninstall hệ thống chạy root
(khi đó stop/disable + gỡ unit trong `/etc/systemd/system`).

Diễn tập rollback chuẩn (staging, trước khi tin vào production): cài
bản cũ → upgrade → rollback → doctor PASS → tunnel thật chạy lại trên
binary đã rollback. `scripts/test-packaging.sh` làm đúng diễn tập này
trong sandbox mỗi lần chạy.

## Sao lưu và khôi phục

Sao lưu định kỳ những thứ này (thiếu một thứ là khôi phục không trọn):

- **Kho SQLite của broker** (`--db`, ví dụ `/var/lib/tunnello/store.db`):
  token (chỉ hash), slug, quota, tài khoản, tên miền riêng, audit,
  và slug đã thu hồi đang đóng băng (bảng `slug_freezes` — thu hồi
  bằng CLI ghi cả vào kho, `store backup` cũng nhập nốt file đóng
  băng phụ `<db>.slug-freeze.json` nếu còn sót từ bản cũ, nên bản
  sao lưu kho là đủ, không cần chép file phụ riêng).
  Nếu còn dùng kho JSON cũ (`--store`), sao lưu file JSON đó **kèm**
  file đóng băng phụ `<store>.slug-freeze.json` bên cạnh nó — thiếu
  file phụ là slug đã thu hồi cấp lại được sau khôi phục.
- **Config** `/etc/tunnello/*.env` (mode 600).
- **State ACME** `/var/lib/tunnello-acme/` (0700) — chứa
  `acme-account.json` (0600) + `generations/` cert/key (0600),
  **không chứa DNS token**; và cert đã export ở
  `/var/lib/tunnello-certs/`.
- **File DNS token ACME** `/etc/tunnello-acme/dns-token` (0600) —
  file riêng ngoài state, nhạy cảm nhất trong các mục này.
- **File khoá portal MFA** (`--portal-mfa-key-file`, mode 600) nếu
  bật cổng khách — mất khoá là khách đã bật MFA không đăng nhập được.
- **File mật khẩu admin + TOTP admin** (`--admin-password-file`,
  `--admin-totp-file` và `--admin-totp-key-file` nếu dùng, mode 600)
  nếu bật dashboard — mất là không đăng nhập quản trị được như cũ.
- **Key + secret Porkbun** (`--porkbun-key-file` +
  `--porkbun-secret-file`, mode 600) nếu dùng Porkbun thay cho file
  dns-token Cloudflare ở trên — cần cả hai mới gia hạn được cert.
- **File cert/key tên miền riêng** (`--custom-domain-tls`, mode
  600 cho key) nếu bật listener HTTPS SNI — broker không tự cấp
  lại được các file này; mất là tên miền riêng mất TLS tới khi
  người vận hành cấp lại.
- **File token phía client** (mode 600) trên từng máy client.

```bash
# Sao lưu kho (từ chối ghi đè file đã có; đặt tên theo ngày):
tunnello-broker store backup --db /var/lib/tunnello/store.db --to store-2026-12-27.db
# Khôi phục (kiểm integrity + schema + bảng token trước khi ghi;
# từ chối ghi đè đích có dữ liệu nếu không có --force; xoá lease cũ):
tunnello-broker store restore --from store-2026-12-27.db --db /var/lib/tunnello/store.db
```

Thứ tự khôi phục: dừng broker → khôi phục kho bằng lệnh trên (thư mục
đích chưa có — ví dụ cả thư mục state đã mất — sẽ được tạo mode 0700;
thư mục đã có thì không bị đổi mode) → đặt lại
config/ACME state/cert/file DNS token (hoặc key+secret Porkbun)/
file khoá portal MFA/file mật khẩu+TOTP admin với đúng mode (config
+ file token + dns-token/Porkbun + khoá portal MFA + mật khẩu/TOTP
admin 600, state ACME 0700) → khởi động broker → chạy doctor
(mục trên) và kiểm một
tunnel thật. Chi tiết hai máy/snapshot + promote: [ha.md](ha.md).

Cảnh báo thẳng:

- **RPO bằng tuổi bản sao lưu**: thay đổi sau lần sao lưu gần nhất
  (token mới, thu hồi, quota) sẽ mất khi khôi phục.
- `--force` ghi đè kho đích đang có dữ liệu — chỉ dùng khi chắc chắn
  bản sao lưu mới hơn/đúng hơn bản đang chạy.
- `--purge` khi uninstall xoá cả config + data; sao lưu trước khi purge.
- Kho có **schema mới hơn** bản build hiểu sẽ bị từ chối mở/khôi phục,
  không tự hạ cấp: khôi phục bằng bản broker bằng hoặc mới hơn bản đã
  tạo bản sao lưu.
- Diễn tập khôi phục tự động: `scripts/test-restore-drill.sh` dựng
  state giả trong sandbox (token/quota/tên miền/audit + file bí mật
  TEST), chạy tunnel thật, sao lưu, **xoá toàn bộ state**, khôi phục
  rồi chạy broker lại kiểm chứng dữ liệu nguyên vẹn, token đã thu
  hồi không sống lại (401 + slug vẫn đóng băng), file bí mật đúng
  mode 600 — chạy định kỳ và sau mỗi lần đổi quy trình sao lưu.
- Bản sao lưu chứa metadata nhạy cảm (slug, tài khoản, audit) cùng
  các bí mật riêng (file DNS token ACME hoặc key+secret Porkbun,
  khoá portal MFA, mật khẩu/TOTP admin, khoá
  account/cert trong state ACME): **mã hoá bản sao lưu và giữ
  offline**, mode 600,
  không để cạnh máy đang chạy. Thử khôi phục định kỳ vào máy/thư mục
  lab — bản sao lưu chưa từng khôi phục thử thì chưa tính là có.

## Test staging

```bash
bash scripts/test-packaging.sh            # 14 check, thư mục tạm, tự dọn
bash scripts/test-packaging.sh --keep-work  # giữ evidence để xem
```

14 check: (1) package tạo tarball+`SHA256SUMS`, `MANIFEST` không tự liệt
kê chính nó; (2) checksum đúng verify OK; (3) checksum sai bị từ chối,
không ghi prefix; (4) thiếu checksum bị từ chối; (5) cài từ http loopback
vào prefix tạm, đo thời gian cài; (6) doctor PASS; (7) config mode 600 +
upgrade qua `file://` giữ config/data; (8) unit đủ hardening directive +
cert-export hook chạy thật + `systemd-analyze` không báo directive lạ
(`Unknown key`/`Failed to parse` là FAIL); (9) broker+client+echo **đã
cài** chạy tunnel HTTP thật qua WSS loopback, token sai 401;
(10) uninstall sạch, giữ config/data mặc định, `--purge` xoá,
`--prefix /` bị từ chối; (11) rollback về bản trước, doctor + tunnel chạy
lại; (12) `--require-signature` thiếu chữ ký bị từ chối (và verify hook
bằng khoá test dùng một lần trong sandbox nếu máy có `minisign`);
(13) hồi quy QC Wave 2: redirect https→http bị từ chối, tarball có file
thừa/`MANIFEST` chứa đường dẫn `..`/tuyệt đối bị từ chối, build-lock bị
giữ thì `package.sh` báo lỗi timeout rõ thay vì treo; (14) ký đôi
lab.8 bằng khoá TEST (minisign ≥ 2.0): `signed=1 signed2=1`, cài
`--require-signature2` verify cả hai chân, 9 ca âm tính (sửa
`.minisig2`/checksum, sai pubkey Ed25519/SLH-DSA, thiếu
`.minisig`/`.minisig2`, có `.minisig2` mà không ghim pubkey SLH-DSA,
hoán đổi hai chân, pubkey Ed25519 đặt vào chân SLH-DSA) + 3 ca
`package.sh` từ chối khoá sai chân đều bị từ chối không ghi prefix;
thiếu minisign hoặc minisign < 2.0 thì check ghi rõ bỏ qua. In bảng
PASS/FAIL + tổng, exit khác 0 nếu bất kỳ FAIL. Token/store test bị xoá
và khoá TEST bị shred khi dọn, kể cả với `--keep-work`.

## Bằng chứng và giới hạn chưa chứng minh

Đã chứng minh bằng test staging sandbox trên máy phát triển (số đo cụ
thể trong báo cáo đợt đóng gói): đóng gói + checksum + cài http
loopback/`file://` + doctor + upgrade giữ config + rollback + tunnel
WSS loopback bằng binary đã cài + uninstall/purge + các đường từ chối
(checksum sai/thiếu, `--require-signature`, đường dẫn nguy hiểm).

Chưa chứng minh / BLOCK:

1. **Ký số production BLOCK** — chưa khoá minisign offline của operator
   (cả hai chân Ed25519 + SLH-DSA); gói hiện không ký,
   `--require-signature`/`--require-signature2` sẽ từ chối cho tới khi
   có khoá + pubkey ghim. Hook ký đôi/verify fail-closed đã sẵn (lab.8)
   và được test bằng khoá TEST shred sau; ceremony khoá thật là việc
   tay của operator, chưa làm.
2. **Systemd thật chưa cài** trên máy sạch: unit mới copy vào thư mục
   sandbox trong test + `systemd-analyze verify` tư vấn. Chưa chứng minh
   enable/start/restart, `LoadCredential`, capability bind 443, hay
   `StateDirectory` trên hệ thống đích.
3. **Gói lab `v0.1.0-lab.27`** (`signed=0 signed2=0`,
   chưa merge/chưa có prerelease; lab.26 đã có prerelease):
   chưa có bản phát hành chính thức/ký
   số; cài từ release lab trên VPS/Internet thật chưa được kiểm chứng
   đầu-cuối.
4. **WSS qua Internet chưa đo**: tunnel test là WSS loopback cùng máy
   với cert tự ký test; hiệu năng/độ ổn định qua mạng thật, ACME thật
   (LE staging/production) và DNS wildcard thật đều chưa chạy
   (Pebble lab local đã chạy PASS, cert không được tin công khai).
5. **Nạp nóng cert đã có từ lab.13** (poll 30 giây, tối đa hai chu
   kỳ, fail-closed giữ cert cũ; cảnh báo hết hạn 45/14/3) và
   **SIGHUP + ack generation từ lab.14 lane A**, nhưng chưa chứng
   minh với chứng chỉ thật/ACME production.
6. Thời gian cài đo trong sandbox cùng máy, không phải thời gian tải
   qua Internet.
