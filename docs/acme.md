# ACME DNS-01 wildcard (`tunnello-acme`) — Wave 2 Track A

Trạng thái: **lab/preview, chưa phát hành chính thức; ACME thật
(LE staging/production) vẫn BLOCK chưa chạy** — mới chứng minh
bằng mock + Pebble lab local (mục 7). Crate `crates/tunnello-acme`
cấp/gia hạn chứng chỉ wildcard `domain` + `*.domain` bằng ACME
DNS-01 (thư viện `instant-acme` 0.8.6, RFC 8555; không tự chế
crypto). Đây là **tiến trình tách quyền riêng**: chỉ nó giữ DNS
token; broker không bao giờ thấy token, chỉ đọc cặp cert/key đã
export. **Từ lab.13 broker nạp nóng cert** bằng cách poll file
(mặc định 30 giây, ứng viên ổn định qua hai lần poll, kiểm
parse/khớp key/còn hạn/SAN, fail-closed giữ cert cũ — mục 5);
**lab.14 lane A thêm SIGHUP + ack**: hook export xong gửi SIGHUP
(hoặc `systemctl reload`, unit mẫu có `ExecReload`) thì broker nạp
ngay không chờ poll và ack bằng dòng log
`SIGHUP cert reload ack: <slot>=reloaded|unchanged|rejected generation=<n>`
cùng gauge tổng `tunnello_cert_generation`, gauge theo từng slot
`tunnello_cert_slot_generation{slot}` (lab.17 lane B; slot tên miền
riêng đánh số theo thứ tự cấu hình, không bao giờ theo tên miền,
trần cardinality cứng) + counter `tunnello_cert_reloads_total`. Gia hạn là export cặp mới rồi SIGHUP
(không SIGHUP thì broker tự nhận trong tối đa hai chu kỳ poll),
không restart, kết nối đang mở không bị cắt. Chưa có control
socket. Tài liệu này là điều kiện vận hành
cho BLOCK **B3** (Wave 0 `03-security-legal.md` mục 4 + mục 10):
DNS token toàn quyền zone nằm trên broker = mất domain.

## 1. Kiến trúc và bất biến an toàn

```text
systemd timer (user riêng `tunnello-acme`, hoặc root)
  └─ tunnello-acme ensure
       ├─ ACME directory (staging mặc định; production phải chọn tường minh)
       ├─ DNS provider API (Cloudflare/Porkbun) — chỉ TXT tại đúng 1 tên challenge
       ├─ state dir 0700: acme-account.json (0600), generations/<id>/ (0600),
       │                  current -> generations/<id> (symlink swap nguyên tử)
       └─ reload hook (chương trình cố định, không shell)
            └─ export cặp cert/key cho broker rồi SIGHUP;
               broker nạp nóng ngay + ack generation (lab.14),
               không SIGHUP thì poll file (lab.13)
broker (user riêng): chỉ đọc cặp cert/key đã export; thay file =
                     nạp nóng fail-closed, cặp lệch lúc khởi động
                     thì từ chối khởi động
```

Bất biến do code thực thi (có test):

- Order gồm đúng 2 identifier: `domain`, `*.domain`. Cả hai authorization
  DNS-01 dùng chung tên `_acme-challenge.<domain>` với 2 giá trị TXT khác
  nhau; code present **cả hai** rồi mới `set_ready`, cleanup theo record ID
  (không xoá theo tên — sẽ xoá nhầm giá trị của authorization kia).
- Provider bị khoá cứng (guard) vào **một** tên TXT trong **một** zone đã cấu
  hình. Không có API tạo A/MX/CNAME hay sửa tên khác, kể cả khi token về mặt
  kỹ thuật làm được.
- Secret chỉ từ biến môi trường hoặc file `0600`. Cờ kiểu `--token`,
  `--api-key`, `--secret` trên argv bị từ chối (lộ qua `ps`/history).
  `Debug`/`Display`/lỗi/log không chứa giá trị secret; lỗi provider chỉ gồm
  HTTP status + mã lỗi, không echo body tự do của provider.
- Cert mới được kiểm tra trước khi cài: SAN phủ `domain` + `*.domain`, còn
  hạn, cặp cert/key khớp (rustls kiểm). Hỏng/hết hạn/sai SAN → **không cài,
  không gọi reload hook** (fail-closed).
- Cài đặt nguyên tử theo generation + symlink `current` swap bằng
  `rename(2)`; cert/key luôn mode `0600`, state dir `0700`, fsync file + thư
  mục. Broker không bao giờ thấy cặp cert/key dở dang hoặc lệch nhau.
- Reload hook chạy **sau** khi swap; hook lỗi thì marker `reload-pending`
  còn lại và lần `ensure` sau chỉ retry hook (không cấp lại cert, không tốn
  rate limit CA). Ở trạng thái hiện tại hook là export cặp cert/key
  (`packaging/acme-export-cert.sh`): hook export xong gửi SIGHUP
  cho broker (lab.14) để nạp nóng ngay + nhận ack generation trong
  log/metrics; không SIGHUP thì broker poll file export (mặc định
  30 giây, ứng viên ổn định qua hai lần poll) như lab.13. Cả hai
  đường đều qua kiểm parse/khớp key/còn hạn/SAN; ứng viên hỏng thì
  giữ cert cũ phục vụ và báo lỗi log/doctor/metrics.
- Gia hạn: mặc định khi còn < 30 ngày, cảnh báo khi còn < 45 ngày
  (`expiry_warning` + `doctor`). Cảnh báo chỉ là dòng `warning:`
  trên stderr/log — chưa email/webhook, và `ensure` trong cửa sổ
  cảnh báo nhưng chưa tới hạn gia hạn vẫn exit `0`, nên monitoring
  phải đọc stderr/log hoặc chạy `doctor` định kỳ chứ không chỉ
  nhìn exit code. Cảnh báo của `tunnello-acme` chỉ cho cert
  wildcard ACME; phía broker, từ lab.13 mọi listener TLS (gồm
  cert tên miền riêng) có cảnh báo hết hạn 45/14/3 ngày qua
  doctor/metrics/health/dashboard/log (xem
  [custom-domain.md](custom-domain.md)). Retry trong
  một lần chạy: tối đa 3 lần, exponential backoff + full jitter;
  lỗi auth/guard/config fail-fast không retry. Cert còn hạn mà gia
  hạn lỗi → vẫn phục vụ cert cũ, outcome `RenewalFailedButValid`,
  CLI exit `3` để monitoring báo động.
- Directory mặc định là **staging**; production phải ghi
  `--directory production` tường minh, và bị từ chối với domain
  reserved/example. Account staging ≠ production: dùng `--state-dir` riêng
  cho mỗi directory (code từ chối dùng lẫn).

## 2. B3 — token hẹp nhất: sự thật về Cloudflare/Porkbun

Kiểm tra tài liệu chính thức ngày **2026-12-26** (nguồn ở mục 8):

| Provider | Phạm vi hẹp nhất tài liệu chính thức cho phép | Hẹp tới 1 record `_acme-challenge` TXT? |
|---|---|---|
| Cloudflare | API token, 1 Zone policy, quyền `Zone → DNS → Edit`, Include → Specific zone (1 zone), tuỳ chọn lọc IP client + hạn token | **Không.** `DNS Edit` là CRUD mọi record trong zone đó. Không thấy cơ chế giới hạn theo tên record/loại record trong tài liệu đã kiểm |
| Porkbun | API key + secret key, Permissions: Full / Read-only / Manage-no-purchases / **custom**, giới hạn theo domain + IP, bật API Access theo từng domain | **Không chứng minh được.** Tài liệu chính thức không mô tả custom permissions hẹp tới record/loại record; không được giả định nó hẹp hơn mức "quản lý DNS của domain được phép" |

Kết luận B3:

- **BLOCK phát hành** nếu token có quyền sửa zone chính (zone chứa A/MX của
  dịch vụ thật) và nằm trên cùng máy/broker. Token lộ = sửa được mọi record
  của zone đó, bất kể code guard ở mục 1 (guard chỉ chặn code của ta, không
  chặn kẻ đã lấy được token).
- Cách gỡ BLOCK theo thứ tự ưu tiên:
  1. **Uỷ quyền challenge sang zone riêng (khuyến nghị).** Ở zone chính tạo
     một lần, bằng tay:
     `_acme-challenge.<domain> CNAME _acme-challenge.<challenge-zone>`
     (Let's Encrypt đi theo CNAME/NS khi tra TXT — nguồn mục 8). Token chỉ
     có quyền ở `<challenge-zone>` (domain/zone riêng chỉ dùng cho ACME,
     không chứa record dịch vụ nào). Token lộ chỉ phá được zone challenge,
     không chiếm được domain chính. Chạy với
     `--challenge-name _acme-challenge.<challenge-zone> --zone <challenge-zone>`.
  2. Uỷ quyền NS một subdomain (ví dụ `acme.<domain>`) sang tài khoản DNS
     riêng, token chỉ ở tài khoản/zone đó; challenge name nằm trong đó.
  3. Nếu operator vẫn dùng zone chính: phải ghi nhận rủi ro bằng văn bản
     (token = toàn quyền DNS của zone), token chỉ trong tiến trình ACME tách
     quyền + lọc IP + xoay token định kỳ. Đây là **chấp nhận rủi ro**, không
     phải gỡ BLOCK.
- Porkbun: nếu giao diện custom permissions không loại trừ được mua
  domain/đổi nameserver/quản lý domain (kiểm tra trực tiếp khi tạo key, tài
  liệu không khẳng định), thì **BLOCK dùng key Porkbun cho zone chính**;
  chỉ dùng với domain challenge uỷ quyền riêng + giới hạn IP + giới hạn đúng
  1 domain đó. Không bật "Opt In All Domains".

## 3. Tạo token hẹp — Cloudflare

Theo tài liệu chính thức Cloudflare (mục 8), cập nhật 2026-12-18:

1. Dashboard → profile icon → Settings → User settings → API credentials →
   API tokens (user token) hoặc Account settings → Access management →
   Account API tokens (account token cho dịch vụ; chọn loại mà endpoint DNS
   hỗ trợ). **Không dùng Global API Key.**
2. Create token → Start from scratch → Zone policy.
3. Quyền duy nhất: `Zone → DNS → Edit`. Không thêm quyền Account/User nào.
4. Zone Resources: Include → Specific zone → chọn **đúng challenge zone**
   (mục 2). Không chọn All zones.
5. Tuỳ chọn khuyến nghị: Client IP address filtering = IP egress của VPS;
   đặt hạn token và lịch xoay token trước khi hết hạn.
6. Continue to summary → kiểm tra summary chỉ có 1 quyền + 1 zone → Create
   token. Secret chỉ hiện một lần; đưa thẳng vào file `0600` của user ACME
   hoặc secret store của systemd (`LoadCredential`), không dán vào chat/repo.
7. Lấy Zone ID của challenge zone trong dashboard (Overview → API) cho
   `--zone-id`. Zone ID không phải secret.

## 4. Tạo key hẹp — Porkbun

Theo Porkbun Knowledge Base chính thức (mục 8), cập nhật 2026-10-08:

1. Đăng nhập → ACCOUNT → API Access → đặt tên key (ví dụ
   `tunnello-acme-challenge`), chọn **Permissions = custom** và chỉ tick
   quyền DNS tạo/xoá/đọc record nếu giao diện liệt kê; nếu không loại trừ
   được quyền mua/quản lý domain thì áp dụng BLOCK ở mục 2.
2. Giới hạn key vào **đúng 1 domain** (challenge domain uỷ quyền) và IP của
   VPS nếu giao diện cho phép. Create API Key; lưu cả API Key (`pk1_…`) và
   Secret Key (`sk1_…`, chỉ hiện một lần) vào file `0600`/secret store.
3. ACCOUNT → Domain Management → Details của challenge domain → bật
   **API Access** cho riêng domain đó. **Không** bật "Opt In All Domains".
4. API host hiện tại là `https://api.porkbun.com/api/json/v3` (đổi từ 2025);
   code đã dùng host này, auth bằng header `X-API-Key`/`X-Secret-API-Key`
   (không để secret trong body/log).

Lưu ý TTL: Porkbun TTL tối thiểu 600 giây; `--propagation-secs` nên ≥ 60 và
kiểm chứng thực tế trên domain staging của operator trước khi lên production.

## 5. Vận hành

Ví dụ (staging trước, domain ví dụ; thay bằng domain thật của operator khi
đã sẵn sàng và chỉ khi đó mới đổi `--directory production`):

```sh
# Token trong file 0600 của user ACME, không bao giờ trên argv:
sudo -u tunnello-acme tunnello-acme doctor \
  --domain example.com --provider cloudflare \
  --zone acme.example.net --zone-id <zone-id> \
  --challenge-name _acme-challenge.acme.example.net \
  --state-dir /var/lib/tunnello-acme \
  --dns-token-file /etc/tunnello-acme/dns-token

sudo -u tunnello-acme tunnello-acme ensure \
  --domain example.com --provider cloudflare \
  --zone acme.example.net --zone-id <zone-id> \
  --challenge-name _acme-challenge.acme.example.net \
  --state-dir /var/lib/tunnello-acme \
  --dns-token-file /etc/tunnello-acme/dns-token \
  --contact ops@example.com \
  --reload-program /opt/tunnello/current/packaging/acme-export-cert.sh
```

Hook export ở trên chép cặp cert/key sang thư mục broker đọc
được; đặt `TUNNELLO_BROKER_RELOAD=1` thì hook tự gửi reload
(SIGHUP) sau khi export xong (lab.14, hoặc operator tự
`systemctl reload tunnello-broker` — unit mẫu có
`ExecReload=/bin/kill -HUP $MAINPID`) để nạp nóng ngay và đọc ack
`SIGHUP cert reload ack: ... generation=<n>` trong log, hoặc theo
dõi gauge `tunnello_cert_generation` tăng (ứng viên hỏng thì
counter `tunnello_cert_reloads_total{result="failed"}` tăng, cert
cũ vẫn phục vụ). Không SIGHUP thì broker vẫn poll thư mục đó
(mặc định 30 giây, tối đa hai chu kỳ poll sau export) như lab.13.
Không cần restart sau gia hạn ở cả hai đường.

Từ lab.15 hook tự đọc ack khi operator opt-in
`TUNNELLO_BROKER_RELOAD_ACK_URL=http://127.0.0.1:<admin-port>/metrics`
(kèm `TUNNELLO_BROKER_RELOAD=1`, đặt trong `/etc/tunnello/acme.env`):
hook scrape gauge `tunnello_cert_generation` **trước khi** export
(để cả swap do poll 30 giây cũng tính là ack), gửi reload, rồi chờ
generation tăng mới exit `0`. Hết
`TUNNELLO_BROKER_RELOAD_ACK_TIMEOUT_SECS` (mặc định 10, trần 20 vì
`tunnello-acme` giết hook sau 30 giây cố định) mà generation không
tăng, `systemctl reload` lỗi, hoặc scrape baseline lỗi đều exit
khác `0` kèm thông báo rõ — hook không tuyên bố cặp mới đang phục
vụ khi chưa thấy generation nhúc nhích; baseline lỗi vẫn export +
reload (gia hạn không kẹt vì metrics sập) nhưng báo `UNVERIFIED`.
Giới hạn nói thẳng: `/metrics` chỉ miễn session cho peer loopback
và không có token auth, nên URL ack bắt buộc host loopback
(`127.0.0.1`/`[::1]`/`localhost`, cần `--admin-bind` loopback và
`curl` trong PATH của user ACME); hook vẫn scrape gauge **tổng mọi
slot** nên reload đồng thời của slot khác có thể làm generation
tăng thay slot export (counter `failed` tăng kèm sẽ được cảnh báo;
từ lab.17 lane B operator/Prometheus đọc được gauge per-slot
`tunnello_cert_slot_generation{slot}` để chắc chắn đúng slot, và
ack log cũng phân biệt `https-custom-<chỉ số>`, nhưng hook chưa
chuyển sang scrape per-slot); export lại đúng cặp đang phục vụ
(unchanged) không làm generation tăng nên ack sẽ timeout — đó là
fail-closed có chủ đích, kiểm ack log thấy `unchanged` thì cặp đã
phục vụ sẵn; broker restart giữa cửa sổ ack có thể báo
`UNVERIFIED`/timeout dù cặp mới đã nạp lúc khởi động. Hook exit
khác `0` thì marker `reload-pending` phía ACME giữ nguyên và lần
`ensure` sau chạy lại hook.

- Chạy `ensure` bằng systemd timer mỗi 12 giờ (unit mẫu ở
  `packaging/systemd/`, xem [install.md](install.md)). Exit code:
  `doctor` `0` khoẻ (kể cả khi có cảnh báo hết hạn < 45 ngày trên
  stderr) / `1` unhealthy (cert hết hạn/sai SAN/loose
  permissions/thiếu secret); `ensure`/`renew` `0` xong, `3` gia
  hạn lỗi nhưng cert cũ còn hạn, `1` lỗi khác; `2` lỗi cấu hình/
  tham số cho mọi lệnh.
- Lần đầu: staging → kiểm tra `doctor` (cảnh báo staging là đúng) → state dir
  riêng cho production → `--directory production` → `doctor` lại.
- CAA: khuyến nghị đặt CAA ở domain chính giới hạn CA được cấp (ví dụ chỉ
  `letsencrypt.org`, gồm `issuewild` nếu dùng) — operator tự đặt, code không
  sửa CAA.
- Xoay token: tạo token mới hẹp tương tự → thay file/env → `doctor` →
  `ensure` (hoặc `renew` để ép kiểm chứng) → thu hồi token cũ ở provider.
  Nghi lộ token: thu hồi ở provider **trước**, rồi mới điều tra.
- ACME account key nằm trong `acme-account.json` (`0600`); mất file này thì
  tạo account mới được (không mất cert đang chạy), nhưng phải sao lưu cùng
  chính sách với state dir. Không đưa file này cho broker/dashboard.
- Sao lưu vận hành ACME gồm: state dir + file dns-token riêng
  (`/etc/tunnello-acme/dns-token`, `0600`, ngoài state) — với Porkbun là
  **cả hai** file `--porkbun-key-file` + `--porkbun-secret-file` (`0600`)
  hoặc secret store tương ứng. Thiếu các file này thì khôi phục không gia
  hạn được cert; mã hoá bản sao lưu, giữ offline (danh sách đầy đủ:
  [install.md](install.md)).

### Broker đọc key `0600` thế nào (quyết định đóng gói — Track B)

Key giữ mode `0600` theo yêu cầu. Nếu broker chạy user khác user ACME, chọn
một trong các cách sau và ghi rõ trong đóng gói; **không** nới mode key thành
`0644`/`0640` lặng lẽ:

1. Broker khởi động bằng root, đọc cert/key rồi drop privileges (phổ biến
   cho cổng 443), hoặc
2. ACL POSIX cấp quyền đọc cho đúng user broker trên generation dir + key
   (mode hiển thị vẫn `0600`; kiểm chứng `doctor` không báo fail do mask ACL
   trên hệ thống đích), hoặc
3. ACME chạy root qua timer và `chown` generation cho user broker, state
   account/token vẫn root-only.

Chạy ACME và broker **cùng một uid** làm yếu tách quyền (broker bị chiếm thì
đọc được cả token/account file `0600` cùng uid) — chỉ chấp nhận nếu ghi nhận
rủi ro; mặc định yêu cầu uid khác nhau.

### Hợp đồng reload cho broker (SIGHUP đã triển khai lab.14 lane A)

- Broker nhận SIGHUP từ hook (sau khi hook export xong cả hai
  rename), đọc lại mọi cặp cert/key đã cấu hình, kiểm tra
  parse/khớp key/còn hạn/SAN, rồi swap trong bộ nhớ cho bắt tay
  mới. SIGHUP bỏ qua chờ ổn định hai poll (tín hiệu nghĩa là hook
  đã ghi xong); mọi kiểm tra còn lại giống hệt đường poll.
- Ack quan sát được, mỗi tín hiệu đúng một kết cục cho mỗi slot:
  dòng log `SIGHUP cert reload ack: <slot>=reloaded|unchanged|rejected generation=<n>`
  (slot là `ws`/`https-default`/`https-custom-<chỉ số cấu hình>`/
  `admin`, không hostname), generation mỗi slot bắt đầu 1 và +1 mỗi
  lần swap thành công, gauge `tunnello_cert_generation` (tổng) +
  `tunnello_cert_slot_generation{slot}` (từng slot, lab.17 lane B),
  counter `tunnello_cert_reloads_total{result}`, doctor/dashboard
  nêu lỗi nạp gần nhất. Từ lab.15 hook tự thực hiện hợp đồng này
  khi opt-in `TUNNELLO_BROKER_RELOAD_ACK_URL` (loopback `/metrics`):
  ghi generation trước khi export, gửi SIGHUP, chờ generation tăng
  = cặp mới đang phục vụ mới exit `0`; counter `failed` tăng mà
  generation không tăng tới timeout = ứng viên bị từ chối/unchanged,
  exit khác `0` (marker `reload-pending` phía ACME vẫn là cơ chế
  retry của hook). Không opt-in thì hành vi lab.14 giữ nguyên: hook
  chỉ yêu cầu reload và nói rõ ack chưa được xác minh.
- Reload lỗi → giữ cert cũ phục vụ, log lỗi không chứa key/token.
  Gửi SIGHUP lại trên cùng file hỏng được đếm lại (mỗi tín hiệu một
  ack); đường poll vẫn không đếm lặp cùng file hỏng giữa các tín
  hiệu. SIGHUP không bao giờ tắt broker.
- Kết nối đang mở không bị cắt khi swap; handshake mới dùng cert mới.
- Slot ws/admin không có kỳ vọng SAN mặc định; operator lặp
  `--tls-expected-name <host>` / `--admin-tls-expected-name <host>`
  với tên máy khách/operator thật sự gọi tới thì ứng viên gia hạn
  mà SAN không phủ tên đó (khớp đúng hoặc wildcard một nhãn) bị từ
  chối fail-closed giữ cert cũ (lab.17 lane B); cấu hình tên kỳ
  vọng mà thiếu cặp TLS tương ứng thì broker từ chối khởi động.
- Chưa có control socket; hook nhận
  `TUNNELLO_CERT_PATH`/`TUNNELLO_KEY_PATH` qua environment, không
  có secret nào trong hook/argv/env của hook; ack lab.15 đọc
  `/metrics` loopback (không token, URL không bao giờ vào log).

Trạng thái lab.13: listener HTTPS khách truy cập
(`--https-bind/--https-tls-cert/--https-tls-key`, xem
[custom-domain.md](custom-domain.md) mục TLS theo SNI) tiêu thụ cặp
wildcard đã export làm chứng chỉ mặc định theo SNI. Broker nạp nóng
phía mình bằng cách poll file cert/key (mặc định 30 giây, ứng viên
phải ổn định qua hai lần poll để không đọc cặp lệch nhịp khi hook ghi
hai rename), kiểm parse/khớp key/còn hạn/SAN rồi swap trong bộ nhớ
cho bắt tay mới, kết nối đang mở không bị cắt; ứng viên
hỏng/hết hạn/lệch key/sai SAN bị từ chối và cert cũ vẫn phục vụ, lỗi
hiện ở log/doctor/metrics/dashboard, cảnh báo hết hạn 45/14/3 ngày.
Lab.14 lane A thêm SIGHUP + ack generation như hợp đồng trên
(test tiến trình broker thật + `kill -HUP` loopback, CA test);
chưa có control socket, marker `reload-pending` vẫn là cơ chế
retry phía ACME.

## 6. `doctor` kiểm tra gì

Config + directory (staging/custom = WARN), tư thế uỷ quyền B3 (chưa uỷ
quyền = WARN), guard provider khớp challenge name, secret source tồn tại +
file `0600` (không in giá trị), state dir `0700`, account file `0600`, cert
tồn tại/SAN/cặp key/hạn (hết hạn = FAIL), key `0600`, reload-pending = WARN.
`doctor` chỉ đọc, không gọi DNS/CA.

## 7. Chưa chứng minh

- Pebble local **đã chạy PASS** (đợt phát hành lab, 2026-12-26):
  `scripts/pebble-lab.sh` dựng Pebble + pebble-challtestsrv (podman, loopback,
  CA lab tự sinh, domain lab `tunnello-lab.example.com`, không credential
  thật) và `tunnello-acme ensure --provider challtestsrv
  --directory https://localhost:14000/dir --directory-ca-file <lab-ca>`
  cấp cert SAN `tunnello-lab.example.com` + `*.tunnello-lab.example.com`
  qua DNS-01, chain verify với Pebble issuer root, `doctor` healthy.
  Provider `challtestsrv` và `--directory-ca-file` bị khoá cứng lab:
  chỉ custom directory loopback + management URL `http://` loopback,
  từ chối với staging/production (exit 2). Cert Pebble không được tin
  công khai. Chưa chạy ACME production hay staging thật: trước phát
  hành vẫn phải chạy Let's Encrypt staging trên domain thật của
  operator với token hẹp + uỷ quyền, rồi mới production.
- Chưa kiểm chứng thực tế thời gian propagation của Cloudflare/Porkbun và
  custom-permissions granularity của Porkbun trên giao diện thật.
  `--propagation-secs` mặc định 30 là giá trị khởi điểm, không phải số đo.
- Đóng gói/systemd đã có ở tầng file mẫu (Track B, xem `docs/install.md`):
  unit hardened riêng cho broker (`User=tunnello`), client
  (`DynamicUser`, token qua `LoadCredential`) và ACME oneshot + timer 12 giờ
  (`User=tunnello-acme`), cùng hook `packaging/acme-export-cert.sh`. Cách
  broker đọc cert/key đã chốt ở tầng đóng gói: hook export **chỉ**
  `fullchain.pem` + `privkey.pem` từ state ACME `0700`/file `0600` sang thư
  mục export riêng (owner `tunnello-acme`, group `tunnello`, `2750`, file
  `640`), broker mount read-only; DNS token/account credential không vào thư
  mục export và mode key gốc không bị nới lặng lẽ. Chưa chứng minh: cài
  systemd thật trên máy sạch (enable/start, `LoadCredential`, capability
  bind 443, tạo user thật) — mới có unit mẫu, copy vào sandbox trong test
  staging và `systemd-analyze verify` tư vấn.
- Reload cert khi broker đang chạy **đã có** phía broker từ lab.13
  (poll file + swap trong bộ nhớ, mục 5): gia hạn không cần restart,
  kết nối đang mở không bị cắt, ứng viên hỏng giữ cert cũ; SIGHUP
  + ack generation đã có ở lab.14 lane A (test tiến trình thật
  loopback). Chưa chứng minh với ACME thật trên máy
  production — bằng chứng hiện là test loopback với CA test.
- Giới hạn export (SL-4): hook ghi atomic **từng file** (temp-file + rename
  trong cùng thư mục), không atomic theo cặp cert+key. Nếu tiến trình/máy
  chết giữa hai lần rename, thư mục export có thể chứa cặp lệch (cert mới +
  key cũ hoặc ngược lại). Broker đang chạy vẫn giữ cặp cũ trong bộ nhớ nên
  không bị ảnh hưởng ngay; restart broker đúng lúc đó sẽ fail-closed (không
  nạp được cặp cert/key không khớp) thay vì phục vụ cert sai — operator
  chạy lại hook/ensure để export lại cặp khớp rồi mới restart.

## 8. Nguồn chính thức đã kiểm (2026-12-26)

- Cloudflare, *Create API token* (cập nhật 2026-12-18):
  https://developers.cloudflare.com/fundamentals/api/get-started/create-token
- Cloudflare, *DNS record types* / API DNS records:
  https://developers.cloudflare.com/dns/manage-dns-records/reference/dns-record-types
- Porkbun Knowledge Base, *Getting started with the Porkbun API* (cập nhật
  2026-10-08): https://kb.porkbun.com/article/190-getting-started-with-the-porkbun-api
- Let's Encrypt, *Challenge Types* (DNS-01, wildcard, CNAME/NS delegation,
  nhiều TXT cùng tên): https://letsencrypt.org/docs/challenge-types/
- instant-acme 0.8.6 (docs.rs): https://docs.rs/instant-acme/latest/instant_acme/enum.ChallengeType.html
