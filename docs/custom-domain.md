# Tên miền riêng của khách (custom domain)

Tên miền riêng cho phép khách dùng tên miền của chính họ (ví dụ
`shop.example.com`) thay cho địa chỉ slug của broker. Tính năng này
chỉ định tuyến khi **sở hữu đã được chứng minh bằng DNS** và chỉ tới
tunnel HTTP của **đúng token sở hữu**.

> **Trạng thái thật:** đây là bản triển khai đầu tiên, chưa đủ điều
> kiện production cho khách thật. Chứng chỉ ACME ở đây là **mô phỏng**
> (mock): không có CA nào được liên hệ, không có chứng chỉ thật nào
> được cấp cho tên miền riêng. Từ lab.12 broker kết thúc TLS theo
> SNI cho tên miền riêng bằng file chứng chỉ người vận hành tự cấp
> (mục "TLS theo SNI" dưới) — cấp/gia hạn tự động vẫn chưa có.
> Xem mục "Chưa làm / BLOCK" ở cuối.

## Cách hoạt động

1. Người vận hành (dashboard màn **Tên miền** hoặc CLI) đăng ký tên
   miền cho một token có phạm vi HTTP. Tên miền vào trạng thái
   `pending` kèm một mã thách thức (challenge) 128-bit.
2. Khách đăng một trong hai bản ghi DNS tại
   `_tunnello-verify.<tên miền>`:
   - **TXT**: giá trị `tunnello-verify=<challenge>`, hoặc
   - **CNAME**: trỏ tới `<challenge>.verify.<base-domain của broker>`.
3. Bấm **Xác minh** (dashboard) hoặc chạy `domain verify` (CLI).
   Broker tra DNS qua resolver trừu tượng hoá; khớp đúng thì tên miền
   thành `verified` và bắt đầu định tuyến, sai/thiếu thì `failed`
   kèm mã lỗi chung (`dns_mismatch`, `dns_not_found`, `dns_timeout`,
   `dns_error`, `dnssec_bogus`). Mỗi lần kiểm tra ghi trạng thái
   DNSSEC của câu trả lời (`authenticated`/`insecure`/`bogus`, xem
   mục DNSSEC) và hẹn lần kiểm chứng lại tự động kế tiếp.
4. Khách trỏ tên miền về broker (A/AAAA/CNAME theo hướng dẫn vận
   hành của đợt triển khai). Lưu lượng HTTP với `Host` đúng tên miền
   đã xác minh được chuyển tới phiên tunnel HTTP đang sống của token
   sở hữu. Tên miền con **không** thừa hưởng định tuyến: `www.` phải
   đăng ký và xác minh riêng.
5. Thu hồi tên miền (dashboard/CLI) đóng định tuyến ngay (dashboard)
   hoặc ở chu kỳ poll kế tiếp của broker (CLI, ≤0,5 giây). Thu hồi
   token cũng đóng mọi tên miền của token đó trong cùng một lần ghi.

Giữ bản ghi xác minh trên DNS: bấm **Kiểm tra lại** mà bản ghi đã bị
gỡ thì tên miền bị hạ xuống `failed` và đóng định tuyến ngay (kiểm
tra tay là quyết định của người vận hành, không có ân hạn). Đây là
chủ đích — tên miền đã chuyển chủ mà mất bằng chứng sở hữu thì không
còn được định tuyến.

## DNSSEC (khi resolver hỗ trợ)

Resolver hệ thống là stub resolver UDP tự viết: kiểm tra transaction
id, câu hỏi, con trỏ nén, và gửi EDNS0 **DO=1, CD=0** để yêu cầu
resolver đệ quy xác thực DNSSEC.

- **AD=1** → `authenticated`: resolver đã xác thực chuỗi tin cậy.
- **Thành công nhưng AD=0** → `insecure`: zone chưa ký DNSSEC, hoặc
  resolver không xác thực — từ phía broker không phân biệt được hai
  trường hợp này, nên không bao giờ ghi là authenticated. Bằng
  chứng vẫn được tính (đa số zone khách chưa ký), trạng thái được
  ghi lại để người vận hành/khách nhìn thấy.
- **SERVFAIL** mơ hồ (xác thực hỏng hay server hỏng) nên broker hỏi
  lại một lần với **CD=1** (tắt kiểm tra): CD=1 thành công thì xác
  thực là nguyên nhân → `bogus`, **fail-closed** — câu trả lời CD=1
  bị bỏ đi, không bao giờ tính là bằng chứng; CD=1 cũng hỏng thì là
  lỗi server chung (`dns_error`). Bogus áp dụng cả cho xác minh sở
  hữu lẫn ACME DNS-01 mô phỏng.
- Chuỗi CNAME khi tra TXT lấy trạng thái yếu nhất của các bước nhảy.

Giới hạn trung thực: đây là mô hình stub resolver — broker tin
resolver đệ quy được cấu hình và đường mạng tới nó. Kẻ tấn công trên
đường mạng vẫn có thể giả AD bit; chưa có xác thực chuỗi tin cậy cục
bộ, chưa DoH/DoT, chưa fallback TCP khi câu trả lời bị cắt (TC là
lỗi, không đọc một phần). Xem BLOCK ở cuối.

## Kiểm chứng lại tự động (re-verify)

Tên miền `verified` được kiểm chứng lại tự động, không cần người
vận hành bấm:

- **Lịch**: sau mỗi lần chứng minh thành công, hẹn kiểm tra lại sau
  **24 giờ ± jitter 10%** (jitter suy ra xác định từ tên miền nên
  các tên miền không dồn vào cùng một giây, lịch tái lập được).
  Broker đang chạy quét mỗi 60 giây (`--domain-reverify-tick-secs`
  chỉnh, `--no-domain-reverify` tắt kèm cảnh báo — tắt là mở lại lỗ
  tên miền chuyển chủ vẫn định tuyến). `domain reverify-due` chạy
  một lượt quét bằng tay (cron/người vận hành), in số đếm, không in
  tên miền khách.
- **Mất bằng chứng** (`dns_mismatch`/`dns_not_found`): bắt đầu **ân
  hạn 72 giờ** — định tuyến vẫn mở, thử lại với backoff 1h→2h→4h→…
  trần 12h (+jitter), audit `domain_reverify_grace` + cảnh báo log
  (số đếm). Hết ân hạn mà bằng chứng chưa trở lại → **đóng băng
  định tuyến** ở lượt quét đầu tiên sau khi hết ân hạn (chậm nhất
  một khoảng backoff, ≤12 giờ + tick) (`routing_frozen_at`, audit
  `domain_routing_frozen`): trạng thái vẫn `verified` nên token
  khác vẫn không chiếm được, nhưng không lưu lượng nào định tuyến
  nữa. Bằng chứng trở lại bất kỳ lúc nào (tự động hoặc bấm tay) thì
  gỡ ân hạn/đóng băng và hẹn lịch mới.
- **Bogus**: đóng băng định tuyến **ngay**, không ân hạn định tuyến
  trên câu trả lời xác thực hỏng (audit `domain_reverify_bogus`).
- **Lỗi tạm thời** (`dns_timeout`/`dns_error`): chỉ backoff thử lại,
  không bắt đầu và không kéo dài ân hạn; nhưng ân hạn đã hết trong
  lúc resolver không tới được thì vẫn đóng băng — không chứng minh
  lại được trong thời hạn thì không định tuyến.
- **Chống race**: lượt quét nhận tên miền bằng lease có hạn trong
  một transaction `BEGIN IMMEDIATE` (broker ngang hàng/CLI thấy lease
  còn sống thì bỏ qua; worker chết thì lease hết hạn và được thử
  lại). Kết quả chỉ áp dụng khi `(domain, token, challenge, chủ
  lease)` còn nguyên và chưa thu hồi — thu hồi/đăng ký lại/xác minh
  tay trong lúc đang tra DNS khiến kết quả cũ thành vô hiệu, không
  bao giờ hồi sinh định tuyến cho chủ cũ.
- Cảnh báo hiện có: audit log + log broker (số đếm) + trạng thái
  `grace_until`/`routing_frozen_at`/`dnssec_status` trong
  `domain list`. Chưa có email/webhook tới khách — xem BLOCK.

## Chống chiếm tên miền

- Tên miền đã `verified` — kể cả đang ân hạn hay đã đóng băng định
  tuyến vì mất bằng chứng — (hoặc đang `pending`/`failed` chưa quá
  7 ngày) của token khác **không đăng ký lại được**. Đăng ký chạy trong
  một transaction `BEGIN IMMEDIATE` của SQLite nên hai tiến trình đua
  nhau (CLI và dashboard, hai broker cùng DB) chỉ có đúng một người
  thắng.
- Claim `pending`/`failed` bỏ quên quá 7 ngày có thể bị token khác
  đăng ký lại (chống giữ chỗ), luôn với challenge mới — bản ghi DNS
  cũ của chủ trước không xác minh được claim mới.
- Tên miền đã thu hồi bị đóng băng 30 ngày đối với token khác. Cùng
  token đăng ký lại được ngay nhưng phải xác minh lại từ đầu.
- Mọi thao tác (xác minh/thu hồi/ACME) đều theo phạm vi token: token
  khác gọi vào chỉ nhận lỗi "thuộc token khác", không đổi được gì.
- Token phải đang hoạt động và có phạm vi HTTP; mỗi token tối đa 10
  tên miền đang hoạt động.
- Tên miền dành riêng/nội bộ bị từ chối khi đăng ký: base domain của
  broker (cả tên miền con và tên miền cha của nó), `localhost`,
  `.local`, `.internal`, `.intranet`, `.corp`, `.home`, `.lan`,
  `.onion`, `.example`, `.test`, `.invalid`, `.alt`, `.arpa`, địa chỉ
  IP, wildcard, gạch dưới, tên chưa punycode (`xn--…` thì được).
  Không gian base domain không bao giờ định tuyến kiểu tên miền
  riêng, kể cả khi có dòng dữ liệu bị chèn tay vào DB.
- Định tuyến khớp `Host` đã chuẩn hoá đúng từng ký tự: hoa/thường,
  cổng và dấu chấm cuối được chuẩn hoá; `Host` trùng, authority của
  request-target tuyệt đối không khớp `Host`, userinfo (`@`), cổng
  rác, `X-Forwarded-Host` giả mạo đều không định tuyến được. Mọi
  trường hợp "không có tunnel" trả cùng một 404 chung.

## CLI

```sh
tunnello-broker domain add    --db <sqlite> --token <id> [--method txt|cname] \
                              [--base-domain <domain>] shop.example.com
tunnello-broker domain verify --db <sqlite> --token <id> \
                              [--base-domain <domain>] [--dns-server <ip:port>] \
                              shop.example.com
tunnello-broker domain list   --db <sqlite> [--token <id>] [--include-revoked] [--json]
tunnello-broker domain remove --db <sqlite> --token <id> shop.example.com
tunnello-broker domain reverify-due --db <sqlite> \
                              [--base-domain <domain>] [--dns-server <ip:port>] \
                              [--limit <n>] [--json]
```

Truyền `--base-domain` giống hệt lệnh `serve` (mặc định `localhost`).
`--dns-server` chỉ để staging/kiểm thử với máy chủ DNS riêng; mặc
định resolver đọc nameserver đầu tiên trong `/etc/resolv.conf`.

Dashboard: màn **Tên miền** — thêm/xác minh/kiểm tra lại/thu hồi
(xác nhận 2 bước) và ACME mô phỏng. Cần store SQLite (`--db`); store
JSON cũ không có chỗ giữ trạng thái tên miền và giao diện nói rõ điều
đó.

## ACME: mô phỏng, chưa phải chứng chỉ thật

- `domain acme-begin --mock [--challenge http-01|dns-01]` và nút
  tương ứng trên dashboard bắt đầu một thử thách **mô phỏng** cho tên
  miền đã xác minh. Thiếu cờ `--mock` thì CLI từ chối — để không ai
  nhầm là đã cấp chứng chỉ thật.
- HTTP-01: broker phục vụ `/.well-known/acme-challenge/<token>` chỉ
  khi `Host` đúng tên miền đã gắn thử thách và thử thách chưa hết hạn
  (1 giờ); host khác nhận 404 chung.
- DNS-01: kiểm tra TXT `_acme-challenge.<tên miền>` qua resolver.
- Hoàn tất thành công đóng dấu `issued_mock` kèm hạn mô phỏng 90
  ngày. **Không có chứng chỉ nào tồn tại**, không CA nào được liên
  hệ, khóa riêng không được sinh. Hoàn tất HTTP-01 qua CLI/dashboard
  trong bản này thất bại trung thực khi chưa gắn fetcher kiểm chứng
  (bản này không tự truy vấn tên miền thật của khách).
- Pebble (CA thử nghiệm cục bộ) đã chạy PASS cho ACME wildcard
  của broker ([acme.md](acme.md) mục 7), nhưng **chưa** cấp chứng
  chỉ cho tên miền riêng; với tên miền riêng, đường mock ở trên là
  bằng chứng duy nhất hiện có.

## TLS theo SNI (lab.12, file chứng chỉ người vận hành cấp)

Listener HTTPS khách truy cập là tuỳ chọn, tắt mặc định:

```sh
tunnello-broker serve --db <sqlite> --base-domain <domain> \
  --https-bind 0.0.0.0:443 \
  --https-tls-cert <fullchain.pem> --https-tls-key <privkey.pem> \
  --custom-domain-tls shop.example.com=<cert.pem>:<key.pem> \
  [--custom-domain-tls <domain>=<cert.pem>:<key.pem>]...
```

- Cặp mặc định phải phủ `<domain>` + `*.<domain>` (cặp wildcard
  ACME ở [acme.md](acme.md)); chỉ trình cho apex và tên slug một
  nhãn dưới base domain. Slug không tồn tại vẫn bắt tay TLS được
  rồi nhận 404 chung như apex — không lộ slug nào tồn tại.
- Mỗi tên miền riêng một cặp file riêng. Chứng chỉ chỉ được trình
  khi tên miền đang `verified`, không bị đóng băng định tuyến, và
  token sở hữu còn hoạt động có phạm vi HTTP — cùng cổng kiểm tra
  với định tuyến HTTP. Chưa xác minh/thu hồi/đóng băng/token chết,
  tên miền con của tên miền riêng, SNI lạ, SNI nhiều nhãn dưới base
  domain, hoặc không có SNI: **bắt tay TLS bị huỷ**, không trình
  chứng chỉ dự phòng của tenant khác hay wildcard.
- `Host` phải khớp đúng tên SNI (đã chuẩn hoá hoa/thường + dấu
  chấm cuối); lệch nhau nhận cùng 404 chung như host lạ. Ghép SNI
  của tenant này với `Host` của tenant khác không định tuyến được.
  Origin nhận `X-Forwarded-Proto: https`.
- Cặp cert/key lệch, trùng tên miền, tên dành riêng, hoặc chồng
  lấn base domain đều từ chối khởi động. Gia hạn = thay file
  cert/key, broker **nạp nóng không restart** (lab.13, poll mặc định
  30 giây, ứng viên ổn định qua hai lần poll): ứng viên phải parse
  được, khớp key, còn hạn và SAN phủ đúng tên miền mới được swap cho
  bắt tay mới; hỏng/hết hạn/lệch key/sai SAN thì giữ chứng chỉ cũ
  phục vụ, ghi log + doctor/metrics báo lỗi nạp, kết nối đang mở
  không bị cắt. Gửi SIGHUP sau khi thay file (lab.14) thì nạp ngay
  không chờ poll và ack `generation` trong log/metrics. SAN phải nêu **đúng tên miền**: chứng chỉ wildcard
  của domain cha (`*.example.com` cho `shop.example.com`) bị từ
  chối chủ đích — kiểm tra đúng tên là bằng chứng khoá chỉ thuộc
  phạm vi một tenant, broker không chứng minh quyền sở hữu domain
  cha. Mỗi slot (ws/https mặc định/từng tên miền riêng/admin) nạp
  độc lập: một slot hỏng không ảnh hưởng slot khác. Lỗi nạp ghi
  theo loại cố định + nhãn slot, không chứa đường dẫn file hay nội
  dung file.
  Sau khi thay file, kiểm chứng bắt tay HTTPS với SNI
  đúng tên miền trình cert mới còn hạn và SNI lạ vẫn bị huỷ bắt tay.
  Cảnh báo hết hạn ở ngưỡng 45/14/3 ngày qua doctor, `/metrics`,
  health, dashboard và log broker. Broker không tự cấp/gia hạn
  chứng chỉ — việc đó thuộc ACME/operator; sao lưu file cert/key
  (key mode 600) cùng bản sao lưu hệ thống — mất file là broker
  không tự cấp lại được. Chứng chỉ hết hạn bị client kiểm chứng từ
  chối ở bắt tay.
- Bằng chứng lab.12: ma trận SNI 10 ca trên broker thật loopback
  với CA test + tên giả (`tunnels.test`, `*.example.com`), không
  ACME/DNS/token thật — `crates/tunnello-broker/tests/sni_matrix.rs`
  (4 test). Chưa chứng minh: chứng chỉ thật (LE staging/production),
  DNS thật trỏ về broker, trình duyệt/thiết bị thật, SNI production.

## Nhật ký và riêng tư

Sự kiện `domain_register`, `domain_verify_ok`, `domain_verify_fail`,
`domain_revoke`, `domain_acme_begin`, `domain_acme_issued_mock`,
`domain_acme_failed`, `domain_reverify_ok`, `domain_reverify_grace`,
`domain_reverify_bogus`, `domain_reverify_transient`,
`domain_routing_frozen` được ghi vào audit log chỉ với
method/trạng thái/DNSSEC/mã lỗi chung/loại thử thách. Tên miền,
challenge và token không vào chi tiết audit (bộ lọc redact cũng chặn
các khóa `domain=`, `challenge=`, `host=` nếu ai đó lỡ ghi); log
broker của lượt quét tự động chỉ in số đếm.

## Chưa làm / BLOCK trước production

1. **Chứng chỉ thật + gia hạn tự động cho tên miền riêng vẫn BLOCK**: TLS
   theo SNI đã có từ lab.12 với file người vận hành tự cấp (mục
   trên; nạp nóng khi thay file + cảnh báo hết hạn 45/14/3 từ
   lab.13), nhưng ACME cho tên miền riêng vẫn là mock — chưa cấp/gia
   hạn tự động, chưa chứng chỉ LE staging/production, chưa
   DNS/trình duyệt thật. Không cấu hình
   `--https-*` thì tên miền riêng vẫn chỉ chạy HTTP thường.
2. **DNSSEC mới ở mức stub resolver**: đã có DO/CD/AD + bogus
   fail-closed khi resolver đệ quy hỗ trợ xác thực, nhưng broker
   tin resolver đó và đường mạng tới nó — chưa xác thực chuỗi tin
   cậy cục bộ, chưa DoH/DoT trong binary, chưa fallback TCP khi
   TC. Lab.6 đã diễn tập logic phân loại qua DoH tới resolver xác
   thực thật, nhưng binary chạy thật trên zone/resolver thật vẫn
   BLOCK. Zone chưa ký vẫn là `insecure` và vẫn được tính bằng
   chứng như trước.
3. **Cảnh báo re-verify chưa tới khách**: ân hạn/đóng băng/bogus mới
   vào audit + log số đếm + `domain list`; chưa email/webhook, chưa
   hiển thị trạng thái ân hạn/đóng băng/DNSSEC trên dashboard (màn
   Tên miền chưa sửa trong đợt này), chưa diễn tập dài hạn trên
   staging thật.
4. **Cổng tự phục vụ mới ở staging**: cổng khách (`--portal`,
   mặc định tắt, lab.5–lab.8) đã cho khách tự quản lý tên miền của
   mình trong staging, nhưng mở cho khách thật vẫn BLOCK (chưa
   SMTP thật/điều khoản/thu tiền/pháp lý — xem [portal.md](portal.md));
   ngoài staging, đăng ký/xác minh vẫn qua người vận hành
   (dashboard/CLI).
5. **Nhiều broker cùng DB**: định tuyến đọc cache nạp từ DB (poll
   0,5 giây ở CLI serve), lease re-verify chống hai worker cùng
   kiểm tra một tên miền; chưa có cơ chế đẩy thay đổi tức thì giữa
   các broker, và chưa diễn tập hai broker thật cùng một DB.
6. Pentest nội bộ đã phủ SNI chéo tenant/đóng băng/thu hồi
   (lab.12) và DNSSEC/re-verify (lab.5–lab.6), nhưng chưa pentest
   độc lập bên ngoài cho bề mặt tên miền (DNS rebinding phía
   khách, chiếm đoạt sau khi tên miền hết hạn đăng ký ở nhà đăng
   ký, v.v.).
