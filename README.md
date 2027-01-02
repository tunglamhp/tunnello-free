<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/tunnello-lockup-dark.svg">
    <img src="assets/logo/tunnello-lockup-light.svg" alt="Tunnello" width="320">
  </picture>
</p>

# Tunnello

[Tiếng Việt](README.md) · [English](README.en.md) ·
[Bắt đầu 5 phút](docs/getting-started.md) · [FAQ](docs/faq.md) ·
[Bảo mật nói thẳng](docs/security-plain.md)

**Đưa dịch vụ chạy trên máy của bạn ra Internet qua một đường hầm
mã hoá, trên máy chủ do chính bạn kiểm soát.** Broker tự host trên
VPS của bạn; client từ máy nhà/văn phòng kết nối ra ngoài qua WSS
cổng 443; dịch vụ local có hostname ổn định `<slug>.<tên-miền>`
(HTTPS khi chứng chỉ đã cấu hình xong). Không mở cổng inbound trên
router, không cần IP tĩnh phía client.

> **Trạng thái: lab/preview `v0.1.0-lab.38`, chưa phát hành chính
> thức; hợp nhất lane F `74785e5` + lane D `178b3c1` + lane C
> `8922d81` lên main `73a1d0e`, CI 4/4 gồm ARM64 qemu,
> prerelease unsigned `v0.1.0-lab.38` 7 asset.**
> Kiểm chứng nội bộ:
> 701 test workspace (696 lab.37 + 5 test residual lane F/D; máy thật
> lamqt-ev vòng lab.38), từ lab.31 deadline sản xuất 10 giây
> của domain task đã đo qua HTTP thật (503 + Retry-After 5,
> `/healthz` 200 khi resolver treo, counter timeout tăng 1,
> hồi phục sau khi nhả), ACME-complete mock retry sau
> issued_mock hết hạn nhận lỗi nêu tên phải begin lại (không
> re-issue lặng; từ lab.32 row hỏng `cert_not_after = NULL`
> cũng nhận lỗi nêu tên thiếu validity phải begin lại, vẫn
> fail-closed, token khác không lộ trạng thái; từ lab.33
> đường đua completion đồng thời thắng rồi row thành NULL
> (`changed == 0`) có test động xác định riêng, đột biến gỡ
> kiểm tra ở nhánh đó đo đỏ đúng lỗi chung của nhánh; từ
> lab.34 biến thể expired ở cùng nhánh `changed == 0` cũng có
> test động xác định riêng, đột biến gỡ kiểm tra expired ở
> đúng nhánh đo đỏ lỗi chung của nhánh, không đổi code
> production; từ lab.35 biến thể revoked ở cùng nhánh cũng
> nhận lỗi nêu tên phải re-register/verify lại trước khi
> begin mới ở cả hai nhánh lỗi, token khác vẫn lỗi chung
> không lộ trạng thái revoked, test động xác định riêng đột
> biến gỡ kiểm tra ở đúng nhánh đo đỏ lỗi chung của nhánh; từ
> lab.36 biến thể failed của chính owner ở cùng nhánh cũng
> nhận lỗi nêu tên validation failed phải begin mới ở cả hai
> nhánh lỗi, token khác vẫn lỗi chung không lộ trạng thái
> failed/revoked của row người khác, hai test động xác định
> riêng đột biến gỡ kiểm tra failed ở đúng nhánh và gỡ
> token-scope đều đo đỏ; từ lab.37 token khác với row
> issued/expired/NULL/failed của người khác ở cùng nhánh
> cũng có test động xác định riêng từng trạng thái, vẫn lỗi
> chung riêng của nhánh không lộ trạng thái của row người
> khác, đột biến gỡ token-scope đo đỏ 0/5, không đổi code
> production ở lane D; từ lab.38 row đổi tay hai lần và row
> `challenge_pending` của token khác tại loser UPDATE cũng có
> test động xác định riêng vẫn lỗi chung không lộ trạng thái,
> loser đậu quá hạn challenge và proof stale sau re-begin
> không còn stamp issued (UPDATE cuối chỉ stamp đúng
> challenge đã check còn hạn, owner nhận lỗi nêu tên hết hạn
> phải begin lại, token khác vẫn lỗi chung; đo đỏ baseline
> 2/4, đột biến gỡ token-scope/acme_token đo đỏ, mock),
> audit từ chối đang ghi lúc shutdown được kế toán đúng ở
> quiescence và từ lab.32 đúng cả tại lúc shutdown return
> (hàng pending đếm dropped provisional, landing muộn chuyển
> đúng một lần sang written/coalesce, fail muộn ở lại dropped
> không đếm hai lần; hàng pending vẫn có thể landing sau
> return hoặc mất khi thoát ngay nhưng nay nằm trong kế toán)
> và slug claim
> đóng tại sweep nên admission xếp hàng sau store treo không
> landing claim/lease sau sweep; từ lab.34 admission đã claim
> trước sweep nhưng kẹt frozen-check sau claim cũng không
> landing lease sau sweep (kiểm claim còn sống trước lease,
> sweep chạy giữa kiểm và landing thì admission tự rollback
> lease ngay; đo đỏ baseline lease landing sau shutdown
> return 1 lần, sau vá 0; thoát tiến trình đúng khoảnh khắc
> landing vẫn bound bởi TTL/heartbeat-stale; từ lab.35
> cleanup bị cắt khi đang xếp hàng chờ admission gate không
> còn mất vĩnh viễn khi store hồi phục trong cửa sổ rescue
> 500 ms của shutdown — pha rescue landing lease/quota
> flush/`session_close` đúng một lần qua claim exactly-once,
> đo đỏ baseline leases=1/events=[session_open]/quota_active=1
> tại shutdown return, sau vá 0/[session_open, session_close]/0,
> đột biến gỡ rescue đo đỏ lại đúng số baseline; từ lab.36
> cleanup bị cắt trước khi qua chờ `session_open` settle
> cũng được rescue chờ open settle rồi claim landing đúng
> một lần trong cùng deadline 500 ms, đo đỏ baseline
> leases=1/events=[session_open]/quota_active=1 tại shutdown
> return và quiescence, sau vá
> 0/[session_open, session_close]/0, đột biến bỏ qua cleanup
> chưa settled đo đỏ lại đúng số baseline; từ lab.37
> cleanup chưa bắt đầu (session còn trong map lúc sweep)
> cũng được sweep claim exactly-once rồi đăng ký rescue
> landing lease/quota flush/`session_close` đúng một lần
> trong cùng deadline 500 ms, đo đỏ baseline
> leases=1/events=[session_open]/quota_active=1 tại shutdown
> return và quiescence, sau vá
> 0/[session_open, session_close]/0, đột biến bỏ đăng ký
> sweep đo đỏ lại đúng số baseline; từ lab.38 cleanup đã
> claim đăng ký rescue nguyên tử cùng claim nên rescue không
> thể đi qua cleanup đã claim mà chưa đăng ký, đo đỏ baseline
> leases=1/events=[session_open]/quota_active=1 tại shutdown
> return và quiescence, sau vá 0/quota_active=0 tại return và
> events=[session_open, session_close] tại quiescence, đột
> biến trả đăng ký về sau close streams đo đỏ lại đúng số
> baseline; rescue quá 500 ms khi store còn treo, hoặc thoát
> tiến trình ngay vẫn có thể mất),
> checker claim
> tồn tại đòi đúng mẫu số self-test thật 554/554 (mẫu số giả
> 1/1, dạng biên số 554/5540 và synonym/qualifier tuyệt đối
> hoá residual/F/D ngoài danh sách lab.36 bị chặn), từ lab.29
> domain verify/ACME-complete qua cổng 4 tác vụ đồng thời + deadline await 10 giây (vượt
> cổng/quá hạn nhận 503 phân biệt guard 20/giờ/khách 429),
> guard map portal/dashboard trần cứng 10.000 mục không evict
> mục đang khoá/đang từ chối (evict + fail-closed đều đếm;
> map đầy-toàn-khoá thì khoá mới bị coi như đang khoá tới khi
> có slot trống, không lặng lẽ không ghi failure), mail
> outbox mock trần 100 file + 16 MiB evict cũ nhất dưới khoá
> quét-xoá-ghi chống race vượt trần + cổng ghi 4, đối soát
> phát = còn trên đĩa + drop + rotation, quét lỗi fail-closed
> đếm drop, spawn ghi lỗi HTTP công khai trần 256 (đầy thì
> đóng kết nối + đếm; ghi quá 5 giây bị cắt + đếm timeout),
> shutdown drain có deadline từng pha tổng ≤5 giây (listener
> 1 giây, conn/relay grace 3 giây rồi cắt có đếm, flush audit
> 0,5 giây, runtime 0,5 giây; SIGINT/SIGTERM lần hai ép cắt
> pha hiện tại có đếm, relay task được track), audit từ chối
> quota_refused/auth_lockout/note_anomaly ghi detached qua
> cổng coalesce trần 1.024 khoá (phát = ghi + coalesce +
> drop đếm được, permit thả trước emit), từ
> lab.28 serve poll nạp lại token/domain
> mỗi 500 ms chạy trên blocking thread dưới cổng single-flight +
> deadline 10 giây (quá hạn/panic giữ tập cũ, nhịp sau bỏ qua
> không xếp hàng reload thứ hai cho tới khi việc nền thật sự
> xong), HA heartbeat/gia hạn lease + prune audit hằng ngày
> cũng trên blocking thread (prune xoá theo batch 1.000 hàng,
> nhả mutex kết nối giữa các batch), và cleanup phiên chờ tín
> hiệu hoàn thành của audit `session_open` trước khi xếp hàng
> cổng store để `session_close` không ghi trước lượt audit mở,
> pool handshake WebSocket
> `serve --ws-max-handshakes` 1..=4.096 (mặc định 256, 0
> không bao giờ là không giới hạn; vượt pool nhận 503 ngay
> khi accept, deadline tổng 10 giây bao TLS + upgrade +
> Hello + hàng đợi cổng store (`spawn_blocking`,
> `serve --ws-max-admissions` mặc định 32, trần cứng 128,
> 0 không bao giờ là không giới hạn) + admission sau Hello
> (quota/claim slug/lease/persist) + bind + HelloAck chống
> slowloris/store treo — quá hạn fail-closed `internal`, thả
> permit ngay, rollback claim hoàn thành muộn; từ lab.25
> cleanup phiên + audit session_open cũng chạy dưới cổng đó
> sau khi thả handshake/session permit, auth reload-on-miss
> và quota metrics/doctor dùng bounded-wait (try-lock/cache
> stale + counter deferred/stale + làm mới nền dưới cổng)
> thay vì xếp hàng sau store treo; từ lab.26 các đọc bounded
> đó đi qua snapshot reader read-only trên WAL nên token vừa
> tạo xác thực ngay và quota đã commit (kể cả exhausted mới)
> hiện trên scrape cả khi writer treo (trừ snapshot không đọc
> được: một 401 hoặc quota stale đếm được + làm mới nền như
> lab.25 — SQLite BUSY/in-memory/không mở được reader); metric pool + cổng store
> capacity/in_use/rejected/admission-timeouts/deferred/
> stale/store-task-failures (trần series 390) + doctor
> `handshake_pool` Fail khi bão hoà, Warn khi ≥80% hoặc đã
> có rejection/timeout/deferred/stale, quota stale nêu tên),
> sửa flake reload chứng chỉ
> (candidate phải đứng yên ≥2 giây qua các poll mới được
> xét, cặp cert/key trung gian giữa hai rename không còn
> bị đếm nhầm), doctor probe UDP chỉ tới đích cố định đã lưu
> trong cấu hình (một datagram rỗng, cổng fail-closed chống
> probe đích tuỳ ý/SSRF/khuếch đại, im lặng là WARN chưa kết
> luận — [docs/udp.md](docs/udp.md)), trần kết nối đồng thời
> admin/portal `serve --admin-max-connections` 1..=4.096
> (mặc định 256, 0 không bao giờ là không giới hạn) + deadline
> tổng 10 giây cho một request chống slowloris, từ lab.27 mọi
> handler dashboard/portal chạy trên blocking thread dưới cổng
> giới hạn (8 chạy + 32 xếp hàng, deadline xếp hàng 2 giây/thực
> thi 60 giây, quá tải 503 đếm được
> `tunnello_admin_gate_rejected_total`; `/healthz`/`/readyz` và
> metrics loopback không qua cổng handler) nên store treo/flood
> portal không chiếm hết async worker (trừ bão hoà cổng: 503),
> relay công khai có pool cấu hình được
> `serve --public-max-connections` (mặc định 4.096, trần cứng
> 16.384), trần đồng thời theo IP `serve --public-max-per-ip`
> (mặc định 256, trần cứng 4.096; HTTP thừa 429, HTTPS/TCP thừa
> đóng ngay) và idle deadline `serve --public-idle-timeout-secs`
> (mặc định 900 giây không byte hai chiều, không có giá trị tắt;
> trickle giữ permit tới khi deadline đóng relay)
> ([docs/dashboard.md](docs/dashboard.md),
> [docs/abuse.md](docs/abuse.md)), trần tunnel mỗi phiên operator cấu hình
> `--max-tunnels-per-session` (mặc định 2, trần cứng 16,
> fail-closed; token tạo bằng CLI dùng ngay nhờ broker nạp lại
> khi xác thực hụt qua snapshot reader (trừ khi snapshot không
> đọc được: một 401, retry/poll kế bắt kịp); cờ lạ/trùng trên toàn CLI bị từ chối —
> [docs/token-quota.md](docs/token-quota.md)),
> trần stream mỗi phiên operator `--max-streams-per-session`
> (mặc định 2.048 = trần cứng giao thức, chỉ hạ xuống được;
> hiệu dụng là giá trị hẹp hơn giữa trần broker và token) và
> trần cứng phiên toàn broker `--max-sessions` 1..=65.536
> (mặc định 1.024, 0 không bao giờ là không giới hạn), chuyển tiếp UDP datagram qua WSS tới đích local cố
> định (scope token `udp` riêng, đăng ký không field đích chống
> SSRF, mapping theo nguồn hết hạn idle 30s, ngân sách trả lời
> mặc định ≤4× byte vào +4.096 byte chống khuếch đại, rate-limit
> mặc định 1.000 gói+4 MiB/nguồn/s và 4.000 gói+32 MiB/session/s
> — từ lab.19 operator cấu hình được cả hai nhóm trần trong trần
> cứng fail-closed (`--udp-rate-*`/`--udp-reply-*`, không giá trị
> không giới hạn), quota
> tính cả hai chiều — [docs/udp.md](docs/udp.md); chưa đo
> Internet thật, không tuyên bố UDP nhanh hơn TCP), trần kích
> thước file operator ngoài slot cert fail-closed áp lúc đọc
> (token store 16 MiB, slug-freeze/slug list 4 MiB, secret/key
> 64 KiB, CA bundle 1 MiB, config/token client 64 KiB, account
> ACME 256 KiB — file quá trần bị từ chối, lỗi không lộ đường
> dẫn/nội dung), gauge generation theo từng slot cert
> (`tunnello_cert_slot_generation{slot}`, slot tên miền riêng
> phân biệt bằng chỉ số thứ tự cấu hình, cardinality chặn cứng
> 259 series, không đưa tên miền khách vào label), slot ws/admin
> kiểm SAN khi operator cấu hình tên kỳ vọng (ứng viên SAN
> không phủ bị từ chối fail-closed giữ cert cũ), checker
> stale-lab siết đồng nghĩa hiện nay/đang dùng/newest/currently
> + không dấu, HTML/entity/zero-width và claim ngắt dòng
> (lab.17), trần kích
> thước file cert/key fail-closed (cert-chain 256 KiB, key
> 64 KiB, áp ngay khi đọc ở khởi động/poll/SIGHUP mọi slot),
> hook export opt-in tự đọc ack reload qua gauge generation
> loopback (timeout/baseline lỗi exit khác 0, không thành công
> giả), checker quét tham chiếu phiên bản stale mọi README/docs
> + chuẩn hoá markup markdown trước khi xét claim hiện tại
> (lab.16), SIGHUP nạp
> chứng chỉ ngay + ack generation, nạp nóng per-slot độc lập
> (ws/https mặc định/từng tên miền riêng/admin), lỗi nạp không lộ
> đường dẫn, wildcard domain cha cho tên miền riêng vẫn bị từ chối
> fail-closed, bench loopback + checker khớp tuyệt đối size đóng
> gói (test broker thật loopback CA test; chứng chỉ thật/ACME
> production vẫn BLOCK), diễn tập khôi phục tự động 14/14 (backup → xoá toàn bộ
> state → restore → broker chạy lại; token thu hồi vẫn bị từ chối,
> slug đóng băng vẫn giữ), ma trận TLS SNI 10 ca trên broker thật
> loopback bằng CA test, pentest staging độc lập 85 kiểm tra (Wave 6) + pentest cổng khách/DNSSEC lab.5 + pentest email/MFA lab.6 + pentest passkey lab.7 + pentest ký đôi/thu hồi passkey lab.8 + pentest nhanh
> parser/auth đợt lab, đóng gói 14/14. SBOM kèm bản lab: 326
> package registry, Cargo.lock 333 mục, licence thật cho cả 333
> mục (không còn NOASSERTION). Quét OSV 326 package registry ngày
> 2026-12-28 (`scripts/osv-scan.py`): 1 advisory thông tin
> RUSTSEC-2026-0543 (chrono 0.4.46 hết bảo trì, vào lock qua
> phụ thuộc tuỳ chọn của serde_with, tính năng chrono tắt nên
> không biên dịch vào broker — chi tiết ở claim register). Số
> 177 package 0 advisory là số cũ đợt lab.1. Nhưng gói
> **chưa ký số** (`signed=0 signed2=0`), ACME mới cấp wildcard qua Pebble lab
> local (chứng chỉ không được tin công khai, chưa cấp thật), chưa
> kiểm chứng WSS qua Internet thật. Đừng dùng cho production quan
> trọng. Mọi tuyên bố gắn bằng chứng ở
> [docs/claim-register.md](docs/claim-register.md).

## Đã làm được (kiểm chứng nội bộ/staging)

- Tunnel **HTTP + TCP thô** qua một kết nối WSS 443, mux credit
  flow-control, giới hạn cứng; slug ngẫu nhiên ~80 bit, tên dành
  riêng/giả mạo bị chặn, freeze 30 ngày khi hết hạn.
- Tunnel **UDP datagram** (lab.18, trần operator lab.19) tới
  đúng một đích local cố
  định client cấu hình (`--udp-target ip:port`, loopback trừ khi
  `--allow-private-target`, link-local/metadata luôn từ chối):
  broker chỉ bind cổng UDP sau đăng ký thành công (scope `udp`,
  `--udp-bind-ip` mặc định loopback), frame chỉ chọn id mapping
  không chọn đích, datagram trần 65.507 byte, mapping hết hạn
  idle 30s từ gói vào cuối, mỗi mapping 1 slot stream + trần
  256/session, byte hai chiều tính bucket + meter tháng, ngân
  sách trả lời chống khuếch đại; rate-limit + ngân sách trả lời
  cấu hình operator trong trần cứng fail-closed từ lab.19
  (mặc định giữ nguyên hằng số lab.18) — [docs/udp.md](docs/udp.md).
- **Token + quota**: chỉ lưu hash SHA-256, thu hồi đóng phiên ngay,
  bucket băng thông chung mọi phiên, meter tháng UTC fail-closed,
  audit redact lưu mặc định 90 ngày — [docs/token-quota.md](docs/token-quota.md).
- **Dashboard 7 màn** server-rendered không JavaScript, Argon2id,
  CSRF mọi POST, RBAC 4 vai kiểm phía máy chủ, SSO OIDC + MFA TOTP
  cho owner (mock IdP, chưa IdP thật) — [docs/dashboard.md](docs/dashboard.md),
  [docs/rbac.md](docs/rbac.md), [docs/sso.md](docs/sso.md).
- **HA hai broker** chung kho SQLite, lease fencing chống
  split-brain, client tự chuyển endpoint (loopback: failover
  ~2,6–3,8s timing nhanh, ~9–10s mặc định; chưa hai máy thật) —
  [docs/ha.md](docs/ha.md).
- **Chống lạm dụng hosted**, **tên miền riêng** (định tuyến HTTP;
  từ lab.12 thêm listener HTTPS theo SNI bằng file chứng chỉ người
  vận hành tự cấp, fail-closed; lab.13 thêm nạp nóng chứng chỉ mọi
  listener TLS (poll 30 giây, tối đa hai chu kỳ, ứng viên
  hỏng/hết hạn/lệch key/sai SAN giữ cert cũ) + cảnh báo hết hạn
  45/14/3; lab.14 thêm SIGHUP nạp ngay + ack generation, nạp
  per-slot độc lập, lỗi nạp không lộ đường dẫn; lab.15 thêm
  trần kích thước cert/key 256/64 KiB fail-closed + hook export
  opt-in tự xác minh ack reload (chỉ loopback) — ACME cho tên miền riêng vẫn mock/lab, chưa cấp/gia hạn
  tự động, chưa chứng chỉ thật; lab.5
  thêm DNSSEC stub-resolver
  authenticated/insecure/bogus fail-closed + re-verify tự động
  24h/ân hạn 72h/đóng băng định tuyến), **observability + doctor** —
  [docs/abuse.md](docs/abuse.md), [docs/custom-domain.md](docs/custom-domain.md),
  [docs/observability.md](docs/observability.md).
- **Cổng khách hàng tự phục vụ staging** (lab.5–lab.8, mặc định
  tắt, `--portal`): khách tự đăng ký/đăng nhập, token/quota/tên
  miền/báo cáo lạm dụng của riêng mình, tách quyền admin tuyệt
  đối, chống enumeration/IDOR/CSRF; lab.6 thêm xác minh email +
  đặt lại mật khẩu qua **thư mock** (không SMTP thật, không gửi
  thư ra ngoài) và MFA TOTP cho khách (mã khôi phục dùng một lần,
  step-up cho thao tác nhạy cảm); lab.7 thêm passkey/WebAuthn làm
  yếu tố thứ hai thay thế TOTP khi operator khoá RP ID + origin
  (lab.8 đã chạy Chrome headless thật với authenticator ảo CDP:
  enrol + thử thách đăng nhập + step-up; chưa thiết bị/platform/
  synced passkey thật); chưa thu tiền/SMTP thật/điều khoản —
  [docs/portal.md](docs/portal.md).
- Client đích local cố định — broker không ép nối host/port tuỳ ý.
  ACME DNS-01 tách quyền, broker không thấy DNS token
  ([docs/acme.md](docs/acme.md)). QUIC đã đo prototype, kể cả đo lại
  netem thật đối chứng WSS+TLS ở lab.3 và đóng ngân sách bộ nhớ M2
  trong prototype ở lab.4: **vẫn NO-GO tích hợp**, WSS là
  transport duy nhất ([docs/quic-benchmark.md](docs/quic-benchmark.md)).
- Build cross ARM64 musl static đã xanh + test dưới qemu emulation
  (chưa phần cứng ARM64 thật); lab.4 đóng gói thành
  `scripts/ci-arm64.sh` + workflow CI (local 344/344 test qemu một
  lượt sạch; workflow chạy thật trên GitHub xanh, 348/348 test qemu)
  — [docs/arm64.md](docs/arm64.md).
- **Kiểm tra xác định + SBOM validator (lab.8–lab.27)**:
  số package trong README tính lại từ `Cargo.lock`, claim cấm
  (lab.11: phủ định phải quản trị claim trong cùng mệnh đề,
  cách claim ≤100 ký tự — phủ định không liên quan nghĩa không
  còn "rửa" được claim; gồm claim cấm "băng thông vô hạn"),
  guard thương mại, ngân sách size binary, (lab.15) quét tham
  chiếu phiên bản stale mọi README/docs với (lab.16) chuẩn hoá
  markup markdown (** __ ` ~~ link text) và (lab.17) đồng nghĩa
  hiện nay/cập nhật nhất/đang dùng/newest/currently + gập dấu,
  HTML/entity/zero-width/fullwidth và nối dòng wrap trước khi
  xét claim hiện tại/chưa ký, (lab.18) lớp claim UDP quá đà
  (nhanh hơn/lossless/no-log/không quota/amplification-proof/
  mọi cổng vẫn cấm; cấm claim hỗ trợ UDP đã gỡ kèm bằng chứng
  socket thật khi hợp nhất), (lab.22) chuẩn hoá trình bày
  claim (entity/NFKC/comment/escape/soft-hyphen) + đồng
  nghĩa cấm và stale marker mở rộng, (lab.26) lớp residual-claim
  bắt dạng rửa residual store (401/quota stale/thứ tự audit)
  thành claim tuyệt đối + stale download, (lab.27) lớp residual
  dashboard/portal + relay idle/per-IP (integrator thu hẹp
  pattern tồn tại trần/deadline khi cơ chế landing, dạng tuyệt
  đối không bao giờ/luôn giữ cấm), (lab.29) guard chống trượt
  checkpoint + (lab.30/31) mẫu số self-test giả và dạng biên
  số của nó bị chặn, (lab.32) synonym tồn tại chống trượt
  bị chặn khi thiếu mẫu số thật, self-test 503/503,
  (lab.33 lane C) synonym ngoài danh sách lab.32 bị chặn
  khi thiếu mẫu số thật, self-test 515/515,
  (lab.35 lane C) synonym/qualifier tuyệt đối hoá
  residual/F/D ngoài danh sách lab.34 bị chặn, bounded nêu
  đúng mẫu số thật vẫn qua, self-test 527/527,
  (lab.36 lane C) synonym/qualifier tuyệt đối hoá
  residual/F/D ngoài danh sách lab.35 bị chặn, bounded nêu
  đúng mẫu số thật vẫn qua, self-test 539/539,
  (lab.38 lane C) synonym/qualifier tuyệt đối hoá
  residual/F/D ngoài danh sách lab.36 bị chặn, bounded nêu
  đúng mẫu số thật vẫn qua, self-test 554/554, và
  (lab.14, khi có
  `--bin-dir`) size README khớp từng byte binary đóng gói bị máy
  chặn;
  SBOM CycloneDX/SPDX licence thật từ metadata crate qua validator
  chính thức của CycloneDX/SPDX, phụ thuộc bắc cầu của spdx-tools
  ghim phiên bản + hash — [docs/deterministic-checks.md](docs/deterministic-checks.md).
- **Ký đôi gói cài (lab.8, khoá TEST)**: chân Ed25519 `.minisig`
  bắt buộc + chân hậu lượng tử SLH-DSA `.minisig2` tuỳ chọn khi
  phát hành, fail-closed khi tiêu thụ (hạ cấp/hoán đổi chân bị từ
  chối); lab.9 đã verify chân Ed25519 của gói ký đôi bằng minisign
  cũ 0.11 (≤0.12) gồm ca tamper bị từ chối; gói lab.38 vẫn chưa ký
  (`signed=0 signed2=0`, chưa khoá thật) —
  [docs/install.md](docs/install.md).
- Cài một lệnh, checksum SHA-256 bắt buộc trước giải nén, doctor,
  gỡ/rollback một lệnh (staging sandbox; chưa VPS/Internet thật);
  sao lưu/khôi phục kho + config + state ACME + file dns-token +
  khoá portal MFA (mã hoá bản sao lưu offline) —
  [docs/install.md](docs/install.md), [docs/ha.md](docs/ha.md).

## Số đo (kèm điều kiện — không phải số Internet)

Loopback cùng máy, WebSocket không TLS, bench lab.14
(broker/client/echo cùng tiến trình, 3 lượt,
load1 5,81→5,66, i7-8700): độ trễ thêm p95 trung vị 0,157 ms;
throughput 2.942,2 Mbit/s (1 stream), 4.635,5 Mbit/s (100 stream);
1.000 stream theo đợt fd delta 0; reconnect sau restart trung vị
0,11s; mọi ngưỡng QC-08..QC-10 PASS. Prune audit SQLite 25.000/50.000
hàng (WAL, synchronous=FULL): `secure_delete` ON trung vị 20,6 ms
so OFF 20,0 ms (1,03×) — chi phí ghi đè trang xoá nhỏ ở quy mô này,
mặc định ON giữ nguyên. Số cũ Wave 6 (load1 ~2,9–4,7): p95 thêm
0,143 ms; 3.024,7 / 4.091,2 Mbit/s; reconnect 0,58s. Binary
stripped lab.38 (đóng gói bằng `scripts/package.sh` trên
lamqt-ev vòng lab.38, checker `--bin-dir` khớp từng byte với
số này): broker 5.731.280 B (trần 6 MiB; lab.37 lamqt-ev
5.729.744 B), client 2.281.512 B (trần 3 MiB), acme
2.857.736 B. Build cần
Rust ≥ 1.89.
Lab.3 (staging loopback, dashboard+TLS): broker rỗi 7.804 KiB RSS,
50 phiên 17.380 KiB; cold start broker tới `/readyz` HTTPS
trung vị 8,71 ms. Lab.4: cổng Argon2 tối đa 2 verify/hash đồng
thời (+4 chờ, quá thì 429) chặn đỉnh 8 login đồng thời từ
162.552 KiB xuống ~46,7 MiB VmHWM; ngân sách RAM ba mức đã chốt
(rỗi ≤16 MiB, đỉnh ≤64 MiB ở ≤50 phiên — **đừng đặt giới hạn bộ
nhớ cứng 16 MiB**) — [docs/resource-budget.md](docs/resource-budget.md).

## Bảo mật nói thẳng

Broker chấm dứt TLS: lưu lượng ở dạng rõ tại broker, trên hạ tầng
nhà cung cấp VPS của bạn. **Không** mã hoá đầu-cuối, **không**
"không log" — có metadata vận hành. Token không qua dòng lệnh
(env/file 600/stdin). Gói chưa ký số; checksum không thay chữ ký.
Đọc đầy đủ: [docs/security-plain.md](docs/security-plain.md).

## Chưa xong (cổng còn chặn)

Phát hành chính thức + ký số vẫn BLOCK; ACME thật + SNI
production vẫn BLOCK (cơ chế TLS SNI bằng file người vận hành cấp
đã có từ lab.12, nhưng chưa chứng chỉ LE staging/production, chưa
cấp/gia hạn tự động cho tên miền riêng; nạp nóng cert + cảnh báo
hết hạn 45/14/3 đã có từ lab.13, SIGHUP + ack generation cho
hook export đã có ở lab.14, lab.15 thêm trần kích thước
cert/key + hook opt-in tự đọc ack reload, chưa chứng chỉ thật);
dashboard TLS thật + nghiệm thu UI thiết bị thật; HA hai máy thật +
WSS Internet; IdP thật; billing + mở cổng khách cho khách thật
(SMTP thật/điều khoản/pháp lý); DNSSEC xác thực cục bộ/DoH/DoT
(lab.6 mới diễn tập phân loại qua DoH tới resolver thật, binary
chạy thật trên zone thật còn BLOCK);
nhãn hiệu + pháp lý/kế toán (tra cứu công khai lab.7 thấy tiền lệ
trùng tên Tunnello VPN của Tunnello SAS, Pháp, từ 2016 và dịch vụ
Tunnelo.app đang hoạt động khác một chữ cái — chưa tra đầy đủ các
sổ đăng ký tương tác, chưa kết luận pháp lý, BLOCK bán hosted/đầu
tư thương hiệu tới khi luật sư clearance; xem claim register);
website/CMS cập nhật theo bản này.

## Logo và giấy phép

Logo ở [`assets/logo/`](assets/logo/) (dark nền tối, light nền
sáng, mono, favicon SVG; 16px chỉ dùng dark/favicon; chữ lockup là
font hệ thống chưa outline). Lõi MIT ([LICENSE](LICENSE)); tính
năng thương mại (nếu có) nằm ngoài lõi MIT. Phụ thuộc: 5 crate
MPL-2.0 (webauthn-rs và họ hàng, crypto-glue), r-efi chọn nhánh
MIT/Apache-2.0 trong biểu thức OR của nó, SBOM kèm bản lab —
nghĩa vụ thực hành khi phân phối ở [docs/licences.md](docs/licences.md)
(không phải kết luận pháp lý; BLOCK luật sư trước thương mại/hosted).
