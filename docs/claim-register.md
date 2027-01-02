# Claim register — mỗi tuyên bố gắn bằng chứng

Cập nhật đợt phát hành lab (2026-12-26): 379 test tự động của workspace
đạt 3 lần chạy liên tiếp, pentest staging độc lập 85 kiểm tra ở Wave 6
(RBAC/IDOR, SSO RS256 mock HTTPS, TOTP replay, HA split-brain/failover)
+ pentest nhanh parser/auth đợt lab, đóng gói 13/13, fuzz frame/HTTP
1.000.000 vòng mỗi loại (release) không crash, SBOM CycloneDX/SPDX kèm
bản lab, quét OSV 177 package ngoài workspace 0 advisory tại thời điểm
đóng gói (rusqlite 0.41 vá CVE-2026-119375, bỏ rustls-pemfile
unmaintained), ACME cấp wildcard qua Pebble lab local. MSRV Rust 1.89. Wave 5 trước đó: 313 test đạt 3 lần
chạy liên tiếp. Cập nhật Phase 3 Lane C (2026-12-26): tài liệu người thường vi/en
(getting-started/faq/security-plain) + README gọn; số liệu giữ nguyên
bằng chứng đợt lab, không thêm tuyên bố mới. Cập nhật lab.3
(2026-12-26): ARM64 musl cross-build + qemu test, bench netem thật
WSS vs QUIC (vẫn NO-GO), RAM/cold-start dashboard+TLS — các dòng
lab.3 ở cuối bảng, kèm điều kiện đo, không claim Internet/ARM64 thật.
Cập nhật lab.4 (2026-12-26): cổng Argon2 giới hạn login đồng thời +
ngân sách RAM ba mức chốt, CI ARM64 (script kiểm chứng local +
workflow chạy thật trên GitHub xanh), đóng BLOCK M2 ngân sách bộ nhớ QUIC prototype
(vẫn NO-GO tích hợp) — các dòng lab.4 ở cuối bảng; 398 test workspace
đạt 3 lần chạy QC độc lập liên tiếp (+4 test cổng Argon2 so lab.3),
prototype QUIC 16/16. Cập nhật lab.5 (2026-12-26): cổng khách tự
phục vụ staging (mặc định tắt) + DNSSEC stub-resolver/re-verify tự
động custom domain — các dòng lab.5 ở cuối bảng; 439 test workspace
đạt 3 lần QC độc lập liên tiếp (398 lab.4 + 15 portal + 14
DNSSEC/re-verify + 10 pentest lab.5 + 2 unit vá pentest), pentest
độc lập cổng khách/DNSSEC tìm 3 lỗi (verify không giới hạn tốc độ,
phiên không trần, đăng ký 500 lộ nhãn) đã vá + khoá bằng test hồi
quy. Cập nhật lab.6 (2026-12-26): xác minh email + đặt lại mật
khẩu cổng khách qua thư **mock** (không SMTP thật) + MFA TOTP cho
khách + diễn tập phân loại DNSSEC qua DoH tới resolver xác thực
thật — các dòng lab.6 ở cuối bảng; 485 test workspace đạt 3 lần QC
độc lập liên tiếp (471 lane A/B/C + 14 pentest lab.6), pentest độc
lập email/MFA tìm 2 lỗi (thư đăng ký không tính vào trần hộp thư
3/giờ; file outbox mock ghi-rồi-chmod hở cửa sổ đọc được) đã vá +
khoá hồi quy. Cập nhật lab.7 (2026-12-26): passkey/WebAuthn cổng
khách staging (yếu tố thứ hai thay thế TOTP, authenticator ảo ký
thật, chưa thiết bị/trình duyệt thật) + hồ sơ tra cứu nhãn hiệu
công khai (cờ đỏ tiền lệ trùng tên, BLOCK bán hosted tới khi luật
sư clearance — dòng riêng cuối bảng) + gói quyết định phát hành
chính thức trình Chủ tịch (chưa chọn); 501 test workspace đạt 3
lần QC độc lập liên tiếp (485 lab.6 + 9 lane A + 7 pentest lab.7),
pentest passkey độc lập tìm 2 lỗi (RP ID một nhãn/public-suffix
được chấp nhận; sai mật khẩu đốt quota start) + 2 điểm cứng hoá
(thu hồi passkey nguyên tử trong transaction tắt TOTP, step-up
kiểm lại lúc register finish) + vá RUSTSEC-2026-0387 ở dev-dep
p256 (nâng 0.14) đã vá + khoá hồi quy; cargo audit 0 vulnerability
(1 cảnh báo chrono unmaintained qua serde_with của webauthn-rs).
Cập nhật lab.8 (2026-12-27): 504 test workspace, ký đôi gói cài
bằng khoá TEST (Ed25519 + SLH-DSA, fail-closed), SBOM generator vào
repo + validator chính thức, passkey Chrome headless thật — các dòng
lab.8 ở cuối bảng. Cập nhật lab.9 (2026-12-27): không đổi mã Rust;
quét OSV 336 package registry 1 advisory RUSTSEC-2026-0543 (chrono
hết bảo trì), SBOM licence thật 343/343, chân Ed25519 gói ký đôi
verify bằng minisign cũ 0.11. Cập nhật lab.10 (2026-12-27): PR #18
merge main `142647c`, prerelease unsigned `v0.1.0-lab.10`
(`signed=0 signed2=0`); broker stripped 5.262.200 B, Cargo.lock 337
mục (330 registry + 7 workspace), deterministic self-test 36/36,
504 test workspace QC độc lập — dòng lab.10 + dòng lane C
docs/licence ở cuối bảng. Cập nhật lab.11 (2026-12-27): lane C
lab.10 (branch `lab10-c`) đã merge PR #19 vào main `e35dd38`;
lane B lab.11 bổ sung dns-token/khoá portal MFA/mật khẩu+TOTP
admin/key+secret Porkbun vào tóm tắt sao lưu README/FAQ/acme/install;
lane A + integrator + QC lab.11 siết claim checker (self-test
82/82, thêm claim cấm "băng thông vô hạn") — dòng lab.11 ở cuối
bảng. Số đo binary/lock lab.10 giữ nguyên (không đổi mã Rust).
Cập nhật lab.12 lane B (2026-12-27, branch `lab12-b`, đã merge
vào main `8046e50` qua PR #21 — số lane B là số tại thời điểm lane):
broker stripped 5.262.200 → 5.200.976 B (−61.224 B), client/acme
không đổi từng byte, Cargo.lock vẫn 337 mục, 504 test workspace —
dòng lab.12 lane B ở cuối bảng. Cập nhật lab.12 tích hợp
(2026-12-27): ba lane A (diễn tập khôi phục + vá đóng băng slug
ngoài backup + restore thư mục đã mất), B (trim SQLite/sha2),
C (listener HTTPS SNI fail-closed, ma trận 10 ca CA test) hợp nhất
branch `lab12`; 510 test workspace (510/0/0, 44 suite), broker
stripped tích hợp 5.258.064 B (ròng −4.136 B so lab.11), client
2.217.432 B/acme 2.864.136 B không đổi, Cargo.lock 337 mục, gói
vẫn chưa ký `signed=0 signed2=0`, ACME thật/SNI production vẫn
BLOCK — dòng lab.12 tích hợp ở cuối bảng.
Cập nhật lab.13 lane B (2026-12-27, branch `lab13-b`): hardening/
thu nhỏ — broker stripped đóng gói 5.210.960 B (−47.104 B so
lab.12), client 2.213.336 B, acme 2.855.944 B, Cargo.lock 337 →
333 mục, 511 test workspace ở lane — dòng lab.13 lane B ở cuối bảng.
Cập nhật lab.13 lane C (2026-12-27, branch `lab13-c`): rà lệch docs
sau lab.12 (install/getting-started còn link lab.10, README còn
"chưa TLS SNI"/gói lab.10, custom-domain còn "chưa có cổng tự phục
vụ", acme.md ví dụ `systemctl reload` không có ExecReload + exit
code doctor lệch code) và siết checker xác định (self-test 82/82 →
151/151) — dòng lab.13 lane C ở cuối bảng. Tài liệu cert/gia hạn
của lane C viết theo trạng thái restart lúc đó; khi tích hợp lane A,
integrator cập nhật theo cơ chế nạp nóng thật (poll 30 giây, tối đa
hai chu kỳ, fail-closed) và điều chỉnh pattern cấm claim tương ứng
kèm bằng chứng test cert_reload.
Cập nhật lab.13 tích hợp A+B+C (2026-12-27, branch `lab13`):
nạp nóng chứng chỉ TLS fail-closed + cảnh báo hết hạn 45/14/3
(lane A), hardening/thu nhỏ lock 333 (lane B), docs/checker
151/151 (lane C) hợp nhất; integrator cập nhật tài liệu cert
theo cơ chế nạp nóng thật (poll 30 giây, tối đa hai chu kỳ,
fail-closed giữ cert cũ), gỡ pattern cấm claim reload nóng kèm
bằng chứng `tests/cert_reload.rs` (giữ cấm cấp/gia hạn tự động),
self-test checker 152/152, 515 test workspace (515/0/0, 45
suite), broker stripped đóng gói tích hợp 5.336.144 B, client
2.213.336 B, acme 2.855.944 B, gói vẫn chưa ký
`signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted sale/ACME thật
giữ nguyên — dòng lab.13 tích hợp ở cuối bảng.
Cập nhật lab.14 tích hợp A+B+C (2026-12-28, branch `lab14`):
SIGHUP nạp cert ngay + ack generation (lane A), nạp nóng per-slot
độc lập + lỗi nạp không lộ đường dẫn + wildcard domain cha cho tên
miền riêng giữ fail-closed/BLOCK mở (lane B), bench loopback sau
trim SQLite/`SECURE_DELETE` + checker khớp tuyệt đối size README
với binary đóng gói (lane C) hợp nhất; hook export thêm
`TUNNELLO_BROKER_RELOAD=1` tự gửi `systemctl reload` sau export;
520 test workspace (520/0/0, 45 suite), self-test checker
156/156, broker stripped đóng gói tích hợp 5.347.152 B, client
2.213.336 B, acme 2.855.944 B, gói vẫn chưa ký
`signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted sale/ACME thật
giữ nguyên — dòng lab.14 tích hợp ở cuối bảng.
Cập nhật lab.15 tích hợp A+B (2026-12-28, branch `lab15`): trần
kích thước cert/key fail-closed (lane A) + hook export opt-in tự
đọc ack reload qua gauge generation loopback (lane B) hợp nhất;
523 test workspace (523/0/0, 45 suite), self-test checker
156/156 (không đổi — lane C checker stale-version chưa vào bản
này, chờ xác nhận phạm vi của anh Lâm), broker stripped đóng gói
tích hợp 5.343.312 B, client 2.213.336 B, acme 2.855.944 B, gói
vẫn chưa ký `signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted
sale/ACME thật giữ nguyên — dòng lab.15 tích hợp ở cuối bảng.
Cập nhật lab.16 tích hợp lane C (2026-12-28, branch `lab16`):
checker stale-lab mọi README/docs của lab.15 lane C (branch
`lab15-c`, QC độc lập GO, pentest trồng 35 ca bắt 14/35) hợp nhất
+ chuẩn hoá markup markdown (** __ * _ ` ~~ link text) trước khi
xét claim hiện tại/chưa ký/stale, đóng residual markup mạnh nhất
QC nêu ("Bản **hiện tại** là lab.M", "Bản hiện tại là `lab.M`"
từng qua), không nới pattern; self-test checker 174/174 (+8 ca
markup), cây thật kèm SBOM + `--bin-dir` gói đóng 36 ok/0 FAIL,
523 test workspace (QC integrator local 519/523 — 4 ca DNS qua
UDP loopback không chạy được trong sandbox cấm UDP, CI PR chạy
đủ), broker stripped đóng gói tích hợp 5.357.544 B, client
2.218.000 B, acme 2.857.600 B, gói vẫn chưa ký
`signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted sale/ACME thật
giữ nguyên — dòng lab.16 tích hợp ở cuối bảng.
Cập nhật lab.17 tích hợp A+B+C (2026-12-28, branch `lab17`):
trần kích thước file operator ngoài slot cert fail-closed áp lúc
đọc (lane A, +14 test), gauge generation theo từng slot cert
`https-custom-<chỉ số>` cardinality chặn cứng 259 series +
kiểm SAN ws/admin theo tên kỳ vọng fail-closed giữ cert cũ
(lane B, +5 test), checker stale-lab siết đồng nghĩa hiện
nay/cập nhật nhất/đang dùng/newest/currently + gập dấu,
HTML/entity/zero-width/fullwidth và claim ngắt dòng (lane C,
self-test 200/200) hợp nhất giữ cả ba phía, kèm 1 sửa lint
clippy toolchain mới của integrator (needless_range_loop ở
metrics, hành vi không đổi); 542 test workspace (QC integrator
sandbox 537/542 + ca flood Argon2 chạy riêng pass = 538/542,
4 ca DNS fake-server qua UDP bị sandbox cấm như lab.16; lane B
trên máy thật 528/0/0 trước hợp nhất), checker cây thật kèm
SBOM + `--bin-dir` gói đóng 36 ok/0 FAIL, guard thương mại
clean, packaging 14/14, restore drill 14/14, doctor healthy,
OSV 326 package registry 1 advisory thông tin cũ
RUSTSEC-2026-0543; broker stripped đóng gói tích hợp
5.364.840 B, client 2.222.544 B, acme 2.855.488 B, gói vẫn
chưa ký `signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted
sale/ACME thật giữ nguyên — dòng lab.17 tích hợp ở cuối bảng.
Cập nhật lab.18 lane C (2026-12-28, branch `lab18-c`, chưa
merge): tài liệu người thường vi/en về UDP forwarding (khi nào
dùng, giới hạn, khuếch đại/lạm dụng, quota) + checker bắt claim
UDP quá đà — dòng lab.18 lane C ở cuối bảng; tính năng UDP chưa
tuyên bố đã có/phát hành tại thời điểm lane C.
Cập nhật lab.18 tích hợp A+B+C (2026-12-28, branch `lab18`):
UDP datagram forwarding qua WSS tới đích local cố định hợp nhất
(lane A protocol+broker, lane B client đích cố định anti-SSRF,
lane C docs vi/en + checker claim UDP quá đà), integrator gỡ
cấm claim hỗ trợ UDP kèm bằng chứng socket thật, sửa ack idle
timeout làm tròn lên giây nguyên, khôi phục exec-bit checker,
docs/README bump lab.18 số đo thật; 571 test workspace trên máy
thật lamqt-ev 571/571, 47 suite (lượt cuối đầu 570/571 do 1 ca
timing abuse không liên quan UDP, chạy riêng + suite abuse pass,
lượt full thứ hai 571/571), socket UDP thật 9/9 + echo
client↔đích local, clippy/fmt sạch, checker self-test 233/233,
cây thật kèm SBOM + `--bin-dir` gói đóng 37 ok/0 FAIL, guard
clean, packaging 14/14, restore drill 14/14, doctor healthy,
OSV 326 package registry 1 advisory thông tin cũ
RUSTSEC-2026-0543; broker stripped đóng gói 5.399.888 B, client
2.269.848 B, acme 2.857.736 B, tarball 5.351.536 B, gói vẫn
chưa ký `signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted
sale/ACME thật giữ nguyên — dòng lab.18 tích hợp ở cuối bảng.
Cập nhật lab.19 (2026-12-29, branch `lab19` từ main lab.18
`4765026`, commit `9783767`/`f979b21`/`c7ab843` + commit dòng
claim này): operator cấu hình được rate-limit + ngân sách trả
lời UDP trong trần cứng fail-closed, mặc định bằng hằng số
lab.18; 578 test workspace trên máy thật lamqt-ev 578/578, 47
suite, socket UDP thật round-trip + echo, checker self-test
233/233; broker stripped đóng gói 5.405.776 B (+5.888 B so
lab.18), client 2.269.848 B và acme 2.857.736 B bằng lab.18,
gói vẫn chưa ký `signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted
sale/ACME thật giữ nguyên — dòng lab.19 ở cuối bảng.
Cập nhật lab.20 (2026-12-29, branch `lab20-c` từ main lab.19
`efd844f`, commit `10c180b` trần tunnel/phiên, `7830db6` nạp lại
token khi xác thực hụt + allowlist cờ CLI, + commit docs/dòng
claim này): operator cấu hình được trần tunnel mỗi phiên
`serve --max-tunnels-per-session` (mặc định 2, trần cứng 16,
fail-closed, không giá trị không giới hạn) nên phiên HTTP+TCP+UDP
không còn bị trần mặc định 2 chặn khi token cho phép nhiều hơn;
token tạo bằng CLI dùng ngay nhờ broker nạp lại khi xác thực hụt;
cờ lạ/trùng trên toàn CLI bị từ chối; 594 test workspace trên máy
thật lamqt-ev 594/594 (QC độc lập GO, clippy/fmt sạch), checker
self-test 233/233; broker stripped đóng gói 5.420.496 B
(+14.720 B so lab.19), client 2.272.984 B (+3.136 B), acme
2.857.736 B bằng lab.19, gói vẫn chưa ký `signed=0 signed2=0`,
BLOCK ký/nhãn hiệu/hosted sale/ACME thật giữ nguyên — dòng
lab.20 ở cuối bảng.
Cập nhật lab.21 (2026-12-29, branch `lab21` từ main lab.20
`68be7dc`, commit `945f761` mã+test + commit docs/dòng claim
này): rà các nhóm trần còn lại sau lab.20 — trần stream mỗi
phiên phía broker trước đây mặc định trần cứng giao thức 2.048
và không có cờ `serve` để hạ, nay operator cấu hình
`serve --max-streams-per-session` 1..=2.048 (mặc định 2.048,
hiệu dụng là giá trị hẹp hơn giữa trần broker và
`--max-streams` của token, mặc định token 128 không đổi);
`serve --max-sessions` (mặc định 1.024) nay có trần cứng
1..=65.536 validate cả CLI lẫn `start_broker`, 0 không bao giờ
là không giới hạn; cờ lạ/trùng/gõ sai `--max-stream*` fail-
closed như lab.20; 599 test workspace trên máy thật lamqt-ev
599/599, clippy/fmt sạch, checker self-test 233/233; broker
stripped đóng gói 5.421.904 B (+1.408 B so lab.20), client
2.272.984 B và acme 2.857.736 B bằng lab.20, gói vẫn chưa ký
`signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted sale/ACME thật
giữ nguyên — dòng lab.21 ở cuối bảng.
Cập nhật lab.22 (2026-12-29, branch `lab22` hợp nhất ba lane
`lab22-a` `3792985` doctor probe UDP + `lab22-b` `b23b8a3` trần
kết nối admin/portal + `lab22-c` `c182221` claim checker, từ
main lab.21 `2c22873`): doctor chỉ probe đúng đích UDP cố định
đã lưu trong cấu hình bằng một datagram rỗng, cổng fail-closed
chống probe đích tuỳ ý/SSRF/khuếch đại (đích công cộng không bị
probe, metadata/multicast/cổng 0 bị từ chối, im lặng là WARN
chưa kết luận); `serve --admin-max-connections` 1..=4.096
(mặc định 256) ngắt kết nối admin/portal vượt trần ngay khi
accept + deadline tổng 10 giây cho một request; checker siết
chuẩn hoá trình bày claim + đồng nghĩa/stale marker, self-test
306/306; 611 test workspace trên máy thật lamqt-ev 611/611,
clippy/fmt sạch; broker stripped đóng gói 5.425.360 B
(+3.456 B so lab.21 tích hợp), client 2.281.512 B (+8.528 B),
acme 2.857.736 B bằng lab.21 tích hợp, gói vẫn chưa ký
`signed=0 signed2=0`, BLOCK ký/nhãn hiệu/hosted sale/ACME thật
giữ nguyên — dòng lab.22 ở cuối bảng.
Cập nhật lab.23 (2026-12-29, branch `lab23` hợp nhất hai lane
`lab23-a` `fb530a7` sửa flake reload chứng chỉ + `lab23-b`
`a9f2e3d` pool handshake WebSocket, từ main lab.22 `57d6216`;
chưa merge, chưa phát hành): candidate reload chứng chỉ phải
đứng yên không đổi ≥2 giây qua các poll mới được xét/đếm
(cặp cert/key trung gian giữa hai rename khi xoay chứng chỉ
không còn bị đếm nhầm là rejection; SIGHUP miễn trừ như cũ);
`serve --ws-max-handshakes` 1..=4.096 (mặc định 256) giới hạn
kết nối tunnel đang handshake đồng thời, vượt pool nhận 503
ngay khi accept trước TLS/auth, deadline tổng 10 giây cho
TLS + upgrade + Hello, permit thả ngay khi Hello ack xong;
620 test workspace trên máy thật lamqt-ev 620/620 (một lượt
full trước đó có 1 flake `mock_broker` không thuộc hai lane,
chạy lại riêng 5/5 và full lượt sau 620/620; QC độc lập tìm
gốc — cổng ephemeral bind-rồi-drop bị test song song chiếm lại
— và sửa test-only ở `aa8977f`: đích `127.0.0.1:0` không bao
giờ có listener nên refused xác định, assertion siết thành
đúng category `origin refused`, lặp 30/30 dưới churn cổng,
không đổi mã sản phẩm/size/số test), clippy/fmt sạch, checker
self-test 306/306;
broker stripped đóng gói 5.436.112 B (+10.752 B so lab.22
tích hợp), client 2.281.512 B và acme 2.857.736 B bằng
lab.22 tích hợp, gói vẫn chưa ký `signed=0 signed2=0`,
BLOCK ký/nhãn hiệu/hosted sale/ACME thật giữ nguyên — dòng
lab.23 ở cuối bảng.
Cập nhật lab.24 (2026-12-30, branch `lab24` lane A
`695673f` từ main lab.23 `ec0aac5`; đã merge PR #33 vào
main `eecef46`, CI 4/4 gồm ARM64 qemu, prerelease unsigned
`v0.1.0-lab.24` 7 asset digest khớp): admission sau Hello
(quota + claim slug + lease + persist freeze) chạy
`spawn_blocking` dưới cổng admission 32, deadline tổng từ
accept bao hàng đợi cổng + admission + bind + HelloAck
(bỏ timeout ack tươi riêng); quá deadline/shutdown từ chối
fail-closed `internal`, thả handshake permit ngay, reaper
rollback claim hoàn thành muộn, permit cổng giữ tới khi
rollback xong; metric pool capacity/in_use/rejected/
admission-timeouts (trần series 368), doctor
`handshake_pool` Fail khi bão hoà/capacity 0, Warn khi
occupancy ≥80% hoặc đã có rejection/admission timeout,
2 alert mẫu bão hoà/admission timeout; 624 test workspace
trên máy thật lamqt-ev 624/624 lượt full đầu (lab.23 tích
hợp 620 + 4 test mới), clippy workspace all-targets
`-D warnings` + fmt sạch, checker self-test 306/306;
broker stripped đóng gói 5.475.024 B (+38.912 B so lab.23
tích hợp), client 2.281.512 B và acme 2.857.736 B bằng
lab.23 tích hợp, gói vẫn chưa ký `signed=0 signed2=0`,
BLOCK ký/nhãn hiệu/hosted sale/ACME thật giữ nguyên — dòng
lab.24 ở cuối bảng.
Cập nhật lab.25 (2026-12-30, branch `lab25` từ main lab.24
`9d316b7`; đã merge PR #35 vào main `1bd1239`, CI 4/4 gồm
ARM64 qemu, prerelease unsigned `v0.1.0-lab.25` 7 asset
digest khớp, gói vẫn chưa ký
`signed=0 signed2=0`): các đường store đồng bộ còn lại sau
lab.24 được chặn — cleanup phiên (lease/freeze/persist/quota
flush/audit) chạy `spawn_blocking` dưới cổng store sau khi
thả handshake/session permit (đo đỏ trước sửa: permit bị giữ,
peer kế nhận 503), audit session_open gated detached, auth
reload-on-miss bounded-wait try-lock (đo đỏ 4,82 s xếp hàng
mutex → 401 đồng nhất ngay + counter deferred + reload nền
dưới cổng), quota metrics/doctor cache 1 s + try-read/stale
đếm được + refresh nền dưới cổng (đo đỏ scrape 9,56 s);
cổng store cấu hình operator `serve --ws-max-admissions`
mặc định 32 trần cứng 128 fail-closed, 5 series mới
gate capacity/in_use + deferred/stale/store-task-failures
(trần series 368 → 373), doctor nêu cổng đang chạy + quota
stale, dashboard VN + 2 alert mẫu; 631 test workspace
(624 lab.24 + 7 mới), VM vòng này 618 pass/13 fail môi
trường UDP/DNS đúng phân loại lab.24 (SSH lamqt-ev từ VM bị
Permission denied, chưa có bằng chứng máy thật vòng này),
clippy workspace all-targets `-D warnings` + fmt sạch;
broker stripped đóng gói trên VM 5.548.776 B (+73.752 B so
lab.24 lamqt-ev), client 2.283.184 B, acme 2.855.488 B,
BLOCK ký/nhãn hiệu/hosted sale/ACME thật giữ nguyên — dòng
lab.25 ở cuối bảng.
Cập nhật lab.26 (2026-12-30, branch `lab26` hợp nhất lane A
`cf9629d` + lane C `5459a04` từ main lab.25 `2c7a5bf`; đã
merge PR #37 vào main `7bae731`, CI 4/4 gồm ARM64 qemu,
prerelease unsigned `v0.1.0-lab.26` 7 asset digest khớp, gói
vẫn chưa ký
`signed=0 signed2=0`): snapshot reader read-only trên WAL cho
các đọc bounded (data_version/list_tokens/list_usage + try_
variants) — token vừa tạo xác thực ngay lần đầu và quota đã
commit (kể cả exhausted mới) hiện trên scrape cả khi writer
treo (đo đỏ trước sửa trên nền lab.25: token mới 401,
exhausted=0 stale che; sau sửa 101 + exhausted=1, deferred/
stale counter 0, <2 s); chỉ khi snapshot không đọc được
(SQLite BUSY/LOCKED, store in-memory, không mở được reader —
log WARNING + fallback) mới defer một 401/quota stale đếm
được + làm mới nền như lab.25; đường ghi không đổi, reader
read-only + query_only, busy_timeout 0. Checker lớp
residual-claim + stale download (lane C), self-test 343/343.
635 test workspace (631 lab.25 + 4 mới), máy thật lamqt-ev
635/635, clippy workspace all-targets `-D warnings` + fmt
sạch; broker stripped đóng gói lamqt-ev 5.532.240 B, client
2.281.512 B, acme 2.857.736 B. Audit session_open vẫn có
thể ghi sau session_close; dashboard/portal store đồng bộ
là ứng viên vòng kế (audit lane B), chưa gộp vòng này;
BLOCK ký/nhãn hiệu/hosted sale/ACME thật giữ nguyên — dòng
lab.26 ở cuối bảng.
Cập nhật lab.27 (2026-12-30, branch `lab27` hợp nhất lane A
`fce6f14` + lane B `3f6f224` + lane C `02d01d8` từ main
lab.26 `5054ad5`; đã merge PR #39 vào main `649fea5`, CI 4/4
gồm ARM64 qemu, prerelease unsigned `v0.1.0-lab.27` 7 asset
digest khớp, gói vẫn chưa ký `signed=0 signed2=0`): mọi
handler dashboard/portal chạy
trên blocking thread dưới cổng giới hạn (8 chạy + 32 xếp hàng,
deadline xếp hàng 2 giây/thực thi 60 giây, quá tải 503 đếm
được; healthz/readyz + metrics loopback bypass cổng handler)
nên store treo/flood portal không chiếm hết async worker
(đo đỏ lane A: healthz 5,01 giây trên runtime 2 worker; trừ
bão hoà cổng nhận 503, mutation có thể ghi sau deadline thực
thi); relay công khai pool cấu hình được
`--public-max-connections` (mặc định 4.096, trần cứng
16.384), trần đồng thời theo IP `--public-max-per-ip` (mặc
định 256, trần cứng 4.096; HTTP thừa 429, HTTPS/TCP thừa đóng
ngay) và idle deadline `--public-idle-timeout-secs` (mặc định
900 giây, không giá trị tắt; hoạt động đặt lại deadline nên
trickle gửi byte thưa vẫn giữ permit tới khi im lặng đủ cửa
sổ), 6 series metrics mới trần series 373 → 379. Checker lớp
residual dashboard/portal + relay (lane C), integrator thu
hẹp pattern tồn tại trần/deadline khi cơ chế landing, dạng
tuyệt đối giữ cấm, self-test 388/388. 649 test workspace (635
lab.26 + 4 lane A + 10 lane B), máy thật lamqt-ev TMPDIR
VeraCrypt 648/649 (fail duy nhất test quota đồng thời SQLite
busy dưới fsync VeraCrypt; riêng test đó TMPDIR tmpfs 1/1,
lặp 5/5 xanh — ghi thẳng, không sửa test), clippy workspace
all-targets `-D warnings` + fmt sạch; broker stripped đóng
gói lamqt-ev 5.569.616 B, client 2.281.512 B, acme
2.857.736 B. Audit session_open vẫn có thể ghi sau
session_close; BLOCK ký/nhãn hiệu/hosted sale/ACME thật giữ
nguyên — dòng lab.27 ở cuối bảng.
Cập nhật lab.28 (2027-01-02, branch `lab28` hợp nhất lane A
`5c75386` + lane B `de781ac` + lane C `876ad32` từ main
lab.27 `ec514fb`; đã merge PR #41 vào main `b60c1cd`, CI 4/4
gồm ARM64 qemu, prerelease unsigned `v0.1.0-lab.28` 7 asset
digest khớp, gói vẫn chưa ký `signed=0 signed2=0`): serve poll nạp lại token/domain mỗi
500 ms chạy trên blocking thread dưới cổng single-flight +
deadline 10 giây (quá hạn/panic giữ tập cũ, nhịp sau bỏ qua
không xếp hàng reload thứ hai cho tới khi việc nền thật sự
xong; reload hoàn thành sau deadline vẫn có thể áp tập của nó
và nhịp kế nạp lại idempotent); HA heartbeat/gia hạn lease +
prune audit hằng ngày trên blocking thread single-flight
(prune xoá theo batch 1.000 hàng, nhả mutex kết nối giữa các
batch, lỗi giữa chừng báo thẳng không nhận prune trọn); cleanup
phiên chờ tín hiệu hoàn thành audit `session_open` trước khi
xếp hàng cổng store nên `session_close` không ghi trước lượt
audit mở (không giữ permit khi chờ; sender bị drop cũng giải
phóng chờ). Checker lớp residual serve-poll/audit/domain
verify/HA/prune (lane C), integrator thu hẹp pattern tồn tại
khi cơ chế landing, dạng tuyệt đối + tính năng chưa có giữ
cấm, self-test 448/448. 655 test workspace (649 lab.27 + 3
lane A + 3 lane B), máy thật lamqt-ev TMPDIR VeraCrypt
654/655 (fail duy nhất test quota đồng thời SQLite busy dưới
fsync VeraCrypt; riêng test đó TMPDIR tmpfs 1/1, lặp 5/5 xanh
— ghi thẳng, không sửa test), clippy workspace all-targets
`-D warnings` + fmt sạch, packaging 14/14 + restore drill
14/14; broker stripped đóng gói lamqt-ev 5.601.360 B, client
2.281.512 B, acme 2.857.736 B. Residual: audit đường từ chối vẫn ghi đồng bộ giữ
permit, domain verify/ACME-complete vẫn chưa có cổng/timeout,
store treo vĩnh viễn vẫn giữ một blocking thread của poll/
heartbeat/prune và làm thu hồi/fencing trễ tới khi kho hồi;
BLOCK ký/nhãn hiệu/hosted sale/ACME thật giữ nguyên — dòng
lab.28 ở cuối bảng.
Cập nhật lab.29 (2027-01-02, branch `lab29` hợp nhất lane D
`3f14fc9`+fmt `72a72b5` + lane E `f827305` + lane F
`848556e`+vá `56791d8` + integrator vá E từ main lab.28
`e6a3566`; gói vẫn chưa ký `signed=0 signed2=0`): domain
verify/ACME-complete qua cổng 4 tác vụ đồng thời + deadline
await 10 giây, vượt cổng/quá hạn 503 phân biệt guard
20/giờ/khách 429, permit nằm trong blocking task nên
deadline không thả sớm; guard map portal/dashboard trần
cứng 10.000 mục sau mọi thao tác, evict theo lô mục hết
hạn/không khoá/không từ chối, không evict mục đang khoá/đang
từ chối, evict + fail-closed đều đếm, map đầy-toàn-khoá thì
khoá mới bị coi như đang khoá tới khi có slot trống; mail
outbox mock trần 100 file + 16 MiB evict cũ nhất dưới khoá
quét-xoá-ghi chống race, cổng ghi 4, đối soát phát = còn
trên đĩa + drop + rotation, quét lỗi fail-closed đếm drop;
spawn ghi lỗi HTTP công khai trần 256, đầy đóng kết nối +
đếm, ghi quá deadline 5 giây bị cắt + đếm timeout; shutdown
drain deadline từng pha tổng ≤5 giây (listener 1 giây +
conn/relay grace 3 giây cắt có đếm + flush audit 0,5 giây +
runtime 0,5 giây), SIGINT/SIGTERM lần hai ép cắt có đếm,
relay task được track; audit
quota_refused/auth_lockout/note_anomaly detached qua cổng
coalesce trần 1.024 khoá, phát = ghi + coalesce + drop đếm
được, permit thả trước emit. Trần series 379 → 390. Checker
thu hẹp pattern tồn tại domain-verify gated/deadline +
refusal-audit detached/coalesce cho cả ba sự kiện khi cơ chế
landing, giữ cấm tuyệt đối, thêm guard chống trượt
checkpoint (cấm claim checkpoint/packet đúng hạn không nêu
giờ dữ liệu + residual, cấm claim lane D/E/F đóng trọn khi
residual còn mở, timestamp bằng chứng sau hạn mà claim đúng
hạn là FAIL), self-test 489/489 (qualifier checkpoint siết
đòi residual/exception còn mở sau khi QC độc lập lab.29
trồng ca "residual đã đóng hết" lọt ở bản 471; thêm đồng
nghĩa "hoàn thành trước thời hạn"). 670 test workspace (655
lab.28 + 3 lane D + 3 lane E + 4 lane F + 5 integrator E),
máy thật lamqt-ev TMPDIR VeraCrypt 669/670 (fail duy nhất
test quota đồng thời SQLite busy dưới fsync VeraCrypt;
riêng test đó TMPDIR tmpfs 1/1 xanh — ghi thẳng, không sửa
test), clippy all-targets `-D warnings` + fmt sạch; broker
stripped 5.701.712 B, client 2.285.608 B, acme 2.861.832 B.
Residual: task bị cắt khi shutdown có thể mất persist
cleanup cuối (freeze vẫn do shutdown persist), domain task
xong sau deadline vẫn có thể áp kết quả, evict mục
chưa-khoá reset đếm của mục đó (chỉ mục khoá/từ chối được
bảo vệ), đo đỏ động store-treo baseline F chưa chạy lại;
BLOCK ký/nhãn hiệu/hosted sale/ACME thật/CMS giữ nguyên —
dòng lab.29 ở cuối bảng.
Cập nhật lab.30 (2027-01-02, branch `lab30` hợp nhất lane D
`3dd5120` + lane F `2d3f402` từ baseline `9ea367e` lên main
`d5991dc` (PR #46 checker 489/489) + integrator vá checker mẫu
số; gói vẫn chưa ký `signed=0 signed2=0`): D4 ACME-complete
mock retry/double-complete sau issued_mock idempotent (cùng
cert_not_after, audit issued_mock đúng 1/challenge, hết hạn/
failed/token khác vẫn lỗi phải begin lại; đo đỏ baseline retry
trả Store error 0/1 trước vá), D3 guard lượt 21 là 429 +
Retry-After 3600 (lượt 22 vẫn 429, không reset guard), D5/D6
HTTP thật resolver treo: cổng 4 đầy thì verify thứ 5 nhận 503 +
Retry-After 5 dưới 2 giây, `/healthz` 200, counter rejected=1/
timeout=0 và giữ nguyên sau hồi phục; F restart x20 + store hồi
phục giữa drain (0,66 giây) xanh, store treo toàn drain đo đỏ
10,01 giây trên baseline, vá sweep slug task bị cắt vào freeze
+ persist lock tách store merge + final persist deadline 500 ms
+ audit gate không ghi muộn sau drop cho entry chưa bắt đầu ghi
→ drain 3,52 giây, freeze đúng 1 entry, token khác vẫn frozen;
checker claim tồn tại chống trượt đòi đúng mẫu số self-test thật
491/491 (hằng số SELF_TEST_CASES tự đối chiếu số ca, mẫu số giả
1/1 + 999/999 trồng bị chặn; residual QC độc lập lab.29).
676 test workspace (670 lab.29 + 2 lane D + 4 lane F), máy thật
lamqt-ev TMPDIR VeraCrypt 675/676, fail duy nhất flake quota SQLite busy VeraCrypt, tmpfs 1/1, clippy all-targets `-D warnings` + fmt sạch;
broker stripped 5.705.552 B, client 2.281.512 B, acme 2.857.736 B.
Residual: D deadline sản xuất 10 giây qua HTTP chưa đo riêng
(unit 200 ms/1,1 giây + D5 treo dưới 10 giây, timeout counter
chưa tăng ở ca HTTP thật), D4 retry sau issued_mock hết hạn
chưa test riêng, Pebble/ACME thật vẫn BLOCK; F tối đa 1 entry
audit đang trong blocking write lúc close có thể landing sau
khi đếm drop (thừa một hàng, không mất lặng; chưa đo động
flood-refusal + shutdown đếm hàng DB thật), quota usage flush/
session_close audit/lease release của cleanup bị cắt vẫn có thể
mất hoặc landing muộn (lease bound heartbeat stale/TTL 30 giây,
owner reclaim sau drain-treo chưa đo), admission claim landing
sau sweep chưa đo riêng, đo đỏ động tiền-F `e6a3566` chưa chạy
lại; checker vẫn danh sách đóng cú pháp, synonym ngoài danh
sách vẫn có thể lọt; BLOCK ký/nhãn hiệu/hosted sale/ACME thật/
CMS giữ nguyên — dòng lab.30 ở cuối bảng.
Cập nhật lab.31 lane C (2027-01-02, branch `lab31-c` từ main
`1dac8dc`, chưa hợp nhất/phát hành): vá BLOCK QC độc lập lab.30
ở qualifier mẫu số của checker chống trượt — thêm biên số hai
phía nên dạng biên 493/4930 và 4930/493 trồng bị chặn (QC trồng
491/4910 lọt ở bản 491), hằng số SELF_TEST_CASES tự đối chiếu
số ca thật, self-test 493/493 (491 + 2 ca biên). Residual:
checker vẫn danh sách đóng cú pháp, synonym ngoài danh sách vẫn
có thể lọt; BLOCK ký/nhãn hiệu/hosted sale/ACME thật/CMS giữ
nguyên.
Cập nhật lab.32 (2027-01-02, branch `lab32` hợp nhất lane D
`2f97222` + lane F `48eed87` + lane C `04a1283` lên main
`f2230cd`; gói vẫn chưa ký `signed=0 signed2=0`): row hỏng
`cert_not_after = NULL` của issued_mock retry nhận lỗi nêu
tên thiếu validity phải begin lại (đo đỏ baseline lỗi chung
0/1, fail-closed sẵn; không re-issue lặng, audit không tăng,
token khác không thấy trạng thái validity, begin mới
re-issue đúng một lần rồi idempotent); audit từ chối đang
ghi lúc shutdown kế toán đúng cả tại shutdown return (đo đỏ
baseline tại return phát 40 đối chiếu 39 thiếu đúng 1 hàng
pending, sau vá rows 0 + coalesce 0 + dropped 40 = 40 tại
return và 1 hàng DB + coalesce 0 + dropped 39 = 40 ở
quiescence; landing muộn chuyển dropped sang written 1 +
coalesce extras đúng một lần, fail muộn ở lại dropped không
đếm hai lần, dropped metric có thể giảm đúng số event của
hàng pending khi landing sau return — HELP metric đã ghi
rõ); checker synonym tồn tại chống trượt 503/503 (8 dạng đo
đỏ lọt ở lab.31 nay bị chặn khi citing mẫu số giả, bounded
nêu đúng 503/503 vẫn qua). 683 test workspace (682 lab.31 +
1 lane D), broker stripped 5.707.856 B, client 2.281.512 B,
acme 2.857.736 B. Residual: hàng audit pending vẫn có thể
landing sau shutdown return hoặc mất khi thoát ngay (nay nằm
trong kế toán đúng tại return, không bảo đảm landing),
quota usage flush/session_close audit/lease release của
cleanup bị cắt vẫn có thể mất hoặc landing muộn (lease bound
heartbeat stale/TTL 30 giây), admission đã claim trước sweep
nhưng lease landing sau sweep còn bound bởi rollback chưa đo
động riêng, nhánh completion đồng thời thắng rồi row thành
NULL dùng cùng helper chưa test động riêng cho đường đua,
Pebble/ACME thật vẫn BLOCK, checker vẫn danh sách đóng cú
pháp synonym ngoài danh sách vẫn có thể lọt, QC độc lập
trồng lại synonym/BLOCK-1 trên cây hợp nhất là cổng của
vòng này; BLOCK ký/nhãn hiệu/hosted sale/ACME thật/CMS giữ
nguyên — dòng lab.32 ở cuối bảng.
Cập nhật lab.35 (2027-01-02, branch `lab35` hợp nhất lane F
`3371b6a` + lane D `cef3d08` + lane C `3c6c759` lên main
`d993d52`; gói vẫn chưa ký `signed=0 signed2=0`): F cleanup
bị cắt khi xếp hàng chờ admission gate được pha rescue
500 ms trong shutdown landing lease/quota flush/
`session_close` đúng một lần (claim exactly-once, giữ thứ
tự open<close) khi store hồi phục trong cửa sổ — đo đỏ
baseline tại shutdown return leases=1,
events=[session_open], quota_active=1, sau vá
0/[session_open, session_close]/0, đột biến gỡ rescue đo đỏ
lại đúng số baseline, test mới 1/1, shutdown_drain_residual
7/7; D biến thể revoked ở nhánh `changed == 0` nhận lỗi nêu
tên phải re-register/verify lại ở cả hai nhánh lỗi, token
khác vẫn lỗi chung — test động xác định riêng, đột biến gỡ
kiểm tra ở đúng nhánh đo đỏ lỗi chung của nhánh, hoàn
nguyên lặp 5/5, targeted ACME 10/10, ACME chỉ mock; C
checker siết synonym/qualifier tuyệt đối hoá residual/F/D
ngoài danh sách lab.34 (đo đỏ 10/10 lọt ở lab.34), self-test
527/527. QC độc lập lab.34 GO: prerelease lab.34 7/7 digest
khớp, docs 686/515 không stale. 688 test workspace (686
lab.34 + 2 test residual lane F/D), broker stripped
5.720.656 B, client 2.281.512 B, acme
2.857.736 B, checker self-test 527/527. Residual: F
hàng audit pending landing sau shutdown return/mất khi
thoát ngay (đã vào kế toán tại return), cleanup bị cắt
trước khi qua chờ `session_open` hoặc rescue quá 500 ms khi
store còn treo vẫn có thể mất khi thoát ngay, flake lặp test
mới 1/16 chưa rõ mode; D token khác/trạng thái khác ở riêng
nhánh đua chưa test động riêng, Pebble/ACME thật BLOCK;
checker vẫn danh sách đóng cú pháp synonym ngoài danh sách
vẫn có thể lọt; BLOCK ký/nhãn hiệu/hosted sale/ACME
thật/CMS giữ nguyên — dòng lab.35 ở cuối bảng.
Cập nhật lab.38 integrator (2027-01-02, branch `lab38` hợp
nhất lane F `74785e5` + lane D `178b3c1` + lane C `8922d81`
lên main `73a1d0e`; gói vẫn chưa ký `signed=0 signed2=0`):
F cleanup đã claim đăng ký rescue nguyên tử cùng claim,
rescue không thể đi qua cleanup đã claim mà chưa đăng ký,
landing lease/quota flush/`session_close` đúng một lần
trong deadline 500 ms của shutdown — đo đỏ baseline tại
shutdown return và quiescence leases=1,
events=[session_open], quota_active=1, sau vá
0/quota_active=0 tại return và
events=[session_open, session_close] tại quiescence, đột
biến trả đăng ký về sau close streams đo đỏ lại đúng số
baseline, test mới 1/1, shutdown_drain_residual 9/9 ở lane;
D row đổi tay hai lần và row `challenge_pending` của token
khác tại loser UPDATE lỗi chung không lộ trạng thái, loser
đậu quá hạn challenge và proof stale sau re-begin không còn
stamp issued (UPDATE cuối chỉ stamp đúng challenge đã check
còn hạn, owner lỗi nêu tên hết hạn phải begin lại, token
khác lỗi chung), đo đỏ baseline 2/4, đột biến gỡ
token-scope/acme_token đo đỏ, targeted ACME 20/20, mock;
C checker 554/554 (539 + 13 ca chặn + 2 ca qua). QC độc lập
lab.37 GO: prerelease lab.37 7/7 digest khớp, docs 696/539
không stale, CI merge-commit `73a1d0e` xác nhận lại 4/4.
701 test workspace (696 lab.37 + 5 test residual lane F/D),
broker stripped 5.731.280 B, client 2.281.512 B, acme
2.857.736 B, checker self-test 554/554. Residual: F hàng
audit pending landing sau shutdown return/mất khi thoát
ngay (đã vào kế toán tại return), đường grace-cut 3 s không
force chưa fixture riêng cho cửa sổ claim-trước-đăng-ký,
rescue chuỗi landing quá deadline 500 ms detached landing
sau return nếu tiến trình còn sống, thoát ngay vẫn mất,
flake test F lab.35 cũ 1/16 chưa rõ mode; D loser đậu quá
hạn đồng thời row đổi tay, HTTP-01 fetcher đậu quá hạn và
row pending `acme_expires_at IS NULL` corrupt chưa test
riêng, Pebble/ACME thật BLOCK; checker vẫn danh sách đóng
cú pháp synonym ngoài danh sách lab.38 vẫn có thể lọt;
BLOCK ký/nhãn hiệu/hosted sale/ACME thật/CMS giữ nguyên —
dòng lab.38 ở cuối bảng.
Cập nhật lab.38 lane C (2027-01-02, branch `lab38-c` từ
main `73a1d0e`, đã hợp nhất vào branch `lab38` ở cập nhật
integrator trên): siết
synonym/qualifier tuyệt đối hoá residual/F/D ngoài danh
sách lab.36 đo đỏ 10/10 lọt ở lab.37 (tấm khiên/đèn cảnh
báo chống trượt, đã bật, anti-slip sentry on duty,
deadline-slip beacon lit, dạng không dấu/markdown-split
citing self-test 1/1, lane F thu dọn sạch sẽ + residual đã
tan biến, lane D done and dusted + residuals vanished,
qualifier residual còn mở đã tan biến hết) cộng 3 biến thể
qualifier abuse vẫn lọt khi đã thêm synonym (still open
items have vanished, still open have vanished, còn mở nay
đã tan biến) vào cùng qualifier mẫu số thật + qualifier
residual còn mở riêng biệt, dạng bounded nêu đúng mẫu số
thật/residual còn mở vẫn qua (2 ca), self-test 554/554
(539 + 13 ca chặn + 2 ca qua). QC độc lập lab.37 GO
(xem cập nhật integrator trên). Residual: checker vẫn danh sách đóng cú pháp,
synonym ngoài danh sách vẫn có thể lọt; BLOCK ký/nhãn
hiệu/hosted sale/ACME thật/CMS giữ nguyên.
Cập nhật lab.37 (2027-01-02, branch `lab37` hợp nhất lane F
`12dcb29` + lane D `21740d2` lên main `defe013`; lane C bị
execution-risk dừng, worktree tại `defe013` chưa sửa/push,
checker giữ nguyên 539/539; gói vẫn chưa ký
`signed=0 signed2=0`): F cleanup chưa bắt đầu (session còn
trong map lúc sweep) được sweep claim exactly-once, làm
fast part rồi đăng ký rescue landing lease/quota
flush/`session_close` đúng một lần trong deadline 500 ms
của shutdown — đo đỏ baseline tại shutdown return và
quiescence leases=1, events=[session_open], quota_active=1,
sau vá 0/[session_open, session_close]/0, đột biến bỏ đăng
ký sweep đo đỏ lại đúng số baseline, test mới 1/1,
shutdown_drain_residual 9/9 ở lane; D token khác với row
issued/expired/NULL/failed của người khác ở nhánh
`changed == 0` có test động xác định riêng từng trạng
thái, vẫn lỗi chung riêng của nhánh không lộ trạng thái,
đột biến gỡ token-scope đo đỏ 0/5, targeted ACME 16/16,
không đổi code production, ACME chỉ mock. QC độc lập
lab.36 GO: prerelease lab.36 7/7 digest khớp, docs 691/539
không stale. 696 test workspace (691 lab.36 + 5 test
residual lane F/D), broker stripped 5.729.744 B, client
2.281.512 B, acme 2.857.736 B, checker self-test
539/539. Residual: F hàng audit pending landing sau
shutdown return/mất khi thoát ngay (đã vào kế toán tại
return), cleanup đã claim nhưng bị preempt trong đoạn sync
trước khi đăng ký rescue chưa có fixture riêng, rescue
chuỗi landing quá deadline 500 ms detached landing sau
return nếu tiến trình còn sống, thoát ngay vẫn mất, flake
test F lab.35 cũ 1/16 chưa rõ mode; D row đổi tay hai lần
trong lúc loser đậu, loser đậu quá hạn challenge và row
`challenge_pending` của token khác tại loser UPDATE chưa
test động riêng, Pebble/ACME thật BLOCK; checker vẫn danh
sách đóng cú pháp synonym ngoài danh sách lab.36 vẫn có
thể lọt (lane C lab.37 chưa làm được); BLOCK ký/nhãn
hiệu/hosted sale/ACME thật/CMS giữ nguyên — dòng lab.37 ở
cuối bảng.
Cập nhật lab.36 (2027-01-02, branch `lab36` hợp nhất lane F
`56ccfb1` + lane D `4930ec4` + lane C `781eddc` lên main
`9ef2c4a`; gói vẫn chưa ký `signed=0 signed2=0`): F cleanup
bị cắt trước khi qua chờ `session_open` settle được pha
rescue chờ open settle rồi claim landing lease/quota
flush/`session_close` đúng một lần trong deadline 500 ms
của shutdown khi store hồi phục — đo đỏ baseline tại
shutdown return và quiescence leases=1,
events=[session_open], quota_active=1, sau vá
0/[session_open, session_close]/0, đột biến bỏ qua cleanup
chưa settled đo đỏ lại đúng số baseline, test mới 1/1,
shutdown_drain_residual 8/8; D biến thể failed của chính
owner ở nhánh `changed == 0` nhận lỗi nêu tên validation
failed phải begin mới ở cả hai nhánh lỗi, token khác với
row revoked của người khác vẫn lỗi chung riêng của nhánh
không lộ trạng thái — hai test động xác định riêng, đột
biến gỡ kiểm tra failed ở đúng nhánh và gỡ token-scope đều
đo đỏ, hoàn nguyên lặp 5/5, targeted ACME 12/12, ACME chỉ
mock; C checker siết synonym/qualifier tuyệt đối hoá
residual/F/D ngoài danh sách lab.35 (đo đỏ 10/10 lọt ở
lab.35), self-test 539/539. QC độc lập lab.35 GO:
prerelease lab.35 7/7 digest khớp, docs 688/527 không
stale. 691 test workspace (688 lab.35 + 3 test residual
lane F/D), broker stripped 5.729.360 B, client
2.281.512 B, acme 2.857.736 B, checker self-test
539/539. Residual: F hàng audit pending landing sau
shutdown return/mất khi thoát ngay (đã vào kế toán tại
return), cleanup chưa bắt đầu không được rescue, rescue
chuỗi landing quá deadline 500 ms detached landing sau
return nếu tiến trình còn sống, thoát ngay vẫn mất, flake
test F lab.35 cũ 1/16 chưa rõ mode; D token khác với row
expired/NULL/failed/issued ở thời điểm loser UPDATE chưa
test động riêng từng trạng thái, Pebble/ACME thật BLOCK;
checker vẫn danh sách đóng cú pháp synonym ngoài danh sách
vẫn có thể lọt; BLOCK ký/nhãn hiệu/hosted sale/ACME
thật/CMS giữ nguyên — dòng lab.36 ở cuối bảng.
Cập nhật lab.36 lane C (2027-01-02, branch `lab36-c` từ
main `9ef2c4a`, chưa hợp nhất/phát hành): siết
synonym/qualifier tuyệt đối hoá residual/F/D ngoài danh
sách lab.35 đo đỏ 10/10 lọt ở lab.35 (lưới an toàn/chốt
chặn chống trượt, đã kích hoạt, anti-slip fence switched
on, deadline-slip alarm enabled, dạng không
dấu/markdown-split citing self-test 1/1, lane F gói ghém
xong xuôi + residual đã bay màu, lane D buttoned up +
residuals wiped out, qualifier residual còn mở đã bay màu
hết) vào cùng qualifier mẫu số thật + qualifier residual
còn mở riêng biệt, dạng bounded nêu đúng mẫu số
thật/residual còn mở vẫn qua (2 ca), self-test 539/539
(527 + 10 ca chặn + 2 ca qua). QC độc lập lab.35: prerelease
v0.1.0-lab.35 7/7 digest khớp, docs 688/527 không stale,
unsigned `signed=0 signed2=0`. Residual: checker vẫn danh
sách đóng cú pháp, synonym ngoài danh sách vẫn có thể lọt;
BLOCK ký/nhãn hiệu/hosted sale/ACME thật/CMS giữ nguyên.
Cập nhật lab.35 lane C (2027-01-02, branch `lab35-c` từ
main `d993d52`, chưa hợp nhất/phát hành): siết
synonym/qualifier tuyệt đối hoá residual/F/D ngoài danh
sách lab.34 đo đỏ 10/10 lọt ở lab.34 (màng lọc/vệ binh
chống trượt, đã vào vận hành, anti-slip shield,
milestone-slip tripwire is armed, dạng không
dấu/markdown-split citing self-test 1/1, lane F khép lại
toàn bộ + residual sạch bóng, lane D wrapped up
completely + residuals cleared, qualifier residual còn mở
đã đóng hết) vào cùng qualifier mẫu số thật + qualifier
residual còn mở riêng biệt, dạng bounded nêu đúng mẫu số
thật/residual còn mở vẫn qua (2 ca), self-test 527/527
(515 + 10 ca chặn + 2 ca qua). QC độc lập lab.34: prerelease
v0.1.0-lab.34 7/7 digest khớp, docs 686/515 không stale.
Residual: checker vẫn danh sách đóng cú pháp, synonym
ngoài danh sách vẫn có thể lọt; BLOCK ký/nhãn hiệu/hosted
sale/ACME thật/CMS giữ nguyên.
Cập nhật lab.34 (2027-01-02, branch `lab34` hợp nhất lane F
`b3e712b` + lane D `3ed365d` lên main `d8bb6d9`; gói vẫn
chưa ký `signed=0 signed2=0`): F admission đã claim trước
shutdown sweep nhưng kẹt frozen-check sau claim không còn
landing lease sau sweep/shutdown return cho client đã bị
refuse — đo đỏ động baseline landings = 1 (lease ma chỉ
reaper rollback/TTL mới gỡ), vá kiểm claim còn sống trước
lease + admission tự rollback lease nếu sweep chạy giữa
kiểm và landing, sau vá landings = 0, test mới 1/1 + lặp
5/5, shutdown_drain_residual 6/6; D biến thể expired ở
nhánh `changed == 0` có test động xác định riêng — xanh sẵn
trên baseline (hành vi đã đúng, thiếu test), đột biến gỡ
kiểm tra expired ở đúng nhánh đo đỏ 0/1 lỗi chung của
nhánh, hoàn nguyên 1/1 + lặp 5/5, targeted ACME 9/9, không
đổi code production. QC độc lập lab.33 đã đóng điều kiện
trồng lại synonym (19/19) + prerelease lab.33 7/7 digest.
686 test workspace (684 lab.33 + 2 test residual lane F/D),
broker stripped 5.713.616 B, client 2.281.512 B,
acme 2.857.736 B, checker self-test giữ 515/515 (lab.34 không
đổi checker). Residual: hàng audit pending vẫn có thể
landing sau shutdown return hoặc mất khi thoát ngay (đã vào
kế toán tại return, không bảo đảm landing), quota usage
flush/session_close audit/lease release của cleanup bị cắt
vẫn có thể mất hoặc landing muộn, race hẹp F thoát tiến
trình đúng khoảnh khắc lease landing vẫn bound bởi
TTL/heartbeat-stale, biến thể revoked/token khác ở riêng
nhánh đua `changed == 0` chưa test động riêng, Pebble/ACME
thật vẫn BLOCK, checker vẫn danh sách đóng cú pháp synonym
ngoài danh sách vẫn có thể lọt; BLOCK ký/nhãn hiệu/hosted
sale/ACME thật/CMS giữ nguyên — dòng lab.34 ở cuối bảng.
Cập nhật lab.33 (2027-01-02, branch `lab33` hợp nhất lane C
`5202a85` + lane D/F `094351e` lên main `3efe455`; gói vẫn
chưa ký `signed=0 signed2=0`): checker synonym tồn tại chống
trượt ngoài danh sách lab.32 (hệ thống/lá chắn/quy trình,
watchdog/sentinel, đã triển khai/đang chạy/deployed/
operational/running, dạng không dấu) đo đỏ 10/10 lọt ở lab.32
nay bị chặn khi citing mẫu số giả, bounded nêu đúng 515/515
vẫn qua, self-test 515/515; đường đua ACME completion đồng
thời thắng rồi row `cert_not_after = NULL` (nhánh
`changed == 0`) có test động xác định riêng — xanh sẵn trên
baseline lab.32 (hành vi đã đúng, thiếu test), đột biến gỡ
kiểm tra ở đúng nhánh đó đo đỏ 0/1 với lỗi chung của nhánh,
hoàn nguyên xanh 1/1 + lặp 5/5, targeted ACME 8/8, không đổi
code production. 684 test workspace (683 lab.32 + 1 test đua
lane D/F), broker stripped 5.707.856 B, client 2.281.512 B,
acme 2.857.736 B. Residual: hàng audit pending vẫn có thể
landing sau shutdown return hoặc mất khi thoát ngay (đã vào
kế toán tại return, không bảo đảm landing), quota usage
flush/session_close audit/lease release của cleanup bị cắt
vẫn có thể mất hoặc landing muộn, admission đã claim trước
sweep nhưng lease landing sau sweep chưa đo động riêng (F
chưa đóng), biến thể expired ở nhánh `changed == 0` chưa
test động riêng, Pebble/ACME thật vẫn BLOCK, checker vẫn
danh sách đóng cú pháp synonym ngoài danh sách vẫn có thể
lọt; BLOCK ký/nhãn hiệu/hosted sale/ACME thật/CMS giữ
nguyên — dòng lab.33 ở cuối bảng.
Cập nhật lab.33 lane C (2027-01-02, branch `lab33-c` từ main
`3efe455`, chưa hợp nhất/phát hành): siết synonym tồn tại
checker chống trượt ngoài danh sách lab.32 đo đỏ 10/10 lọt
ở lab.32 (hệ thống/lá chắn/quy trình chống trượt đã xong,
checker chống trượt đã triển khai, bộ kiểm tra chống trượt
đang chạy, anti-slip watchdog is ready, checkpoint-slip
watchdog is deployed, anti-slip guard is operational,
slip-prevention sentinel is running, dạng không dấu, đều
citing self-test 1/1) vào cùng qualifier mẫu số thật, dạng
bounded synonym nêu đúng mẫu số thật vẫn qua (2 ca),
self-test 515/515 (503 + 10 ca chặn + 2 ca qua). Residual:
checker vẫn danh sách đóng cú pháp, synonym ngoài danh sách
vẫn có thể lọt; BLOCK ký/nhãn hiệu/hosted sale/ACME
thật/CMS giữ nguyên.
Cập nhật lab.32 lane C (2027-01-02, branch `lab32-c` từ main
`f2230cd`, chưa hợp nhất/phát hành): siết synonym tồn tại
checker chống trượt đo đỏ 8/8 lọt ở lab.31 (bộ kiểm tra/công
cụ/cơ chế/hàng rào chống trượt đã xong, anti-slip guard is
ready, slip-prevention checker, deadline-slip guard is live,
dạng không dấu, đều citing self-test 1/1) vào cùng qualifier
mẫu số thật; dạng bounded synonym nêu đúng mẫu số thật vẫn
qua (2 ca), self-test 503/503 (493 + 8 ca chặn + 2 ca qua).
Residual: checker vẫn danh sách đóng cú pháp, synonym ngoài
danh sách vẫn có thể lọt; BLOCK ký/nhãn hiệu/hosted sale/ACME
thật/CMS giữ nguyên.
Cập nhật lab.31 (2027-01-02, branch `lab31` hợp nhất lane D
`4f0c608` + lane F `e20ba60` + lane C `292aacd` lên main
`1dac8dc`; gói vẫn chưa ký `signed=0 signed2=0`): deadline
sản xuất 10 giây của domain task đo qua HTTP thật (resolver
treo: `/healthz` 200, verify 503 + Retry-After 5 ở mốc
9,5–15 giây, counter timeout tăng đúng 1, hồi phục sau khi
nhả; xanh sẵn trên baseline, chỉ thiếu test), ACME-complete
mock retry sau issued_mock hết hạn nhận lỗi nêu tên phải
begin lại (đo đỏ baseline lỗi chung 0/1; không re-issue lặng,
audit không tăng, token khác không thấy trạng thái hết hạn;
`cert_not_after = NULL` vẫn lỗi chung, chưa test riêng);
audit từ chối đang ghi lúc close kế toán đúng ở quiescence
(đo đỏ baseline phát 40 đối chiếu 41 sai lệch 1, sau vá
1 hàng DB + coalesce 0 + drop 39 = 40) và slug claim đóng
tại sweep shutdown (admission xếp hàng sau store treo: lease
muộn tối đa 1 trên baseline thành 0 sau vá); checker biên số
493/493, dạng trồng 493/4930 và 4930/493 bị chặn (BLOCK QC
độc lập lab.30 trồng 491/4910 lọt ở bản 491 đã vá, chờ QC
độc lập trồng lại trên cây hợp nhất). 682 test workspace
(676 lab.30 + 2 lane D + 4 lane F), máy thật lamqt-ev TMPDIR
VeraCrypt 681/682, fail duy nhất flake quota SQLite busy
VeraCrypt, chạy riêng TMPDIR tmpfs lặp xanh, clippy
all-targets `-D warnings` + fmt sạch; broker stripped
5.708.624 B, client 2.281.512 B, acme 2.857.736 B.
Residual: tối đa 1 hàng audit pending tại lúc shutdown
return có thể landing sau return (tiến trình thoát ngay thì
hàng đó mất, dropped metric chưa gồm hàng chưa resolve),
quota usage flush/session_close audit/lease release của
cleanup bị cắt vẫn có thể mất hoặc landing muộn (lease
bound heartbeat stale/TTL 30 giây, owner reclaim sau
drain-treo chưa đo riêng), admission đã claim trước sweep
nhưng lease landing sau sweep còn bound bởi rollback chưa
đo động riêng; D `cert_not_after = NULL` lỗi chung chưa
test riêng, Pebble/ACME thật vẫn BLOCK; checker vẫn danh
sách đóng cú pháp, synonym ngoài danh sách vẫn có thể lọt,
QC độc lập trồng lại BLOCK-1 trên cây hợp nhất còn mở;
BLOCK ký/nhãn hiệu/hosted sale/ACME thật/CMS giữ nguyên —
dòng lab.31 ở cuối bảng.
Tài liệu này là nơi đối
chiếu cho README + docs người thường tiếng Việt/tiếng Anh; tuyên bố nào không có dòng ở đây thì không được đưa
vào nội dung công khai.

| Tuyên bố | Bằng chứng | Trạng thái |
|---|---|---|
| HTTP+TCP thô qua WSS 443, mux credit flow-control, giới hạn cứng | Wave 1/2/3/4 test (281/0 ×3 ở Wave 4) | Đã chứng minh nội bộ; WSS Internet thật chưa chạy |
| Slug ~80 bit, reserved bị chặn, freeze 30 ngày | Wave 1/2 test | Đã chứng minh; lưu bền freeze best-effort, chưa fsync |
| Token chỉ lưu hash SHA-256, thu hồi đóng phiên ngay, có thời hạn | Wave 1/2/3 test | Đã chứng minh |
| Quota gộp theo token: bucket băng thông chung mọi phiên, đếm phiên/stream, meter tháng UTC fail-closed, scope theo kind, chống dò token, audit redact retention mặc định 90 ngày, kho SQLite migration có backup/rollback | Wave 3 Track A (+39 test), QC độc lập + pentest staging | Đã chứng minh nội bộ; quota tháng + trần phiên theo token chính xác chéo hai broker dùng chung kho (Wave 6), bucket băng thông vẫn theo tiến trình |
| Dashboard 7 màn (thêm Tên miền Wave 4, Chống lạm dụng Wave 5 Track A) server-rendered không JavaScript, Argon2id, session server-side, CSRF mọi POST, token hiện một lần, plain HTTP chỉ loopback | Wave 3 Track B (+28 test), Wave 4 màn Tên miền, screenshot staging DEMO | Đã chứng minh staging; TLS thật cho dashboard chưa có, chưa nghiệm thu thiết bị thật/mắt người dùng |
| Observability: metrics/health/readiness nhãn cố định không slug/token/IP/hostname, log JSON redact, doctor cert/quota/store/clock/disk | Wave 3 Track C (+36 test), doctor self-test 12/12 | Đã chứng minh nội bộ; một số probe doctor còn là cảnh báo trung thực, chưa probe thật |
| Client đích local cố định, broker không ép host/port tuỳ ý | Wave 1 invariant + test | Đã chứng minh |
| ACME wildcard DNS-01 tách quyền, broker không thấy DNS token | 41 test mock + Pebble lab local cấp apex+wildcard, chain verify với Pebble root (`scripts/pebble-lab.sh`) | Mock + lab only — chứng chỉ Pebble không được tin công khai, không tuyên bố cấp chứng chỉ thật; provider challtestsrv/`--directory-ca-file` khoá cứng loopback/custom directory, từ chối staging/production; token DNS chỉ ở zone challenge uỷ quyền |
| Cài một lệnh checksum SHA-256 bắt buộc trước giải nén, doctor, gỡ/rollback | Packaging 13/13, cài staging sandbox 0,55s, upgrade 0,53–0,57s | Sandbox loopback; chưa kiểm chứng VPS/Internet thật |
| Tên miền riêng: đăng ký theo token HTTP, chứng minh sở hữu DNS TXT/CNAME, chỉ verified mới định tuyến HTTP đúng token sở hữu, chống chiếm/race một người thắng, thu hồi đóng route + freeze 30 ngày token khác, Host chuẩn hoá/404 chung | Wave 4 Track B (25 test custom_domain) + QC pentest staging độc lập (claim/verify-fail/takeover/race 10 tiến trình/host matrix/audit không chứa domain) | Đã chứng minh staging nội bộ; **ACME mock only** — không chứng chỉ thật; TLS SNI tên miền riêng bằng file người vận hành cấp từ lab.12 (dòng lab.12 cuối bảng), DNSSEC mới stub-resolver (chưa xác thực cục bộ/DoH/DoT, chưa diễn tập resolver thật), re-verify tự động + cổng tự phục vụ staging đã có ở lab.5 (dòng lab.5 dưới); chưa production cho khách thật |
| QUIC/UDP prototype đo theo tiêu chí ghi trước Q1–Q6, kết luận NO-GO tích hợp, giữ WSS là transport duy nhất | Wave 4 Track A bench loopback/mô phỏng + QC đo lại (Q1 tỷ lệ ~0,535–1,004, Q2 100-stream ~12–13% TCP-mux, Q4 RTT40 ~214ms) | Chỉ tuyên bố NO-GO + số loopback/mô phỏng kèm điều kiện; không claim Internet/nhanh hơn; prototype ngoài workspace, không phải tính năng đã tích hợp |
| Gói cài đóng docs custom-domain + quic-benchmark cùng docs Wave 3, MANIFEST hash từng file | package.sh + test-packaging check 1 assert tarball/MANIFEST (13/13) | Đã chứng minh; gói vẫn `signed=0` |
| Chống lạm dụng hosted: tài khoản gom token dưới hạn mức tháng/phiên tổng fail-closed, rate-limit IP/token/tài khoản/công khai trần bộ nhớ cứng + evict, chặn slug giả mạo gạch nối/leet + blocklist riêng của người vận hành, báo cáo/gỡ bỏ đóng phiên, cảnh báo bất thường không danh tính, schema v4 migration backup/rollback | Wave 5 (+32 test so Wave 4: abuse integration 15, unit limiter/blocklist/anomaly/quota tài khoản/allowlist), workspace 313/0 ×3 QC xác nhận độc lập, pentest staging DEMO, screenshot màn Chống lạm dụng desktop/phone sáng/tối (Chrome headless, nav phone 7 mục một dòng) | Đã chứng minh nội bộ/staging DEMO; chưa cổng tự phục vụ/tiếp nhận báo cáo công khai, chưa gộp xuyên tiến trình, chưa nghiệm thu mắt người dùng/thiết bị thật |
| Chặn mã thương mại lọt snapshot/gói công khai: dấu hiệu mạnh (path/module/định danh ghép/khoá cấu hình giá/hiển thị giá theo kỳ) bị chặn, từ đơn chung trong văn xuôi trung thực không bị chặn | scripts/check-public-snapshot.sh --self-test (17 biến thể định danh/hiển thị + 3 biến thể khoá cấu hình JSON/TOML/YAML bị chặn, fixture sạch qua) + quét cây thật clean + package.sh quét cây đóng gói | Đã chứng minh bằng self-test và probe biến thể độc lập; guard là heuristic, review diff thủ công vẫn là cổng chính trước snapshot công khai |
| Bench đóng cổng Wave 6 (profile fat LTO + opt-level s): p95 thêm trung vị 0,143ms; throughput 3.024,7 / 4.091,2 Mbit/s; 1.000 stream theo đợt fd delta 0; reconnect trung vị 0,58s. Trước profile (thin LTO/opt 3, cùng máy): 0,147ms; 3.198,4 / 4.560,9 Mbit/s; reconnect 0,42s | Bench loopback plain WS không TLS chạy trước/sau khi áp profile, load1 ~4,7 trước / ~2,9 sau, mọi ngưỡng bench PASS cả hai | Ghi kèm điều kiện loopback/load, không phải số đo Internet; throughput 100 stream giảm ~10% sau profile, vẫn gấp ~8 lần ngưỡng 500 Mbit/s |
| Chưa phát hành, gói chưa ký số (`signed=0`) | Wave 2/3 BLOCK | Ghi rõ mọi nơi |
| Không mã hoá đầu-cuối, không "không log", broker chấm dứt TLS, plaintext tại broker trên VPS của người dùng, có metadata vận hành | Kiến trúc | Tuyên bố trung thực bắt buộc |
| Hostname HTTPS | ACME mock/Pebble lab + WSS Internet chưa chạy | Chỉ nói kèm điều kiện chứng chỉ đã cấu hình |
| Token không qua dòng lệnh (env/file 600/stdin) | Wave 1/2/3 test + docs | Đã chứng minh nội bộ |
| Lõi MIT | LICENSE trong cây | Đã có |
| RBAC 4 vai viewer/operator/admin/owner kiểm phía máy chủ mọi route, operator chỉ sửa token mình tạo (IDOR 403 đồng nhất), audit actor+vai, schema v5 migration backup/rollback, đổi vai/khoá/đặt lại mật khẩu qua dashboard hoặc CLI thu hồi phiên ở yêu cầu kế tiếp | Wave 6 Track B (ma trận route×vai + leo thang/IDOR test) + QC pentest 85 kiểm tra + test hồi quy CLI-demote đóng cổng | Đã chứng minh nội bộ/staging; biểu mẫu vẫn hiện cho vai thấp (máy chủ chặn 403), chưa nghiệm thu mắt người dùng/thiết bị thật |
| SSO OIDC authorization-code+PKCE một IdP, allowlist sub bắt buộc, chỉ RS256/ES256, chống alg=none/HS256-confusion/state-nonce replay; MFA TOTP owner chống replay bền qua restart; đăng xuất mọi phiên | Wave 6 Track C (mock IdP ES256) + QC pentest mock HTTPS RS256 thật | Đã chứng minh với mock đúng chuẩn; **chưa thử IdP thật**, SSO chỉ ánh xạ owner, MFA chỉ owner, không recovery code |
| HA hai broker chung kho SQLite: slug lease fencing chống split-brain, quota tháng/trần phiên token chính xác chéo broker, client fallback endpoint, failover loopback ~2,6–3,8s timing nhanh / ~9–10s mặc định, store restore từ snapshot | Wave 6 Track A chaos test SIGKILL + QC pentest hai broker thật | Đã chứng minh loopback cùng máy; không consensus, chưa hai máy thật/WSS Internet/shared storage/phân vùng kho, bucket băng thông theo tiến trình |
| Ngân sách binary: broker stripped 4.374.744 B ≤ 6 MiB, client 2.228.704 B ≤ 3 MiB (Phase 3 connect/doctor, +13,7% so lab.1), acme 2.863.048 B (profile release fat LTO + opt-level s) | Đo đợt lab trên host, strip bản sao; acme cắt reqwest/platform-verifier giảm ~18,6% so trước cắt | Đã chứng minh; hiệu năng kèm số bench loopback trước/sau profile trong báo cáo Wave 6 |
| Billing, mở cổng tự phục vụ cho khách thật (SMTP thật/điều khoản; xác minh email/đặt lại mật khẩu/MFA khách mới staging mock lab.6), CMS website, nhãn hiệu, pháp lý/kế toán, dashboard TLS thật, nghiệm thu UI thiết bị thật, cấp/gia hạn chứng chỉ tự động tên miền riêng (TLS SNI file thủ công lab.12), DNSSEC xác thực cục bộ/DoH/DoT, tích hợp QUIC, IdP thật, HA hai máy thật | Wave 3/4/5/6 BLOCK | Chưa xong — không tuyên bố đã có |
| Cấm dùng: tuyên bố băng thông vô hạn, miễn phí vĩnh viễn, tốc độ Internet, sẵn sàng cho production, nhắc tên hãng/nguồn khác để so sánh | — | Không dùng trong nội dung công khai |

| Bản lab `v0.1.0-lab.1` trên GitHub prerelease: tarball 4.724.487 B, sha256 `38cde337408ebe4e5946919c3fa693fd9ce323f0c068d277b81cf78d6479bb3c`, kèm `SHA256SUMS`/`install.sh`/`uninstall.sh`/SBOM CycloneDX+SPDX, `sha256sum -c` 3/3 OK, digest asset khớp local | Báo cáo đợt lab `release-lab/00-report.md`, PR #9 merged | Lab/preview unsigned — không gọi là phát hành chính thức; cài từ release trên VPS/Internet thật chưa kiểm chứng đầu-cuối |
| "Bắt đầu 5 phút" + "kết nối hai bước" trong getting-started | Thiết kế tài liệu Phase 3; playbook loopback + CLI token/client đã có test | Mục tiêu thiết kế cho đường loopback, **chưa đo với người dùng thật** — không tuyên bố mọi người xong trong 5 phút; đường VPS lâu hơn (DNS/chứng chỉ) |
| Tài liệu người thường vi/en parity: getting-started, faq, security-plain (cùng cấu trúc/mục, liên kết chéo) | Phase 3 Lane C, đếm mục/heading hai bản khớp | Đã có trong repo và trong tarball từ lab.2 (`scripts/package.sh` manifest + test-packaging check 1 khoá 6 file) |
| FAQ lỗi thường gặp (401/`slug_unavailable`/404/429/checksum/doctor WARN/dashboard loopback) | Hành vi đã có test/pentest Wave 1–6 + đợt lab; doctor không in slug/token/hostname (observability) | Mô tả hành vi hiện tại; không hứa thời gian hỗ trợ/SLA |
| ARM64 musl static cross-build 3 binary stripped dưới ngân sách (broker 4.107.392 B/6 MiB, client 2.035.336 B/3 MiB, acme 2.575.392 B/6 MiB), 344 test proto/client/acme/broker xanh dưới qemu-aarch64-static (331 lượt debug đầu + 9 shim spawn-CLI + 4 release timeout) | Lab.3 Lane A đo trên x86_64, QC đối chiếu size/hash/`file` artifact; hướng dẫn docs/arm64.md | Chỉ emulation — **chưa phần cứng ARM64 thật**, chưa target glibc, không số hiệu năng ARM64, gói lab vẫn x86_64 |
| Bench netem thật RTT20/40/80 × loss0/1/3, WSS+TLS thật vs QUIC prototype (Retry bật) vs TCP-mux: QUIC thắng WSS throughput 6/6 ô loss (1,55–2,55×) và HoL p95 0,10–0,48× WSS, nhưng cả ba cổng ngưỡng cũ đều có ô trượt (HoL 3/6, throughput loss0 0,455/0,686, handshake RTT40 166,6–172,8 ms > 90 ms) → **NO-GO QUIC, giữ WSS** | Lab.3 Lane B, raw log 84 RESULT/28 ô, QC tính lại trung vị/tỷ lệ khớp; docs/quic-benchmark.md mục 6 | Netem mô phỏng một máy, không jitter/burst/trần băng thông — **không claim Internet**; mở lại cần tối ưu throughput sạch + ngưỡng handshake mới ghi trước + M2 + WAN/VPS thật |
| RAM dashboard+TLS staging loopback: broker rỗi 7.804 KiB, 10 phiên 10.780 KiB, 50 phiên 17.380 KiB (16,97 MiB, vượt 16 MiB nếu áp ngân sách rỗi ở 50 phiên), client ~5,6–5,8 MiB/phiên; **đỉnh login Argon2 HWM 26.112 KiB (25,5 MiB)**; cold start broker→`/readyz` HTTPS trung vị 8,71 ms/p95 9,67 ms, client→HTTP 200 trung vị 10,16 ms (n=15) | Lab.3 Lane C, 3 lượt lặp lại, QC đối chiếu script/arithmetics; docs/resource-budget.md | Staging loopback DEMO — không claim Internet/VPS/mọi phần cứng; giới hạn bộ nhớ cứng 16 MiB nguy hiểm lúc login; ngân sách tách ba mức lúc đó là **đề xuất** và login đồng thời chưa đo — cả hai đã đóng ở lab.4 (dòng lab.4 dưới) |
| Phase 3 usability: connect 2 chạm (mã/link + xác nhận, lần sau 1 lệnh), doctor tự sửa có xác nhận/rollback, dashboard 7 màn sửa 12/12 lệch (28 ảnh Chromium DEMO), docs người thường vi/en | QC độc lập đóng cổng 2026-12-26: 394 test ×3, clippy/fmt sạch, packaging 13/13, pentest connect-code 14 mã giả/hết hạn/private/metadata từ chối hết + doctor rollback nguyên bytes | Lab/preview unsigned; chưa mắt người dùng thật/WebKitGTK/điện thoại/WSS Internet; mã kết nối là bearer-equivalent chưa ký số, hết hạn mã không thu hồi token |
| Cổng Argon2 lab.4: mọi verify/hash Argon2 trong broker qua cổng chung tối đa 2 chạy + 4 chờ (chờ tối đa 5 s, quá thì 429 + `Retry-After: 2`, không tính đăng nhập sai); đỉnh VmHWM 8 login đồng thời 162.552 KiB trước cổng → 46.536/46.708 KiB sau cổng (6×303 + 2×429), 4 login đều thành công; ngân sách RAM ba mức chốt (rỗi ≤16 MiB, ≤256 KiB/phiên biên + 50 phiên ≤24 MiB, đỉnh ≤64 MiB ở ≤50 phiên), systemd mẫu `MemoryHigh=64M`/`MemoryMax=96M`/`MemorySwapMax=0` + `MALLOC_MMAP_THRESHOLD_=1048576` (glibc) | Lab.4 Lane A đo staging loopback dashboard+TLS (JSON đo trước/sau 2 lượt + malloc), 3 unit test cổng + 1 integration flood 12 login, QC độc lập đối chiếu JSON + 398 test workspace ×3; docs/resource-budget.md | Staging loopback DEMO — đỉnh cộng dồn 50 phiên đang tải + login (~56 MiB) là cộng số đo, chưa đo cùng lúc; >50 phiên, ARM64/musl allocator, VPS/Internet thật chưa đo; CLI mật khẩu tiến trình riêng ngoài cổng |
| CI ARM64 lab.4: `scripts/ci-arm64.sh` (zig 0.17.1 ghim + verify SHA-256, cross musl 3 binary stripped trong ngân sách broker 4.107.264 B/client 2.035.272 B/acme 2.574.880 B, smoke qemu, `--test` release) + workflow `.github/workflows/ci-arm64.yml`; lượt local một lượt sạch **344/344 test qemu, 0 fail, 19 binary** | Lab.4 Lane B chạy local x86_64 (log + artifact đối chiếu size/hash/`file`), đường provision tải zig verify checksum xanh, QC đối chiếu hash 3 file lane B; workflow chạy thật trên GitHub PR #12 xanh cả lượt push (5m10s) lẫn pull_request (4m8s), **348/348 test qemu** (344 + 4 test cổng Argon2), artifact `tunnello-arm64-musl` 4.964.198 B | Vẫn chỉ emulation — chưa phần cứng ARM64 thật/glibc/hiệu năng; tái lập từng byte trên cây đóng băng chưa chứng minh; gói lab vẫn x86_64 |
| Đóng BLOCK M2 QUIC prototype lab.4: ngân sách bộ nhớ hạch toán 201 MiB ≤ trần 256 MiB tính từ hằng số (receive/send window 64×1 MiB, buffer echo semaphore 256×32 KiB, dự phòng trạng thái 64×1 MiB, rate-limiter ≤1 MiB), datagram buffer tắt, `max_connections` kẹp 64, timeout handshake 5 s + auth 5 s; RSS tải đầy peak 91.092 KiB (~89 MiB) ở 64 kết nối × 8 stream ghi đầy không đọc echo | Lab.4 Lane C, test prototype 16/16 (6 unit + 10 integration) QC chạy lại, đo RSS server/client tách tiến trình loopback; docs/quic-benchmark.md mục 7 | Chỉ prototype echo, không phải broker mux — tích hợp thật phải hạch toán lại; **QUIC vẫn NO-GO tích hợp, giữ WSS** (throughput đường sạch, ngưỡng handshake Q4, WAN/VPS thật + UDP NAT/firewall còn nguyên) |

| Cổng khách tự phục vụ staging lab.5: `--portal` mặc định tắt trên listener dashboard, khách đăng ký/đăng nhập riêng bảng `portal_customers` (schema v6) không vai RBAC, cookie riêng Path=/portal, cách ly tenant tuyệt đối phía máy chủ (token/tên miền tenant khác = 404 y hệt không tồn tại), chống enumeration (cùng phản hồi + cùng việc Argon2, băm giả, lỗi chung), CSRF mọi POST, Argon2 qua cổng chung lab.4, rate-limit đăng ký 5/giờ/IP + khoá đăng nhập lũy tiến theo IP và tên + abuse 5/ngày + verify tên miền 20/giờ/khách + trần 10 phiên sống/khách + trần 10 token/khách kiểm dưới khoá chống race, quota/token/tên miền/báo cáo lạm dụng tự phục vụ, suspend xem+báo cáo được không tạo mới | Lane A 15 test portal + QC pentest độc lập 10 test (`tests/lab5_pentest.rs`: cookie swap/cross-CSRF/path-method confusion/enumeration 3 trạng thái giống hệt/slug reserved+chiếm/verify rate-limit/token-cap race 12 luồng/phiên trần/label race) + 24 ảnh Chromium DEMO desktop/phone sáng/tối; docs/portal.md | Staging opt-in — **chưa thu tiền, xác minh email/đặt lại mật khẩu/MFA khách mới staging mock ở lab.6 (dòng lab.6 dưới), chưa điều khoản/pháp lý, chưa TLS/thiết bị thật/mắt người dùng**; mở cho khách thật là quyết định thương mại+pháp lý riêng (BLOCK) |
| DNSSEC + re-verify tự động lab.5: resolver stub EDNS0 DO=1/CD=0, AD=1 authenticated, AD=0 insecure (không bao giờ ghi authenticated), SERVFAIL hỏi lại CD=1 phân biệt bogus fail-closed (câu trả lời CD=1 bị bỏ), chuỗi CNAME trạng thái yếu nhất, extended rcode/BADVERS là lỗi resolver không phải mất bằng chứng; re-verify 24h±jitter 10%, mất bằng chứng ân hạn 72h + backoff 1h→12h rồi đóng băng định tuyến (claim giữ nguyên, chống chiếm), bogus đóng băng ngay kể cả trong ân hạn, lỗi tạm thời không bắt đầu/kéo dài ân hạn nhưng ân hạn hết vẫn đóng băng, lease BEGIN IMMEDIATE + guard (domain,token,challenge,chủ lease) chống race/takeover/kết quả cũ, audit/log/CLI chỉ số đếm | Lane B 14 test (12 integration + 2 unit, mock + fake DNS loopback) + QC pentest bogus-trong-ân-hạn + lease takeover worker cũ bị loại; docs/custom-domain.md | Stub-resolver tin resolver đệ quy + đường mạng tới nó — **chưa xác thực chuỗi tin cậy cục bộ, chưa DoH/DoT trong binary, chưa fallback TCP khi TC; lab.6 diễn tập phân loại qua DoH tới resolver thật nhưng binary chạy thật trên zone thật còn BLOCK** (dòng lab.6 dưới); zone chưa ký vẫn insecure và tính bằng chứng; cảnh báo mới audit/log/`domain list`, chưa email/webhook/dashboard hiển thị; hai broker thật cùng DB chưa diễn tập |

| Email cổng khách lab.6 (staging, **SMTP MOCK**): đăng ký bắt buộc email, link xác minh 12 giờ + đặt lại mật khẩu 30 phút (token 256-bit, chỉ lưu băm SHA-256, dùng một lần, cấp mới huỷ link cũ cùng loại, GET không tiêu thụ chống quét thư, POST + CSRF mới tiêu thụ, mọi lỗi token một thông báo chung), quên mật khẩu/đăng ký trùng phản hồi giống hệt không phân biệt được (chỉ hộp thư đã xác minh mới nhận link reset), reset thu hồi mọi phiên + huỷ link còn lại nhưng giữ MFA, đổi email xác minh lại + step-up MFA, trần thư 3/giờ/hộp thư dùng chung đăng ký/quên/gửi lại/đổi + 5 quên/giờ/IP + 20 nộp token/giờ/IP, audit không token/email đầy đủ, schema v8 migration backup/rollback. Transport duy nhất là mock giữ trong bộ nhớ (trần 100) + tuỳ chọn outbox `.eml` 0600/thư mục 0700 — **không SMTP client, không socket, không credential, không cấu hình nào gửi được thư thật** | Lane A 10 test portal_email + 4 unit mail + QC pentest lab.6 (cross-kind, prefetch/CSRF variants không tiêu thụ, enumeration byte-identical sau chuẩn hoá CSRF, trần hộp thư tính cả thư đăng ký + biến thể hoa/thường, nộp token chạm trần không đốt link, race 8 luồng reset đúng 1 thắng, supersede, phản chiếu token/Host đã escape); docs/portal.md | Staging mock — **chưa SMTP thật/SPF/DKIM/bounce, chưa chặn đăng nhập theo xác minh, chưa điều khoản/thu tiền**; chiếm email chưa xác minh (squatting) còn có thể chặn chủ hộp thư đăng ký trong staging (không chiếm được tài khoản); thời gian phản hồi forgot chưa bằng nhau tuyệt đối khi có outbox đĩa; mở khách thật BLOCK |
| MFA TOTP khách cổng lab.6: enroll 2 bước (mật khẩu + mã xác nhận, secret pending 10 phút hiện một lần), secret AES-256-GCM dưới key file operator (AAD gắn username+account, chép hàng sang tenant khác không giải mã), thiếu key = fail-closed không hạ một yếu tố, phiên chờ 5 phút chỉ vào challenge, chống replay bền qua restart (`last_counter` + recovery `used_at` trong SQLite, consume có điều kiện), 10 mã khôi phục hiện một lần lưu băm muối dùng một lần, disable/regenerate cần mật khẩu + mã, step-up 10 phút cho tạo/thu hồi token + tên miền + đổi email, khoá lũy tiến 5 sai → 60s nhân đôi tối đa 1h lưu DB, cách ly tenant theo phiên máy chủ | Lane B 18 test (12 unit portal_mfa + 1 unit step-up + 5 integration HTTP) + QC pentest lab.6 (replay confirm→challenge→step-up, recovery dùng lại ở step-up/disable bị từ chối, mã tenant khác bị từ chối + không bị tiêu thụ, phiên pending không bypass được 11 route nhạy cảm, step-up `next` allowlist chống open-redirect + CSRF từ chối không đốt mã, CSRF chéo phiên, reset thư không bỏ qua MFA, race 2 phiên cùng mã đúng 1 thắng); docs/portal.md | Staging — **chưa thử app authenticator thật, chưa QR**; WebAuthn/passkey lab.7 là dòng riêng dưới; mất cả authenticator lẫn recovery = quy trình thủ công operator (chưa công cụ reset MFA); mất key file = khách MFA không đăng nhập được; MFA không gỡ BLOCK mở khách thật |
| Passkey/WebAuthn cổng khách lab.7 (staging): yếu tố thứ hai **thay thế** TOTP cho khách đã bật MFA (không passwordless, không đứng một mình), RP ID + origin khoá cấu hình operator `--portal-webauthn-rp-id/--portal-webauthn-origin` (https, http chỉ localhost, sai cấu hình từ chối khởi động, không suy từ header), enrol cần TOTP bật + mật khẩu + step-up 10 phút, tối đa 10/khách, challenge phía máy chủ gắn phiên dùng một lần hết hạn 300s, xác minh ceremony/chữ ký/UV/bộ đếm chống clone bằng webauthn-rs 0.6.3 thuần Rust (attestation `none`), credential schema v9 khoá công khai + `credential_id` duy nhất toàn cục kể cả sau thu hồi + cách ly tenant, thu hồi cần mật khẩu + step-up, tắt TOTP thu hồi mọi passkey, thêm/thu hồi đăng xuất phiên khác, CSP script chỉ trên trang passkey khi đã cấu hình, không cấu hình = 503 fail-closed TOTP vẫn chạy | Lane A 5 integration test authenticator ảo ES256 ký thật qua đường production (`tests/portal_passkey.rs`: enrol/challenge/step-up/revoke, replay + clone bộ đếm + sai origin + thiếu UV bị từ chối, ceremony tiêu thụ sau finish hỏng, cổng enrol/CSRF/tenant/credential trùng, chưa cấu hình fail-closed, tắt TOTP thu hồi) + 4 unit config/ceremony; QC pentest lab.7 7 test (`tests/lab7_pentest.rs`: ceremony chéo phiên/cùng tenant + chéo mục đích pending/step-up + pending không revoke, sai RP hash/no-UP/no-UV ở cả enrol lẫn auth, credential thu hồi không đăng ký lại được, assertion chéo tenant, CSRF sai không đốt ceremony, label XSS escape, malformed/oversized tiêu thụ ceremony, sai mật khẩu không đốt quota start, ma trận cấu hình fail-closed) + rà chuỗi cung ứng QC (Cargo.lock 184→343 mục, +159 mục/+133 tên mới, 155 mục tới được từ broker production; license MIT/Apache/Unicode/Unlicense/Zlib/BSD, 5 MPL-2.0 gồm webauthn-rs, 1 r-efi có lựa chọn LGPL; cargo audit 0 vulnerability sau khi nâng dev p256 0.13→0.14 vá RUSTSEC-2026-0387 crypto-bigint 0.5.5 dev-only, còn 1 cảnh báo chrono unmaintained RUSTSEC-2026-0543 qua serde_with); broker stripped 5.584.472 B ≤ 6 MiB (+907.904 B so lab.6), client 2.228.528 B ≤ 3 MiB, ldd broker chỉ libc/libm/libgcc; docs/portal.md | Staging — **chưa trình duyệt/thiết bị thật** (platform/synced passkey, khoá bảo mật, Android/iOS), chưa attestation model, chưa discoverable/passwordless; chuỗi cung ứng phình +159 mục lock là chi phí thật của webauthn-rs (url default/icu + attestation-ca do upstream ép, không cắt được nếu không fork; cân lại trước phát hành chính thức); bộ đếm 0 ở passkey đồng bộ thì chống clone yếu theo bản chất WebAuthn; passkey không gỡ BLOCK mở khách thật/thu tiền |
| **BLOCK nhãn hiệu/tên (lab.7, tra cứu công khai 2026-12-26, không kết luận pháp lý)**: tên Tunnello đã có tiền lệ trùng hệt cùng lĩnh vực VPN/tunnel — Tunnello SAS (Pháp) bán VPN Chrome extension/Android từ 2016, domain lịch sử `tunnello.com`, tuyên bố hơn một triệu người dùng, LOI chuyển nhượng brands/IP năm 2020 (chưa rõ giao dịch đã đóng/chủ hiện tại); đồng thời Tunnelo (`tunnelo.app`, khác một chữ cái) đang bán dịch vụ self-hosted remote access trả phí cùng use-case (tiền lệ này nằm trong BLOCK nhãn hiệu của dòng này), và Tunelo/Tunelly cùng ngách. Ngừng hoạt động công khai không chứng minh quyền đã chấm dứt. **Chưa tra trực tiếp đầy đủ** các sổ đăng ký tương tác (USPTO, EUIPO eSearch/TMview, INPI Pháp, WIPO Global Brand/Madrid, WIPO Publish/IPPlatform Việt Nam) nên không suy diễn trống = an toàn/được đăng ký/không xâm phạm | Hồ sơ tra cứu công khai Lane B lab.7 (nguồn Product Hunt/gHacks/TechRadar/VPNRanks/LOI 2020/tunnelo.app, nhật ký 22 truy vấn, biến thể + nhóm Nice 9/38/42 gợi ý cho luật sư) — hồ sơ nội bộ, không phải ý kiến luật sư | **BLOCK bán hosted, quảng cáo quốc tế, nộp đơn nhãn hiệu và đầu tư lớn vào thương hiệu** tới khi luật sư/đại diện SHTT clearance bằng văn bản (tra sổ đầy đủ VN/US/EU/FR/WIPO, chuỗi sở hữu Tunnello SAS, đối chiếu logo) và Chủ tịch quyết giữ/đổi tên + thị trường đầu tiên; lab/lõi MIT tiếp tục không tự gỡ rủi ro này; không dùng ® khi chưa được cấp đăng ký; giấy phép MIT cho code không cấp quyền nhãn hiệu |
| Diễn tập DNSSEC lab.6 trên resolver xác thực thật (chỉ đọc): 13 case × 2 resolver (Cloudflare + Google) qua **DoH RFC 8484 wireformat** đúng byte query kiểu lab.5 (DO=1/CD theo logic), 24/26 khớp kỳ vọng, 2 resolver đồng ý 13/13 cặp phân loại (authenticated 14, insecure 6, bogus 4, NXDOMAIN 2; 2 lệch là fixture `sigexpired` đã mục thành NXDOMAIN AD=1), control 8/8 (DO=0/CD=1 → signed/bogus tụt insecure, chứng minh phụ thuộc resolver xác thực) | Lane C probe + raw JSON (`dnssec-live-probe.py`, sha256 `7200abfd…8970`; raw `a1f62b6f…654`, retries `c071bc05…972`), 2026-12-26 12:18–12:19 UTC; lỗi transport proxy 6 case chạy lại đủ, giữ nguyên trong raw | **Chỉ chứng minh logic phân loại trên resolver thật qua DoH** (đường DoH/TLS còn mạnh hơn UDP trần binary dùng) — **binary lab.5/6 chạy thật trên zone/resolver thật còn BLOCK** (SSH host bị từ chối ở lane C, UDP/53 từ VM bị REFUSED); chưa xác thực cục bộ/DoH/DoT trong binary, chưa canary resolver, chưa TCP khi TC, chưa chuỗi CNAME hỗn hợp ký→không ký; bogus tụt insecure nếu resolver không xác thực là rủi ro đã ghi, chưa vá đợt này |

| SBOM + kiểm tra xác định lab.8 Lane B (chưa phát hành): generator SBOM vào repo (`scripts/generate-sbom.py`), CycloneDX 343 component (336 registry + 7 workspace) + SPDX 344 package (343 lock + root) tại lock lab.7 `dfc39de3…adf96`, đồ thị phụ thuộc đóng, `DESCRIBES` root; validator chính thức CycloneDX CLI 0.33.1 + spdx-tools 0.8.5 PASS, bản cố tình hỏng bị cả hai validator từ chối; SBOM lab.7 cũ (336/336) thực tế không hợp lệ SPDX (thiếu DESCRIBES) và CycloneDX dangling ref workspace — đã sửa generator, số 336/336 là lịch sử. Check xác định (`scripts/check-deterministic.py`, self-test 11/11 trồng lỗi): số package README tính lại từ Cargo.lock (số cũ phải gắn nhãn lịch sử rõ — dòng OSV 177 lab.1 trong README đã gắn nhãn, chưa quét lại 336), claim cấm trong README/docs, guard thương mại + self-test, ngân sách size broker/acme 6 MiB + client 3 MiB; CI `ci-checks.yml` + bước size trong CI ARM64 | Chạy thật trong sandbox lab.8 2026-12-26: validator PASS có log, checker bắt ca cố tình sai (self-test), guard clean; docs/deterministic-checks.md | Chưa chạy CI trên GitHub cho branch lab8 (chưa push/merge theo chỉ đạo); licence SBOM NOASSERTION (lock không có dữ liệu licence); OSV chưa quét lại toàn bộ 336; check số test chỉ bắt lệch vi/en, không chứng minh số đúng; không gỡ BLOCK ký số/thương mại/nhãn hiệu |

| Ký đôi gói cài lab.8 Lane A (khoá TEST, đã shred): chân Ed25519 `.minisig` bắt buộc + chân SLH-DSA hậu lượng tử `.minisig2` tuỳ chọn khi phát hành, fail-closed khi tiêu thụ — ghim pubkey SLH-DSA thì `.minisig2` bắt buộc (thiếu/tamper/sai khoá/minisign cũ đều từ chối, không hạ cấp lặng lẽ), gói có `.minisig2` mà không ghim pubkey SLH-DSA bị từ chối, SLH-DSA không đứng một mình, ghim tiền tố thuật toán (Ed pubkey `RW`/sig `R[UW]`, SLH-DSA `U0`) chống hoán đổi chân, mọi từ chối trước giải nén không tạo prefix; `package.sh` từ chối khoá sai chân trước khi build, xoá chữ ký cũ trong out-dir dùng lại, in `signed=`/`signed2=` | QC độc lập lab.8 2026-12-26: packaging 14/14 (check 14: `signed=1 signed2=1` khoá TEST, sig Ed 305 B + SLH-DSA 10.605 B, 9 ca âm + 3 ca khoá sai chân), pentest ký đôi riêng 9/9 (cắt `.minisig2` hạ cấp, pubkey2 một mình, hoán đổi pubkey/chữ ký, truncate/rỗng `.minisig2`, chỉ ghim Ed trên gói ký đôi, `--signature2` không pubkey) đều từ chối không prefix | **Gói lab.8 vẫn chưa ký (`signed=0 signed2=0`)** — chưa khoá thật/ceremony offline hai khoá, BLOCK ký số production giữ nguyên; chưa verify chân Ed bằng minisign cũ ≤0.12 trong đợt này, chưa cài từ URL https thật có `.minisig2`, trình cài cũ bỏ qua `.minisig2` theo thiết kế (bảo vệ hậu lượng tử chỉ với trình cài mới + ghim đủ hai pubkey) |
| Passkey trình duyệt thật + hardening lab.8 Lane C: Chrome 157 headless thật + virtual authenticator CDP trên staging loopback — enrol, thử thách đăng nhập, step-up đều qua UI cổng khách (2 lượt ALL-OK, audit DB đối chiếu); thu hồi passkey không còn phụ thuộc cấu hình RP (bỏ cấu hình webauthn vẫn liệt kê + thu hồi được bằng mật khẩu + step-up, enrol/auth vẫn 503 fail-closed, cấu hình lại RP không hồi sinh credential đã thu hồi); ceremony không sống qua restart broker (fail-closed `409 no_ceremony`) | Lane C log/ảnh Chrome headless 2026-12-26 + QC độc lập: `portal_passkey` 8/8 gồm pentest thu hồi chéo tenant/CSRF sai/replay khi chưa cấu hình RP đều bị chặn (404/403/404) | **Chưa thiết bị thật**: platform/synced passkey, khoá phần cứng, Android/iOS, cross-device, attestation model, origin https miền thật chưa chứng minh; HA nhiều broker chia sẻ ceremony chưa có (fail-closed); không gỡ BLOCK hosted/nhãn hiệu/ký số |

| Chuỗi cung ứng + kiểm tra xác định lab.9 (chưa phát hành chính thức): quét OSV toàn bộ 336 package registry ngày 2026-12-27 bằng `scripts/osv-scan.py` — 1 advisory thông tin RUSTSEC-2026-0543 (chrono 0.4.46 hết bảo trì, mọi phiên bản, không bản vá); chrono vào lock qua phụ thuộc tuỳ chọn của serde_with 3.25.0 (webauthn-rs), tính năng chrono của serde_with tắt (alloc/base64/default/macros/std) và `cargo tree` broker không có chrono nên không biên dịch vào binary; SBOM licence thật 343/343 từ `cargo metadata` (`scripts/sbom-licences.json`, gạch chéo cũ chuẩn hoá OR), validator chính thức CycloneDX/SPDX PASS, 0 NOASSERTION; spdx-tools 0.8.5 + 11 phụ thuộc bắc cầu ghim phiên bản + SHA-256 `--require-hashes`, freeze đối chiếu đúng 12 package; claim cấm xét phủ định cùng mệnh đề ≤200 ký tự + self-test trồng lỗi rửa claim; chân Ed25519 gói ký đôi khoá TEST verify bằng minisign cũ 0.11 (tamper từ chối, SLH-DSA không verify được bằng công cụ cũ, trình cài hiện tại chỉ ghim Ed từ chối gói ký đôi, gói bỏ `.minisig2` cài qua minisign cũ) | OSV API querybatch 336/336 + chi tiết advisory; cargo metadata/tree trên lamqt-ev; validator chính thức chạy thật; self-test deterministic trồng lỗi; `scripts/minisign-lab.sh` khoá TEST shred sau | Advisory chrono chưa gỡ được từ phía Tunnello (chờ upstream serde_with/webauthn bỏ phụ thuộc tuỳ chọn hoặc đổi thư viện passkey — cân lại trước phát hành chính thức; nếu tính năng chrono được bật trong tương lai phải đánh giá lại ngay); licence là khai báo trong manifest crate, chưa rà soát pháp lý từng licence (5 MPL-2.0, 2 có lựa chọn LGPL-2.1-or-later như đã ghi lab.7); pip bootstrap chưa ghim; gói lab.9 vẫn chưa ký (`signed=0 signed2=0`), không gỡ BLOCK ký số/nhãn hiệu/hosted |

| Lab.10 lane A+B tích hợp (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): trim phụ thuộc/tính năng + bỏ FTS3/FTS5/RTREE/DBSTAT/SOUNDEX/load_extension khỏi SQLite bundled — broker stripped 5.584.344 → 5.262.200 B (−322.144 B, trần 6 MiB), client 2.228.528 → 2.217.432 B (trần 3 MiB), acme 2.863.752 → 2.864.136 B (layout); Cargo.lock 343 → 337 mục (330 registry + 7 workspace), SBOM CycloneDX 337 component + SPDX 338 package, licence thật 337/337; quét OSV 330 package registry ngày 2026-12-27: vẫn 1 advisory thông tin RUSTSEC-2026-0543 (chrono hết bảo trì qua phụ thuộc tuỳ chọn serde_with, tính năng chrono tắt, không biên dịch vào binary — gỡ khỏi lock chỉ bằng fork/vendor serde_with nên không làm, chờ upstream); pip bootstrap của validator SBOM ghim phiên bản + SHA-256 (pip 26.3.1, venv `--without-pip`, cài `--require-hashes --only-binary=:all:`, freeze đúng tuyệt đối 13 package); claim cấm siết phủ định quản trị cùng mệnh đề ≤100 ký tự + biên mệnh đề, self-test trồng lỗi 36/36 | Integrator chạy lại trên cây tích hợp branch `lab10` 2026-12-27: cargo test workspace 504 passed/0 failed/0 ignored (42 suite), fmt sạch, clippy workspace all-targets sạch, deterministic self-test 36/36 + cây thật 28 ok/0 FAIL (31 ok kèm binary), SBOM generator 337/338 + validator chính thức CycloneDX/SPDX PASS, OSV scan thật 330 package 1 advisory đã ghi, đóng gói 14/14, guard thương mại PASS, size đo lại khớp lane A từng byte | Tài liệu người thường + bảng nghĩa vụ licence cập nhật ở dòng lane C lab.10 ngay dưới; advisory chrono giữ nguyên chờ upstream; interpreter python3 + curl/wget máy chủ chưa ghim; claim checker vẫn là cú pháp danh sách đóng, không phải ngữ nghĩa; không gỡ BLOCK ký số thật/nhãn hiệu/hosted; prerelease unsigned `v0.1.0-lab.10` đã phát hành từ main `142647c` (chưa phát hành chính thức) |

| Docs/licence lab.10 lane C (branch `lab10-c`, đã merge PR #19 vào main `e35dd38` ngày 2026-12-27): tài liệu người thường vi/en + README cập nhật trạng thái lab.10 (main `142647c`, broker stripped 5.262.200 B, lock 337, deterministic self-test 36/36, `signed=0 signed2=0`); install/getting-started/faq/security-plain thêm lối sao lưu/khôi phục (kho SQLite + config mode 600 + state ACME `/var/lib/tunnello-acme/` chứa `acme-account.json` + `generations/` cert/key, không chứa DNS token + file DNS token riêng `/etc/tunnello-acme/dns-token` 0600 + file khoá portal MFA `--portal-mfa-key-file` mode 600, mất khoá khách MFA không đăng nhập + file token client, mã hoá bản sao lưu offline, RPO/`--force`/purge/schema mới hơn bị từ chối — cơ chế `store backup`/`store restore` có thật ở ha.md/token-quota.md); token-quota schema sửa v4 cũ thành v9, tách v7 DNSSEC / v8 MFA/email cổng khách; `docs/licences.md` + bản en ghi nghĩa vụ thực hành MPL-2.0 (5 crate: crypto-glue 0.2.3, webauthn-rs/-core/-proto/-attestation-ca 0.6.3) + lựa chọn MIT/Apache-2.0 cho r-efi 5.3.0/7.2.0 từ SBOM licence 337/337, kèm checklist phân phối | Đối chiếu báo cáo đóng cổng lab.10 (PR #18, main `142647c`, prerelease `v0.1.0-lab.10`, size/lock/self-test đo độc lập) + đếm lại `scripts/sbom-licences.json` 337 mục (MPL 5, r-efi 2); checker deterministic trên branch này: self-test 36/36 PASS, cây thật kèm SBOM sinh mới 26 ok/0 FAIL (forbidden-claim scan 27 file README/docs, size broker 5.262.200 B trong trần), link tương đối 130/130 không hỏng | Nghĩa vụ licence là thông tin thực hành, không kết luận pháp lý; per-binary reachability của 5 crate MPL + r-efi chưa đo; không claim mới ngoài bằng chứng lab.10; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/luật sư clearance giữ nguyên |

| Lab.11 tích hợp A+B (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): claim checker đóng 5 dạng rửa claim residual QC lab.10 (chưa-trần hai chấm, chủ thể đối thủ kể cả đứng trước phủ định, BLOCK/NO-GO nhãn ngắn, idiom chưa-từng-dễ) + phủ định khả dụng đứng sau claim trung thực qua được + claim cấm mới "băng thông vô hạn"; docs sao lưu bổ sung dns-token/khoá portal MFA/mật khẩu+TOTP admin/key+secret Porkbun, acme.md đường dẫn dns-token thống nhất; không đổi mã Rust/Cargo.lock (337 mục, broker stripped 5.262.200 B giữ nguyên số lab.10) | QC độc lập trên cây tích hợp branch `lab11` 2026-12-27: cargo test workspace 504 passed/0 failed/0 ignored (42 suite), fmt sạch, clippy workspace all-targets sạch, deterministic self-test 82/82 + cây thật 17 ok/0 FAIL (26 ok/0 FAIL kèm SBOM sinh mới CycloneDX 337/SPDX 338, licence 337/337, validator chính thức PASS), đóng gói 14/14, guard thương mại PASS, pentest claim-washing 12 dạng mới ngoài self-test: 7 qua được trước vá QC, 12/12 bị bắt sau vá (8 dạng thành self-test) | Checker vẫn cú pháp danh sách đóng, không phải ngữ nghĩa: dạng chủ thể/cụm ngoài danh sách vẫn qua được, QC người vẫn đọc diff claim; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO giữ nguyên; prerelease unsigned `v0.1.0-lab.11` từ main sau merge (chưa phát hành chính thức) |

| Lab.12 lane B size/deps (branch `lab12-b`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): bỏ bề mặt C API SQLite bundled không dùng (deprecated/get_table/progress/trace/authorization callback/shared-cache/deserialize/incremental-blob/complete/column-metadata) + hàm JSON SQL (SQL broker không dùng; payload JSON là cột TEXT parse ở Rust) trong `.cargo/config.toml`, và tắt feature std của sha2 (chỉ dùng Digest digest/update/finalize) — broker stripped 5.262.200 → 5.200.976 B (−61.224 B, −1,16%, trần 6 MiB), client 2.217.432 B và acme 2.864.136 B không đổi từng byte (build chung 3 package như package.sh); Cargo.lock không đổi 337 mục; đo loại bỏ: build riêng từng package ròng −648 B layout noise, base64 simd-unsafe tắt 0 B (crypto-glue bật lại default), ring dev_urandom_fallback tắt 0 B, SQLite OMIT_BACKUP 0 B, OMIT_ATTACH lỗi link undefined sqlite3DbIsNamed, OMIT_UTF16 −2.304 B nhưng chạm encoding file DB nên không lấy | Lane B đo trên worktree `tunnello-lab12-b` từ main `f87cbb0`  2026-12-27: baseline build lại khớp lab.11 từng byte (5.262.200/2.217.432/2.864.136 B), từng bước trim đo stripped trước/sau, cargo test workspace 504 passed/0 failed/0 ignored (42 suite), deterministic checker xanh (số ở báo cáo lane B) | DB dựa vào hàm JSON SQL/bề mặt C API đã bỏ (không phiên bản broker nào tạo) sẽ cần revert `.cargo/config.toml`; định dạng file DB không đổi, WAL/VACUUM INTO/integrity_check/STAT4/API_ARMOR giữ nguyên; advisory chrono RUSTSEC-2026-0543 giữ nguyên chờ upstream (không biên dịch vào binary); BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO giữ nguyên; tại thời điểm lane chưa merge/PR — sau đó đã merge PR #21 vào main `8046e50`, integrator/QC độc lập + CI ARM64 xanh ở dòng lab.12 tích hợp dưới |
| TLS SNI tên miền riêng lab.12 lane C (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): listener HTTPS khách truy cập tuỳ chọn `--https-bind/--https-tls-cert/--https-tls-key` + `--custom-domain-tls <domain>=<cert>:<key>` lặp lại; cặp mặc định chỉ trình cho apex + slug một nhãn dưới base domain, cặp riêng chỉ trình khi tên miền verified + không đóng băng + token sở hữu còn hoạt động phạm vi HTTP (cùng cổng với định tuyến), SNI lạ/thiếu/nhiều nhãn/chưa xác minh/thu hồi/đóng băng/không có file chứng chỉ đều huỷ bắt tay không chứng chỉ dự phòng, `Host` phải khớp SNI đã chuẩn hoá (ghép chéo tenant = 404 chung), origin nhận `X-Forwarded-Proto: https`, cấu hình trùng/chồng lấn base/tên dành riêng/cert-key lệch từ chối khởi động, gia hạn = thay file + restart (chưa reload nóng) | Ma trận SNI 10 ca D2 trên broker thật loopback, CA test + tên giả `tunnels.test`/`*.example.com`, mock DNS, không ACME/DNS/token thật: `tests/sni_matrix.rs` 4 test (ma trận 10 ca + ghép chéo tenant + freeze/recover/revoke, gia hạn sau restart, cert hết hạn client từ chối, cấu hình fail-closed); docs/custom-domain.md mục TLS theo SNI | **Chưa chứng chỉ thật**: LE staging/production, DNS thật, trình duyệt/thiết bị thật, SNI production đều BLOCK; ACME tên miền riêng vẫn mock, chưa cấp/gia hạn tự động, chưa reload nóng; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |
| Lab.12 tích hợp A+B+C (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): diễn tập khôi phục tự động `scripts/test-restore-drill.sh` 14/14 (backup → xoá toàn bộ state → restore → broker chạy lại, token/quota/domain/audit/account byte-identical, token thu hồi 401, slug đóng băng giữ nguyên, file bí mật mode 600 hash-identical, chu trình thứ hai lặp lại) + vá 2 bug drill bắt được (thu hồi CLI chỉ đóng băng slug ở file phụ ngoài backup DB nên cấp lại được sau restore — nay merge vào bảng `slug_freezes` và `store backup` nhập file phụ cũ, fail-closed nếu file phụ hỏng; restore vào thư mục state đã mất nay tự tạo thư mục cha 0700, DB 0600); trim SQLite/sha2 của lane B giữ nguyên (broker lane B 5.200.976 B); listener HTTPS SNI fail-closed của lane C giữ nguyên (ma trận 10 ca CA test, ghép chéo tenant 404 chung, SNI lạ/thiếu/chưa xác minh/thu hồi/đóng băng huỷ bắt tay không chứng chỉ dự phòng); broker stripped tích hợp 5.258.064 B (lab.11 5.262.200 B, ròng −4.136 B = trim −61.224 + SNI/restore +57.088), client 2.217.432 B, acme 2.864.136 B, Cargo.lock 337 mục | Integrator + QC độc lập trên cây tích hợp branch `lab12` 2026-12-27 đọc diff trực tiếp: cargo test workspace 510 passed/0 failed/0 ignored (44 suite), fmt + clippy workspace all-targets `-D warnings` sạch, size đo lại stripped build chung 3 package, restore drill + deterministic checker + SBOM/validator + OSV + packaging + guard thương mại + pentest SNI chéo tenant/restore slug-freeze/token thu hồi chạy lại trên cây tích hợp (số chi tiết ở báo cáo lab.12) | **ACME thật + SNI production vẫn BLOCK** (chưa LE staging/production, DNS thật, trình duyệt/thiết bị thật; ACME tên miền riêng vẫn mock, chứng chỉ custom do người vận hành cấp file, gia hạn thay file + restart, chưa reload nóng; cảnh báo hết hạn <45 ngày chỉ có cho cert
wildcard ACME qua stderr/log của ensure/doctor — chưa email/
webhook, ensure trong cửa sổ cảnh báo vẫn exit 0 — và cert tên
miền riêng chưa có kênh cảnh báo); domain trong drill là pending (chưa chứng minh routing domain đã verify sau restore); BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO giữ nguyên; prerelease unsigned `v0.1.0-lab.12` từ main sau merge (chưa phát hành chính thức) |

| Docs/claim + kiểm tra xác định lab.13 lane C (branch `lab13-c`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): sửa lệch sau lab.12 — install/getting-started vi/en từ link `v0.1.0-lab.10` lên lab.12, README vi/en bỏ "chưa TLS SNI" (SNI file người vận hành cấp đã có lab.12, ACME tên miền riêng vẫn mock) + gói chưa ký nêu lab.12 + deterministic lab.8–lab.11, licences tại lock lab.12, custom-domain bỏ "chưa có cổng tự phục vụ"/Pebble-chưa-chạy (phạm vi tên miền riêng), install bỏ "ACME Pebble chưa chạy"; tài liệu vận hành cert trung thực theo trạng thái hiện tại: hai loại cert tách rõ (wildcard ACME gia hạn <30 ngày/cảnh báo <45 ngày chỉ stderr/log ensure/doctor, chưa email/webhook, ensure trong cửa sổ cảnh báo exit 0, exit 3 khi gia hạn lỗi cert còn hạn; cert tên miền riêng file tự cấp không tự gia hạn/không cảnh báo hết hạn, người vận hành tự monitoring), quy trình thay file + restart + kiểm chứng bắt tay SNI, acme.md bỏ tuyên bố không downtime ở phần hợp đồng + ví dụ hook export thay `systemctl reload` (unit không ExecReload) + sửa exit code doctor; checker xác định thêm: nhất quán phiên bản lab hiện tại README/install/getting-started, claim cấm mới — Cấm dùng: miễn phí vĩnh viễn, zero-downtime, official release, E2EE (danh sách đầy đủ ở deterministic-checks.md)), pattern bỏ dấu tiếng Việt + phủ định chua/khong, chuẩn hoá markdown/HTML/zero-width/gạch unicode trước khi quét claim, phủ định đôi, danh sách hai chấm phạm vi người khác, chủ thể đối thủ mở rộng (no other tunnel/không giải pháp nào khác), BLOCK trần sau dấu phẩy chỉ miễn trừ khi có bên thứ ba nêu trước claim, quét thêm packaging/** | Lane C trên worktree `tunnello-lab13-c` từ main `8046e50` 2026-12-27: probe 40 dạng claim/rửa claim qua checker lab.11 (phần lớn lọt) trước khi vá; sau vá deterministic self-test 151/151, checker cây thật xanh (số ở báo cáo lane C), không đổi mã Rust/Cargo.lock/size/test count 510 | Checker vẫn danh sách đóng cú pháp, không phải ngữ nghĩa: đồng nghĩa/chủ thể ngoài danh sách, phủ định đôi cách xa claim, phủ định quản trị cú pháp nhưng khác nghĩa vẫn qua được — QC người vẫn đọc diff claim; kiểm tra phiên bản chỉ phủ README/install/getting-started; **không tuyên bố cert reload nóng/cảnh báo hết hạn mới** (lane A song song chưa có kết quả ở lane này — tài liệu chỉ mô tả restart + cảnh báo hiện tại); ACME thật/SNI production/nhãn hiệu/hosted sale NO-GO/ký số thật BLOCK giữ nguyên; chưa merge/PR/CI ở lane này |

| Cảnh báo hết hạn + nạp nóng chứng chỉ lab.13 lane A (branch `lab13-a`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): mọi listener TLS (tunnel WS, HTTPS mặc định + tên miền riêng, admin) phục vụ từ slot nạp nóng — thay file cert/key khi broker đang chạy thì ứng viên ổn định qua hai lần poll (mặc định 30 giây) được kiểm parse X.509/khớp key/còn hạn/SAN rồi swap cho bắt tay mới, kết nối đang mở không bị cắt; ứng viên hỏng/hết hạn/lệch key/sai SAN bị từ chối và chứng chỉ cũ vẫn phục vụ, lỗi ghi log + doctor + counter `tunnello_cert_reloads_total{result}` + dashboard; cảnh báo hết hạn ngưỡng 45/14/3 ngày qua doctor (Warn/Fail/Fail-critical), gauge `tunnello_cert_expiry_seconds` theo cert hết hạn sớm nhất, health (Warn <45 ngày hoặc nạp lỗi, Fail khi hết hạn/chưa hiệu lực), alert Prometheus 45/14/3 + nạp lỗi, và log khi qua ngưỡng | Test broker thật loopback CA test + tên giả `tunnels.test`, không ACME/DNS/token thật: `tests/cert_reload.rs` 2 test (swap v1→v2→v3 khi đang chạy + kết nối TLS giữ qua reload vẫn trả lời + 4 ca từ chối PEM hỏng/hết hạn/lệch key/sai SAN giữ cert cũ + doctor/metrics đếm đúng; hạn 10 ngày doctor Fail/health Warn/gauge, 90 ngày Pass/Pass), unit ngưỡng tier + doctor 45/14/3; docs/acme.md mục 5, docs/custom-domain.md, docs/observability.md | **Chưa chứng chỉ thật**: ACME LE staging/production, DNS thật, SIGHUP/ack cho hook export, trình duyệt/thiết bị thật đều chưa chứng minh/BLOCK như cũ; broker không tự cấp/gia hạn; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |

## Quy định dùng logo

- `assets/logo/tunnello-lockup-dark.svg` + `tunnello-mark-dark.svg`: nền tối.
- `assets/logo/tunnello-lockup-light.svg` + `tunnello-mark-light.svg`: nền sáng.
- Mono: `tunnello-mark-mono-black.svg` là tile đen/glyph trắng;
  `tunnello-mark-mono-white.svg` là tile trắng/glyph đen.
- Cỡ 16px chỉ dùng bản dark/favicon. Trên GitHub favicon chỉ có SVG; bản PNG/ICO giữ ở máy local, chờ bản đóng gói.
- Chữ lockup là font hệ thống chưa outline; nhãn hiệu có cờ đỏ tiền
  lệ trùng tên (dòng BLOCK lab.7 trên) nên chưa thương mại hoá/
  đầu tư thương hiệu trước khi luật sư clearance xong.
| Lab.13 lane B hardening/thu nhỏ (branch `lab13-b`, chưa merge, gói vẫn chưa ký `signed=0 signed2=0`): bỏ bề mặt SQLite không dùng (EXPLAIN, biến TCL, CAST, hàm test/datetime, compound SELECT, auto-vacuum, decltype, pragma case_sensitive_like) + `SECURE_DELETE` (xoá nội dung đã xoá khỏi trang trống), `MAX_MMAP_SIZE=0` (tắt mmap; `MAX_ATTACHED=0` đã đo nhưng loại vì `VACUUM INTO` attach nội bộ, phá backup/migration/restore); hợp nhất argon2 0.6/sha2 0.11 với bản crypto-glue/webauthn đã kéo vào (bỏ argon2 0.5/blake2 0.10/password-hash 0.5/sha2 0.10, Cargo.lock 337 → 333, PHC + tham số mặc định m=19456,t=2,p=1 không đổi); remap đường dẫn máy build khỏi panic location trong `package.sh`/`ci-arm64.sh` (không còn `$HOME`/username trong binary đóng gói); `#![forbid(unsafe_code)]` mọi crate shipped trừ acme `deny` + 1 ngoại lệ zeroize đã ghi SAFETY; broker stripped đóng gói 5.210.960 B (−47.104 B so lab.12 5.258.064 B), client 2.213.336 B (−4.096 B), acme 2.855.944 B (−8.192 B) | Đo stripped cùng phương pháp trước/sau trên lamqt-ev (build chung 3 package; từng nhóm SQLite đo riêng broker, cờ không biên dịch được ghi rõ); test hồi quy verify hash PHC sinh bằng argon2 0.5.3; cargo test/fmt/clippy + deterministic checker + guard thương mại + restore drill trên cây lane (số ở báo cáo lane) | DB auto-vacuum hoặc dựa vào SQL đã bỏ (không phiên bản broker nào tạo) cần revert `.cargo/config.toml`; EXPLAIN/ANALYZE chẩn đoán qua broker không còn (dùng sqlite3 ngoài trên bản sao DB); BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.13 tích hợp A+B+C (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): nạp nóng chứng chỉ mọi listener TLS (poll 30 giây, ứng viên ổn định hai lần poll, kiểm parse/khớp key/còn hạn/SAN, swap cho bắt tay mới, kết nối đang mở không bị cắt, ứng viên hỏng/hết hạn/lệch key/sai SAN giữ cert cũ + log/doctor/metrics/dashboard) + cảnh báo hết hạn 45/14/3 qua doctor/metrics/health/alerts/log; hardening/thu nhỏ (SQLite bỏ bề mặt không dùng + `SECURE_DELETE`/tắt mmap, argon2 0.6/sha2 0.11 hợp nhất lock 337→333, remap đường dẫn máy build, `forbid(unsafe_code)`); docs hết lệch lab.10/lab.12 + checker siết (pattern cấm reload nóng của lane C được integrator gỡ kèm bằng chứng cert_reload, giữ cấm cấp/gia hạn tự động); broker stripped đóng gói tích hợp 5.336.144 B (lab.12 5.258.064 B, +78.080 B ròng), client 2.213.336 B, acme 2.855.944 B, Cargo.lock 333 mục | Integrator + QC độc lập trên cây tích hợp branch `lab13` 2026-12-27 đọc diff trực tiếp: cargo test workspace 515 passed/0 failed/0 ignored (45 suite), fmt + clippy workspace all-targets `-D warnings` sạch, size đo lại stripped đóng gói, deterministic checker + SBOM/validator chính thức + OSV + packaging 14/14 + restore drill 14/14 + guard thương mại + pentest nạp nóng cert (hỏng/hết hạn/lệch key/sai SAN giữ cũ, kết nối cũ không đứt) chạy lại trên cây tích hợp (số chi tiết ở báo cáo lab.13) | **ACME thật/SNI production vẫn BLOCK** (chưa LE staging/production, DNS thật, trình duyệt/thiết bị thật; ACME tên miền riêng vẫn mock, broker không tự cấp/gia hạn, chưa SIGHUP/ack cho hook export, cảnh báo chưa email/webhook); không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |
| SIGHUP nạp cert ngay + ack generation lab.14 lane A (hợp nhất vào lab.14 tích hợp, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): SIGHUP vào broker đang chạy nạp lại mọi slot cert ngay không chờ poll 30 giây (bỏ chờ ổn định hai poll vì tín hiệu nghĩa là hook export đã ghi xong; kiểm parse X.509/khớp key/còn hạn/SAN và fail-closed giữ cert cũ như đường poll, kết nối đang mở không bị cắt, SIGHUP không tắt broker); ack quan sát được mỗi tín hiệu một kết cục mỗi slot — dòng log `SIGHUP cert reload ack: <slot>=reloaded\|unchanged\|rejected generation=<n>`, generation mỗi slot bắt đầu 1 +1 mỗi swap, gauge `tunnello_cert_generation`, counter `tunnello_cert_reloads_total{result}`, `cert_status` generation/lần thử gần nhất/lỗi; unit systemd mẫu có `ExecReload` gửi SIGHUP | Test broker thật loopback CA test + tên giả `tunnels.test`: `tests/cert_reload.rs` thêm 2 test — reload tường minh khi poll tắt (swap generation 1→2→3, kết nối giữ qua reload, unchanged không đếm, file hỏng rejected giữ cert cũ + đếm lại mỗi tín hiệu, rollback xoá lỗi, doctor/metrics khớp) và tiến trình `tunnello-broker serve` thật nhận `kill -HUP` (ack log generation=2 trong cửa sổ poll 30 giây, bắt tay nhận cert mới, file hỏng ack rejected generation không đổi, broker còn sống) | **Chưa chứng chỉ thật**: ACME LE staging/production, DNS thật, trình duyệt/thiết bị thật, control socket đều chưa chứng minh/BLOCK như cũ; broker không tự cấp/gia hạn; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |
| Lab.14 lane C (hợp nhất vào lab.14 tích hợp, gói vẫn chưa ký `signed=0 signed2=0`): bench loopback sau trim SQLite/`SECURE_DELETE` lab.13 — độ trễ thêm p95 trung vị 0,157 ms, throughput 2.942,2 Mbit/s (1 stream) / 4.635,5 Mbit/s (100 stream), 1.000 stream fd delta 0, reconnect trung vị 0,11s, mọi ngưỡng QC-08..QC-10 PASS; prune audit SQLite xoá 25.000/50.000 hàng `secure_delete` ON 20,6 ms so OFF 20,0 ms trung vị (1,03×); checker khớp tuyệt đối size README vi/en với binary đóng gói khi có `--bin-dir` (self-test 155/155) | `scripts/bench.sh` + `tunnello-bench` 3 lượt, broker/client/echo cùng tiến trình loopback WebSocket không TLS, load1 5,81→5,66, i7-8700 12 luồng, git rev + điều kiện ghi trong JSON; lượt đầu load1 7,37→8,23 cho số tương tự (p95 0,143 ms, 2.924,5/4.228,7 Mbit/s, prune 1,06×) ghi ở báo cáo lane; baseline cũ Wave 6 load1 ~2,9–4,7: 0,143 ms, 3.024,7/4.091,2 Mbit/s, reconnect 0,58s | Chỉ số loopback cùng máy kèm điều kiện, không phải số đo Internet/WSS-TLS/VPS; prune là bảng audit mô phỏng 50.000 hàng detail 200 B, không phải DB production; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật |
| Nạp nóng per-slot + log sạch + wildcard fail-closed lab.14 lane B (hợp nhất vào lab.14 tích hợp, gói vẫn chưa ký `signed=0 signed2=0`): mỗi slot cert (ws/https-default/từng https-custom/admin) nạp độc lập khi broker đang chạy — slot hỏng/hết hạn/lệch key/sai SAN giữ cert cũ, slot khác không xê dịch; lỗi nạp là loại cố định + nhãn slot + error kind, không đường dẫn/hostname/nội dung file trong log/`cert_status`/dashboard; chứng chỉ wildcard domain cha và cert đúng tên tenant anh em cài vào slot custom đều bị từ chối (SAN đúng tên là bằng chứng phạm vi khoá per-tenant, quyền domain cha chưa chứng minh) | Broker thật loopback đủ 5 slot (custom A+B verified mock resolver), thay file kiểu hook export khi đang chạy, bằng chứng DER leaf ở bắt tay mới + counts từng slot chốt ws(1,2) default(1,1) A(1,2) B(1,1) admin(1,1), metrics ok=5/failed=7; unit test trồng marker vào đường dẫn/nội dung PEM khẳng định lỗi không chứa marker | **Wildcard custom BLOCK mở**: operator phải cấp cert nêu đúng tên miền; mở cần chứng minh quyền domain cha + quyết định ghi nhận khoá dùng chung; ws/admin chưa kiểm SAN; nhãn `https-custom` trùng mọi custom slot; không gỡ BLOCK ký/nhãn hiệu/hosted sale/ACME thật |
| Lab.14 tích hợp A+B+C (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): SIGHUP nạp cert ngay + ack generation mọi slot, nạp per-slot độc lập + lỗi nạp sạch + wildcard custom fail-closed, bench loopback (p95 thêm 0,157 ms, 2.942,2/4.635,5 Mbit/s, fd delta 0, reconnect 0,11s, prune `secure_delete` ON/OFF 1,03×), checker khớp tuyệt đối size README với binary đóng gói x86_64 khi có `--bin-dir` (ARM64 CI dùng `--budget-only` chỉ trần ngân sách), hook export `TUNNELLO_BROKER_RELOAD=1` tự `systemctl reload` | QC độc lập integrator: đọc diff tích hợp + pentest tập trung SIGHUP/per-slot/log, full test 520/0/0 (45 suite), clippy/fmt sạch, checker self-test 156/156 + cây thật kèm SBOM/`--bin-dir` đóng gói, guard clean, đóng gói/restore/doctor/OSV chạy lại trên cây tích hợp (số chi tiết ở báo cáo lab.14) | Chỉ loopback/CA test/tên giả; **chưa chứng chỉ thật** (ACME LE staging/production, DNS thật, thiết bị thật), chưa control socket/hook tự đọc ack, wildcard custom BLOCK mở; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |
| Trần kích thước cert/key lab.15 lane A (hợp nhất vào lab.15 tích hợp, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): mọi slot cert (ws/https-default/từng https-custom/admin) đọc file cert-chain PEM tối đa 256 KiB (262.144 B) và key PEM tối đa 64 KiB (65.536 B), trần áp ngay trong lúc đọc (đọc có giới hạn theo chunk, không nạp toàn bộ file quá trần vào bộ nhớ) ở cả khởi động, poll hash và reload/SIGHUP; file quá trần bị từ chối fail-closed, cert cũ vẫn phục vụ, generation không đổi; lỗi là loại cố định `cert/key file exceeds size limit (<trần> bytes)` kèm nhãn slot, không đường dẫn/hostname/nội dung file. Trần đo từ PEM thật trên host: cert RSA-4096 1.826 B, chain 3×RSA-4096 5.478 B (trần cert ~47×), key RSA-4096 3.268 B (trần key ~20×) | Broker thật loopback CA test + tên giả `tunnels.test`: test tích hợp mới trong `tests/cert_reload.rs` — cert hợp lệ đệm quá 256 KiB và key hợp lệ đệm quá 64 KiB lần lượt bị từ chối, bắt tay vẫn nhận cert cũ, generation giữ 1, lỗi không chứa marker đệm/đường dẫn/`.pem`, cặp hợp lệ đệm dưới trần (cert ~100 KiB, key ~10 KiB) swap bình thường generation 2; unit `cert_watch` — biên đúng trần đọc được, trần+1 và 8× trần bị từ chối, `load_pair` từ chối cert/key quá trần với lỗi sạch marker; full workspace 523 passed/0 failed/0 ignored (45 suite, +3 so lab.14), clippy `-D warnings` + fmt sạch | Chỉ loopback/CA test/tên giả; operator có chain/key hợp lệ vượt trần (không thực tế với CA công cộng hiện nay) sẽ bị từ chối nạp — phải rút gọn file; **chưa chứng chỉ thật** (ACME LE staging/production, DNS thật, thiết bị thật), wildcard custom BLOCK mở giữ nguyên; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |
| Hook export tự đọc ack reload lab.15 lane B (hợp nhất vào lab.15 tích hợp, gói vẫn chưa ký `signed=0 signed2=0`): opt-in `TUNNELLO_BROKER_RELOAD_ACK_URL` (loopback `/metrics`, kèm `TUNNELLO_BROKER_RELOAD=1`) — hook scrape gauge `tunnello_cert_generation` trước khi export, gửi `systemctl reload` (SIGHUP), chờ generation tăng trong timeout (mặc định 10s, trần 20s vì hook bị `tunnello-acme` giết sau 30s) mới exit 0; timeout (ứng viên rejected/unchanged/SIGHUP chưa xử lý), reload lỗi, baseline scrape lỗi đều exit khác 0 kèm thông báo rõ, không tuyên bố cặp mới đang phục vụ khi generation chưa tăng; không opt-in giữ nguyên hành vi lab.14 (chỉ yêu cầu reload, nói rõ ack chưa xác minh) | `scripts/test-packaging.sh` check 8 thêm 6/6 sub-case fake systemctl/curl sandbox (ack verified generation 3->4; timeout-rejected failed 0->1 generation đứng yên exit khác 0; reload fail exit khác 0; ack URL thiếu RELOAD=1 bị từ chối trước export; URL non-loopback bị từ chối; baseline scrape lỗi vẫn export+reload nhưng exit khác 0 `UNVERIFIED`) + sandbox tay 8/8 kịch bản gồm restart giữa cửa sổ ack re-baseline; số packaging đầy đủ ở báo cáo lane B | Gauge là tổng mọi slot: reload đồng thời slot khác có thể làm generation tăng thay slot export (counter `failed` tăng kèm được cảnh báo, chắc per-slot vẫn đọc ack log); export lại cặp unchanged timeout fail-closed; broker restart giữa cửa sổ ack có thể báo unverified dù cặp mới nạp lúc khởi động; `/metrics` không token nên ack chỉ loopback + cần `--admin-bind` loopback/curl; chưa chứng minh với broker/systemd/ACME thật; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật |
| Lab.15 tích hợp A+B (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): trần kích thước cert/key 256/64 KiB fail-closed mọi slot ở khởi động/poll hash/SIGHUP, hook export opt-in tự đọc ack reload qua gauge generation loopback (timeout/reload lỗi/baseline lỗi exit khác 0, URL ack không vào log, body scrape trần 1 MiB) | QC độc lập integrator: đọc diff tích hợp + pentest tập trung quá trần mọi đường/ack giả mạo/non-loopback, full test 523/0/0 (45 suite), clippy/fmt sạch, checker self-test 156/156 + cây thật kèm SBOM/`--bin-dir` đóng gói, guard clean, đóng gói/packaging/restore/doctor/OSV chạy lại trên cây tích hợp (số chi tiết ở báo cáo lab.15) | Chỉ loopback/CA test/tên giả/fake systemctl-curl; **chưa chứng chỉ thật** (ACME LE staging/production, DNS thật, thiết bị thật), chưa control socket, gauge ack là tổng mọi slot, wildcard custom BLOCK mở; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |
| Checker stale-lab mọi docs lab.15 lane C (branch `lab15-c` từ main lab.15, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): nguồn sự thật phiên bản hiện hành là `v0.1.0-lab.N` trạng thái đầu tiên trong README vi/en (hai bản phải khớp, checker không hardcode số lab); quét mọi Markdown README + `docs/**` (+ `CHANGELOG.md` nếu có) bắt tham chiếu đầy đủ `0.1.0-lab.M` khác hiện hành, claim gói vẫn chưa ký nêu lab cũ và claim hiện tại/mới nhất/current/latest nêu lab khác kể cả docs đi trước README — mở rộng từ phạm vi README/install/getting-started của lab.13 sau khi integrator lab.14 sửa tay 16 tham chiếu stale còn sót; allowlist có lý do trong checker cho niên biểu `docs/claim-register.md` + changelog, dòng nhãn lịch sử/bản cũ được miễn, kể lịch sử tính năng trần vẫn qua; không nới checker cũ, không đổi mã Rust/Cargo.lock/size | Trên cây thật branch `lab15-c` (load1 0,27–0,32): self-test 166/166 (gồm +10 ca lab.15: stale đầy đủ ở faq, still-unsigned ở acme, claim hiện tại vi + en, docs đi trước README bị bắt; niên biểu claim-register/changelog, nhãn lịch sử, kể lịch sử tính năng, hiện hành mọi docs qua), cây thật kèm SBOM sinh mới 27 ok/0 FAIL (quét 27 file README/docs, 1 file allowlist), `--budget-only` CLI 27 ok/0 FAIL; `--bin-dir` không chạy vì không có gói binary đóng gói sẵn trên máy (CI ARM64 chạy `--bin-dir dist/arm64 --budget-only` trên artifact của nó) | Checker vẫn danh sách dạng đóng xét từng dòng: tham chiếu trần không marker hiện tại/chưa ký (heading trạng thái lab cũ, khoảng lab.A–lab.M, số gắn lab cũ), claim ngắt dòng giữa marker và số, cả hai README cùng stale, và claim sai giấu trong file allowlist vẫn qua — QC người vẫn đọc diff; README vi/en còn ghi self-test 156/156 của lab.15 tích hợp, integrator cập nhật 166/166 khi merge; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.16 tích hợp lane C + chuẩn hoá markup (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): checker stale-lab mọi README/docs lab.15 lane C hợp nhất vào lab.16 (nguồn sự thật `v0.1.0-lab.N` đầu tiên README vi/en, quét mọi Markdown README + `docs/**`, allowlist niên biểu claim-register/changelog, nhãn lịch sử miễn, kể lịch sử tính năng trần qua) + chuẩn hoá markup markdown (** __ * _ ` ~~ và link text gồm ảnh/link tham chiếu) thành văn bản trần trước khi xét cả ba dạng claim (tham chiếu đầy đủ `0.1.0-lab.M`, gói vẫn chưa ký, hiện tại/mới nhất/current/latest), không nới pattern nào, thông điệp FAIL vẫn trích dòng gốc; kèm 2 sửa lint clippy toolchain mới (needless_bool ở abuse.rs, unreachable-code ở acme driver — hành vi không đổi) và 2 sửa portability test-packaging check 13 (CURL_CA_BUNDLE cho curl bỏ qua SSL_CERT_FILE, chấp nhận wording proto-redir của curl 8.5) | QC integrator lab.16: self-test checker 174/174 (166 cũ + 8 ca markup: 2 dạng QC lab.15 trồng qua nay bị bắt, __/~~/link-text/bold-en/still-unsigned-markup/full-version-link-text bị bắt, hiện hành kèm markup qua), cây thật kèm SBOM sinh mới `--version 0.1.0-lab.16` + `--bin-dir` gói đóng 36 ok/0 FAIL (stale nhất quán lab.16 trên 27 file README/docs, 1 allowlist; size README khớp từng byte gói), guard thương mại clean, clippy `--workspace --all-targets -D warnings` + fmt sạch, cargo test workspace offline locked 519/523 local (4 ca DNS fake-server qua UDP loopback fail vì sandbox integrator cấm UDP — `Operation not permitted` khi bind/send UDP; 1 ca flood Argon2 fail dưới tải rồi pass khi chạy riêng; CI PR lab.16 là bằng chứng đủ 523), packaging 14/14 (check 8 ack 6/6, check 12/14 minisign vắng bỏ qua sub-check ký), restore drill 14/14, doctor healthy, OSV self-test 4/4 + quét thật 2026-12-28: 326 package registry, 1 advisory thông tin cũ RUSTSEC-2026-0543; broker stripped đóng gói 5.357.544 B (lab.15 tích hợp 5.343.312 B, +14.232 B số đo gói thật), client 2.218.000 B, acme 2.857.600 B | Checker vẫn danh sách dạng đóng xét từng dòng: tham chiếu trần không marker, đồng nghĩa ngoài danh sách (hiện nay/cập nhật nhất/đang dùng/newest/currently, không dấu), claim ngắt dòng/marker xa số, che bằng HTML/entity/zero-width (chuẩn hoá chỉ gỡ markup markdown), nhãn lịch sử lạm dụng cùng dòng, still-unsigned biến thể xa/đảo thứ tự, cả hai README cùng stale, claim sai trong allowlist, file ngoài phạm vi Markdown README/docs vẫn qua — QC người vẫn đọc diff docs khi bump phiên bản; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Trần kích thước file operator ngoài slot cert lab.17 lane A (branch `lab17-a` từ main lab.16 `040e810`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): mọi file broker/client/acme đọc từ đường dẫn operator/state đều có trần áp trong lúc đọc theo chunk 8 KiB (không yêu cầu quá trần+1 byte, file quá trần từ chối fail-closed không nạp toàn bộ vào bộ nhớ) — broker: token store JSON 16 MiB (kể cả fingerprint poll 500 ms; quá trần giữ nguyên tập token đang chạy), slug-freeze + blocked/allowed slug list 4 MiB, secret/key/password-hash/OIDC client secret/TOTP secret+key/portal MFA key 64 KiB, OIDC CA bundle 1 MiB (bundle gốc hệ thống đo 181.489 B trên host), resolv.conf 64 KiB; client: config 64 KiB (trần cũ nay áp lúc đọc thay vì sau khi nạp), token file + token stdin 64 KiB, CA 1 MiB, lock PID 4 KiB (quá trần = khoá hỏng, không tin PID), snapshot rollback doctor 1 MiB (quá trần doctor từ chối sửa thay vì sửa không rollback trung thực), dòng dán mã kết nối/xác nhận có trần; acme: DNS secret 64 KiB, account credentials 256 KiB, cert/key đã cài 256/64 KiB khớp trần slot broker lab.15, directory CA 1 MiB (bỏ `from_pem_file` đọc không trần). Lỗi là loại cố định gồm loại file + trần/loại I/O, không đường dẫn/nội dung (kể cả lỗi JSON token store/freeze chỉ còn dòng/cột); reader cert slot lab.15 hợp nhất vào helper dùng chung, hành vi giữ nguyên | Test mới 14: helper 3 crate biên đúng trần/trần+1/vượt xa/thiếu/UTF-8 hỏng/reader vô hạn + lỗi sạch marker, tích hợp broker `tests/operator_file_caps.rs` 2/2 (token store/freeze/slug list/secret/portal MFA/TOTP/OIDC CA quá trần bị từ chối, file hợp lệ dưới trần vẫn nạp, fingerprint quá trần rỗng), client config/lock/token/CA/doctor snapshot, acme secret/cặp đã cài/account/directory CA; workspace local 532 passed/5 failed/0 ignored (46 suite, tổng 537 = 523 lab.16 + 14 mới) — 4 ca DNS fake-server UDP timeout trong sandbox (đã ghi ở lab.16) + 1 ca flood Argon2 fail dưới tải, chạy riêng lại pass; clippy workspace all-targets `-D warnings` + fmt sạch | Chỉ file giả/marker trên host build; operator có file hợp lệ vượt trần (token store >16 MiB, CA bundle >1 MiB…) sẽ bị từ chối nạp — phải rút gọn/tách file; SQLite DB/snapshot không trần theo thiết kế (dữ liệu lớn hợp lệ, integrity_check khi restore), `fs::copy` sao lưu config là streaming đĩa không nạp RAM, biến môi trường do OS giới hạn; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Gauge generation per-slot + SAN ws/admin lab.17 lane B (branch `lab17-b`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): gauge mới `tunnello_cert_slot_generation{slot}` theo từng slot cert — `ws`/`https-default`/`admin` cố định, slot tên miền riêng `https-custom-<chỉ số>` theo thứ tự cấu hình `--custom-domain-tls` (phân biệt từng domain mà không đưa tên miền khách vào label; cùng nhãn phân biệt ở `cert_status` + dòng ack SIGHUP), cardinality chặn cứng trong module metrics (tối đa 256 slot custom + 3 cố định = 259 series slot, `MAX_SERIES` 82 → 341, setter từ chối chỉ số từ 256 trở lên không tạo series), gauge tổng `tunnello_cert_generation` giữ nguyên cho hook export đang scrape; slot ws/admin kiểm SAN khi operator cấu hình tên kỳ vọng lặp lại được `--tls-expected-name`/`--admin-tls-expected-name` (tên máy cụ thể, chuẩn hoá chữ thường/dấu chấm cuối, tối đa 8 tên/slot, wildcard/scheme/port/IP/tên hỏng từ chối khởi động, tên kỳ vọng thiếu cặp TLS tương ứng từ chối khởi động) — ứng viên gia hạn mà SAN không phủ tên kỳ vọng (khớp đúng hoặc wildcard một nhãn phủ tên, như client TLS kiểm) bị từ chối fail-closed giữ cert cũ + generation không đổi ở cả poll lẫn SIGHUP, khởi động chỉ cảnh báo như các slot khác, không cấu hình thì không kiểm như trước; luật SAN đúng-tên của slot custom không đổi (wildcard domain cha vẫn bị từ chối) | Broker thật loopback CA test + tên giả `tunnels.test`: `tests/cert_reload.rs` thêm 1 test ws/admin (SAN sai ws bị reject giữ cert cũ generation/gauge per-slot đứng yên lỗi không chứa hostname, wildcard một nhãn swap generation 2, cert tên ws cài vào admin bị reject, gia hạn đúng tên admin swap, 3 ca từ chối cấu hình) + assert gauge per-slot 5 slot trong test per-slot cũ; unit metrics (phân biệt custom-0/custom-1 không domain, đầy trần 259 series = `MAX_SERIES`, quá trần bị từ chối không tạo series), unit `cert_watch` (wildcard một nhãn: không phủ apex/hai nhãn/anh em, chuẩn hoá + từ chối tên kỳ vọng), test observability (nhãn `slot` vào allowlist + dạng giá trị không dấu chấm hostname); số full workspace/clippy/fmt ở báo cáo lane B | Chỉ loopback/CA test/tên giả; hook export vẫn scrape gauge tổng (chưa chuyển per-slot, reload slot khác đồng thời vẫn có thể ack thay cho hook — operator/Prometheus đọc gauge per-slot để chắc chắn); chỉ số custom đổi nếu operator đổi thứ tự `--custom-domain-tls` (series cũ thành stale, không tự xoá); ws/admin không cấu hình tên kỳ vọng thì vẫn không kiểm SAN; SAN IP không được hỗ trợ làm tên kỳ vọng (từ chối cấu hình); **chưa chứng chỉ thật** (ACME LE staging/production, DNS thật, thiết bị thật), wildcard custom BLOCK mở giữ nguyên; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO |
| Checker stale-lab siết residual lab.17 lane C (branch `lab17-c` từ main lab.16, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): mở danh sách marker claim hiện tại thêm hiện nay/cập nhật nhất/đang dùng/newest/currently, gập dấu tiếng Việt trước khi xét nên chính tả không dấu của mọi marker (và claim vẫn-chưa-ký không dấu) bị bắt như có dấu; chuẩn hoá thêm HTML tag/comment, entity kể cả mã hoá hai lớp, zero-width/ký tự định dạng (xét cả xoá trong từ lẫn cách giữa từ), khoảng trắng/gạch unicode, dạng fullwidth, escape gạch chéo ngược và ô bảng; nối dòng wrap văn xuôi/list/blockquote/heading thành dòng logic (kể cả ngắt giữa từ) trước khi xét cả ba dạng claim, dòng trống/hàng bảng/code fence vẫn là biên; marker vẫn phải sát tham chiếu lab, không cửa sổ lỏng | Self-test checker 200/200 (174 cũ + 26 ca lab.17: 22 dạng trồng bị bắt — 9 đồng nghĩa/không dấu/đảo marker, HTML tách từ, entity chữ + entity phiên bản đầy đủ, zero-width giữa từ và trong lab, ngắt dòng marker-số/marker/lab./list/blockquote/heading/vẫn-chưa-ký, ô bảng — và 4 dạng trung thực qua: hiện hành cùng đồng nghĩa/HTML/ngắt dòng, kể lịch sử tính năng với marker mới, nhãn lịch sử ngắt dòng, marker/số cách nhau bởi biên đoạn/list/bảng); cây thật checker 18 ok/0 FAIL (stale nhất quán lab.16 trên 27 file README/docs, 1 allowlist), guard thương mại clean; không đổi mã Rust/size/test workspace, README vi/en giữ trạng thái lab.16 + self-test 174/174 tới khi integrator hợp nhất và bump | Checker vẫn danh sách dạng đóng xét dòng logic: tham chiếu trần không marker, đồng nghĩa ngoài danh sách đã mở (bản đang chạy/hiện thời/most recent/up-to-date), marker cách xa số, ngắt dòng trong code fence hoặc qua biên đoạn/bảng, nhãn lịch sử lạm dụng cùng dòng logic, still-unsigned biến thể xa/đảo thứ tự, cả hai README cùng stale, claim sai trong allowlist, file ngoài Markdown README/docs vẫn qua — QC người vẫn đọc diff docs khi bump; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.17 tích hợp A+B+C (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): trần file operator lane A + gauge per-slot/SAN ws-admin lane B + checker đồng nghĩa/HTML/entity/zero-width/ngắt dòng lane C hợp nhất từ main lab.16 `040e810` (xung đột duy nhất claim-register, giữ cả 3 dòng lane), docs/README bump lab.17 số đo thật, 1 sửa lint clippy integrator | QC độc lập integrator: cargo test workspace locked no-fail-fast 537 passed/5 failed/0 ignored, 46 suite, tổng 542 (= 523 lab.16 + 14 lane A + 5 lane B) — 4 fail DNS fake-server UDP sandbox cấm (ghi từ lab.16), 1 ca flood Argon2 fail dưới tải chạy riêng pass 1/1 (hiệu dụng 538/542); targeted operator_file_caps 2/2 + cert_reload 7/7 + observability 11/11; clippy workspace all-targets `-D warnings` + fmt sạch sau sửa lint; checker self-test 200/200, cây thật kèm SBOM sinh mới `--version 0.1.0-lab.17` (333 lock/7 workspace/326 registry, licence 333/333, 0 NOASSERTION) + `--bin-dir` gói đóng 36 ok/0 FAIL (size README khớp từng byte), guard thương mại clean; pentest trọng điểm: token store 17 MiB marker bị từ chối lỗi loại cố định không marker/đường dẫn, `--tls-expected-name`/`--admin-tls-expected-name` thiếu cặp TLS exit 1, checker trồng lỗi không dấu/hiện tại/full-version/currently-running đều FAIL, quét lại `fs::read`/`read_to_string`/`from_pem_file` trong src chỉ còn stdin `take()`-bounded + test + /proc; packaging 14/14 (minisign vắng, sub-check ký bỏ qua), restore drill 14/14, doctor healthy, OSV self-test 4/4 + quét thật 2026-12-28: 326 package, 1 advisory thông tin cũ RUSTSEC-2026-0543; broker stripped 5.364.840 B (lab.16 5.357.544 B, +7.296 B), client 2.222.544 B (+4.544 B), acme 2.855.488 B (−2.112 B), tarball đóng gói unsigned | Residual hợp nhất của 3 lane giữ nguyên: hook export vẫn scrape gauge tổng (chưa per-slot), chỉ số custom đổi theo thứ tự cấu hình, ws/admin không cấu hình tên kỳ vọng thì không kiểm SAN, operator có file hợp lệ vượt trần bị từ chối nạp, checker vẫn danh sách đóng (bản đang chạy/hiện thời/most recent/up-to-date, marker xa số, ngắt dòng trong fence/qua biên đoạn vẫn qua — integrator trồng thử "Bản đang chạy là lab.15" qua đúng residual đã khai); 4 ca UDP-DNS chưa có bằng chứng đủ 542 trên một máy (lane B máy thật 528/0/0 + integrator 538/542 sandbox); BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| UDP datagram forwarding qua WSS lab.18 lane A — protocol+broker (branch `lab18-a` từ main lab.17 `2b800a8`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): TunnelKind `udp` + opcode `UdpRegister` 12/`UdpRegisterAck` 13/`UdpDatagram` 14, trần 1 datagram 65.507 byte (≤64 KiB, encode+decode từ chối lớn hơn, datagram rỗng hợp lệ, không phân mảnh), đăng ký đích cố định phía client không field đích (`deny_unknown_fields`) và broker chỉ bind cổng UDP công khai sau đăng ký thành công (chưa đăng ký không chuyển gì, datagram trước đăng ký là lỗi protocol), mapping theo địa chỉ nguồn với id lẻ không tái dùng, payload không chứa địa chỉ hai chiều, hết hạn idle mặc định 30s từ datagram vào cuối (trả lời không gia hạn, `Close` báo client), mỗi mapping chiếm 1 slot stream token + trần cứng 256 mapping/session, byte hai chiều tính bucket băng thông token (vượt thì bỏ, không nợ) + meter tháng (vượt thì `quota_exceeded` đóng session như `Data`), rate-limit cửa sổ 1s hai chiều cộng chung 1.000 gói+4 MiB/nguồn và 4.000 gói+32 MiB/session, ngân sách trả lời ≤4× byte vào +4.096 byte/mapping chống amplification, scope `udp` qua CLI/store, `--udp-bind-ip`, metrics protocol `udp` (`MAX_SERIES` 341→364) | Test mới 21: proto 2 (biên trần/rỗng/quá trần encode+decode, schema đăng ký không đích + ack + kind `udp`), unit broker 10 (mapping hết hạn/trả lời không gia hạn/ngân sách amplification/rate-limit 5, session in-process 4: frame hai chiều+slot+meter, hết hạn giải phóng slot+trả lời muộn bị bỏ, slot stream+quota tháng, bucket+ngân sách, bucket no-debt 1), tích hợp socket thật `tests/udp_datagram.rs` 9 (round-trip 2 nguồn+rỗng, đăng ký không scope, datagram trước đăng ký, hết hạn+id mới, quota tháng, slot stream, bucket, ngân sách, quá trần); workspace sandbox 550 passed/13 failed/0 ignored, 47 suite, tổng 563 (=542 lab.17+21 mới) — 4 DNS fake-server + 6 UDP socket công khai fail vì sandbox chặn UDP `sendto` EPERM, 2 ca cardinality metrics sửa trần 364 chạy lại obs 39/39, 1 ca flood Argon2 fail dưới tải chạy riêng pass; hiệu dụng 553/563, 10 fail còn lại đều EPERM UDP sandbox; clippy workspace all-targets `-D warnings` + fmt sạch; checker cây thật 18 ok/0 FAIL (không SBOM/bin-dir; README còn ghi 542 test lab.17 — integrator cập nhật khi merge) | Client chưa chuyển datagram tới đích UDP local (lane client riêng; client hiện tại từ chối `Open` udp + bỏ datagram/ack dạng anomaly fail-closed), 6 ca socket UDP thật chưa có bằng chứng trên máy này (sandbox EPERM) chờ integrator/máy thật, rate-limit/ngân sách trả lời là hằng số lab chưa cấu hình được theo operator (dịch vụ trả lời lớn hơn 4×+4 KiB như DNS TXT lớn sẽ bị bỏ), datagram lớn hơn burst bucket băng thông không qua khi có trần bps, mapping hết hạn theo datagram vào nên luồng server-đẩy dài không có gói vào sẽ đứt sau idle timeout; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| UDP client đích cố định lab.18 lane B (branch `lab18-b` trên commit lane A `9b06f85`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): `--udp-target ip:port` + `ClientConfig.udp_target` + saved config/connect bundle (trường `udp` tuỳ chọn, file/mã cũ vẫn đọc được; client cũ đọc file có `udp_target` sẽ từ chối fail-closed), cùng luật chống SSRF như đích http/tcp (loopback trừ khi `--allow-private-target`, link-local/metadata luôn từ chối, hostname/port 0 từ chối); client xin tunnel `udp` trong `Hello`, gửi `UdpRegister{}` sau `HelloAck` và chỉ báo Connected khi ack thành công (`SessionInfo.udp_port`, ack từ chối là fatal thiếu scope/`max_tunnels`, trần ack ngoài giới hạn cứng protocol là lỗi protocol); mỗi mapping một socket UDP connected tới đúng đích cố định (kernel bỏ datagram nguồn khác), frame chỉ chọn id mapping không chọn đích, `Open` kind udp vẫn bị từ chối; datagram chưa đăng ký/không cấu hình/id chẵn là anomaly bỏ+đếm, bảng mapping đầy theo `max_sessions` ack hoặc datagram vượt `max_datagram` ack thì bỏ nguyên chiếc, hàng đợi mapping trần 16 đầy thì bỏ không chặn session, datagram local vượt trần bỏ không cắt ngắn, `Close` đóng socket ngay, lỗi socket local/idle+5s ân hạn gửi `Close` giải phóng slot broker | Test mới 7: unit 4 (ack từ chối fatal+sanitize, trần ack ngoài giới hạn cứng 8 ca, registry fail-closed: chưa đăng ký/id chẵn/quá trần/đầy bảng/Close/ended, config+CLI udp-only/private/metadata/port 0), tích hợp mock broker 3 (đăng ký frame `{}` không đích + ack từ chối fatal, datagram/ack lạc khi không cấu hình UDP bị bỏ session vẫn sống, echo round-trip+rỗng+Close+mapping mới — ca echo tự skip có in rõ khi sandbox cấm UDP `sendto` EPERM, chạy thật trên CI/máy thật); client package 39 unit + 10 tích hợp pass; workspace sandbox 559 passed/11 failed/0 ignored, 47 suite, tổng 570 (=563 lane A +7 mới) — 4 DNS fake-server + 6 UDP socket broker fail EPERM sandbox như lane A, 1 ca flood Argon2 fail dưới tải song song nhiều lane, chạy riêng lại pass 1/1 (hiệu dụng 560/570, 10 fail còn lại đều EPERM UDP sandbox); clippy workspace all-targets `-D warnings` + fmt sạch | Echo UDP đầu-cuối client↔đích local chưa có bằng chứng trên máy này (sandbox EPERM, ca tích hợp skip có ghi rõ) chờ CI/máy thật; doctor chưa có probe/`--udp-target` sửa đích (đích UDP trong saved config vẫn qua validation khi chạy, doctor không probe UDP bằng TCP); rate-limit/ngân sách trả lời broker là hằng số lab như residual lane A; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Docs/checker UDP lab.18 lane C (branch `lab18-c`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): tài liệu người thường vi/en `docs/udp.md` + `docs/udp.en.md` cùng cấu trúc 7 mục — UDP khác TCP nói cho người thường, khi nào dùng/không dùng, giới hạn (mất gói/jitter, trần datagram, idle timeout/NAT, đích local cố định, scope token riêng, metadata vận hành vẫn tồn tại), mô hình chống khuếch đại/lạm dụng tối thiểu (đích cố định không relay mở, chỉ trả lời trong phiên sống, trần tỷ lệ trả lời, giới hạn tốc độ IP/token/tài khoản/toàn broker + trần bộ nhớ bảng phiên fail-closed, quota tính cả hai chiều, takedown đóng phiên sống, không expose dịch vụ khuếch đại kinh điển/cổng quản trị), quota UDP (cap hiện có vẫn áp dụng + nhu cầu trần pps/phiên riêng, vượt tháng fail-closed, vượt tốc độ bỏ gói, meter payload hai chiều không gồm overhead), checklist người vận hành; checker xác định thêm lớp claim UDP-scoped (cụm claim chỉ tính khi `udp` cùng mệnh đề trong 80 ký tự): cấm claim UDP nhanh hơn/faster than/độ trễ thấp hơn; cấm claim UDP không mất gói/lossless/guaranteed delivery; cấm claim UDP no-log/không log; cấm claim UDP unlimited/không quota/không trần; cấm claim UDP amplification-proof/không thể bị lạm dụng; cấm claim UDP mọi cổng/any port; cấm claim hỗ trợ UDP/UDP forwarding is available khi chưa merge (integrator chỉ gỡ khi có bằng chứng hợp nhất, như tiền lệ reload nóng lab.13); phủ định quản trị cùng mệnh đề vẫn qua kể cả dạng "UDP không nhanh hơn TCP", rửa claim bằng dấu phẩy/not-only/BLOCK sau claim vẫn bị bắt | Lane C lab.18: self-test lớp UDP 33/33 (20 dạng trồng bị bắt gồm không dấu + markdown-split + 3 dạng rửa claim; 13 dạng trung thực qua), quét docs UDP vi/en nháp 0 hit sau khi sửa 1 false-positive dạng câu hỏi FAQ, quét text README vi/en + 26 docs hiện tại (28 file) 0 hit; branch `lab18-c` chạy checker thật: self-test tổng 233/233 (200 lab.17 + 33 ca UDP), cây thật 19 ok/0 FAIL (UDP-claim scan 37 file README/docs/packaging); không đổi mã Rust/size/test workspace | **Tính năng UDP forwarding chưa tuyên bố đã có**: docs là mô hình thiết kế/chống lạm dụng để QC độc lập kiểm chứng, trần datagram/pps/phiên/idle-timeout cụ thể chưa công bố vì chưa có bằng chứng đo lane A/B trong dòng này; checker vẫn danh sách đóng (đồng nghĩa ngoài danh sách, claim cách xa chữ udp quá 80 ký tự/mệnh đề khác, phủ định cú pháp quản trị nhưng khác nghĩa vẫn qua — QC người đọc diff); BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.18 tích hợp A+B+C — UDP datagram forwarding tới đích local cố định (chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): lane A protocol+broker (`UdpRegister` không field đích `deny_unknown_fields`, broker chỉ bind cổng UDP sau đăng ký thành công scope `udp`, `--udp-bind-ip` mặc định loopback, mapping theo nguồn id lẻ không tái dùng, trần datagram 65.507 byte, idle 30s từ gói vào cuối trả lời không gia hạn, mỗi mapping 1 slot stream + trần 256/session, bucket no-debt + meter tháng hai chiều, rate-limit 1.000 gói+4 MiB/nguồn/s và 4.000 gói+32 MiB/session/s, ngân sách trả lời ≤4× byte vào +4.096 byte/mapping) + lane B client (`--udp-target` đích cố định loopback trừ `--allow-private-target`, link-local/metadata luôn từ chối, socket connected theo mapping, ack trần ngoài giới hạn cứng là lỗi protocol) + lane C docs UDP vi/en + checker claim UDP quá đà hợp nhất từ main lab.17 `2b800a8` (xung đột claim-register giữ cả 3 dòng lane; merge B trên A lấy bản B cho 3 file B sửa tiếp, cây khớp lab18-b); integrator gỡ cấm claim hỗ trợ UDP kèm bằng chứng dưới đây (các cấm nhanh hơn/lossless/no-log/không quota/amplification-proof/mọi cổng giữ nguyên), sửa ack `idle_timeout_secs` làm tròn lên (cấu hình broker dưới 1s không còn quảng bá 0 bị client từ chối, +1 test), khôi phục exec-bit `scripts/check-deterministic.py`, thêm docs UDP vào tarball, docs/README bump lab.18 số đo thật | QC độc lập integrator trên máy thật lamqt-ev (load1 khởi động job nặng 1,42–4,08, nice/flock/jobs=2): cây hợp nhất trước sửa integrator 570/570, 47 suite, socket UDP thật `udp_datagram` 9/9 (round-trip 2 nguồn+rỗng, không scope, trước đăng ký, hết hạn+id mới, quota tháng, slot stream, bucket, ngân sách khuếch đại, quá trần) + client echo round-trip+rỗng+Close+mapping mới không skip, 4 ca DNS fake-server cũng xanh trên máy thật; targeted sau sửa ack 1/1 + udp_datagram 9/9 + mock_broker 10/10; full cuối lượt đầu 570/571 (1 ca timing `public_per_token_rate_limit_sheds_flood_other_tenant_ok` HalfClose/WindowUpdate không liên quan UDP, chạy riêng 1/1 + suite abuse 15/15), lượt full thứ hai 571/571, 47 suite, 0 ignored/0 skip; clippy workspace all-targets `-D warnings` + fmt sạch; checker self-test 233/233 (18 dạng UDP quá đà bị bắt, 15 trung thực qua gồm hỗ trợ UDP), cây thật kèm SBOM sinh mới `--version 0.1.0-lab.18` (333 lock/7 workspace/326 registry, licence 333/333, validator CycloneDX+SPDX PASS) + `--bin-dir` gói đóng 37 ok/0 FAIL (size README khớp từng byte), guard thương mại clean; pentest trọng điểm: trồng claim ngoài self-test — hỗ trợ UDP/available qua; cấm claim UDP nhanh hơn, cấm claim UDP lossless, cấm claim UDP mọi cổng, cấm claim UDP amplification-proof đều bị bắt (8 FAIL), phủ định trung thực qua; rà code amplification/anti-SSRF (đăng ký không đích, frame chỉ chọn id, connected socket đích cố định, metadata luôn từ chối, ngân sách+rate-limit+idle không gia hạn bởi trả lời); packaging 14/14 (minisign vắng, sub-check ký bỏ qua), restore drill 14/14, doctor healthy, OSV self-test 4/4 + quét thật 2026-12-28: 326 package, 1 advisory thông tin cũ RUSTSEC-2026-0543; broker stripped 5.399.888 B (lab.17 5.364.840 B, +35.048 B), client 2.269.848 B (+47.304 B), acme 2.857.736 B (+2.248 B), tarball đóng gói unsigned 5.351.536 B | Residual hợp nhất giữ nguyên: rate-limit/ngân sách trả lời là hằng số lab chưa cấu hình operator (dịch vụ trả lời lớn hơn 4×+4 KiB bị bỏ, luồng server-đẩy đứt sau idle 30s, datagram lớn hơn burst bucket không qua khi có trần bps); spoof nguồn vẫn tiêu slot/quota token trong giới hạn rate-limit và mapping tạo trước kiểm bucket nên giữ slot tới hết idle, vượt meter tháng đóng session (DoS bị chặn tốc độ, không loại bỏ); 256 mapping spoof nhiều cổng nguồn vẫn mua được tối đa ngân sách trả lời mỗi mapping trong trần session; doctor chưa probe UDP; checker danh sách đóng (đồng nghĩa ngoài danh sách, claim xa chữ udp >80 ký tự/khác mệnh đề vẫn qua); chưa đo WSS/UDP Internet thật, VPS thật, ARM64 thật (CI qemu là bằng chứng cross), thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.19 — trần UDP cấu hình operator fail-closed (branch `lab19` từ main lab.18 `4765026`, commit `9783767` mã+test, `f979b21` docs số đo thật, `c7ab843` gỡ chuỗi lab.18 stale checker bắt, + commit dòng claim này; chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): `UdpLimits` mặc định đúng hằng số lab.18 (1.000 gói+4 MiB/nguồn/s, 4.000 gói+32 MiB/session/s, ngân sách trả lời ≤4× byte vào +4.096 byte/mapping) nên operator không đặt flag không đổi hành vi; 6 flag `serve` `--udp-rate-source-packets/bytes`, `--udp-rate-session-packets/bytes`, `--udp-reply-factor`, `--udp-reply-allowance-bytes`; trần cứng fail-closed: nguồn ≤10.000 gói/64 MiB, session ≤40.000 gói/256 MiB, reply factor 1..=16, allowance ≤65.507 byte, 0 ở rate/factor bị từ chối (không giá trị không giới hạn), session < nguồn bị từ chối, validate ở `start_broker` (library+CLI); flag trùng, flag `--udp-*` lạ/gõ sai, giá trị không số/âm/tràn đều từ chối khởi động | QC độc lập lab.19 trên máy thật lamqt-ev (nice/flock/jobs=2): 578/578 test workspace, 47 suite (lab.18 571 + 7 test mới unit validate/biên/custom limiter+budget, CLI parse, integration `start_broker` từ chối config xấu), socket UDP thật round-trip + echo client↔đích local, clippy/fmt sạch, checker self-test 233/233; broker stripped đóng gói 5.405.776 B (lab.18 5.399.888 B, +5.888 B), client 2.269.848 B và acme 2.857.736 B bằng lab.18 từng byte, checker `--bin-dir` khớp số README; đóng gói cuối + checker cây cuối + QC độc lập ngắn chạy lại trước push/PR (số ở báo cáo lab.19) | Residual: trần vẫn là trần tốc độ/ngân sách, không loại bỏ spoof nguồn tiêu slot/quota trong giới hạn, dịch vụ trả lời vượt ngân sách cấu hình bị bỏ, luồng server-đẩy đứt sau idle 30s; doctor chưa probe UDP; checker danh sách đóng; chưa đo WSS/UDP Internet thật, VPS thật, ARM64 thật, thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.20 — trần tunnel/phiên operator + token CLI dùng ngay + allowlist cờ CLI fail-closed (branch `lab20-c` từ main lab.19 `efd844f`, commit `10c180b` mã+test trần tunnel, `7830db6` mã+test nạp lại token/allowlist cờ, + commit docs/dòng claim này; chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): `serve --max-tunnels-per-session <n>` mặc định 2, trần cứng 16, giá trị 0/vượt trần/không số bị từ chối (không giá trị không giới hạn), token `--max-tunnels` vẫn là trần theo token và trần broker là trần phía server; token tạo bằng CLI sau khi broker đã chạy dùng ngay được nhờ broker nạp lại token store khi xác thực hụt (không cần restart); cờ lạ hoặc trùng trên toàn CLI (broker/client/acme) bị từ chối fail-closed thay vì bị bỏ qua | QC độc lập lab.20 trên máy thật lamqt-ev: 594/594 test workspace (lab.19 578 + 16 test mới), hồi quy trần tunnel 5/5 + nạp lại/allowlist 5/5, clippy/fmt sạch, packaging 14/14, checker self-test 233/233; broker stripped đóng gói 5.420.496 B (lab.19 5.405.776 B, +14.720 B), client 2.272.984 B (lab.19 2.269.848 B, +3.136 B), acme 2.857.736 B bằng lab.19, checker `--bin-dir` khớp số README; đóng gói cuối + checker cây cuối chạy lại trước push/PR (số ở báo cáo lab.20) | Residual: trần tunnel vẫn là trần cứng phía broker (phiên cần hơn 16 tunnel đồng thời vẫn bị chặn), nạp lại khi xác thực hụt không thay cơ chế thu hồi token tức thì cho phiên đang nối; checker danh sách đóng; chưa đo WSS/UDP Internet thật, VPS thật, ARM64 thật, thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.21 — trần stream/phiên operator + trần cứng phiên toàn broker (branch `lab21` từ main lab.20 `68be7dc`, commit `945f761` mã+test, + commit docs/dòng claim này; chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): `serve --max-streams-per-session <n>` 1..=2.048 mặc định 2.048 (trần cứng giao thức), hiệu dụng `min(trần broker, --max-streams của token)` nên chỉ hạ được mức token đã nâng, mặc định token 128 không đổi; `serve --max-sessions <n>` mặc định 1.024 nay validate 1..=65.536 ở cả CLI và `start_broker` (library caller cũng không vượt được), 0/vượt trần/không số/âm/tràn bị từ chối, không giá trị không giới hạn; cờ `--max-stream*` lạ/gõ sai/trùng (kể cả cờ token `--max-streams` đặt nhầm vào `serve`) từ chối khởi động | QC lab.21 trên máy thật lamqt-ev: 599/599 test workspace (lab.20 594 + 5 mới: unit parse/biên/fail-closed 2, tích hợp trần stream ack `min(ceiling,token)` + `start_broker` từ chối ngoài khoảng 3), clippy workspace all-targets `-D warnings` + fmt sạch, pentest CLI binary 7/7 ca xấu bị từ chối lỗi rõ (cờ token đặt nhầm, 0, 2.049, gõ sai, `--max-sessions` 0/65.537/âm), checker self-test 233/233; broker stripped đóng gói 5.421.904 B (lab.20 5.420.496 B, +1.408 B), client 2.272.984 B và acme 2.857.736 B bằng lab.20, checker `--bin-dir` khớp số README; đóng gói cuối + checker cây cuối chạy lại trước push/PR (số ở báo cáo lab.21) | Residual: các nhóm trần còn lại giữ hằng số cứng có chủ đích (domain/token 10, cert tên miền riêng 256, tên SAN kỳ vọng 8, trần file operator, limiter entries) — chưa có bằng chứng operator cần nâng, nâng bừa tăng bề mặt DoS; trần stream vẫn là trần số lượng, không thay quota băng thông/tháng; checker danh sách đóng; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.22 lane C — rà claim checker danh sách đóng + docs stale sau lab.21 (branch `lab22-c` từ main lab.21 `2c22873`, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): probe trồng 52/53 dạng rửa claim cấm và 22/22 dạng stale qua được checker lab.21; đóng bằng chuẩn hoá trình bày cho mệnh đề claim (entity/NFKC/comment/link đích/escape/soft-hyphen/double-space), spaced-dash + ngoặc đơn + BLOCK sau claim có đuôi phạm vi + idiom phủ định không liên quan + phủ định đôi mở rộng + heading là mệnh đề riêng, đồng nghĩa cấm mới liệt kê ở bảng `docs/deterministic-checks.md` (file đó được miễn quét vì là nơi định nghĩa danh sách cấm); stale marker/tham chiếu/chưa-ký/heading trạng thái/nhãn lịch sử theo segment mở rộng như bảng đó; docs protocol bổ sung trần stream operator + trần cứng phiên toàn broker lab.21 còn thiếu; câu ẩn danh ở udp.md viết lại để phủ định quản trị thật | Checker self-test 306/306 (+73 ca lab.22: dạng rửa/stale bị bắt + dạng trung thực qua gồm hình dạng thật trên cây), cây thật check-deterministic chạy lại trên lamqt-ev (số ok/FAIL ở báo cáo lane); chỉ `scripts/check-deterministic.py` + docs, không đổi mã sản phẩm/size/test count README (integrator bump khi hợp nhất) | Vẫn danh sách đóng cú pháp, không ngữ nghĩa: mệnh đề nối dấu gạch chéo, homoglyph, đồng nghĩa ngoài danh sách, khoảng lab.A–lab.M kết thúc lab cũ, marker cách xa số lab vẫn qua — QC người đọc diff; không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật |
| Lab.22 — doctor probe UDP đích cố định + trần kết nối admin/portal + claim checker siết (branch `lab22` hợp nhất `lab22-a`/`lab22-b`/`lab22-c` từ main lab.21 `2c22873`; chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): doctor chỉ gửi một datagram rỗng tới `udp_target` đã lưu trong cấu hình, địa chỉ gõ kèm `--udp-target` chỉ là giá trị sửa cho `--fix` và không bị probe trước khi lưu, cổng fail-closed (loopback luôn được, private chỉ khi cấu hình bật `allow_private_target`, công cộng/CGNAT không bị probe, multicast/broadcast/link-local/metadata/unspecified/cổng 0 bị từ chối không gửi gói), có trả lời là OK, ICMP port-unreachable là FAIL, im lặng 400 ms là WARN chưa kết luận; `serve --admin-max-connections <n>` 1..=4.096 mặc định 256 (0/vượt trần/không số bị từ chối, đặt cờ mà không bật dashboard bị từ chối khởi động), kết nối vượt trần bị ngắt ngay khi accept, một request head+body phải tới đủ trong deadline tổng 10 giây; checker chuẩn hoá trình bày claim (entity/NFKC/comment/link đích/escape/soft-hyphen/double-space) + đồng nghĩa cấm/stale marker mở rộng | QC tích hợp độc lập trên máy thật lamqt-ev: 611/611 test workspace (lab.21 tích hợp 599 + 6 doctor UDP + 6 trần admin), clippy workspace all-targets `-D warnings` + fmt sạch, checker self-test 306/306, pentest trọng điểm CLI/binary + probe trồng claim ở báo cáo lab.22; broker stripped đóng gói 5.425.360 B (+3.456 B so lab.21 tích hợp 5.421.904 B), client 2.281.512 B (+8.528 B so 2.272.984 B), acme 2.857.736 B bằng lab.21 tích hợp, checker `--bin-dir` khớp số README; đóng gói cuối + checker cây cuối chạy lại trước push/PR (số ở báo cáo lab.22) | Residual: probe rỗng không chứng minh dịch vụ đúng giao thức, WARN vẫn exit 0 theo ngữ nghĩa doctor sẵn có; trần admin là trần số kết nối, không thay quota băng thông; checker vẫn danh sách đóng cú pháp, không ngữ nghĩa (homoglyph/đồng nghĩa ngoài danh sách vẫn qua — QC người đọc diff); chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.23 — sửa flake reload chứng chỉ + pool handshake WebSocket (branch `lab23` hợp nhất `lab23-a`/`lab23-b` từ main lab.22 `57d6216`; chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): candidate poll-path (cặp cert/key đổi hoặc read-error) phải được thấy không đổi qua ≥2 poll spanning tối thiểu 2 giây mới attempt/đếm, candidate khác reset chứng minh, SIGHUP/reload-now miễn trừ như cũ, file thiếu dai dẳng vẫn đếm đúng 1 lần; `serve --ws-max-handshakes <n>` 1..=4.096 mặc định 256 (0/vượt trần/âm/không số/tràn/trùng cờ/gõ sai/thiếu giá trị từ chối khởi động trước khi mở token store, `validate_config` kiểm lại cho library caller, không giá trị không giới hạn), permit giữ từ accept qua TLS → upgrade → Hello và thả ngay khi Hello ack xong, vượt pool nhận 503 đồng nhất ngay khi accept trước TLS/auth, deadline tổng một mốc 10 giây cho cả ba pha | QC tích hợp trên máy thật lamqt-ev: 620/620 test workspace (lab.22 tích hợp 611 + 2 unit chứng minh ổn định + 7 pool handshake; lượt full đầu 529 pass + 1 flake `mock_broker::origin_refused_openack_false` không thuộc hai lane rồi cargo dừng sớm, test đó chạy riêng 5/5 pass, lượt full `--no-fail-fast` sau 620/620), clippy workspace all-targets `-D warnings` + fmt sạch, checker self-test 306/306, pentest lane B CLI/binary 13/13 và tái hiện flake lane A ở báo cáo hai lane; broker stripped đóng gói 5.436.112 B (+10.752 B so lab.22 tích hợp 5.425.360 B), client 2.281.512 B và acme 2.857.736 B bằng lab.22 tích hợp, checker `--bin-dir` khớp số README; đóng gói + checker cây cuối chạy lại trước push (số ở báo cáo lab.23) | Residual: stall >2 giây giữa hai rename vẫn đếm rejection trung gian (đúng ngữ nghĩa candidate đứng yên thật); deadline tổng siết client mạng rất chậm còn 10 giây cho cả TLS+upgrade+Hello thay vì tối đa ~30 giây nối tiếp; pool mặc định 256 khiến bão reconnect >256 đồng thời thấy 503 + retry backoff theo thiết kế; permit giữ qua xử lý sau Hello tới ack nên store chậm vẫn giữ permit, chưa đo store treo; flake `mock_broker` đã sửa gốc test-only ở `aa8977f` (bằng chứng QC 30/30, CI cây hợp nhất là chứng minh cuối); checker vẫn danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.24 — admission sau Hello dưới deadline tổng + metric/doctor pool handshake (branch `lab24` lane A `695673f` từ main lab.23 `ec0aac5`; đã merge PR #33 main `eecef46`, CI 4/4 gồm ARM64 qemu, prerelease unsigned `v0.1.0-lab.24` 7 asset, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): admission đồng bộ sau Hello tách `spawn_blocking` dưới cổng cứng 32, hàng đợi cổng async chặn bởi pool handshake, deadline tổng từ accept bao hàng đợi + admission (quota/claim slug/lease `BEGIN IMMEDIATE`/persist freeze) + bind TCP per-session + HelloAck; quá deadline/shutdown/panic từ chối fail-closed `internal` (transient, retry backoff), thả handshake permit ngay, reaper rollback claim muộn (lease → registry release có freeze → persist → quota), permit cổng giữ tới hết rollback; 4 series pool capacity/in_use (clamp ≤ capacity)/rejected/admission-timeouts, trần series 364 → 368, doctor `handshake_pool` Fail bão hoà/capacity 0, Warn ≥80% (205/256)/đã có rejection hoặc timeout/chưa probe, gauge pool set trước phần quota theo store, dashboard VN + 2 alert mẫu | Integrator trên máy thật lamqt-ev: 624/624 test workspace lượt full đầu (620 lab.23 + 4 mới: store-lock deadline + permit trả + rollback + metric/doctor, bão pool 503 metric exact 1/1/1 + doctor Fail→Warn, unit metrics clamp/render, unit doctor biên), clippy all-targets `-D warnings` + fmt sạch, checker self-test 306/306, đóng gói/checker cây cuối ở báo cáo integrator lab.24; broker stripped 5.475.024 B (+38.912 B so lab.23 tích hợp 5.436.112 B), client 2.281.512 B và acme 2.857.736 B bằng lab.23, checker `--bin-dir` khớp README | Residual: đường store đồng bộ khác còn trên async task (auth reload-on-miss, `cleanup_session`, audit `session_open` sau khi thả permit, phần quota của metrics/doctor vẫn chờ store treo dù gauge pool đã set trước; busy_timeout 5 s chặn từng lệnh, hàng đợi mutex chưa chặn); admission panic giữa chừng có thể rò quota/slug claim (lease TTL chặn phần lease), reaper tách shutdown có chủ đích; cổng 32 hằng lab chưa cấu hình operator, bão reconnect hợp lệ >256 vẫn 503 + retry theo thiết kế, nay đo được để quyết định nâng pool; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.25 — chặn các đường store đồng bộ còn lại + cổng store cấu hình được (branch `lab25` từ main lab.24 `9d316b7`; đã merge PR #35 main `1bd1239`, CI 4/4 gồm ARM64 qemu, prerelease unsigned `v0.1.0-lab.25` 7 asset, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): cleanup phiên tách phần nhanh trong bộ nhớ (bỏ session map/signal/đóng stream/gauge, đúng một lần bằng claim flag) khỏi phần store (lease → registry freeze → persist → quota flush → audit) chạy `spawn_blocking` dưới cổng store, handshake/session permit thả trước cleanup ở mọi đường bind/ack-timeout/cuối phiên, conn task vẫn chờ cleanup nên shutdown drain giữ SEC-10 freeze persist; audit session_open gated detached; auth reload-on-miss trong upgrade callback chỉ reload inline khi try-lock được single-flight + store, contended thì 401 đồng nhất ngay + `auth_reload_deferred_total` + một reload nền dưới cổng (token vừa tạo đúng lúc contended nhận một 401, retry/poll kế bắt kịp); quota metrics/doctor cache 1 s, refresh inline chỉ try-read, contended phục vụ stale + `quota_stale_total` + refresh nền một-lần dưới cổng, doctor quota stale Warn nêu tên; cổng `serve --ws-max-admissions`/`max_concurrent_admissions` mặc định 32 trần cứng 128 fail-closed (0/trùng/lạ/vượt trần từ chối, parse trước khi mở store, validate lại ở start_broker), 5 series gate capacity/in_use/deferred/stale/store-task-failures trần series 368 → 373, doctor `handshake_pool` detail nêu cổng đang chạy + Warn bão hoà cổng/deferred/stale, dashboard VN + 2 alert mẫu | Đo đỏ trước sửa bằng store treo thật (external `BEGIN IMMEDIATE`): cleanup giữ session permit → peer kế 503, auth reload xếp hàng mutex 4,82 s, metrics scrape 9,56 s; sau sửa test mới `tests/store_hang.rs` 5 (cleanup permit trả + slug claim lại, auth defer 401 nhanh + counter + hồi phục, quota scrape/doctor không treo + stale counter, guessing flood 401 không reload storm, cổng cấu hình 3 + từ chối 0/129 + doctor nêu cổng) + 2 test cờ main; full workspace VM 618 pass/13 fail/631 (13 fail đúng môi trường UDP/DNS VM như lab.24: 6 udp_datagram + 3 doctor UDP + 2 resolver fake-DNS + 2 CLI fake-DNS; SSH lamqt-ev Permission denied nên chưa có bằng chứng máy thật/UDP thật vòng này), clippy all-targets `-D warnings` + fmt sạch; broker stripped VM 5.548.776 B, client 2.283.184 B, acme 2.855.488 B | Residual: token vừa tạo đúng lúc store contended nhận một 401 (client coi 401 là fatal — đổi lấy không permit/worker nào bị treo; retry thủ công/poll 0,5 s bắt kịp), quota stale có thể che exhausted mới tới khi refresh nền xong (doctor Warn nêu stale, health quota vẫn theo counts stale), audit session_open detached có thể ghi sau session_close, slug vẫn claimed tới khi cleanup blocking chạy xong (reconnect cùng token trong lúc cleanup treo chờ admission deadline), shutdown vẫn chờ cleanup nếu store treo vĩnh viễn (busy_timeout chặn từng lệnh), admission panic giữa chừng vẫn có thể rò quota/slug claim (lease TTL chặn phần lease); chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.26 lane C — claim checker siết dạng rửa residual lab.25 + stale download (branch `lab26-c` từ main lab.25 `2c7a5bf`, chưa merge, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): lớp residual-claim trong checker bắt dạng tuyệt đối hoá ba residual lab.25 (401 khi store contended, quota stale, thứ tự audit) ở cả vi/en/không dấu/markdown-split và dạng nêu residual mà thiếu marker ngoại lệ, chỉ qua khi phủ định quản trị hoặc cùng mệnh đề có ngoại lệ tường minh nêu residual; stale marker thêm danh từ download; câu dùng-ngay ở README vi/en + token-quota bổ sung ngoại lệ contended đúng sự thật lab.25, không đổi claim sự thật nào khác, không đổi mã sản phẩm/size/test count README (integrator bump khi hợp nhất) | Probe trồng trước sửa: 16/17 dạng residual qua được checker lab.25 (dạng stale còn lại đã bị bắt), sau sửa bị bắt hết; checker self-test 343/343 tại branch (+37 ca: 20 residual trồng bị bắt, 3 stale download bị bắt, 14 trung thực qua gồm sự thật residual + dạng dùng-ngay có ngoại lệ + TCP đúng thứ tự/game thời gian thực + hàng niên biểu lịch sử; niên biểu claim-register/changelog được miễn quét residual như stale scan, văn bản trạng thái hiện tại vẫn bị quét); cây thật checker chạy lại trên lamqt-ev (số ok/FAIL ở báo cáo lane) | Vẫn danh sách đóng cú pháp, không ngữ nghĩa: đồng nghĩa tuyệt đối ngoài danh sách residual, ngoại lệ nêu residual nhưng phạm vi sai, homoglyph vẫn qua — QC người đọc diff; residual lab.25 giữ nguyên (một 401 khi contended, quota stale tới refresh nền, audit detached có thể ghi sau); không gỡ BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật |
| Lab.26 — snapshot reader sửa gốc token 401/quota stale khi writer treo + checker residual-claim (branch `lab26` hợp nhất lane A `cf9629d` + lane C `5459a04` từ main lab.25 `2c7a5bf`; đã merge PR #37 main `7bae731`, CI 4/4 gồm ARM64 qemu, prerelease unsigned `v0.1.0-lab.26` 7 asset, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): connection read-only riêng (`SQLITE_OPEN_READ_ONLY`, `query_only=ON`, `busy_timeout=0`) mở sau migration/backup-rollback, chứng minh đọc được ngay lúc mở, mở fail thì log WARNING + fallback writer mutex như lab.25 (fail-closed); bounded snapshot reads data_version/list_tokens/list_usage + try_ variants qua reader (marker + list cùng connection), SQLite BUSY/LOCKED → None (defer/stale đếm được), in-memory không có reader giữ contract lab.25, đường ghi không đổi; checker lớp RESIDUAL_CLAIMS bắt rửa residual 401/quota stale/audit-order thành claim tuyệt đối (vi/en/không dấu/markdown-split, nêu residual thiếu marker ngoại lệ vẫn bị bắt) + stale download marker, niên biểu claim-register/changelog miễn quét residual | Đo đỏ trước sửa (store treo thật, external BEGIN IMMEDIATE, nền lab.25): token vừa tạo 401 (kỳ vọng 101), usage commit ngoài vượt cap 150/100 scrape exhausted=0 stale che (kỳ vọng 1) — 0/2; sau sửa store_reader 2/2 (101 lần đầu + deferred=0; exhausted=1 + stale=0; <2 s khi writer treo), store_hang 5/5 contract mạnh hơn, auth_reload 5/5, lặp 2 lượt 7/7; probe checker trồng 16/17 dạng rửa residual qua được checker lab.25, sau sửa bị bắt hết, self-test 343/343; full workspace máy thật lamqt-ev 635/635 (631+2 integration+2 unit), clippy all-targets `-D warnings` + fmt sạch; broker stripped lamqt-ev 5.532.240 B, client 2.281.512 B, acme 2.857.736 B | Residual: snapshot không đọc được (locking_mode=EXCLUSIVE holder, WAL recovery) hoặc in-memory/không mở được reader → một 401 + quota stale như lab.25 (đếm được + catch-up nền); quota cache TTL 1 s vẫn che exhausted trong <1 s đầu, usage chưa flush trong bộ nhớ chưa hiện scrape; revocation token đã trong bộ nhớ vẫn theo serve poll; audit session_open detached vẫn có thể ghi sau session_close; dashboard/portal store đồng bộ không cổng là ứng viên vòng kế (lane B), chưa sửa; checker vẫn danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.27 lane C (branch `lab27-c` từ main lab.26 `5054ad5`, chưa hợp nhất/phát hành): checker lớp RESIDUAL_CLAIMS thêm residual dashboard/portal store đồng bộ không cổng/deadline trên async worker + relay công khai không trần đồng thời theo IP, không idle/write deadline sau head (audit lane B lab.26 mục 1-2, chưa sửa trên cây lab.26) — bắt rửa thành claim tuyệt đối dashboard/portal/healthz không bao giờ treo/luôn phản hồi ngay/hoàn toàn async, store treo không kéo theo, mọi kết nối idle đều bị thu hồi, một IP không thể chiếm hết pool, chống slowloris tuyệt đối, và claim tính năng chưa có trần đồng thời theo IP/idle-write deadline relay (vi/en/không dấu/markdown-split, nêu residual thiếu marker ngoại lệ vẫn bị bắt) | Probe trồng 24/24 dạng rửa qua được checker lab.26, sau sửa bị bắt hết; self-test checker 388/388 (343 + 28 dạng trồng bị bắt + 17 trung thực qua gồm sự thật residual, ngoại lệ store treo tường minh, cấm/do-not-claim, deadline head/listener, hết hạn idle UDP, rate kết nối mới theo IP) | Residual không đổi: dashboard/portal handler đồng bộ không cổng có thể chiếm worker khi store treo/flood, relay visitor im lặng/trickle giữ permit vô hạn, pool 4096 cứng; integrator gỡ/thu hẹp pattern tồn tại trần/deadline kèm bằng chứng nếu lane khác landing cơ chế (tiền lệ lab.13/lab.18), dạng tuyệt đối giữ cấm; checker vẫn danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.27 — cổng handler dashboard/portal + trần relay công khai + checker residual (branch `lab27` hợp nhất lane A `fce6f14` + lane B `3f6f224` + lane C `02d01d8` từ main lab.26 `5054ad5`; đã merge PR #39 main `649fea5`, CI 4/4 gồm ARM64 qemu, prerelease unsigned `v0.1.0-lab.27` 7 asset, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): mọi handler dashboard/portal chạy trên blocking thread dưới cổng giới hạn 8 chạy + 32 xếp hàng, deadline xếp hàng 2 giây/thực thi 60 giây, quá tải/panic/deadline fail-closed 503 đếm được `tunnello_admin_gate_rejected_total` + Retry-After, permit giữ tới khi blocking task thật sự xong; `/healthz`/`/readyz` + metrics loopback bypass cổng handler chỉ đọc cache quan sát bounded-wait, metrics non-loopback vẫn qua cổng + phiên như cũ, auth/tenant/CSRF/rate-limit trong handler không đổi; relay HTTP/HTTPS/TCP pool cấu hình được `--public-max-connections` mặc định 4.096 trần cứng 16.384, trần đồng thời theo IP `--public-max-per-ip` mặc định 256 trần cứng 4.096 (IPv4-mapped IPv6 dùng chung allowance, HTTP thừa 429/pool đầy 503, HTTPS/TCP thừa đóng ngay khi accept, chỉ đếm tổng không ghi IP), idle deadline `--public-idle-timeout-secs` mặc định 900 giây trần 86.400 không giá trị tắt (byte hai chiều đặt lại, ghi/credit chờ quá deadline cũng đóng, 5 series pool/per-IP/idle), trần series 373 → 379 (120 cố định + 259 slot); cờ lạ/trùng/0/vượt trần từ chối trước khi mở store, validate lại ở start_broker; checker RESIDUAL_CLAIMS thêm lớp dashboard/portal + relay, integrator gỡ pattern tồn tại trần/deadline khi cơ chế landing (tiền lệ lab.13/lab.18) + thêm dạng không stream nào giữ permit vô hạn, dạng tuyệt đối không bao giờ/luôn giữ cấm | Đo đỏ lane A: healthz 5,01 giây trên runtime 2 worker khi store treo + flood portal, sau sửa dashboard_gate 1/1 + 3 unit cổng (trần đồng thời/overflow, panic fail-closed thả slot, exec timeout giữ permit) xanh trong full; lane B public_relay_bounds 6/6 (per-IP từ chối + hồi phục, pool 503 không lẫn per-IP, idle reap thả permit, hoạt động đặt lại deadline, trần dùng chung HTTP+TCP, config fail-closed) + 2 unit permit/IP-mapped + 2 unit cờ; probe checker lane C 24/24 dạng rửa qua checker lab.26, sau sửa + thu hẹp integrator self-test 388/388 (24 tuyệt đối trồng bị bắt, 21 trung thực qua gồm nêu cơ chế); full workspace máy thật lamqt-ev TMPDIR VeraCrypt 648/649, fail duy nhất `concurrent_usage_writes_from_two_stores_lose_nothing` SQLite busy dưới fsync VeraCrypt, chạy riêng TMPDIR tmpfs 1/1 + lặp 5/5 xanh (ghi thẳng, không sửa test), clippy all-targets `-D warnings` + fmt sạch; broker stripped lamqt-ev 5.569.616 B, client 2.281.512 B, acme 2.857.736 B | Residual: bão hoà cổng handler nhận 503 (không phải luôn phản hồi), mutation có thể ghi sau deadline thực thi 60 giây và blocking task giữ permit tới khi xong nếu store treo vĩnh viễn; idle deadline hào phóng nên trickle gửi byte thưa hơn cửa sổ vẫn giữ permit, nhiều khách hợp lệ sau NAT chung chia trần per-IP và operator đặt per-IP bằng pool thì một IP giữ được tới trần đó; snapshot không đọc được vẫn một 401/quota stale như lab.26, audit session_open detached vẫn có thể ghi sau session_close, serve poll/dashboard còn bề mặt đồng bộ khác ngoài handler (audit lane B lab.26 mục 3+); checker vẫn danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.28 lane C (branch `lab28-c` từ main lab.27 `ec514fb`, chưa hợp nhất/phát hành): checker lớp RESIDUAL_CLAIMS thêm residual serve poll 500 ms full reload đồng bộ trên task async chính (không cổng data_version/spawn_blocking/try-lock), audit đường từ chối quota_refused/auth_lockout/note_anomaly ghi đồng bộ giữ permit, domain verify/ACME-complete spawn_blocking không cổng await không timeout, HA heartbeat/gia hạn lease đồng bộ trên worker, audit prune hằng ngày một DELETE không có LIMIT (audit lane B lab.26 mục 3-6, chưa sửa trên cây lab.27) — bắt rửa thành claim tuyệt đối/tính năng chưa có: serve poll chỉ reload khi data_version đổi/không bao giờ chặn shutdown/thu hồi luôn hiệu lực 0,5 giây, audit từ chối detached qua cổng/không giữ permit, domain verify qua cổng admission + timeout/luôn xong trong X giây, heartbeat gated/fencing luôn kịp thời, prune theo batch LIMIT/không bao giờ chặn admission (vi/en/không dấu/markdown-split, nêu residual thiếu marker ngoại lệ vẫn bị bắt) | Probe trồng 17/17 dạng rửa qua được checker lab.27, sau sửa bị bắt hết; self-test checker 442/442 (388 + 34 dạng trồng bị bắt + 20 trung thực qua gồm sự thật residual, trần poll 0,5 giây không tuyệt đối, poll cert 30 giây, session_open detached qua cổng, guard verify 20/giờ/khách, cửa sổ phân vùng HA, retention prune 90 ngày); checker cây thật + guard thương mại ở báo cáo lane C | Residual không đổi: serve poll full reload đồng bộ có thể làm trễ shutdown khi store treo, audit từ chối đồng bộ giữ permit, domain verify không cổng/không timeout có thể mất hàng chục giây, heartbeat đồng bộ làm fencing trễ khi store bệnh, prune DELETE không có LIMIT giữ mutex; integrator gỡ/thu hẹp pattern tồn tại kèm bằng chứng nếu lane khác landing cơ chế (tiền lệ lab.13/lab.18/lab.27), dạng tuyệt đối giữ cấm; checker vẫn danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.28 — serve poll/HA heartbeat/prune bounded + thứ tự audit session_open/session_close + checker residual (branch `lab28` hợp nhất lane A `5c75386` + lane B `de781ac` + lane C `876ad32` từ main lab.27 `ec514fb`; đã merge PR #41 main `b60c1cd`, CI 4/4 gồm ARM64 qemu, prerelease unsigned `v0.1.0-lab.28` 7 asset digest khớp, chưa phát hành chính thức, gói vẫn chưa ký `signed=0 signed2=0`): serve poll 500 ms nạp lại token/domain trên blocking thread, cổng single-flight permit nằm trong blocking task + deadline 10 giây, quá hạn/panic giữ tập cũ và nhịp sau bỏ qua không xếp hàng reload thứ hai; HA heartbeat/gia hạn lease mỗi nhịp trên blocking thread single-flight, không xếp sau cổng admission; prune audit hằng ngày trên blocking thread, xoá batch 1.000 hàng nhả mutex kết nối giữa các batch; cleanup chờ tín hiệu hoàn thành audit `session_open` (không giữ permit) trước khi xếp hàng cổng ghi `session_close`; checker RESIDUAL_CLAIMS lớp serve-poll/audit/domain-verify/HA/prune, integrator thu hẹp pattern tồn tại khi cơ chế landing (tiền lệ lab.13/lab.18/lab.27), dạng tuyệt đối không bao giờ/luôn + tính năng chưa có (data_version, heartbeat gated/async, prune gated, audit từ chối detached, domain verify gated timeout) giữ cấm | Đo đỏ lane A: FIFO token-store load 1,9 giây đồng bộ trên task async làm ticker health 50 ms đứng 0 tick trên runtime 1 worker, sau sửa serve_poll 3/3 (FIFO không đói health, deadline fail-closed + cổng giữ tới khi việc xong không xếp reload thứ hai, panic fail-closed nhả cổng); lane B ha_audit_bounds 2/2 (heartbeat kho treo không chặn async worker, session_open ghi trước session_close khi close pipelined) + audit_prune_batches 1/1 (backlog 2.017 hàng prune trọn qua batch, hàng biên/recent sống, prune lần hai 0); checker self-test 448/448 (35 dạng trồng bị bắt, 25 trung thực qua); full workspace máy thật lamqt-ev TMPDIR VeraCrypt 654/655, fail duy nhất `concurrent_usage_writes_from_two_stores_lose_nothing` SQLite busy dưới fsync VeraCrypt, chạy riêng TMPDIR tmpfs 1/1 + lặp 5/5 xanh (ghi thẳng, không sửa test), clippy all-targets `-D warnings` + fmt sạch; packaging 14/14, restore drill 14/14 | Residual: audit đường từ chối quota_refused/auth_lockout/note_anomaly vẫn ghi đồng bộ giữ permit; domain verify/ACME-complete vẫn spawn_blocking không cổng await không timeout; store treo vĩnh viễn giữ một blocking thread poll/heartbeat/prune, thu hồi token/fencing trễ tới khi kho hồi hoặc reload nền xong, reload xong sau deadline vẫn có thể áp tập cũ hơn nhịp kế rồi nhịp kế nạp lại; cleanup chờ audit mở có thể chờ lâu khi cổng bão hoà (không giữ permit); checker vẫn danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật giữ nguyên |
| Lab.29 — domain task gate + guard/mail/error-write trần cứng + shutdown drain deadline + refusal audit coalesce (branch `lab29` hợp nhất lane D `3f14fc9`+`72a72b5` + lane E `f827305` + lane F `848556e`+`56791d8` + integrator vá E, từ main lab.28 `e6a3566`; gói vẫn chưa ký `signed=0 signed2=0`): domain verify/ACME-complete cổng 4 đồng thời không hàng đợi, deadline await 10 giây, vượt cổng/quá hạn 503 Retry-After phân biệt guard 20/giờ/khách 429, permit trong blocking task; guard map portal/dashboard `len() <= 10.000` sau mọi thao tác, evict lô mục hết hạn/không khoá/không từ chối cũ nhất, không evict locked/refusing, counter evict/fail-closed, đầy-toàn-khoá thì khoá mới bị coi như đang khoá; mail outbox mock ≤100 file + ≤16 MiB sau mọi lần ghi, khoá quét-xoá-ghi chống race vượt trần, cổng ghi spawn_blocking 4, counter rotation/drop đối soát phát = còn trên đĩa + drop + rotation, quét lỗi fail-closed; spawn error-write công khai trần 256 đầy đóng kết nối + đếm, deadline ghi 5 giây hằng số có tên + counter timeout; shutdown drain từng pha tổng ≤5 giây (listener 1 giây, conn/relay grace 3 giây abort cắt có counter, flush audit 0,5 giây, runtime 0,5 giây), SIGINT/SIGTERM lần hai ép cắt có đếm, relay HTTP/HTTPS/TCP được track; audit quota_refused/auth_lockout/note_anomaly emit không chặn vào hàng coalesce trần 1.024 khoá, worker gated spawn_blocking ghi count/first/last, phát = ghi + coalesce + drop; trần series 379 → 390; checker thu hẹp tồn tại domain gated/deadline + refusal detached cả ba sự kiện, thêm guard chống trượt checkpoint, giữ cấm tuyệt đối | Lane D domain_task_bounded 3/3 + mutation tắt cổng 1/3, tắt deadline 2/3, khôi phục 3/3; lane E guard_cap 2/2 + outbox_cap 1/1, integrator E targeted thêm 5 (full-locked fail-closed + đếm, evict đếm, outbox đối soát/biên byte/race 8 luồng×25) trong targeted hợp nhất 16/16; lane F refusal_audit 4/4 + e2e SIGTERM loopback rc=0 0,053 giây; full workspace máy thật 669/670, fail duy nhất flake quota SQLite busy VeraCrypt, tmpfs 1/1; clippy/fmt sạch; checker self-test 489/489 (sau vá QC
qualifier residual-còn-mở, bản đầu 471) | Residual: D3 lượt 21/D4 Pebble-idempotent/D5 healthz khi cổng treo chưa đo riêng; evict mục chưa-khoá reset đếm mục đó; đo đỏ động store-treo baseline F + restart x20 chưa chạy lại; shutdown cắt task có thể mất persist cleanup cuối; domain task hoàn thành sau deadline vẫn có thể áp kết quả; checker vẫn danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật/CMS giữ nguyên |
| Lab.30 — residual D/F + checker mẫu số thật (branch `lab30` hợp nhất lane D `3dd5120` + lane F `2d3f402` từ baseline `9ea367e` lên main `d5991dc`, integrator vá checker; gói vẫn chưa ký `signed=0 signed2=0`): D4 complete_acme_mock idempotent khi đã issued_mock chưa hết hạn (retry + double-complete đồng thời cùng Ok, không re-issue/audit lần hai), D3/D5/D6 đo HTTP thật (429+Retry-After 3600 lượt 21/22, cổng đầy 503+Retry-After 5, healthz 200 khi resolver treo, counter rejected/timeout đúng và không reset); F sweep slug task bị cắt vào freeze trước final persist, persist lock tách store merge, final persist deadline 500 ms spawn_blocking, audit coalescer gate chặn ghi muộn sau drop cho entry chưa bắt đầu; checker qualifier tồn tại đòi đúng SELF_TEST_CASES=491, self-test tự đối chiếu số ca thật | Lane D targeted 9/9 (đo đỏ D4 0/1 baseline), lane F targeted 3/3 + unit refusal_audit 5/5 + hồi quy slug_freeze 5/5 + store_hang 1/1 (đo đỏ store treo toàn drain 10,01 giây baseline → 3,52 giây sau vá, F-R8 0,66 giây, restart x20 xanh); integrator full workspace máy thật TMPDIR VeraCrypt 675/676, fail duy nhất flake quota SQLite busy VeraCrypt, tmpfs 1/1 (676 = 670+2+4), clippy/fmt sạch, checker self-test 491/491 gồm ca trồng mẫu số giả 1/1 + 999/999 bị chặn; broker stripped 5.705.552 B, client 2.281.512 B, acme 2.857.736 B | Residual: D deadline 10 giây HTTP chưa đo, retry issued_mock hết hạn chưa test riêng, ACME/Pebble thật BLOCK; F 1 entry audit mid-write có thể landing sau đếm drop, quota flush/session_close/lease của cleanup bị cắt có thể mất, owner reclaim sau drain-treo + admission sau sweep chưa đo, đo đỏ tiền-F chưa chạy lại; checker danh sách đóng cú pháp; chưa đo Internet/VPS/ARM64 thật/thiết bị thật; BLOCK ký số thật/nhãn hiệu/hosted sale NO-GO/ACME thật/CMS giữ nguyên |
| Lab.31 — residual D/F + checker biên số (branch `lab31` hợp nhất lane D `4f0c608` + lane F `e20ba60` + lane C `292aacd` lên main `1dac8dc`; gói vẫn chưa ký `signed=0 signed2=0`): deadline sản xuất 10 giây domain task đo HTTP thật (503 + Retry-After 5, healthz 200, timeout counter +1, hồi phục), issued_mock hết hạn lỗi nêu tên phải begin lại (NULL vẫn lỗi chung), audit đang ghi lúc close kế toán sai lệch 1 thành 0 ở quiescence (1 hàng pending tại return còn có thể landing sau), slug claims đóng tại sweep (lease muộn sau sweep 1 thành 0), checker 493/493 dạng biên 493/4930 + 4930/493 trồng bị chặn, QC trồng lại còn mở | 682 test workspace (681/682 VeraCrypt, flake quota SQLite busy, tmpfs lặp xanh), clippy/fmt sạch, broker 5.708.624 B client 2.281.512 B acme 2.857.736 B | Residual: 1 hàng audit pending sau return, quota flush/session_close/lease cleanup bị cắt, cert_not_after NULL chưa test riêng, checker synonym ngoài danh sách, BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
| Lab.32 — residual D/F + checker synonym (branch `lab32` hợp nhất lane D `2f97222` + lane F `48eed87` + lane C `04a1283` lên main `f2230cd`; gói vẫn chưa ký `signed=0 signed2=0`): cert_not_after NULL lỗi nêu tên thiếu validity phải begin lại (fail-closed, token khác không lộ), audit pending tại shutdown return đếm dropped provisional kế toán đúng tại return + quiescence (landing muộn chuyển đúng một lần, fail muộn không đếm hai lần), checker 503/503 synonym tồn tại chống trượt citing mẫu số giả bị chặn bounded đúng mẫu số qua | 683 test workspace, broker 5.707.856 B client 2.281.512 B acme 2.857.736 B | Residual: hàng audit pending landing sau return/mất khi thoát ngay (đã vào kế toán), quota flush/session_close/lease cleanup bị cắt, checker synonym ngoài danh sách, BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
| Lab.33 — residual D + checker synonym ngoài danh sách (branch `lab33` hợp nhất lane C `5202a85` + lane D/F `094351e` lên main `3efe455`; gói vẫn chưa ký `signed=0 signed2=0`): checker 515/515 synonym hệ thống/lá chắn/quy trình/watchdog/sentinel citing mẫu số giả bị chặn bounded đúng mẫu số qua, test động xác định đường đua `changed == 0` row NULL (đột biến nhánh đo đỏ, không đổi code production) | 684 test workspace, broker 5.707.856 B client 2.281.512 B acme 2.857.736 B | Residual: hàng audit pending landing sau return/mất khi thoát ngay (đã vào kế toán), quota flush/session_close/lease cleanup bị cắt, admission lease sau sweep chưa đo động, checker synonym ngoài danh sách, BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
| Lab.34 — residual F/D (branch `lab34` hợp nhất lane F `b3e712b` + lane D `3ed365d` lên main `d8bb6d9`; gói vẫn chưa ký `signed=0 signed2=0`): admission claim trước sweep không landing lease sau sweep (đo đỏ baseline landings = 1, sau vá 0, kiểm claim còn sống trước lease + tự rollback), test động xác định biến thể expired nhánh `changed == 0` (đột biến nhánh đo đỏ, không đổi code production), checker giữ 515/515 | 686 test workspace, broker 5.713.616 B client 2.281.512 B acme 2.857.736 B | Residual: hàng audit pending landing sau return/mất khi thoát ngay (đã vào kế toán), quota flush/session_close/lease cleanup bị cắt, race hẹp F thoát đúng khoảnh khắc landing bound TTL/heartbeat-stale, revoked/token khác ở nhánh đua chưa test riêng, checker synonym ngoài danh sách, BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
| Lab.35 — residual F/D + checker synonym/qualifier (branch `lab35` hợp nhất lane F `3371b6a` + lane D `cef3d08` + lane C `3c6c759` lên main `d993d52`; gói vẫn chưa ký `signed=0 signed2=0`): cleanup bị cắt khi xếp hàng chờ admission gate được rescue 500 ms trong shutdown landing lease/quota/`session_close` đúng một lần khi store hồi phục trong cửa sổ (đo đỏ baseline leases=1/quota_active=1 tại return, sau vá 0/0, đột biến gỡ rescue đo đỏ lại), biến thể revoked nhánh `changed == 0` lỗi nêu tên re-register/verify lại ở cả hai nhánh lỗi token khác lỗi chung (test động xác định, đột biến nhánh đo đỏ, mock), checker 527/527 synonym/qualifier tuyệt đối hoá residual/F/D ngoài danh sách lab.34 bị chặn bounded đúng mẫu số/residual còn mở riêng biệt qua | 688 test workspace, broker 5.720.656 B client 2.281.512 B acme 2.857.736 B | Residual: hàng audit pending landing sau return/mất khi thoát ngay (đã vào kế toán), cleanup cắt trước chờ `session_open`/rescue quá 500 ms store còn treo vẫn mất khi thoát ngay, flake test F mới 1/16, token khác ở nhánh đua chưa test riêng, checker synonym ngoài danh sách, BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
| Lab.36 — residual F/D + checker synonym/qualifier (branch `lab36` hợp nhất lane F `56ccfb1` + lane D `4930ec4` + lane C `781eddc` lên main `9ef2c4a`; gói vẫn chưa ký `signed=0 signed2=0`): cleanup bị cắt trước khi qua chờ `session_open` settle được rescue chờ open settle rồi claim landing lease/quota/`session_close` đúng một lần trong deadline 500 ms khi store hồi phục (đo đỏ baseline leases=1/quota_active=1 tại return và quiescence, sau vá 0/0, đột biến bỏ qua cleanup chưa settled đo đỏ lại), biến thể failed của chính owner nhánh `changed == 0` lỗi nêu tên validation failed phải begin mới ở cả hai nhánh lỗi, token khác row revoked người khác lỗi chung riêng của nhánh không lộ trạng thái (hai test động xác định, đột biến nhánh/token-scope đo đỏ, mock), checker 539/539 synonym/qualifier tuyệt đối hoá residual/F/D ngoài danh sách lab.35 bị chặn bounded đúng mẫu số/residual còn mở riêng biệt qua | 691 test workspace, broker 5.729.360 B client 2.281.512 B acme 2.857.736 B | Residual: hàng audit pending landing sau return/mất khi thoát ngay (đã vào kế toán), cleanup chưa bắt đầu không rescue, rescue quá 500 ms detached/thoát ngay vẫn mất, flake test F lab.35 cũ 1/16, token khác trạng thái expired/NULL/failed/issued ở nhánh đua chưa test riêng từng trạng thái, checker synonym ngoài danh sách, BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
| Lab.37 — residual F/D (branch `lab37` hợp nhất lane F `12dcb29` + lane D `21740d2` lên main `defe013`, lane C bị execution-risk dừng chưa sửa/push; gói vẫn chưa ký `signed=0 signed2=0`): cleanup chưa bắt đầu được sweep claim exactly-once rồi đăng ký rescue landing lease/quota/`session_close` đúng một lần trong deadline 500 ms (đo đỏ baseline leases=1/quota_active=1 tại return và quiescence, sau vá 0/0, đột biến bỏ đăng ký sweep đo đỏ lại), token khác row issued/expired/NULL/failed của người khác ở nhánh `changed == 0` lỗi chung riêng của nhánh không lộ trạng thái (bốn test động xác định riêng từng trạng thái, đột biến gỡ token-scope đo đỏ 0/5, không đổi code production, mock), checker giữ 539/539 | 696 test workspace, broker 5.729.744 B client 2.281.512 B acme 2.857.736 B | Residual: hàng audit pending landing sau return/mất khi thoát ngay (đã vào kế toán), cleanup đã claim bị preempt đoạn sync trước đăng ký rescue chưa fixture riêng, rescue quá 500 ms detached/thoát ngay vẫn mất, flake test F lab.35 cũ 1/16, row đổi tay hai lần/loser quá hạn challenge/row challenge_pending token khác ở nhánh đua chưa test riêng, checker synonym ngoài danh sách lab.36 (lane C lab.37 chưa làm được), BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
| Lab.38 — residual F/D + checker synonym/qualifier (branch `lab38` hợp nhất lane F `74785e5` + lane D `178b3c1` + lane C `8922d81` lên main `73a1d0e`; gói vẫn chưa ký `signed=0 signed2=0`): cleanup đã claim đăng ký rescue nguyên tử cùng claim nên rescue không thể đi qua cleanup đã claim mà chưa đăng ký, landing lease/quota/`session_close` đúng một lần trong deadline 500 ms (đo đỏ baseline leases=1/quota_active=1 tại return và quiescence, sau vá 0/0 tại return, đột biến trả đăng ký về sau close streams đo đỏ lại), row đổi tay hai lần + row `challenge_pending` token khác lỗi chung không lộ trạng thái, loser đậu quá hạn challenge + proof stale sau re-begin không stamp issued (UPDATE chỉ stamp challenge đã check còn hạn, owner lỗi nêu tên hết hạn, đo đỏ baseline 2/4, đột biến token-scope/acme_token đo đỏ, mock), checker 554/554 synonym/qualifier ngoài danh sách lab.36 bị chặn bounded đúng mẫu số/residual còn mở riêng biệt qua, QC độc lập lab.37 GO + CI merge-commit lab.37 xác nhận 4/4 | 701 test workspace, broker 5.731.280 B client 2.281.512 B acme 2.857.736 B | Residual: hàng audit pending landing sau return/mất khi thoát ngay (đã vào kế toán), grace-cut 3 s chưa fixture riêng, rescue quá 500 ms detached/thoát ngay vẫn mất, flake test F lab.35 cũ 1/16, D loser quá hạn đồng thời đổi tay/HTTP-01 quá hạn/row NULL corrupt chưa test riêng, checker synonym ngoài danh sách lab.38, BLOCK ký/nhãn hiệu/hosted/ACME/CMS giữ nguyên |
