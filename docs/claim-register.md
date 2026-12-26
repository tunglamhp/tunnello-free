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
bằng chứng đợt lab, không thêm tuyên bố mới. Tài liệu này là nơi đối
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
| Tên miền riêng: đăng ký theo token HTTP, chứng minh sở hữu DNS TXT/CNAME, chỉ verified mới định tuyến HTTP đúng token sở hữu, chống chiếm/race một người thắng, thu hồi đóng route + freeze 30 ngày token khác, Host chuẩn hoá/404 chung | Wave 4 Track B (25 test custom_domain) + QC pentest staging độc lập (claim/verify-fail/takeover/race 10 tiến trình/host matrix/audit không chứa domain) | Đã chứng minh staging nội bộ; **HTTP thường + ACME mock only** — không chứng chỉ thật, không TLS SNI tên miền riêng, resolver chưa DNSSEC/DoH, chưa re-verify tự động, chưa cổng tự phục vụ; chưa production cho khách thật |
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
| Billing, cổng tự phục vụ khách, tiếp nhận báo cáo công khai, CMS website, nhãn hiệu, pháp lý/kế toán, dashboard TLS thật, nghiệm thu UI thiết bị thật, chứng chỉ/TLS SNI tên miền riêng, resolver DNSSEC, re-verify tự động, cổng tự phục vụ, tích hợp QUIC, IdP thật, HA hai máy thật | Wave 3/4/5/6 BLOCK | Chưa xong — không tuyên bố đã có |
| Cấm dùng: tuyên bố băng thông vô hạn, miễn phí vĩnh viễn, tốc độ Internet, sẵn sàng cho production, nhắc tên hãng/nguồn khác để so sánh | — | Không dùng trong nội dung công khai |

| Bản lab `v0.1.0-lab.1` trên GitHub prerelease: tarball 4.724.487 B, sha256 `38cde337408ebe4e5946919c3fa693fd9ce323f0c068d277b81cf78d6479bb3c`, kèm `SHA256SUMS`/`install.sh`/`uninstall.sh`/SBOM CycloneDX+SPDX, `sha256sum -c` 3/3 OK, digest asset khớp local | Báo cáo đợt lab `release-lab/00-report.md`, PR #9 merged | Lab/preview unsigned — không gọi là phát hành chính thức; cài từ release trên VPS/Internet thật chưa kiểm chứng đầu-cuối |
| "Bắt đầu 5 phút" + "kết nối hai bước" trong getting-started | Thiết kế tài liệu Phase 3; playbook loopback + CLI token/client đã có test | Mục tiêu thiết kế cho đường loopback, **chưa đo với người dùng thật** — không tuyên bố mọi người xong trong 5 phút; đường VPS lâu hơn (DNS/chứng chỉ) |
| Tài liệu người thường vi/en parity: getting-started, faq, security-plain (cùng cấu trúc/mục, liên kết chéo) | Phase 3 Lane C, đếm mục/heading hai bản khớp | Đã có trong repo và trong tarball từ lab.2 (`scripts/package.sh` manifest + test-packaging check 1 khoá 6 file) |
| FAQ lỗi thường gặp (401/`slug_unavailable`/404/429/checksum/doctor WARN/dashboard loopback) | Hành vi đã có test/pentest Wave 1–6 + đợt lab; doctor không in slug/token/hostname (observability) | Mô tả hành vi hiện tại; không hứa thời gian hỗ trợ/SLA |
| Phase 3 usability: connect 2 chạm (mã/link + xác nhận, lần sau 1 lệnh), doctor tự sửa có xác nhận/rollback, dashboard 7 màn sửa 12/12 lệch (28 ảnh Chromium DEMO), docs người thường vi/en | QC độc lập đóng cổng 2026-12-26: 394 test ×3, clippy/fmt sạch, packaging 13/13, pentest connect-code 14 mã giả/hết hạn/private/metadata từ chối hết + doctor rollback nguyên bytes | Lab/preview unsigned; chưa mắt người dùng thật/WebKitGTK/điện thoại/WSS Internet; mã kết nối là bearer-equivalent chưa ký số, hết hạn mã không thu hồi token |

## Quy định dùng logo

- `assets/logo/tunnello-lockup-dark.svg` + `tunnello-mark-dark.svg`: nền tối.
- `assets/logo/tunnello-lockup-light.svg` + `tunnello-mark-light.svg`: nền sáng.
- Mono: `tunnello-mark-mono-black.svg` là tile đen/glyph trắng;
  `tunnello-mark-mono-white.svg` là tile trắng/glyph đen.
- Cỡ 16px chỉ dùng bản dark/favicon. Trên GitHub favicon chỉ có SVG; bản PNG/ICO giữ ở máy local, chờ bản đóng gói.
- Chữ lockup là font hệ thống chưa outline; nhãn hiệu chưa rà soát (BLOCK)
  nên chưa dùng thương mại hoá trước khi rà xong.
