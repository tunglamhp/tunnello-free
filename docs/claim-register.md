# Claim register — mỗi tuyên bố gắn bằng chứng

Cập nhật theo Wave 5 (2026-12-26): 313 test tự động của workspace đạt
3 lần chạy liên tiếp (QC xác nhận độc lập sau vá guard/leet/redact/
allowlist/nav phone), đóng gói 13/13, doctor tự kiểm tra 12/12.
Wave 4 trước đó: 281 test đạt 3 lần chạy liên tiếp. Tài liệu này là nơi đối chiếu cho README tiếng
Việt/tiếng Anh; tuyên bố nào không có dòng ở đây thì không được đưa
vào nội dung công khai.

| Tuyên bố | Bằng chứng | Trạng thái |
|---|---|---|
| HTTP+TCP thô qua WSS 443, mux credit flow-control, giới hạn cứng | Wave 1/2/3/4 test (281/0 ×3 ở Wave 4) | Đã chứng minh nội bộ; WSS Internet thật chưa chạy |
| Slug ~80 bit, reserved bị chặn, freeze 30 ngày | Wave 1/2 test | Đã chứng minh; lưu bền freeze best-effort, chưa fsync |
| Token chỉ lưu hash SHA-256, thu hồi đóng phiên ngay, có thời hạn | Wave 1/2/3 test | Đã chứng minh |
| Quota gộp theo token: bucket băng thông chung mọi phiên, đếm phiên/stream, meter tháng UTC fail-closed, scope theo kind, chống dò token, audit redact retention mặc định 90 ngày, kho SQLite migration có backup/rollback | Wave 3 Track A (+39 test), QC độc lập + pentest staging | Đã chứng minh nội bộ; nhiều broker xuyên tiến trình chưa gộp đầy đủ |
| Dashboard 7 màn (thêm Tên miền Wave 4, Chống lạm dụng Wave 5 Track A) server-rendered không JavaScript, Argon2id, session server-side, CSRF mọi POST, token hiện một lần, plain HTTP chỉ loopback | Wave 3 Track B (+28 test), Wave 4 màn Tên miền, screenshot staging DEMO | Đã chứng minh staging; TLS thật/MFA chưa có, chưa nghiệm thu thiết bị thật/mắt người dùng cho màn Tên miền |
| Observability: metrics/health/readiness nhãn cố định không slug/token/IP/hostname, log JSON redact, doctor cert/quota/store/clock/disk | Wave 3 Track C (+36 test), doctor self-test 12/12 | Đã chứng minh nội bộ; một số probe doctor còn là cảnh báo trung thực, chưa probe thật |
| Client đích local cố định, broker không ép host/port tuỳ ý | Wave 1 invariant + test | Đã chứng minh |
| ACME wildcard DNS-01 tách quyền, broker không thấy DNS token | 41 test mock | Mock only — không tuyên bố cấp chứng chỉ thật; token DNS chỉ ở zone challenge uỷ quyền |
| Cài một lệnh checksum SHA-256 bắt buộc trước giải nén, doctor, gỡ/rollback | Packaging 13/13, cài staging sandbox 0,55s, upgrade 0,53–0,57s | Sandbox loopback; chưa kiểm chứng VPS/Internet thật |
| Tên miền riêng: đăng ký theo token HTTP, chứng minh sở hữu DNS TXT/CNAME, chỉ verified mới định tuyến HTTP đúng token sở hữu, chống chiếm/race một người thắng, thu hồi đóng route + freeze 30 ngày token khác, Host chuẩn hoá/404 chung | Wave 4 Track B (25 test custom_domain) + QC pentest staging độc lập (claim/verify-fail/takeover/race 10 tiến trình/host matrix/audit không chứa domain) | Đã chứng minh staging nội bộ; **HTTP thường + ACME mock only** — không chứng chỉ thật, không TLS SNI tên miền riêng, resolver chưa DNSSEC/DoH, chưa re-verify tự động, chưa cổng tự phục vụ; chưa production cho khách thật |
| QUIC/UDP prototype đo theo tiêu chí ghi trước Q1–Q6, kết luận NO-GO tích hợp, giữ WSS là transport duy nhất | Wave 4 Track A bench loopback/mô phỏng + QC đo lại (Q1 tỷ lệ ~0,535–1,004, Q2 100-stream ~12–13% TCP-mux, Q4 RTT40 ~214ms) | Chỉ tuyên bố NO-GO + số loopback/mô phỏng kèm điều kiện; không claim Internet/nhanh hơn; prototype ngoài workspace, không phải tính năng đã tích hợp |
| Gói cài đóng docs custom-domain + quic-benchmark cùng docs Wave 3, MANIFEST hash từng file | package.sh + test-packaging check 1 assert tarball/MANIFEST (13/13) | Đã chứng minh; gói vẫn `signed=0` |
| Chống lạm dụng hosted: tài khoản gom token dưới hạn mức tháng/phiên tổng fail-closed, rate-limit IP/token/tài khoản/công khai trần bộ nhớ cứng + evict, chặn slug giả mạo gạch nối/leet + blocklist riêng của người vận hành, báo cáo/gỡ bỏ đóng phiên, cảnh báo bất thường không danh tính, schema v4 migration backup/rollback | Wave 5 (+32 test so Wave 4: abuse integration 15, unit limiter/blocklist/anomaly/quota tài khoản/allowlist), workspace 313/0 ×3 QC xác nhận độc lập, pentest staging DEMO, screenshot màn Chống lạm dụng desktop/phone sáng/tối (Chrome headless, nav phone 7 mục một dòng) | Đã chứng minh nội bộ/staging DEMO; chưa cổng tự phục vụ/tiếp nhận báo cáo công khai, chưa gộp xuyên tiến trình, chưa nghiệm thu mắt người dùng/thiết bị thật |
| Chặn mã thương mại lọt snapshot/gói công khai: dấu hiệu mạnh (path/module/định danh ghép/khoá cấu hình giá/hiển thị giá theo kỳ) bị chặn, từ đơn chung trong văn xuôi trung thực không bị chặn | scripts/check-public-snapshot.sh --self-test (17 biến thể định danh/hiển thị + 3 biến thể khoá cấu hình JSON/TOML/YAML bị chặn, fixture sạch qua) + quét cây thật clean + package.sh quét cây đóng gói | Đã chứng minh bằng self-test và probe biến thể độc lập; guard là heuristic, review diff thủ công vẫn là cổng chính trước snapshot công khai |
| Bench p95 0,146ms; throughput 2.663,1 / 4.281,5 Mbit/s; 1.000 stream theo đợt fd delta 0; reconnect trung vị 0,39s | QC Wave 4 chạy lại bench loopback plain WS không TLS, load1 ~4,5 | Ghi kèm điều kiện loopback/load, không phải số đo Internet |
| Chưa phát hành, gói chưa ký số (`signed=0`) | Wave 2/3 BLOCK | Ghi rõ mọi nơi |
| Không mã hoá đầu-cuối, không "không log", broker chấm dứt TLS, plaintext tại broker trên VPS của người dùng, có metadata vận hành | Kiến trúc | Tuyên bố trung thực bắt buộc |
| Hostname HTTPS | ACME mock + WSS Internet chưa chạy | Chỉ nói kèm điều kiện chứng chỉ đã cấu hình |
| Token không qua dòng lệnh (env/file 600/stdin) | Wave 1/2/3 test + docs | Đã chứng minh nội bộ |
| Lõi MIT | LICENSE trong cây | Đã có |
| Billing, cổng tự phục vụ khách, tiếp nhận báo cáo công khai, CMS website, nhãn hiệu, pháp lý/kế toán, dashboard TLS thật/MFA, nghiệm thu UI thiết bị thật, chứng chỉ/TLS SNI tên miền riêng, resolver DNSSEC, re-verify tự động, cổng tự phục vụ, tích hợp QUIC | Wave 3/4 BLOCK | Chưa xong — không tuyên bố đã có |
| Cấm dùng: tuyên bố băng thông vô hạn, miễn phí vĩnh viễn, tốc độ Internet, sẵn sàng cho production, nhắc tên hãng/nguồn khác để so sánh | — | Không dùng trong nội dung công khai |

## Quy định dùng logo

- `assets/logo/tunnello-lockup-dark.svg` + `tunnello-mark-dark.svg`: nền tối.
- `assets/logo/tunnello-lockup-light.svg` + `tunnello-mark-light.svg`: nền sáng.
- Mono: `tunnello-mark-mono-black.svg` là tile đen/glyph trắng;
  `tunnello-mark-mono-white.svg` là tile trắng/glyph đen.
- Cỡ 16px chỉ dùng bản dark/favicon. Trên GitHub favicon chỉ có SVG; bản PNG/ICO giữ ở máy local, chờ bản đóng gói.
- Chữ lockup là font hệ thống chưa outline; nhãn hiệu chưa rà soát (BLOCK)
  nên chưa dùng thương mại hoá trước khi rà xong.
