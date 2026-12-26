# Claim register — mỗi tuyên bố gắn bằng chứng

Cập nhật theo Wave 3 (2026-12-26): 249 test tự động đạt 3 lần chạy liên
tiếp, đóng gói 13/13, doctor tự kiểm tra 12/12. Tài liệu này là nơi đối
chiếu cho README tiếng Việt/tiếng Anh; tuyên bố nào không có dòng ở đây
thì không được đưa vào nội dung công khai.

| Tuyên bố | Bằng chứng | Trạng thái |
|---|---|---|
| HTTP+TCP thô qua WSS 443, mux credit flow-control, giới hạn cứng | Wave 1/2/3 test (249/0 ×3 ở Wave 3) | Đã chứng minh nội bộ; WSS Internet thật chưa chạy |
| Slug ~80 bit, reserved bị chặn, freeze 30 ngày | Wave 1/2 test | Đã chứng minh; lưu bền freeze best-effort, chưa fsync |
| Token chỉ lưu hash SHA-256, thu hồi đóng phiên ngay, có thời hạn | Wave 1/2/3 test | Đã chứng minh |
| Quota gộp theo token: bucket băng thông chung mọi phiên, đếm phiên/stream, meter tháng UTC fail-closed, scope theo kind, chống dò token, audit redact retention mặc định 90 ngày, kho SQLite migration có backup/rollback | Wave 3 Track A (+39 test), QC độc lập + pentest staging | Đã chứng minh nội bộ; nhiều broker xuyên tiến trình chưa gộp đầy đủ |
| Dashboard 5 màn server-rendered không JavaScript, Argon2id, session server-side, CSRF mọi POST, token hiện một lần, plain HTTP chỉ loopback | Wave 3 Track B (+28 test), screenshot staging DEMO | Đã chứng minh staging; TLS thật/MFA chưa có, chưa nghiệm thu thiết bị thật |
| Observability: metrics/health/readiness nhãn cố định không slug/token/IP/hostname, log JSON redact, doctor cert/quota/store/clock/disk | Wave 3 Track C (+36 test), doctor self-test 12/12 | Đã chứng minh nội bộ; một số probe doctor còn là cảnh báo trung thực, chưa probe thật |
| Client đích local cố định, broker không ép host/port tuỳ ý | Wave 1 invariant + test | Đã chứng minh |
| ACME wildcard DNS-01 tách quyền, broker không thấy DNS token | 41 test mock | Mock only — không tuyên bố cấp chứng chỉ thật; token DNS chỉ ở zone challenge uỷ quyền |
| Cài một lệnh checksum SHA-256 bắt buộc trước giải nén, doctor, gỡ/rollback | Packaging 13/13, cài staging sandbox 0,55s, upgrade 0,57s | Sandbox loopback; chưa kiểm chứng VPS/Internet thật |
| Bench p95 0,145ms; throughput 3.133,5 / 4.851,6 Mbit/s; 1.000 stream theo đợt fd delta 0; reconnect trung vị 0,12s | Wave 3 bench loopback plain WS không TLS | Ghi kèm điều kiện loopback, không phải số đo Internet |
| Chưa phát hành, gói chưa ký số (`signed=0`) | Wave 2/3 BLOCK | Ghi rõ mọi nơi |
| Không mã hoá đầu-cuối, không "không log", broker chấm dứt TLS, plaintext tại broker trên VPS của người dùng, có metadata vận hành | Kiến trúc | Tuyên bố trung thực bắt buộc |
| Hostname HTTPS | ACME mock + WSS Internet chưa chạy | Chỉ nói kèm điều kiện chứng chỉ đã cấu hình |
| Token không qua dòng lệnh (env/file 600/stdin) | Wave 1/2/3 test + docs | Đã chứng minh nội bộ |
| Lõi MIT | LICENSE trong cây | Đã có |
| Billing/hosted nhiều người dùng, CMS website, nhãn hiệu, pháp lý/kế toán, dashboard TLS thật/MFA, nghiệm thu UI thiết bị thật | Wave 3 BLOCK | Chưa xong — không tuyên bố đã có |
| Cấm dùng: tuyên bố băng thông vô hạn, miễn phí vĩnh viễn, tốc độ Internet, sẵn sàng cho production, nhắc tên hãng/nguồn khác để so sánh | — | Không dùng trong nội dung công khai |

## Quy định dùng logo

- `assets/logo/tunnello-lockup-dark.svg` + `tunnello-mark-dark.svg`: nền tối.
- `assets/logo/tunnello-lockup-light.svg` + `tunnello-mark-light.svg`: nền sáng.
- Mono: `tunnello-mark-mono-black.svg` là tile đen/glyph trắng;
  `tunnello-mark-mono-white.svg` là tile trắng/glyph đen.
- Cỡ 16px chỉ dùng bản dark/favicon. Trên GitHub favicon chỉ có SVG; bản PNG/ICO giữ ở máy local, chờ bản đóng gói.
- Chữ lockup là font hệ thống chưa outline; nhãn hiệu chưa rà soát (BLOCK)
  nên chưa dùng thương mại hoá trước khi rà xong.
