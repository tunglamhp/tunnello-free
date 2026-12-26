<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/tunnello-lockup-dark.svg">
    <img src="assets/logo/tunnello-lockup-light.svg" alt="Tunnello" width="320">
  </picture>
</p>

# Tunnello

[Tiếng Việt](README.md) · [English](README.en.md)

**Đưa dịch vụ chạy trên máy của bạn ra Internet qua một đường hầm mã hoá, trên máy chủ do chính bạn kiểm soát.**

Tunnello là broker tunnel tự host: bạn cài broker trên VPS của mình, client từ máy trong mạng nhà/văn phòng kết nối ra ngoài qua một kết nối WebSocket mã hoá (WSS, cổng 443), và dịch vụ local của bạn có một hostname ổn định (HTTPS khi chứng chỉ đã cấu hình xong; ACME mới kiểm chứng bằng mock + Pebble lab local, chưa cấp chứng chỉ thật). Không cần mở cổng inbound trên router, không cần IP tĩnh ở phía client.

> **Trạng thái: lab/preview, chưa phát hành chính thức.** Bản hiện tại (Wave 6 HA hai broker + RBAC + SSO/MFA, đợt phát hành lab 2026-12-26) đã qua kiểm chứng nội bộ (379 test tự động của workspace đạt 3 lần chạy liên tiếp, pentest staging độc lập 85 kiểm tra ở Wave 6 + pentest nhanh parser/auth đợt lab, đóng gói 13/13, SBOM kèm bản lab, quét OSV 177 package ngoài workspace 0 advisory tại thời điểm đóng gói) nhưng gói **chưa ký số** (`signed=0`), chưa chạy ACME production (mới cấp wildcard qua Pebble lab local, chứng chỉ không được tin công khai), chưa kiểm chứng WSS trên Internet thật. Tên miền riêng mới ở mức HTTP + ACME mô phỏng/lab; QUIC đã đo prototype và kết luận **NO-GO tích hợp**, WSS vẫn là transport duy nhất. Đừng dùng cho production quan trọng cho tới khi có thông báo phát hành. Mọi tuyên bố trong trang này gắn với bằng chứng ở [docs/claim-register.md](docs/claim-register.md).

## Đã làm được (có kiểm chứng nội bộ)

- Tunnel **HTTP và TCP thô** qua một kết nối WSS duy nhất cổng 443, nhiều stream song song có kiểm soát luồng (credit flow-control) và giới hạn cứng.
- Hostname ổn định theo slug ngẫu nhiên entropy cao (~80 bit), tên dành riêng bị chặn, slug hết hạn được đóng băng 30 ngày trước khi cấp lại (lưu bền best-effort, chưa fsync).
- **Token và quota gộp theo token** ([docs/token-quota.md](docs/token-quota.md)): kho SQLite có version/migration kèm backup và rollback khi migrate lỗi, chỉ lưu hash SHA-256 của token; một bucket băng thông dùng chung qua mọi phiên của cùng token, đếm phiên/stream, đo dung lượng tháng (UTC) theo hướng fail-closed, phân quyền theo loại tunnel, chống dò token, nhật ký audit đã che danh tính và có thời hạn lưu mặc định 90 ngày. Thu hồi token đóng ngay các phiên đang chạy.
- **Dashboard quản trị nhúng** ([docs/dashboard.md](docs/dashboard.md)): 7 màn hình (Tổng quan, Tunnel, Token, Tên miền, Quota, Chống lạm dụng, Nhật ký/Doctor) render phía máy chủ, không cần JavaScript; đăng nhập bằng mật khẩu băm Argon2id, phiên phía máy chủ, chống CSRF cho mọi thao tác ghi, token mới chỉ hiện một lần. HTTP thường chỉ nghe trên loopback; TLS thật cho dashboard chưa làm (xem mục Chưa xong).
- **Phân quyền RBAC 4 vai** ([docs/rbac.md](docs/rbac.md)): viewer/operator/admin/owner kiểm quyền phía máy chủ trên mọi route, operator chỉ sửa token do mình tạo (chống IDOR), audit ghi người thực hiện + vai, kho schema v5 có migration kèm backup/rollback. Đổi vai/khoá/đặt lại mật khẩu — qua dashboard hay CLI — đều thu hồi phiên của người đó ở yêu cầu kế tiếp.
- **SSO OIDC + MFA TOTP cho owner** ([docs/sso.md](docs/sso.md)): authorization-code + PKCE, một IdP, allowlist `sub` bắt buộc, chỉ RS256/ES256; TOTP chống replay bền qua restart, bí mật mã hoá khi lưu. **Giới hạn thật:** SSO chỉ ánh xạ thành owner, MFA chỉ cho owner, chưa thử với IdP thật (bằng chứng là mock IdP HTTPS ký thật trong test/pentest).
- **HA hai broker** ([docs/ha.md](docs/ha.md)): hai broker dùng chung một kho SQLite, slug lease có fencing chống split-brain, quota tháng + trần phiên theo token chính xác chéo broker, client tự chuyển endpoint dự phòng khi broker chính chết (đo loopback: failover khoảng 2,6–3,8 giây với timing nhanh trong test, khoảng 9–10 giây với timing mặc định). **Giới hạn thật:** không phải consensus — mất kho dùng chung là mất control-plane; chưa chạy hai máy thật/WSS qua Internet/shared storage thật.
- **Chống lạm dụng hosted** ([docs/abuse.md](docs/abuse.md)): tài khoản hosted gom nhiều token dưới hạn mức tháng/phiên tổng (cấp thêm token không nhân hạn mức), giới hạn tốc độ theo IP/token/tài khoản/khách truy cập với trần bộ nhớ cứng, chặn slug giả mạo dạng gạch nối/leet, báo cáo lạm dụng và gỡ bỏ đóng ngay phiên liên quan, bộ đếm cảnh báo bất thường không chứa danh tính. Người vận hành cấp token thủ công; chưa có cổng tự đăng ký/tự phục vụ hay tiếp nhận báo cáo công khai.
- **Tên miền riêng của khách** ([docs/custom-domain.md](docs/custom-domain.md)): người vận hành đăng ký tên miền cho một token có phạm vi HTTP, khách chứng minh sở hữu bằng bản ghi DNS TXT/CNAME, chỉ tên miền đã xác minh mới định tuyến HTTP tới tunnel của đúng token sở hữu; thu hồi đóng định tuyến, tên miền đã thu hồi đóng băng 30 ngày với token khác. **Giới hạn thật:** chỉ HTTP thường, ACME là **mô phỏng (mock)** — không có chứng chỉ thật, không TLS theo SNI cho tên miền riêng, resolver chưa DNSSEC/DoH, chưa kiểm chứng lại tự động định kỳ, chưa có cổng tự phục vụ cho khách. Chưa đủ điều kiện production cho khách thật.
- **QUIC: đã đo, NO-GO tích hợp** ([docs/quic-benchmark.md](docs/quic-benchmark.md)): prototype QUIC/UDP ngoài workspace được đo theo tiêu chí ghi trước; trượt ngưỡng head-of-line, throughput tương đối và handshake ở RTT mô phỏng nên **không tích hợp**, WSS/TCP 443 vẫn là transport duy nhất (kể cả khi mở lại QUIC sau này, WSS vẫn là đường bắt buộc). Không tuyên bố tốc độ Internet từ số đo loopback/mô phỏng này.
- **Quan sát vận hành** ([docs/observability.md](docs/observability.md)): metrics/health/readiness trên cổng quản trị với nhãn cố định không chứa slug/token/IP/hostname, log JSON đã che dữ liệu nhạy cảm, `doctor` kiểm tra chứng chỉ/quota/kho/đồng hồ/đĩa (bộ tự kiểm tra của doctor đạt 12/12).
- Client chỉ nối tới đích local cố định trong cấu hình của chính client — broker không ép được client nối host/port tuỳ ý.
- Module ACME DNS-01 cho chứng chỉ wildcard, tách quyền khỏi broker: broker không nhìn thấy DNS token. **Hiện mới kiểm chứng bằng mock + Pebble lab local** (`scripts/pebble-lab.sh`), chưa cấp chứng chỉ thật ([docs/acme.md](docs/acme.md)).
- Cài đặt một lệnh (đã kiểm chứng cài staging sandbox, chưa kiểm chứng trên VPS/Internet thật) với kiểm tra checksum SHA-256 bắt buộc trước khi giải nén; sai checksum là từ chối. Có `doctor` kiểm tra sau cài, gỡ/rollback một lệnh; bộ kiểm tra đóng gói đạt 13/13 ([docs/install.md](docs/install.md)).

## Số đo (đọc kèm điều kiện)

Đo loopback cùng máy, WebSocket không TLS, đóng cổng Wave 6 ở
load1 ~2,9–4,7 — **không phải số đo Internet**:

- Độ trễ thêm p95 qua tunnel: trung vị 0,143 ms.
- Throughput: 3.024,7 Mbit/s (1 stream), 4.091,2 Mbit/s (100 stream).
- 1.000 stream mở/đóng theo đợt: không rò file descriptor.
- Reconnect sau khi broker restart: trung vị 0,58 giây từ lúc khởi động lại tới khi kết nối.
- Binary stripped (đo đợt lab): broker 4.374.744 B (trần 6 MiB), client 1.959.872 B (trần 3 MiB), acme 2.863.048 B.
- Build từ nguồn cần Rust ≥ 1.89 (MSRV do dependency đặt ra, rusqlite 0.41).

## Bảo mật nói thẳng

- Broker chấm dứt TLS: lưu lượng qua broker ở dạng rõ tại broker, và broker chạy trên VPS của bạn nên dữ liệu rõ nằm trên hạ tầng của nhà cung cấp VPS đó. Tunnello không tuyên bố mã hoá đầu-cuối và không tuyên bố "không log" — broker có metadata vận hành (phiên, dung lượng).
- Token không truyền qua dòng lệnh; dùng biến môi trường/file quyền 600/stdin.
- Gói cài hiện **chưa ký số** (`signed=0`, chờ khoá ký offline); checksum bảo vệ tính toàn vẹn của gói tải về, không thay thế chữ ký.

## Chưa xong (các cổng còn chặn)

- Chưa phát hành; chưa có billing hay cổng tự phục vụ cho khách (tài khoản hosted do người vận hành quản lý).
- ACME thật chưa chạy (mock + Pebble lab only); token DNS chỉ được ở zone challenge uỷ quyền.
- Ký số gói cài chưa có; nội dung website/CMS chưa cập nhật theo bản này.
- Nhãn hiệu chưa rà soát trước thương mại hoá; rà soát pháp lý/kế toán chưa xong.
- Dashboard chưa có TLS thật; giao diện chưa được nghiệm thu trên thiết bị thật/mắt người dùng.
- HA chưa chứng minh hai máy thật, WSS qua Internet, shared storage thật hay phân vùng kho; băng thông bucket vẫn theo tiến trình (hai broker phục vụ hai slug khác nhau của cùng token có thể đạt 2× trần băng thông).
- SSO chưa thử IdP thật; SSO chỉ ánh xạ owner, MFA chỉ cho owner (ánh xạ nhóm–vai trò, MFA từng người dùng chưa có).
- Tên miền riêng chưa có chứng chỉ/TLS thật theo SNI, resolver DNSSEC, kiểm chứng lại tự động hay cổng tự phục vụ; QUIC chưa tích hợp (NO-GO ở Wave 4, giữ WSS).

## Logo

Bộ logo ở [`assets/logo/`](assets/logo/): bản dark dùng trên nền tối, bản light dùng trên nền sáng, hai bản mono và favicon SVG. Trên GitHub chỉ có bản SVG; favicon PNG/ICO được giữ ở máy local, chờ bản đóng gói. Ở cỡ 16px chỉ dùng bản dark/favicon. Chữ trong lockup là font hệ thống, chưa outline — khi dùng công khai cần giữ đúng nền theo bản đã chọn.

## Giấy phép

Lõi MIT ([LICENSE](LICENSE)). Tính năng thương mại (nếu có) nằm ngoài lõi MIT.
