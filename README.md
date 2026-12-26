<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/tunnello-lockup-dark.svg">
    <img src="assets/logo/tunnello-lockup-light.svg" alt="Tunnello" width="320">
  </picture>
</p>

# Tunnello

[Tiếng Việt](README.md) · [English](README.en.md)

**Đưa dịch vụ chạy trên máy của bạn ra Internet qua một đường hầm mã hoá, trên máy chủ do chính bạn kiểm soát.**

Tunnello là broker tunnel tự host: bạn cài broker trên VPS của mình, client từ máy trong mạng nhà/văn phòng kết nối ra ngoài qua một kết nối WebSocket mã hoá (WSS, cổng 443), và dịch vụ local của bạn có một hostname ổn định (HTTPS khi chứng chỉ đã cấu hình xong; ACME hiện mới kiểm chứng bằng mock). Không cần mở cổng inbound trên router, không cần IP tĩnh ở phía client.

> **Trạng thái: đang phát triển, chưa phát hành.** Bản hiện tại đã qua kiểm chứng nội bộ (249 test tự động, chạy 3 lần liên tiếp đều đạt) nhưng chưa có bản release ký số (`signed=0`), chưa chạy ACME production, chưa kiểm chứng WSS trên Internet thật. Đừng dùng cho production quan trọng cho tới khi có thông báo phát hành. Mọi tuyên bố trong trang này gắn với bằng chứng ở [docs/claim-register.md](docs/claim-register.md).

## Đã làm được (có kiểm chứng nội bộ)

- Tunnel **HTTP và TCP thô** qua một kết nối WSS duy nhất cổng 443, nhiều stream song song có kiểm soát luồng (credit flow-control) và giới hạn cứng.
- Hostname ổn định theo slug ngẫu nhiên entropy cao (~80 bit), tên dành riêng bị chặn, slug hết hạn được đóng băng 30 ngày trước khi cấp lại (lưu bền best-effort, chưa fsync).
- **Token và quota gộp theo token** ([docs/token-quota.md](docs/token-quota.md)): kho SQLite có version/migration kèm backup và rollback khi migrate lỗi, chỉ lưu hash SHA-256 của token; một bucket băng thông dùng chung qua mọi phiên của cùng token, đếm phiên/stream, đo dung lượng tháng (UTC) theo hướng fail-closed, phân quyền theo loại tunnel, chống dò token, nhật ký audit đã che danh tính và có thời hạn lưu mặc định 90 ngày. Thu hồi token đóng ngay các phiên đang chạy.
- **Dashboard quản trị nhúng** ([docs/dashboard.md](docs/dashboard.md)): 5 màn hình (Tổng quan, Tunnel, Token, Quota, Nhật ký/Doctor) render phía máy chủ, không cần JavaScript; đăng nhập bằng mật khẩu băm Argon2id, phiên phía máy chủ, chống CSRF cho mọi thao tác ghi, token mới chỉ hiện một lần. HTTP thường chỉ nghe trên loopback; TLS thật cho dashboard và MFA chưa làm (xem mục Chưa xong).
- **Quan sát vận hành** ([docs/observability.md](docs/observability.md)): metrics/health/readiness trên cổng quản trị với nhãn cố định không chứa slug/token/IP/hostname, log JSON đã che dữ liệu nhạy cảm, `doctor` kiểm tra chứng chỉ/quota/kho/đồng hồ/đĩa (bộ tự kiểm tra của doctor đạt 12/12).
- Client chỉ nối tới đích local cố định trong cấu hình của chính client — broker không ép được client nối host/port tuỳ ý.
- Module ACME DNS-01 cho chứng chỉ wildcard, tách quyền khỏi broker: broker không nhìn thấy DNS token. **Hiện mới kiểm chứng bằng mock**, chưa cấp chứng chỉ thật ([docs/acme.md](docs/acme.md)).
- Cài đặt một lệnh (đã kiểm chứng cài staging sandbox, chưa kiểm chứng trên VPS/Internet thật) với kiểm tra checksum SHA-256 bắt buộc trước khi giải nén; sai checksum là từ chối. Có `doctor` kiểm tra sau cài, gỡ/rollback một lệnh; bộ kiểm tra đóng gói đạt 13/13 ([docs/install.md](docs/install.md)).

## Số đo (đọc kèm điều kiện)

Đo loopback cùng máy, WebSocket không TLS — **không phải số đo Internet**:

- Độ trễ thêm p95 qua tunnel: 0,145 ms.
- Throughput: 3.133,5 Mbit/s (1 stream), 4.851,6 Mbit/s (100 stream).
- 1.000 stream mở/đóng theo đợt: không rò file descriptor.
- Reconnect sau khi broker restart: trung vị 0,12 giây từ lúc khởi động lại tới khi kết nối.

## Bảo mật nói thẳng

- Broker chấm dứt TLS: lưu lượng qua broker ở dạng rõ tại broker, và broker chạy trên VPS của bạn nên dữ liệu rõ nằm trên hạ tầng của nhà cung cấp VPS đó. Tunnello không tuyên bố mã hoá đầu-cuối và không tuyên bố "không log" — broker có metadata vận hành (phiên, dung lượng).
- Token không truyền qua dòng lệnh; dùng biến môi trường/file quyền 600/stdin.
- Gói cài hiện **chưa ký số** (`signed=0`, chờ khoá ký offline); checksum bảo vệ tính toàn vẹn của gói tải về, không thay thế chữ ký.

## Chưa xong (các cổng còn chặn)

- Chưa phát hành; chưa có billing/hosted nhiều người dùng (một admin duy nhất).
- ACME thật chưa chạy (mock only); token DNS chỉ được ở zone challenge uỷ quyền.
- Ký số gói cài chưa có; nội dung website/CMS chưa cập nhật theo bản này.
- Nhãn hiệu chưa rà soát trước thương mại hoá; rà soát pháp lý/kế toán chưa xong.
- Dashboard chưa có TLS thật/MFA; giao diện chưa được nghiệm thu trên thiết bị thật.
- Nhiều broker chạy song song chưa gộp đầy đủ quota xuyên tiến trình.

## Logo

Bộ logo ở [`assets/logo/`](assets/logo/): bản dark dùng trên nền tối, bản light dùng trên nền sáng, hai bản mono và favicon SVG. Trên GitHub chỉ có bản SVG; favicon PNG/ICO được giữ ở máy local, chờ bản đóng gói. Ở cỡ 16px chỉ dùng bản dark/favicon. Chữ trong lockup là font hệ thống, chưa outline — khi dùng công khai cần giữ đúng nền theo bản đã chọn.

## Giấy phép

Lõi MIT ([LICENSE](LICENSE)). Tính năng thương mại (nếu có) nằm ngoài lõi MIT.
