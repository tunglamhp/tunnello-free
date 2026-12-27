# Bảo mật nói thẳng

[English](security-plain.en.md) · [Bắt đầu](getting-started.md) ·
[FAQ](faq.md)

Trang này nói những gì Tunnello **không** bảo vệ được, trước khi nói
những gì nó làm được. Bản lab/preview, chưa phát hành chính thức;
bằng chứng từng tuyên bố ở [claim-register.md](claim-register.md).

## Broker nhìn thấy lưu lượng của bạn

Broker **chấm dứt TLS**: kết nối mã hoá từ trình duyệt/client kết
thúc tại broker, và lưu lượng đi qua broker ở **dạng rõ** trước khi
vào đường hầm tới máy của bạn. Tunnello **không** tuyên bố mã hoá
đầu-cuối (end-to-end) và **không** tuyên bố "không log".

Hệ quả thực tế, không né:

- Ai kiểm soát broker — bạn, nếu tự host; nhà cung cấp, nếu sau này
  có bản hosted — về kỹ thuật đọc được nội dung HTTP/TCP qua tunnel,
  trừ khi ứng dụng của bạn tự mã hoá thêm ở tầng trên.
- Broker chạy trên VPS của bạn nghĩa là dữ liệu rõ nằm trên hạ tầng
  của nhà cung cấp VPS đó (máy chủ vật lý, snapshot, yêu cầu pháp lý
  gửi tới nhà cung cấp đều ngoài tầm kiểm soát của Tunnello).
- Broker có **metadata vận hành**: phiên kết nối, slug, dung lượng,
  nhật ký audit đã che danh tính với thời hạn lưu mặc định 90 ngày.
  Metadata cho biết ai nối lúc nào, bao nhiêu — dù không đọc nội dung
  thì vẫn là thông tin nhạy cảm.

Muốn nội dung thật sự kín, hãy để ứng dụng local tự xác thực và tự
mã hoá (ví dụ HTTPS/SSH bên trong tunnel TCP), và coi broker như một
điểm trung chuyển không tin cậy về nội dung.

## Những gì đã làm để giảm rủi ro (có kiểm chứng nội bộ)

- **Token 256-bit, broker chỉ lưu hash SHA-256.** Lộ kho token không
  lộ token thô. Thu hồi đóng ngay phiên đang chạy; token có thời
  hạn, phạm vi http/tcp, hạn mức băng thông/quota thực thi ở broker.
- **Token không qua dòng lệnh** (argv lộ trong `ps`/lịch sử shell):
  chỉ biến môi trường, file quyền 600 hoặc stdin.
- **Client đích cố định.** Client chỉ nối tới đích local ghi trong
  cấu hình của chính nó; broker bị chiếm cũng không ép được client
  nối host/port tuỳ ý trong mạng của bạn. Đích link-local/metadata
  luôn bị từ chối.
- **Slug ngẫu nhiên entropy cao (~80 bit)**, tên dành riêng/giả mạo
  bị chặn, slug hết hạn đóng băng 30 ngày trước khi cấp lại.
- **Dashboard**: mật khẩu băm Argon2id, phiên phía máy chủ, chống
  CSRF mọi thao tác ghi, RBAC 4 vai kiểm phía máy chủ, token mới chỉ
  hiện một lần, HTTP thường chỉ nghe loopback.
- **ACME tách quyền**: tiến trình ACME riêng giữ DNS token, broker
  không nhìn thấy; token DNS chỉ được ở zone challenge uỷ quyền.
  Hiện mới kiểm chứng mock + Pebble lab — chưa cấp chứng chỉ thật.
- **Cài đặt**: checksum SHA-256 bắt buộc verify trước khi giải nén,
  tarball bị kiểm cấu trúc, upgrade không ghi đè config/data,
  rollback một lệnh.

## Những gì chưa có — đừng tự suy diễn là có

- **Gói cài chưa ký số** (`signed=0 signed2=0`): checksum chứng minh file
  không hỏng sau khi `SHA256SUMS` được tạo, không chứng minh nguồn
  phát hành. Khoá ký offline chưa tồn tại.
- **Chứng chỉ ACME thật chưa cấp**; TLS theo SNI cho tên miền riêng
  (lab.12) chỉ dùng file người vận hành tự cấp, SNI lạ/thiếu/chưa
  xác minh bị huỷ bắt tay không chứng chỉ dự phòng, chưa cấp/gia
  hạn tự động; dashboard chưa có TLS thật (chỉ loopback + SSH forward).
- **SSO chưa thử IdP thật** (mock đúng chuẩn), chỉ ánh xạ owner;
  MFA TOTP chỉ cho owner, không recovery code.
- **HA chưa chứng minh hai máy thật**/WSS qua Internet; mất kho dùng
  chung là mất control-plane; bucket băng thông theo tiến trình.
- **Chưa rà nhãn hiệu, chưa rà pháp lý/kế toán**; chưa bán hosted,
  chưa thu tiền. Đừng dùng cho production quan trọng.

## Việc của bạn khi vận hành

1. Dịch vụ local **phải tự có đăng nhập mạnh** — ai biết slug đều
   chạm được tới cổng đăng nhập của nó; slug khó đoán không phải
   lớp xác thực.
2. Giữ file token quyền 600, không dán token vào chat/repo/ticket;
   nghi lộ thì thu hồi ngay (có hiệu lực với phiên đang chạy).
3. Vá VPS, giữ chứng chỉ còn hạn, chạy doctor định kỳ, sao lưu kho
   token (chỉ chứa hash), config, state ACME (`acme-account.json` +
   `generations/` cert/key — không chứa DNS token), file DNS token
   riêng `/etc/tunnello-acme/dns-token` (0600) và file khoá portal
   MFA (`--portal-mfa-key-file`, mode 600 — mất khoá là khách đã bật
   MFA không đăng nhập được). Bản sao lưu vẫn chứa metadata nhạy cảm
   (slug, tài khoản, audit) cùng các bí mật đó: mã hoá bản sao lưu,
   giữ offline, mode 600 — xem [install.md](install.md).
4. Chỉ expose đúng dịch vụ cần thiết; `--allow-private-target` là
   quyết định mở một dịch vụ mạng nội bộ ra Internet — cân nhắc như
   mở cổng router.

## Báo lỗi bảo mật

Chưa có chương trình bug bounty hay địa chỉ bảo mật chính thức (bản
lab). Phát hiện lỗi: báo riêng cho người vận hành bản cài của bạn
trước, kèm doctor output (không chứa token), đừng công bố token/slug
thật trong báo cáo công khai.
