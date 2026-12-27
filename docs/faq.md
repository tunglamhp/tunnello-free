# FAQ — lỗi thường gặp

[English](faq.en.md) · [Bắt đầu](getting-started.md) ·
[Bảo mật nói thẳng](security-plain.md)

Bản lab/preview, chưa phát hành chính thức — xem trạng thái thật ở
[getting-started.md](getting-started.md) và
[claim-register.md](claim-register.md). Trước khi hỏi hỗ trợ, chạy
doctor (mục 4 của getting-started) và dán kết quả: doctor không chứa
slug/token/hostname. **Không bao giờ dán token thô** vào thread, chat
hay repo.

## Cài đặt

**Checksum sai / thiếu, trình cài từ chối.** Đúng thiết kế: checksum
verify trước khi giải nén, sai là không ghi gì. Tải lại tarball +
`SHA256SUMS` từ cùng một bản phát hành, kiểm `sha256sum -c` trước.
Đừng tìm cách bỏ qua — nếu file tải về không khớp checksum công bố,
coi như file hỏng hoặc bị sửa.

**`--require-signature` từ chối cài.** Đúng hiện trạng: gói chưa ký
số (`signed=0 signed2=0`), khoá ký offline chưa tồn tại. Cờ này tồn tại để bạn
thấy rõ khoảng trống đó, không phải lỗi. Chỉ cài bản lab trong môi
trường lab của bạn.

**Doctor báo WARN `example.invalid` / chưa có chứng chỉ.** Không
phải lỗi cài: cấu hình mẫu cố ý không phục vụ tên miền thật. Sửa
`/etc/tunnello/broker.env` (tên miền, đường dẫn chứng chỉ) theo
[install.md](install.md) rồi chạy lại doctor.

**Doctor báo FAIL quyền file config/store.** Config và token store
phải mode 600. Trình cài tự siết lại khi upgrade; nếu bạn tự sửa tay,
`chmod 600` lại và kiểm không có token thô nằm trong file config
(token chỉ ở file token riêng quyền 600, hoặc biến môi trường/stdin).

## Kết nối client

**401 khi client kết nối.** Token sai, hết hạn, đã bị thu hồi, hoặc
không có scope cho loại tunnel đó (http/tcp). Tạo token mới trên
broker, cập nhật file token phía client (quyền 600). Token không bao
giờ truyền qua dòng lệnh — client từ chối `--token` trên argv vì
`ps` và lịch sử shell nhìn thấy được.

**`slug_unavailable`.** Đã có một phiên sống giữ slug đó (thường là
client cũ chưa chết, hoặc broker dự phòng trong HA khi broker chính
còn sống — fencing chống split-brain cố ý từ chối). Tắt client cũ,
chờ phiên hết hạn, rồi nối lại. Đừng chạy hai client cùng token trỏ
hai nơi khác nhau.

**Client nối được nhưng mở trang ra 404.** Slug không có phiên sống
(client đã rớt), sai tên miền con, hoặc tên miền riêng chưa xác minh
sở hữu. Kiểm client còn log connected không, đúng
`<slug>.<tên-miền>` chưa; tên miền riêng xem
[custom-domain.md](custom-domain.md) (HTTPS theo SNI cần người
vận hành cấu hình `--https-*` + file chứng chỉ riêng; chưa cấp tự động).

**429 / bị giới hạn tốc độ.** Rate-limit theo IP/token/tài khoản
hoặc quota tháng/phiên đã chạm trần — broker trả 429 đồng nhất, cố ý
không nói rõ chạm giới hạn nào để chống dò. Chờ cửa sổ giới hạn qua,
kiểm quota trong dashboard, hoặc người vận hành nâng hạn mức token.
Xem [token-quota.md](token-quota.md), [abuse.md](abuse.md).

**Trang mở được nhưng dịch vụ local không trả lời.** Tunnel sống,
đích local chết hoặc sai cổng: kiểm dịch vụ có nghe đúng
`127.0.0.1:<cổng>` trong `--http-target`/`--tcp-target` không, thử
`curl` thẳng vào đích local trên chính máy client trước.

**Client từ chối đích không phải loopback.** Mặc định đích phải là
loopback; đích mạng nội bộ cần `--allow-private-target` tường minh
và bạn hiểu là đang expose dịch vụ đó ra Internet qua broker. Địa chỉ
link-local/metadata luôn bị từ chối, không có cờ nào mở được.

**Lỗi chứng chỉ TLS khi client nối `wss://`.** Chứng chỉ broker chưa
cấu hình, hết hạn, hoặc không khớp tên miền. ACME thật chưa chạy
(mới Pebble lab, chứng chỉ không được tin công khai) — tự cấp chứng
chỉ bằng công cụ ngoài. `--insecure-dev` chỉ cho broker loopback khi
phát triển, không dùng trên Internet.

**Client rớt rồi tự nối lại có mất slug không?** Client tự reconnect
và giữ slug khi token còn hạn; đo loopback reconnect sau broker
restart trung vị 0,58 giây (số loopback, không phải Internet — xem
claim-register). Nếu broker chết hẳn, slug chỉ sống lại khi broker
(hoặc broker dự phòng HA) trở lại.

## Dashboard và vận hành

**Không mở được dashboard từ máy khác.** Đúng thiết kế hiện tại:
dashboard HTTP thường chỉ nghe loopback, TLS thật cho dashboard chưa
làm. Truy cập qua SSH port-forward tới loopback của VPS, đừng expose
dashboard ra Internet.

**403 trong dashboard.** Vai của bạn không đủ quyền cho thao tác đó
(RBAC kiểm phía máy chủ; operator chỉ sửa token mình tạo). 403 đồng
nhất kể token không phải của bạn hay không tồn tại — cố ý, để không
lộ thông tin. Nhờ admin/owner nâng vai nếu cần: [rbac.md](rbac.md).

**Đổi vai/khoá tài khoản xong phiên cũ còn dùng được không?** Không:
đổi vai, khoá hay đặt lại mật khẩu (qua dashboard hay CLI) thu hồi
phiên ở yêu cầu kế tiếp. Đăng nhập lại bằng quyền mới.

**SSO/MFA không vào được.** SSO mới kiểm chứng với mock IdP đúng
chuẩn, chưa thử IdP thật; chỉ ánh xạ thành owner, MFA TOTP chỉ cho
owner và không có recovery code. Mất thiết bị TOTP thì owner phải
can thiệp phía máy chủ — xem [sso.md](sso.md) trước khi bật.

**Gia hạn chứng chỉ có gián đoạn không?** Từ lab.13 broker nạp
nóng chứng chỉ khi thay file (poll mặc định 30 giây, tối đa hai
chu kỳ, ứng viên hỏng giữ cert cũ, kết nối đang mở không bị cắt)
nên gia hạn không cần restart; vẫn phải kiểm chứng bắt tay HTTPS
trình cert mới. Cảnh báo hết hạn ngưỡng 45/14/3 ngày qua
doctor/metrics/health/dashboard/log cho mọi listener TLS;
`tunnello-acme` còn cảnh báo < 45 ngày trên stderr/log cho cert
wildcard (chưa email/webhook). Quy trình đầy đủ:
[install.md](install.md).

## Câu hỏi thẳng

**Tốc độ qua Internet thế nào?** Chưa đo. Mọi số throughput/độ trễ
công bố đều là loopback cùng máy, WebSocket không TLS, ghi kèm điều
kiện trong claim-register. Ai trích số đó thành tốc độ Internet là
trích sai.

**Có miễn phí không?** Không tuyên bố miễn phí vĩnh viễn hay
băng thông vô hạn. Lõi MIT tự host trên VPS của bạn; băng thông
là của VPS và hạn mức token
do người vận hành đặt. Chưa có gói hosted để bán, chưa thu tiền.

**Dữ liệu của tôi có bị xem không?** Broker chấm dứt TLS: lưu lượng
ở dạng rõ tại broker, trên hạ tầng nhà cung cấp VPS. Đọc
[security-plain.md](security-plain.md) — phần này không né.

**Mua bản hosted được chưa?** Chưa: nhãn hiệu còn BLOCK (tiền lệ
trùng tên Tunnello/Tunnelo, chưa luật sư clearance) nên hosted sale
NO-GO, chưa thu tiền. Hiện chỉ tự host lõi MIT trên VPS của bạn.

**Khôi phục từ bản sao lưu thế nào?** Dừng broker, `store restore`
kho SQLite, đặt lại config/state ACME/file dns-token/khoá portal
MFA đúng mode, khởi động, chạy
doctor. RPO bằng tuổi bản sao lưu; chi tiết ở [install.md](install.md).
