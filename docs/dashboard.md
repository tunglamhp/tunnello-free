# Tunnello — Bảng điều khiển quản trị và quan trắc

Broker Tunnello có sẵn bảng điều khiển quản trị nhúng trong cùng tiến
trình, chạy trên một cổng quản trị riêng, tách khỏi cổng tunnel công
khai. Bảng điều khiển gồm năm màn hình: **Tổng quan**, **Tunnel**,
**Token**, **Quota** và **Nhật ký / Doctor**. Cùng cổng đó phục vụ
`/metrics`, `/healthz` và `/readyz` cho hệ giám sát.

## Bật bảng điều khiển

Đặt mật khẩu quản trị trước. Lệnh đọc mật khẩu từ stdin (không bao giờ
qua dòng lệnh), chỉ ghi bản băm Argon2id vào tệp quyền 600:

```sh
tunnello-broker admin set-password --admin-password-file /etc/tunnello/admin.hash
# gõ mật khẩu (ít nhất 12 ký tự) rồi Enter, hoặc pipe từ trình quản lý mật khẩu
```

Sau đó chạy broker kèm cổng quản trị:

```sh
tunnello-broker serve --db /var/lib/tunnello/tunnello.db \
  --ws-bind 0.0.0.0:8443 --http-bind 0.0.0.0:8080 \
  --base-domain example.com \
  --tls-cert cert.pem --tls-key key.pem \
  --admin-bind 127.0.0.1:9090 \
  --admin-password-file /etc/tunnello/admin.hash
```

Mở `http://127.0.0.1:9090/` trên máy chủ (hoặc qua đường hầm SSH) và
đăng nhập. Quy tắc an toàn mặc định, không tắt được:

- Bảng điều khiển HTTP thường **chỉ được bind loopback**. Muốn mở ra
  mạng ngoài phải có TLS riêng cho cổng quản trị
  (`--admin-tls-cert` / `--admin-tls-key`); khi đó cookie phiên tự
  động có cờ `Secure`. Nếu có proxy TLS đứng trước, thêm
  `--admin-secure-cookie`.
- Mật khẩu chỉ lưu dạng băm Argon2id. Phiên đăng nhập là phiên phía
  máy chủ, hết hạn tuyệt đối sau 8 giờ, đổi mã phiên mỗi lần đăng
  nhập, bị huỷ khi đăng xuất và khi đổi mật khẩu.
- Mọi thao tác gửi biểu mẫu đều cần mã CSRF của phiên. Đăng nhập sai
  nhiều lần bị khoá tạm thời, thời gian khoá tăng dần.
- Số kết nối đồng thời tới cổng quản trị/portal bị giới hạn
  (`serve --admin-max-connections <n>`, mặc định 256, chấp nhận
  1..=4096, 0 không bao giờ là không giới hạn): kết nối vượt trần
  bị ngắt ngay khi accept, và một request (head + body) phải tới
  đủ trong deadline tổng 10 giây — flood slowloris không giữ được
  listener vô hạn. Cờ này cần `--admin-bind` +
  `--admin-password-file`; đặt cờ mà không bật dashboard sẽ bị từ
  chối khởi động thay vì im lặng không có tác dụng.
- Mọi handler dashboard/portal chạy trên blocking thread dưới cổng
  giới hạn (lab.27: 8 chạy + 32 xếp hàng, deadline xếp hàng 2 giây,
  thực thi 60 giây): handler chạm kho đồng bộ không chiếm async
  worker; quá tải nhận 503 đếm được
  (`tunnello_admin_gate_rejected_total`) kèm `Retry-After`, thao tác
  có thể đã ghi sau deadline thực thi nên tải lại trang kiểm tra
  trạng thái trước khi thử lại. `/healthz`, `/readyz` và metrics từ
  loopback không qua cổng handler (chỉ đọc cache quan sát
  bounded-wait); metrics từ địa chỉ khác vẫn cần phiên như cũ.
- Token tạo hoặc xoay trong bảng điều khiển **chỉ hiện một lần** ngay
  sau thao tác. Broker chỉ lưu bản băm; mất token thì xoay token mới.
- Thu hồi token trong bảng điều khiển đóng ngay các phiên đang dùng
  token đó. Chỉnh quota áp dụng cho phiên đang chạy từ lần truyền dữ
  liệu kế tiếp.
- Tạo token và chỉnh quota trong bảng điều khiển cần kho SQLite
  (`--db`). Với tệp token JSON cũ, bảng điều khiển vẫn xem được,
  nhưng tạo/chỉnh phải dùng CLI hoặc chuyển sang `--db` bằng
  `store import-legacy`.

Phân quyền bốn vai viewer/operator/admin/owner áp dụng phía máy chủ
trên mọi route (mật khẩu quản trị ở trên là owner gốc; người dùng
thêm cần `--db`): ma trận route × vai, giới hạn sở hữu token của
operator và nhật ký theo người dùng ở [rbac.md](rbac.md).

Đổi mật khẩu quản trị ngay trong màn hình Tổng quan; đổi xong mọi
phiên hiện tại bị đăng xuất. Quên mật khẩu thì chạy lại
`admin set-password` trên máy chủ rồi khởi động lại broker.

## Metrics và health

Trên cùng cổng quản trị:

| Đường dẫn | Nội dung |
|---|---|
| `GET /metrics` | Số liệu tổng hợp dạng text: phiên/stream, byte theo hướng và giao thức, lỗi xác thực theo lý do tổng hợp, số tài khoản quota theo trạng thái, độ trễ. Nhãn chỉ lấy từ tập cố định — không có slug, token, địa chỉ IP hay tên khách. |
| `GET /healthz` | Sống hay không: 200 khi tiến trình đang chạy/đang tắt dần, 503 khi đã dừng hoặc lỗi. |
| `GET /readyz` | Sẵn sàng nhận tunnel hay chưa: 200 khi đang chạy và các kiểm tra trọng yếu đạt hoặc cảnh báo, 503 nếu chưa. |

Thân JSON của health chỉ chứa tên kiểm tra cố định và trạng thái.
`/metrics` cho phép scrape không đăng nhập từ loopback (cấu hình mặc
định); từ địa chỉ khác phải có phiên quản trị. Không bao giờ mở cổng
quản trị ra Internet dạng HTTP thường — broker từ chối khởi động.

Một số kiểm tra (hạn chứng chỉ, lệch đồng hồ, dung lượng đĩa) hiện
báo **cảnh báo** vì broker chưa tự đo các giá trị đó; màn hình
Nhật ký / Doctor nói rõ hạng mục nào và việc cần làm tiếp theo, thay
vì báo "đạt" giả. Hạn mức quota là cảnh báo tư vấn: một khách cạn
quota không làm broker mất sẵn sàng cho các khách khác.

## Nhật ký

Màn hình Nhật ký / Doctor hiển thị sự kiện quản trị gần nhất (đăng
nhập, tạo/xoay/thu hồi token, chỉnh quota, mở/đóng phiên). Nhật ký
không chứa token gốc, mật khẩu, slug/tenant/session id hay nội dung
tunnel; chi tiết được lọc bỏ dạng token/hash/IP/danh tính trước khi
ghi. Audit được giữ mặc định **90 ngày** rồi tự prune (cấu hình
`serve --audit-retention-days`, xem `docs/token-quota.md` mục 5).
