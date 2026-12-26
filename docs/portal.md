# Cổng khách hàng tự phục vụ (lab.5, staging)

Cổng khách hàng là bề mặt thứ hai trên cùng listener của dashboard,
tại `/portal`, **tách quyền quản trị tuyệt đối**: khách tự đăng ký,
đăng nhập, tạo/thu hồi token có phạm vi của mình, xem quota, đăng ký
tên miền riêng và gửi báo cáo lạm dụng — không có bất kỳ quyền admin
nào. Đây là bản staging: **chưa thu tiền, chưa xác minh email, chưa
có đặt lại mật khẩu tự động, chưa phải phát hành thương mại**.

## Bật cổng (mặc định tắt)

```bash
tunnello-broker serve --db broker.db \
  --admin-bind 127.0.0.1:8081 --admin-password-file admin.hash \
  --portal
```

- `--portal` cần dashboard (`--admin-bind` + `--admin-password-file`)
  và `--db`; thiếu dashboard thì `serve` từ chối khởi động thay vì
  lặng lẽ bỏ qua. Không có `--db` thì mọi route `/portal*` trả 503.
- Không bật `--portal` thì `/portal*` trả 404 như mọi đường dẫn lạ.
  Đăng ký công khai là lựa chọn staging của người vận hành, không
  bao giờ tự xuất hiện trên bản cài sẵn có.
- Listener HTTP thường vẫn chỉ được bind loopback; bind ngoài cần
  TLS dashboard như trước (cookie tự thêm `Secure`).

## Tách quyền và cách ly tenant

- Tài khoản khách nằm ở bảng `portal_customers` (schema v6), không
  phải `dashboard_users`, không có vai RBAC. Cookie phiên riêng
  (`tunnello_portal`, `Path=/portal`, HttpOnly, SameSite=Strict);
  dispatcher admin không bao giờ đọc cookie này và ngược lại —
  phiên khách không vào được trang admin, phiên admin không vào
  được trang khách, thông tin đăng nhập khách không mở được
  dashboard.
- Mỗi khách sở hữu đúng một tài khoản hosted (đơn vị cách ly).
  Mọi danh sách/thao tác phía máy chủ đều lọc theo `account_id`
  lấy từ phiên phía máy chủ và kiểm lại trong store ở mỗi yêu cầu
  (khoá khách/đổi thế hệ phiên có hiệu lực ngay yêu cầu kế tiếp).
  Nêu mã token của tenant khác cho kết quả 404 y hệt mã không tồn
  tại: không IDOR, không dò tồn tại.
- Token khách tạo mang `account_id` của khách và
  `created_by = portal:<username>`; operator chỉ sửa được token
  mình tạo nên token khách nằm ngoài tầm operator (admin/owner vẫn
  quản được như mọi token).

## Đăng ký / đăng nhập

- Tên đăng nhập 3–32 ký tự `[a-z0-9._-]` (không dùng được tên dự
  trữ `owner`), mật khẩu tối thiểu 12 ký tự, chỉ lưu băm Argon2id.
- Chống dò tài khoản (enumeration): đăng ký trùng tên và đăng ký
  mới nhận **cùng một phản hồi** sau **cùng một lượng việc Argon2**,
  không tự đăng nhập; đăng nhập sai tên/mật khẩu/khách bị khoá đều
  một thông báo chung, tên không tồn tại vẫn verify Argon2 với băm
  giả để thời gian phản hồi không lộ.
- Giới hạn tốc độ: đăng ký tối đa 5 lần/giờ/địa chỉ nguồn; đăng
  nhập sai bị khoá lũy tiến theo địa chỉ **và** theo tên đăng nhập
  (cùng chính sách dashboard, sổ riêng — ngập cổng khách không khoá
  được đăng nhập admin; khoá theo tên chặn dò mật khẩu rải nhiều địa
  chỉ, đổi lại kẻ tấn công có thể khoá tạm nạn nhân trong cửa sổ
  khoá); báo cáo lạm dụng tối đa 5/ngày/khách; kiểm tra tên miền
  thủ công tối đa 20 lần/giờ/khách (chống dùng verify làm máy
  khuếch đại truy vấn DNS); tối đa 10 phiên sống/khách, phiên cũ
  nhất bị thu hồi khi vượt.
- Mọi thao tác Argon2 đi qua cổng giới hạn đồng thời dùng chung của
  dashboard (lab.4): tối đa 2 chạy + 4 chờ, quá thì 429 fail-closed,
  không tính là đăng nhập sai.
- Mọi POST cần CSRF: biểu mẫu công khai dùng cookie double-submit,
  sau đăng nhập dùng token gắn với phiên. Phiên xoay mới mỗi lần
  đăng nhập (chống fixation), hết hạn tuyệt đối như phiên admin.

## Hạn mức staging (hằng số, chưa phải gói cước)

| Hạn mức | Giá trị |
|---|---|
| Lưu lượng tháng/tài khoản | 10 GiB |
| Phiên đồng thời/tài khoản | 8 |
| Phiên đồng thời/token | 4 |
| Token đang hoạt động/khách | 10 |
| Báo cáo lạm dụng | 5/ngày/khách |
| Đăng ký | 5/giờ/địa chỉ |
| Kiểm tra tên miền thủ công | 20/giờ/khách |
| Phiên đăng nhập sống | 10/khách (cũ nhất bị thu hồi) |

Token hiện **một lần duy nhất** khi tạo. Tên miền riêng gắn vào
token HTTP của chính khách, xác minh sở hữu bằng bản ghi TXT/CNAME
tại `_tunnello-verify` như luồng admin (xem `docs/custom-domain.md`);
chỉ tên miền đã xác minh mới định tuyến. Cổng khách không có ACME:
chứng chỉ thật vẫn là việc của nhà vận hành/tier thương mại.

Tài khoản bị nhà vận hành khoá (suspend) thì token ngừng hoạt động,
khách vẫn đăng nhập xem được quota/trạng thái và gửi báo cáo, nhưng
không tạo được token/tên miền mới. Khách bị khoá đăng nhập (disable)
thì phiên hiện tại chết ở yêu cầu kế tiếp.

## Chưa có / BLOCK giữ nguyên

- Chưa xác minh email, đặt lại mật khẩu tự động, MFA cho khách,
  gói cước/thanh toán, điều khoản/riêng tư cho khách thật: mở cổng
  cho khách thật cần quyết định thương mại + pháp lý riêng.
- Audit cổng khách chỉ ghi route + trạng thái, không ghi tên khách,
  mã tài khoản hay giá trị biểu mẫu.
- Schema v5 → v6 dùng cùng cơ chế sao lưu trước migration + rollback
  như mọi bước trước; bản cũ mở DB v6 sẽ bị từ chối.
