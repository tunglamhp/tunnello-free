# Đăng nhập quản trị: SSO OIDC cơ bản + MFA TOTP

Wave 6 lane C. Tài liệu cho người vận hành broker. Mọi ví dụ dùng
tên miền `example.com` và dữ liệu DEMO.

## Phạm vi — lõi MIT và ranh giới gói thương mại

Lõi (MIT, tài liệu này) có **SSO cơ bản cho một người quản trị**:

- một nhà cung cấp đăng nhập OpenID Connect (OIDC), luồng
  authorization-code + PKCE (S256);
- danh sách cho phép theo `sub` — chỉ đúng tài khoản được liệt kê
  mới vào được, không phải "ai ở IdP này cũng vào được"; đăng nhập
  SSO thành công ánh xạ thành **chủ sở hữu bootstrap (owner)** của
  dashboard;
- MFA TOTP (ứng dụng xác thực) làm lớp thứ hai cho **owner** sau
  mật khẩu hoặc SSO;
- thu hồi phiên: nút "Đăng xuất mọi phiên" (owner thu hồi mọi tài
  khoản, vai khác chỉ thu hồi phiên của mình), đổi mật khẩu, đổi
  vai trò người dùng, và móc `revoke_all_admin_sessions()`.

**Không nằm trong lõi** (thuộc gói team/thương mại nếu làm): SAML,
SCIM cấp phát tài khoản, nhiều IdP cùng lúc, ánh xạ nhóm/vai trò/
tài khoản RBAC từ claim của IdP, MFA riêng cho từng người dùng
RBAC, chính sách theo đội/nhóm. Lõi không chứa code thương mại;
tính năng nâng cao phải nằm ở cây private và không được lọt vào
snapshot công khai (guard Wave 5).

## Bật MFA TOTP

```sh
# 1) Tạo secret (in URI otpauth:// đúng một lần — quét vào ứng dụng
#    xác thực ngay; URI chứa secret nên cẩn thận lịch sử terminal)
tunnello-broker admin totp-enroll --admin-totp-file /etc/tunnello/admin-totp.json

# 2) Chạy broker kèm tệp TOTP
tunnello-broker serve --db ... --admin-bind 127.0.0.1:8443 \
  --admin-password-file /etc/tunnello/admin-password.hash \
  --admin-totp-file /etc/tunnello/admin-totp.json
```

- Secret TOTP lưu **mã hoá AES-256-GCM** trong tệp `--admin-totp-file`;
  khoá mã hoá ở tệp riêng `<admin-totp-file>.key` (đổi bằng
  `--admin-totp-key-file`). Cả hai mode 600. Sao lưu cả hai cùng lúc
  với tệp mật khẩu; mất một trong hai là mất MFA.
- Mã TOTP dùng một lần: mã đã dùng (kể cả sau khi khởi động lại
  broker trong cùng cửa sổ 30 giây) bị từ chối. Chấp nhận lệch một
  bước 30 giây cho đồng hồ điện thoại.
- Đổi mật khẩu quản trị khi MFA đang bật cần thêm mã TOTP mới.
- Enroll lại cần `--force` (mục cũ trong ứng dụng xác thực sẽ chết).
- **Mất ứng dụng xác thực:** trên máy chủ, xoá (hoặc đổi tên) tệp
  `--admin-totp-file`, khởi động lại broker không kèm cờ TOTP, đăng
  nhập bằng mật khẩu rồi enroll lại. Ai có quyền ghi tệp trên máy
  chủ mới làm được việc này — đó là đường khôi phục có chủ đích.
- Tệp TOTP hỏng/khoá sai: broker **không khởi động** (fail-closed),
  không bao giờ âm thầm tắt MFA.

## Bật SSO OIDC

Đăng ký ở IdP một client dạng confidential (nếu IdP hỗ trợ) với:

- redirect URI đúng nguyên văn:
  `https://<dashboard>/login/oidc/callback`
- grant: authorization code; PKCE S256.
- scope: `openid` (broker chỉ cần `sub`, không xin profile/email).

Rồi chạy:

```sh
tunnello-broker serve --db ... --admin-bind ... \
  --admin-password-file /etc/tunnello/admin-password.hash \
  --admin-totp-file /etc/tunnello/admin-totp.json \
  --admin-oidc-issuer https://id.example.com/realms/main \
  --admin-oidc-client-id tunnello-admin \
  --admin-oidc-client-secret-file /etc/tunnello/oidc-client-secret \
  --admin-oidc-redirect-uri https://broker.example.com/login/oidc/callback \
  --admin-oidc-allowed-subject <sub-của-người-vận-hành>
```

- `--admin-oidc-allowed-subject` lặp lại được cho từng `sub` được
  phép; **bắt buộc ít nhất một** — thiếu là broker từ chối khởi
  động. Lấy `sub` từ trang quản trị của IdP (mã định danh ổn định
  của tài khoản, không phải email — email đổi được).
- Client secret đọc từ tệp (mode 600), không bao giờ qua argv.
  Bỏ `--admin-oidc-client-secret-file` thì là public client, vẫn
  PKCE bắt buộc và IdP phải công bố hỗ trợ S256 trong discovery.
- Issuer và mọi endpoint của IdP phải là HTTPS. TLS kiểm chứng
  bằng kho CA của hệ điều hành; IdP nội bộ dùng CA riêng thì thêm
  `--admin-oidc-ca-file <ca.pem>` (tệp này thay kho CA hệ thống
  cho riêng kết nối tới IdP).
- Broker kiểm tra ID token đầy đủ: chữ ký RS256/ES256 theo JWKS
  của IdP (thuật toán `none`/`HS*` bị từ chối), `iss` khớp issuer
  đã cấu hình, `aud`/`azp` đúng client này, `exp`/`iat`/`nbf`
  trong cửa sổ (lệch đồng hồ cho phép 60 giây), `nonce` khớp
  luồng, `sub` nằm trong danh sách cho phép. `state` dùng một lần,
  hết hạn 10 phút, và luồng gắn với trình duyệt đã bắt đầu nó.
- Access token IdP cấp bị bỏ ngay, không lưu/không ghi log. Nhật ký
  chỉ ghi `via=oidc` và mã lý do khi thất bại, không ghi `sub`.
- Đăng nhập bằng mật khẩu vẫn còn (đường dự phòng khi IdP hỏng).
  Muốn chỉ-SSO thì đặt mật khẩu quản trị thật dài ngẫu nhiên và cất
  ở két mật khẩu; lõi không có cờ tắt mật khẩu.
- Dashboard sau reverse-proxy TLS: redirect URI phải là địa chỉ
  công khai người dùng thấy, và bật `--admin-secure-cookie`.

## Thu hồi phiên

- **Đăng xuất mọi phiên** (trang Tổng quan): owner thu hồi mọi
  phiên của mọi tài khoản trên mọi thiết bị; vai khác chỉ thu hồi
  phiên của chính mình. Phiên đang bấm cũng chết.
- **Đổi mật khẩu:** owner đổi mật khẩu thu hồi mọi phiên; người
  dùng RBAC đổi mật khẩu thu hồi phiên của chính họ. Admin đặt lại
  mật khẩu/khoá người dùng cũng thu hồi phiên của người đó.
- **Đổi vai trò người dùng:** phiên của người đó bị thu hồi ngay,
  họ đăng nhập lại dưới vai mới (không mang phiên cũ qua thay đổi
  quyền). Code ngoài dashboard đổi quyền phải gọi
  `BrokerHandle::revoke_all_admin_sessions()`.
- Phiên chờ MFA (đã qua lớp một, chưa nhập TOTP) chỉ mở được form
  MFA, sống 5 phút, và cũng bị thu hồi cùng mọi phiên khác.

## Giới hạn đã biết

- Chưa kiểm chứng với IdP thật (Keycloak/Authentik/Google/Microsoft)
  — bằng chứng hiện tại là mock IdP local trong test, gồm cả
  HTTPS với CA riêng. Trước khi dùng thật cần một vòng thử với IdP
  của người vận hành.
- Một IdP, một (hoặc vài) `sub` ánh xạ thành owner; chưa ánh xạ
  SSO vào từng tài khoản RBAC và chưa có MFA cho từng người dùng
  RBAC (gói team).
- Không có mã khôi phục MFA (recovery code) trong lõi; đường khôi
  phục là quyền truy cập máy chủ như trên.
- Đồng hồ broker lệch quá 60 giây so với IdP sẽ làm SSO/TOTP lỗi;
  giữ NTP đúng giờ.
