# Cổng khách hàng tự phục vụ (lab.5 + email/MFA lab.6 + passkey lab.7, staging)

Cổng khách hàng là bề mặt thứ hai trên cùng listener của dashboard,
tại `/portal`, **tách quyền quản trị tuyệt đối**: khách tự đăng ký,
đăng nhập, tạo/thu hồi token có phạm vi của mình, xem quota, đăng ký
tên miền riêng và gửi báo cáo lạm dụng — không có bất kỳ quyền admin
nào. Lab.6 thêm xác minh email + đặt lại mật khẩu với **thư mock
tuyệt đối** (không SMTP thật, không credential, không gửi đi đâu)
và MFA TOTP cho khách; lab.7 thêm passkey (WebAuthn) làm yếu tố thứ
hai thay thế mã TOTP cho khách đã bật MFA. Đây là bản staging:
**chưa thu tiền, chưa phải phát hành thương mại**. Passkey đã thử
trên **trình duyệt Chromium thật (headless) với virtual
authenticator qua CDP** trên staging loopback (lab.8, xem mục
passkey), nhưng **chưa thử thiết bị thật** (platform/synced
passkey, khoá bảo mật, Android/iOS).

## Bật cổng (mặc định tắt)

```bash
tunnello-broker admin portal-mfa-keygen --portal-mfa-key-file portal-mfa.key
tunnello-broker serve --db broker.db \
  --admin-bind 127.0.0.1:8081 --admin-password-file admin.hash \
  --portal --portal-mfa-key-file portal-mfa.key \
  --portal-mail-outbox ./portal-mail-outbox
```

- `--portal` cần dashboard (`--admin-bind` + `--admin-password-file`)
  và `--db`; thiếu dashboard thì `serve` từ chối khởi động thay vì
  lặng lẽ bỏ qua. Không có `--db` thì mọi route `/portal*` trả 503.
- `--portal-mfa-key-file` (lab.6) là khoá mã hoá bí mật TOTP của
  khách: tạo một lần bằng `admin portal-mfa-keygen` (mode 600,
  không ghi đè), sao lưu offline như khoá TOTP admin — mất khoá là
  khách đã bật MFA không đăng nhập được. Không cấu hình khoá thì
  cổng vẫn chạy nhưng không bật được MFA, và khách đã bật MFA bị
  từ chối đăng nhập 503 (fail-closed, không hạ xuống một yếu tố).
- `--portal-mail-outbox <dir>` (chỉ hợp lệ cùng `--portal`): thư
  xác minh/đặt lại là **mock** — broker không có SMTP client hay
  credential nào, không thư nào rời khỏi máy. Mặc định thư chỉ được
  giữ trong bộ nhớ (tối đa 100 thư gần nhất); có outbox thì mỗi thư
  thêm một file `.eml` quyền 0600 trong thư mục 0700 đó để nhà vận
  hành staging đọc/chuyển tay. File chứa link dùng một lần nên phải
  coi như bí mật và xoá sau khi dùng.
- `--portal-webauthn-rp-id <domain>` + `--portal-webauthn-origin
  <https://host>` (lab.7, phải đi cặp và cùng `--portal`): khoá
  relying party của passkey. Origin phải là https (http chỉ cho
  `localhost` khi staging dev), RP ID phải là host của origin hoặc
  hậu tố miền của nó; cấu hình sai thì broker từ chối khởi động.
  Giá trị **không bao giờ** suy từ header `Host`/`Origin` của yêu
  cầu. Không cấu hình thì route passkey trả 503 và TOTP vẫn là yếu
  tố thứ hai duy nhất (không hạ xuống một yếu tố).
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
  Đăng ký bắt buộc email (chuẩn hoá chữ thường, mỗi email một tài
  khoản); khách cũ trước lab.6 chưa có email vẫn đăng nhập được và
  thêm email ở trang Tổng quan.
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

## Xác minh email / đặt lại mật khẩu (lab.6, thư mock)

- Token xác minh (hạn 12 giờ) và token đặt lại mật khẩu (hạn 30
  phút): ngẫu nhiên 256-bit, máy chủ chỉ lưu băm SHA-256, dùng một
  lần, cấp mới thì link cũ cùng loại chết ngay. Link không tự tiêu
  thụ khi mở (GET chỉ hiện trang xác nhận, chống trình quét thư
  bấm trước); thao tác thật là POST kèm CSRF. Mọi lỗi token (không
  tồn tại/hết hạn/đã dùng/sai loại) đều một thông báo chung.
- Đặt lại mật khẩu chỉ gửi tới email **đã xác minh**: kẻ đăng ký
  bằng email của người khác không thể dùng hộp thư đó để chiếm tài
  khoản, và đăng ký trùng tên/email không gửi thư nào (chống dò tài
  khoản + chống dội thư). Trang "quên mật khẩu" trả lời **y hệt**
  cho email có thật, không tồn tại, chưa xác minh, bị khoá, sai định
  dạng hay đã chạm giới hạn tốc độ.
- Đặt lại thành công thu hồi **mọi** phiên đăng nhập cổng khách
  hiện tại (tăng thế hệ phiên) và huỷ mọi link email còn lại; MFA
  đã bật vẫn giữ nguyên (thư không bỏ qua được lớp thứ hai). Đổi
  email phải xác minh lại, huỷ link đã gửi tới địa chỉ cũ và cần mã
  MFA mới (step-up) nếu khách đã bật MFA. Khách bị disable thì link
  còn lại chết và không cấp mới được.
- Giới hạn tốc độ thư: tối đa 3 thư/giờ/hộp thư (dùng chung cho
  đăng ký/quên mật khẩu/gửi lại/đổi email), 5 yêu cầu quên mật khẩu/giờ/địa
  chỉ nguồn, 3 lần gửi lại/đổi email/giờ/khách, 20 lần nộp
  token/giờ/địa chỉ nguồn. Vượt giới hạn vẫn nhận phản hồi chung,
  chỉ là không có thư nào được cấp.
- Đăng nhập chưa bị chặn theo trạng thái xác minh trong lúc thư còn
  là mock (chặn sẽ khoá khách staging mà không có thư thật để bấm);
  cổng hiện cảnh báo chưa xác minh ở mọi trang. Bật chặn đăng nhập
  là quyết định thương mại khi có SMTP thật.
- Audit chỉ ghi sự kiện (`portal_email_verified`,
  `portal_password_reset`, …) — không token, không email đầy đủ,
  không tên khách.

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
| Thư xác minh/đặt lại | 3/giờ/hộp thư |
| Link xác minh / đặt lại | 12 giờ / 30 phút, dùng một lần |

Token hiện **một lần duy nhất** khi tạo. Tên miền riêng gắn vào
token HTTP của chính khách, xác minh sở hữu bằng bản ghi TXT/CNAME
tại `_tunnello-verify` như luồng admin (xem `docs/custom-domain.md`);
chỉ tên miền đã xác minh mới định tuyến. Cổng khách không có ACME:
chứng chỉ thật vẫn là việc của nhà vận hành/tier thương mại.

Tài khoản bị nhà vận hành khoá (suspend) thì token ngừng hoạt động,
khách vẫn đăng nhập xem được quota/trạng thái và gửi báo cáo, nhưng
không tạo được token/tên miền mới. Khách bị khoá đăng nhập (disable)
thì phiên hiện tại chết ở yêu cầu kế tiếp.

## Xác thực hai lớp TOTP cho khách (lab.6)

- Khách tự bật tại `/portal/security`: nhập lại mật khẩu để bắt
  đầu, thêm mã bí mật/`otpauth://` vào ứng dụng xác thực (hiện một
  lần, chờ xác nhận tối đa 10 phút), nhập mã 6 số để xác nhận.
  Xác nhận xong hiện **10 mã khôi phục dùng một lần** (chỉ hiện một
  lần; máy chủ chỉ lưu băm muối SHA-256).
- Bí mật TOTP lưu dạng mã hoá AES-256-GCM dưới khoá người vận hành
  (AAD gắn `username + account_id`: chép hàng sang tenant khác
  không giải mã được), tách hẳn TOTP admin. Schema v8 thêm
  `portal_mfa` + `portal_mfa_recovery` + cột email/`portal_email_tokens`.
- Đăng nhập khi đã bật MFA: mật khẩu đúng chỉ tạo phiên chờ 5 phút
  vào được đúng trang thử thách + đăng xuất; mã đúng mới xoay sang
  phiên đầy đủ. Mã đã dùng (kể cả mã xác nhận bật) không dùng lại
  được, trạng thái chống replay + khoá brute-force (5 lần sai →
  khoá lũy tiến 60 giây nhân đôi, tối đa 1 giờ) lưu trong DB nên
  qua restart vẫn giữ. Thất bại MFA cũng tính vào khoá đăng nhập
  theo địa chỉ/tên (cùng hình dạng khoá theo IP như sai mật khẩu,
  kể cả sau NAT dùng chung); bắt đầu bật MFA tối đa 5 lần/giờ/khách.
- Thao tác nhạy cảm (tạo/thu hồi token, tên miền, đổi email) cần mã xác thực
  trong 10 phút gần nhất (step-up tại `/portal/mfa/step-up`, đích
  quay lại theo allowlist). Tắt MFA và tạo lại mã khôi phục cần
  **mật khẩu + mã xác thực/mã khôi phục**; tạo lại làm mọi mã cũ
  hết hiệu lực. Bật/tắt/tạo lại đều đăng xuất mọi phiên khác.
- Mọi thao tác MFA khoá theo `(username, account_id)` lấy từ
  phiên phía máy chủ; biểu mẫu không nêu tài khoản. Khách khác
  không xem/tắt/xác nhận được MFA của tenant khác.

## Passkey / WebAuthn (lab.7, staging)

Phạm vi hẹp, fail-closed — passkey là **yếu tố thứ hai thay thế**
cho khách **đã bật TOTP MFA**, không phải đăng nhập không mật khẩu
và không đứng một mình:

- Bật tại `/portal/security`: cần TOTP đang bật + nhập lại mật
  khẩu + lần xác thực gần nhất trong 10 phút (step-up). Tối đa 10
  passkey/khách. Thêm/thu hồi đều đăng xuất mọi phiên khác.
- Dùng thay mã 6 số tại thử thách đăng nhập và step-up. Mất thiết
  bị thì đường khôi phục vẫn là ứng dụng TOTP/mã khôi phục. Tắt
  TOTP sẽ **thu hồi mọi passkey**. Thu hồi từng passkey cần mật
  khẩu + step-up mới. Thu hồi **không phụ thuộc cấu hình
  webauthn** (lab.8): bỏ hai flag `--portal-webauthn-*` thì
  enrol/auth trả 503, nhưng trang Bảo mật vẫn liệt kê passkey đã
  đăng ký kèm nút thu hồi (không script ceremony) để chủ tài
  khoản thu hồi được, thay vì credential sống lại khi nhà vận
  hành cấu hình RP trở lại.
- Xác minh ceremony (challenge, origin, RP ID hash, user
  verification, chữ ký, bộ đếm chống clone) do thư viện
  `webauthn-rs` 0.6 (dự án Kanidm, thuần Rust, không OpenSSL) đảm
  nhiệm; không tự chế mật mã. Attestation conveyance `none`:
  không thu thập/khẳng định model authenticator.
- Challenge sống phía máy chủ, gắn một phiên, dùng một lần (huỷ
  sau lần finish bất kể kết quả), hết hạn 300 giây. Ceremony nằm
  trong bộ nhớ của **một** broker: restart (hoặc HA nhiều broker
  không chia sẻ ceremony) làm ceremony đang dở chết fail-closed
  (`no_ceremony`, phiên cũ cũng chết), người dùng bắt đầu lại
  ceremony mới — đã khoá bằng test hồi quy lab.8; chia sẻ
  ceremony qua HA vẫn chưa có. Credential lưu
  SQLite schema v9 (chỉ vật liệu khoá công khai), `credential_id`
  duy nhất toàn cục kể cả sau thu hồi, mọi thao tác khoá theo
  `(username, account_id)` từ phiên. User handle là UUID mờ lưu
  phía máy chủ, không phải tên khách.
- Trang có nút passkey mới nhúng script ceremony và nhận CSP riêng
  (`script-src 'unsafe-inline'; connect-src 'self'`); mọi trang
  khác giữ CSP không-script mặc định.
- **Bằng chứng trình duyệt (lab.8):** Google Chrome 157 headless
  trên staging loopback (`rp_id=localhost`,
  `origin=http://localhost:<port>`), virtual authenticator CDP
  (CTAP2, internal, UV) lái đúng UI cổng khách: đăng ký tài khoản
  DEMO → bật TOTP → enrol passkey → đăng xuất/đăng nhập thử thách
  bằng passkey → step-up bằng passkey, audit
  `portal_passkey_register` + `portal_login_mfa proof=passkey` +
  `portal_mfa_step_up proof=passkey`. Đây là trình duyệt thật với
  authenticator ảo, **không phải** thiết bị/platform passkey thật.
- **Chưa chứng minh:** thiết bị thật (platform passkey, khoá bảo
  mật, đồng bộ passkey, Android/iOS, cross-device), attestation
  model, đăng nhập không mật khẩu/discoverable credential, origin
  https miền thật. Test tự động dùng authenticator ảo ES256 ký
  thật qua đúng đường xác minh production (đăng ký, thử thách,
  step-up, replay, clone bộ đếm, sai origin, thiếu UV, cách ly
  tenant, thu hồi kể cả khi chưa cấu hình webauthn, ceremony qua
  restart, tắt TOTP).

## Chưa có / BLOCK giữ nguyên

- Chưa có SMTP thật (provider, credential, SPF/DKIM, xử lý bounce),
  gói cước/thanh toán, điều khoản/riêng tư cho khách thật: mở cổng
  cho khách thật cần quyết định thương mại + pháp lý riêng. Thư mock
  trong outbox chứa link bí mật — nhà vận hành phải bảo vệ/xoá như
  mật khẩu tạm. Chưa có QR code cho
  enrolment (nhập tay mã bí mật/`otpauth://`), passkey chưa thử
  thiết bị/trình duyệt thật, chưa có khôi phục MFA qua nhà vận hành
  (mất cả ứng dụng
  lẫn mã khôi phục = liên hệ nhà vận hành, quy trình thủ công).
- Audit cổng khách chỉ ghi route + trạng thái/sự kiện, không ghi tên
  khách, mã tài khoản, email, token hay giá trị biểu mẫu.
- Schema v7 → v8 (MFA + email/token băm) và v8 → v9 (passkey)
  dùng cùng cơ chế sao lưu trước migration + rollback như mọi bước
  trước; bản cũ mở DB mới hơn sẽ bị từ chối.
