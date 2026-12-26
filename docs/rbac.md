# Tunnello — Phân quyền dashboard/API (RBAC)

Bảng điều khiển quản trị có bốn vai, thứ tự quyền tăng dần:
**viewer** (chỉ xem) < **operator** (vận hành hằng ngày trên token
của mình) < **admin** (tài khoản hosted, gỡ bỏ lạm dụng, quản trị
người dùng viewer/operator) < **owner** (toàn quyền, gồm quản trị
admin/owner).

Kiểm quyền nằm **phía máy chủ trên mọi route**, theo một ma trận duy
nhất `ROUTE_POLICY` trong `crates/tunnello-broker/src/rbac.rs` — bộ
điều phối tra ma trận trước khi chạy bất kỳ handler nào, và test
`tests/rbac.rs` chạy mọi route × mọi vai trên broker thật. Vai chỉ
lấy từ phiên phía máy chủ (với người dùng trong kho, vai/trạng thái
khoá được đọc lại từ kho ở **mỗi** yêu cầu, nên hạ vai/khoá có hiệu
lực ngay, không chờ đăng nhập lại). Vai **không bao giờ** lấy từ
tham số biểu mẫu, query, cookie hay header — thêm `role=owner` vào
yêu cầu không đổi được gì và lần thử bị ghi nhật ký `rbac_denied`.

## Tài khoản

- Mật khẩu quản trị trong tệp (`--admin-password-file`, Argon2id)
  là tài khoản **owner** gốc, tên đăng nhập `owner` (để trống tên
  đăng nhập cũng là owner). Owner gốc luôn tồn tại, kể cả khi chưa
  có kho SQLite, để người vận hành không tự khoá mình ngoài hệ
  thống. Tên `owner` được giữ riêng: người dùng trong kho không
  dùng được tên này.
- Người dùng thêm nằm trong kho SQLite (`--db`, bảng
  `dashboard_users`, schema v5), mật khẩu chỉ lưu băm Argon2id.
  Tên đăng nhập: 3–32 ký tự `[a-z0-9._-]`. Không có kho SQLite thì
  chỉ owner gốc đăng nhập được.
- Đăng nhập sai/khoá/người dùng không tồn tại đều trả cùng một
  thông báo và cùng chi phí Argon2; khoá tạm theo địa chỉ nguồn như
  trước. Mọi vai tự đổi được mật khẩu **của mình** (cần mật khẩu
  hiện tại); đổi xong phiên của chính tài khoản đó bị đăng xuất
  (owner gốc đổi thì mọi phiên bị đăng xuất như trước RBAC).

Tạo/quản trị người dùng bằng CLI trên máy chủ (mật khẩu đọc từ
stdin, không qua dòng lệnh) hoặc thẻ "Người dùng và vai" trên màn
Tổng quan (admin trở lên mới thấy; máy chủ vẫn kiểm quyền khi gửi):

```sh
tunnello-broker admin user-add --db /var/lib/tunnello/tunnello.db operator1 --role operator
tunnello-broker admin user-list --db /var/lib/tunnello/tunnello.db
tunnello-broker admin user-role --db /var/lib/tunnello/tunnello.db operator1 --role viewer
tunnello-broker admin user-disable --db /var/lib/tunnello/tunnello.db operator1
tunnello-broker admin user-enable --db /var/lib/tunnello/tunnello.db operator1
tunnello-broker admin user-password --db /var/lib/tunnello/tunnello.db operator1
```

CLI chạy trên máy chủ là ranh giới tin cậy cao nhất (nó sửa được cả
tệp mật khẩu owner) nên không bị giới hạn vai; mọi thay đổi qua CLI
đều vào nhật ký với người thực hiện `cli`.

## Ma trận route × vai

"✓" = vai được phép (vai cao hơn gồm quyền vai thấp hơn). Route
không có trong ma trận trả 404/405, không chạy handler.

| Route | Công khai | viewer | operator | admin | owner |
|---|:-:|:-:|:-:|:-:|:-:|
| `GET /healthz`, `GET /readyz` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `GET /login`, `POST /login` | ✓ | ✓ | ✓ | ✓ | ✓ |
| `GET /metrics` | loopback* | ✓ | ✓ | ✓ | ✓ |
| `GET /`, `/overview`, `/tunnels`, `/tokens`, `/domains`, `/quota`, `/abuse`, `/logs` | | ✓ | ✓ | ✓ | ✓ |
| `POST /logout`, `POST /password/change` (của mình) | | ✓ | ✓ | ✓ | ✓ |
| `POST /tokens/create` | | | ✓ | ✓ | ✓ |
| `POST /tokens/revoke`, `/tokens/rotate`, `/quota/set` | | | ✓† | ✓ | ✓ |
| `POST /domains/create`, `/domains/verify`, `/domains/revoke`, `/domains/acme-begin`, `/domains/acme-complete` | | | ✓† | ✓ | ✓ |
| `POST /abuse/report`, `/abuse/dismiss` | | | ✓ | ✓ | ✓ |
| `POST /accounts/create`, `/accounts/suspend`, `/accounts/reactivate` | | | | ✓ | ✓ |
| `POST /abuse/takedown` | | | | ✓ | ✓ |
| `POST /users/create`, `/users/role`, `/users/disable`, `/users/password` | | | | ✓‡ | ✓ |

\* `/metrics` cho scrape không đăng nhập từ loopback như trước RBAC;
từ địa chỉ khác cần phiên viewer trở lên.

† **Sở hữu token (chống IDOR):** operator chỉ sửa/thu hồi/xoay/chỉnh
quota/gắn tên miền cho token **do chính mình tạo** (`created_by`).
Token của owner, của operator khác, và token cũ/CLI
(`created_by` trống) đều bị chặn 403 — kể cả khi biết đúng mã token.
Token không tồn tại cũng trả 403 y hệt, nên không dò được mã nào có
thật. Admin/owner không bị giới hạn này.

‡ **Giới hạn quản trị người dùng:** admin chỉ tạo/đổi vai/khoá/đặt
lại mật khẩu cho người dùng viewer/operator và chỉ gán vai
viewer/operator. Chỉ owner quản trị được admin/owner. Không ai quản
trị chính mình qua các route `/users/*` (tự đổi mật khẩu ở
`/password/change`); vai hiện tại của người bị tác động luôn đọc từ
kho, không đọc từ yêu cầu.

## Nhật ký theo người dùng

Schema v5 thêm cột `actor` / `actor_role` vào `audit_log`. Đăng
nhập/đăng xuất/đổi mật khẩu, mọi thao tác POST trên dashboard
(`dashboard_action` kèm route + trạng thái kết quả), mọi lần bị chặn
quyền (`rbac_denied`), và mọi thay đổi người dùng đều ghi tên + vai
người thực hiện. Sự kiện hệ thống/CLI và dòng nhật ký trước v5 có
`actor` trống (hiển thị "hệ thống/CLI"). Màn Nhật ký có cột "Người
thực hiện"; `audit list` in thêm cột actor. Chi tiết vẫn được lọc
bỏ token/hash/IP/danh tính như trước.

## Migration schema v4 → v5

Bảng `dashboard_users` (gồm `session_generation`: đổi vai/khoá/đặt
lại mật khẩu tăng bộ đếm này và phiên cũ bị từ chối ở yêu cầu kế
tiếp, kể cả khi thay đổi đến từ CLI hoặc broker khác dùng chung
kho), cột `audit_log.actor/actor_role`, cột `tokens.created_by`. Cơ chế sẵn có áp dụng nguyên vẹn: sao lưu nhất
quán `<db>.bak-v4-<unix>` trước khi nâng cấp, mỗi bước một giao
dịch, lỗi bất kỳ thì khôi phục bản sao lưu và báo lỗi (không chạy
trên schema nửa vời); bản build cũ từ chối DB v5. Token cũ giữ
`created_by` trống và chạy như trước.

## Giới hạn đã biết

- Biểu mẫu trên các màn hình vẫn hiện cho viewer/operator dù vai
  không đủ; máy chủ chặn 403 kèm giải thích. Ẩn biểu mẫu theo vai
  là việc giao diện tiếp theo, không phải ranh giới bảo mật.
- SSO/OIDC + MFA TOTP cho owner ở `docs/sso.md` (chỉ ánh xạ owner,
  chưa thử IdP thật); chưa có API token riêng cho dashboard; phiên
  cookie + CSRF như trước.
- Sự kiện nội bộ của kho (ví dụ `token_create` từ CLI) chưa gắn
  actor ngoài thao tác dashboard/CLI quản trị người dùng.
