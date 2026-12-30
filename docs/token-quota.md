# Tunnello — Token, quota và audit (Wave 3)

Tài liệu này mô tả lớp token/quota của broker Tunnello: kho SQLite,
giới hạn theo token, chống brute-force, xoay/thu hồi token và audit log.
Chỉ giới thiệu Tunnello; mọi số liệu dưới đây là hành vi của code hiện
tại, không phải cam kết thương mại.

## 1. Kho token SQLite (`--db`) và file JSON cũ (`--store`)

Broker có hai backend, chọn đúng một bằng `--db <sqlite>` hoặc
`--store <json>`; đưa cả hai hoặc không đưa cái nào đều bị từ chối.

- `--db`: kho SQLite (thư viện `rusqlite`, SQLite đóng gói kèm binary).
  File mode 600, WAL, `synchronous=FULL`, busy-timeout 5 giây. Chỉ lưu
  **hash SHA-256** của token, không bao giờ lưu token gốc.
- `--store`: file JSON của các wave trước, vẫn chạy nguyên vẹn
  (create/list/revoke/rotate/quota set/serve). Không có usage/audit
  bền trong JSON; muốn có thì chuyển sang `--db`.

Chuyển từ JSON sang SQLite không cần cấp lại token:

```sh
tunnello-broker store import-legacy --db tokens.db --from tokens.json
tunnello-broker serve --db tokens.db --base-domain example.com \
  --tls-cert cert.pem --tls-key key.pem
```

Import là all-or-nothing với record không hợp lệ (hash sai, scope rỗng,
slug reserved, cap bằng 0): một record hỏng thì không import gì cả và
lỗi nêu rõ record. Record trùng id/hash/slug đang active được bỏ qua và
đếm trong báo cáo, nên chạy lại import là idempotent. Token cũ xác thực
bình thường sau khi chuyển.

### Migration schema

Schema đánh phiên bản bằng `PRAGMA user_version`, **hiện tại v9**
(lab.9/lab.10 không migration; từng bước đối chiếu
[claim-register.md](claim-register.md)):

- v1: bảng `tokens` (id, hash, slug, scope, limits, expiry).
- v2: thêm `tenant`, `max_sessions`, `revoked_at`, bảng
  `usage_monthly`, `audit_log`, `slug_freezes`, unique index cho slug
  đang active.
- v3: tên miền riêng; v4: tài khoản hosted + báo cáo lạm dụng
  ([abuse.md](abuse.md)); v5: RBAC dashboard ([rbac.md](rbac.md));
  v6: cổng khách tự phục vụ; v7: DNSSEC; v8: MFA/xác minh email
  cổng khách; v9: passkey/WebAuthn cổng khách ([portal.md](portal.md)).

Trước khi migrate một DB đã có dữ liệu, broker ghi bản sao lưu nhất
quán cạnh DB (`<db>.bak-v<phiên-bản-cũ>-<unix>`, mode 600). Mỗi bước
migration chạy trong một transaction; nếu một bước lỗi, bản sao lưu
được khôi phục nguyên vẹn đè lên DB và lệnh mở kho trả lỗi — broker
không chạy trên schema migrate dở. DB có schema **mới hơn** bản build
hiểu sẽ bị từ chối mở, không tự hạ cấp.

Sao lưu thủ công: `tunnello-broker store backup --db tokens.db --to
tokens-backup.db` (từ chối ghi đè file đã có). Xem nhanh:
`tunnello-broker store info --db tokens.db`.

Dữ liệu DEMO phải nằm ở DB/file riêng (ví dụ `demo.db`), tách hẳn dữ
liệu thật; không dùng credential thật trong demo/test.

## 2. Token: scope, tenant, hết hạn, xoay, thu hồi

Mỗi token gồm: id, hash, slug cố định tuỳ chọn (không có thì slug ngẫu
nhiên mỗi phiên), **scope theo loại tunnel** (`http`, `tcp` — phiên xin
loại ngoài scope bị từ chối `quota_exceeded`), tenant tuỳ chọn (nhóm
sở hữu để dashboard/quota cách ly), hạn dùng tuỳ chọn, và các cap ở
mục 3. Token gốc chỉ hiện **một lần** khi tạo/xoay; không có flag nào
nhận token qua argv.

```sh
tunnello-broker token create --db tokens.db --slug demo-app \
  --scope http --tenant demo-a --ttl 30d \
  --bandwidth-bps 8000000 --monthly-bytes 1000000000 \
  --max-sessions 2 --max-streams 128
tunnello-broker token list --db tokens.db [--include-revoked] [--json]
tunnello-broker token rotate --db tokens.db <id-or-hash>
tunnello-broker token revoke --db tokens.db <id-or-hash>
```

- **Rotate**: đổi secret tại chỗ — giữ nguyên id, slug, scope, quota và
  lịch sử usage; secret cũ bị từ chối ngay, phiên đang chạy của token
  bị đóng khi broker reload kho (vòng poll 0,5 giây của `serve`), hoặc
  ngay lập tức khi gọi qua API `BrokerHandle::rotate_token`.
- **Revoke**: xoá mềm (`revoked_at`) trong DB để giữ usage/audit; token
  đã revoke không xác thực được nữa (401 đồng nhất như token sai),
  phiên đang chạy bị đóng khi reload/qua handle, slug cố định vào thời
  gian đóng băng (mặc định 30 ngày) trước khi cấp cho token khác.
- **Hết hạn**: token quá hạn bị từ chối 401 đồng nhất và phiên đang
  chạy bị đóng đúng lúc hết hạn.

## 3. Quota theo token (đo thật ở broker)

Mọi cap đều tính **gộp theo token, trên mọi phiên đồng thời của token
đó** — đây là điểm vá so với Wave 2 (bucket băng thông từng phiên).
Tenant này cạn quota không ảnh hưởng tenant khác; chỉ các cap toàn
broker (tổng số phiên, tổng kết nối public) là dùng chung để chặn tải.

| Cap | Ý nghĩa | Khi vượt |
|---|---|---|
| `bandwidth_bps` | Tốc độ payload `Data` hai chiều gộp, một token-bucket duy nhất cho token | Bóp tốc độ (throttle), không rớt dữ liệu |
| `monthly_bytes` | Tổng payload `Data` hai chiều trong **tháng lịch UTC** | Đóng phiên `quota_exceeded`; phiên mới bị từ chối ngay ở Hello |
| `max_sessions` | Số phiên đồng thời của token | Phiên mới bị từ chối ở Hello |
| `max_streams` | Số stream đồng thời gộp mọi phiên của token | Kết nối public mới bị đóng, không mở stream |
| `max_tunnels` | Số tunnel (http+tcp+udp) mỗi phiên | Hello bị từ chối |

Trần hiệu dụng của một phiên là giá trị **hẹp hơn** giữa cap của token
và trần phía broker (`serve --max-tunnels-per-session <n>`, mặc định
2, chấp nhận 1..=16; 0 không bao giờ là unlimited, cờ trùng/gõ sai —
kể cả `--max-tunnels` của token đặt nhầm vào `serve` — đều từ chối
khởi động). Một phiên mở cả HTTP+TCP+UDP cần **cả hai** cùng ≥ 3:
nâng riêng token lên 5 mà broker vẫn mặc định 2 thì Hello vẫn bị
`quota_exceeded` (phát hiện demo 2026-12-29, vá lab.20 lane A).

Quy ước fail-closed: `None` = không đặt cap (CLI viết `0` để nói rõ
"unlimited", lưu thành `None`); cap lưu trữ bằng 0 là **không hợp lệ**
và bị từ chối ở validate, không bao giờ hiểu thành unlimited.

### Meter tháng (UTC)

Usage lưu theo khoá kỳ `YYYY-MM` theo **UTC**; kỳ mới bắt đầu 00:00 UTC
ngày 1 hằng tháng, meter tự reset vì sang dòng kỳ mới — lịch sử tháng
cũ không bị xoá. Khi token có cap tháng, mỗi lần charge đều ghi xuyên
xuống SQLite trước khi tiếp tục, nên crash/restart không hồi sinh quota
đã tiêu. Không có cap tháng thì ghi theo lô (mỗi 256 KiB và khi đóng
phiên) để đo cho dashboard. Lỗi ghi/đọc usage được xử lý như quota đã
cạn (đóng phiên/từ chối phiên), không bao giờ thành unlimited.

`quota set` hạ cap tháng xuống dưới mức đã dùng sẽ đóng phiên đang
chạy ở lần charge kế tiếp sau khi broker reload; cap băng thông/stream
mới cũng áp cho phiên đang chạy, cap phiên áp cho phiên mới.

```sh
tunnello-broker quota show --db tokens.db [--token <id>] [--json]
tunnello-broker quota set --db tokens.db <id-or-hash> \
  [--bandwidth-bps <n>] [--monthly-bytes <n>] [--max-sessions <n>] \
  [--max-streams <n>] [--max-tunnels <n>]
```

## 4. Chống brute-force xác thực

Xác thực ở bước nâng cấp WebSocket được bảo vệ hai lớp, trả lời đồng
nhất (không lộ token có tồn tại/đã hết hạn/đã revoke hay không):

- Theo cặp (IP nguồn, tiền tố hash của credential được trình): 5 lần
  sai trong 60 giây thì khoá cặp đó 30 giây, nhân đôi mỗi lần khoá tiếp
  theo, tối đa 900 giây.
- Theo IP nguồn gộp: 30 lần sai trong 60 giây thì khoá nguồn (đổi
  credential đoán liên tục vẫn bị chặn).

Khi bị khoá, mọi yêu cầu của khoá đó nhận 429 đồng nhất; khi chưa khoá,
mọi thất bại xác thực nhận 401 đồng nhất. Đăng nhập đúng xoá bộ đếm của
cặp (nguồn, credential) nhưng không xoá bộ đếm gộp của nguồn. Chỉ sự
kiện **bắt đầu khoá** mới ghi audit, để kẻ tấn công không bơm phồng
audit log. Chính sách chỉnh được qua `BrokerConfig.auth_policy`.

## 5. Audit log

Bảng `audit_log` ghi: tạo/xoay/thu hồi token, `quota_set` (chỉ tên
trường), import legacy, mở/đóng phiên, từ chối quota, bắt đầu khoá
brute-force, đăng nhập/đăng xuất/đổi mật khẩu quản trị. Mỗi dòng chỉ
gồm thời gian, tên sự kiện, **token id** (khi liên quan) và chi tiết
không danh tính: chi tiết được **redact trước khi ghi** — chuỗi dạng
token gốc, hash hex 64 ký tự (chỉ giữ tiền tố 8 ký tự), địa chỉ IP và
giá trị của khoá danh tính (`slug=`/`tenant=`/`session_id=`/
`hostname=`) đều bị thay bằng nhãn redacted, kể cả khi caller lỡ
truyền vào. Log phiên của broker cũng không in slug, session id,
token id hay IP nguồn — chỉ loại tunnel. Audit không chứa nội dung
tunnel. Đây không phải tuyên bố "no-log": audit là metadata vận hành
của operator, có thời gian lưu giữ rõ ràng như dưới đây.

**Retention (mặc định 90 ngày):** dòng audit cũ hơn thời gian lưu giữ
bị xoá (chỉ bảng `audit_log`; token/usage/slug freeze không bị đụng).
Cấu hình bằng `serve --audit-retention-days <n>` (mặc định 90, chấp
nhận 1..=3650, không có giá trị "giữ mãi mãi"; giá trị ngoài khoảng
bị từ chối và không xoá gì). Broker prune lúc khởi động và mỗi ngày
khi đang chạy; prune thủ công ngay bằng lệnh dưới. Operator cần giữ
lâu hơn vì chính sách riêng thì đặt số ngày lớn tường minh và tự chịu
trách nhiệm chính sách đó.

```sh
tunnello-broker audit list --db tokens.db [--limit 50] [--json]
tunnello-broker audit prune --db tokens.db [--retention-days 90]
```

## 6. API cho dashboard/control plane

Dashboard dùng trực tiếp các type public của crate `tunnello-broker`
(không cần đọc SQLite bằng SQL riêng):

- `TokenStore::open(path)` / `open_in_memory()` — mở kho, tự migrate.
- `create_token(NewToken) -> (TokenRecord, Token)` — token gốc một lần.
- `list_tokens(include_revoked)`, `get_token(id_or_hash)`.
- `revoke_token(id_or_hash)`, `rotate_token(id_or_hash) -> Option<Token>`.
- `update_quota(id_or_hash, &QuotaUpdate)` — `Some(None)` xoá cap,
  `Some(Some(n))` đặt cap, `None` giữ nguyên.
- `usage(token_id, period)`, `list_usage(period)`, `utc_period(unix)`.
- `list_audit(limit)`, `audit(event, token_id, detail)` (tự redact),
  `prune_audit(retention_days, now_unix)` (mặc định
  `DEFAULT_AUDIT_RETENTION_DAYS = 90`).
- `import_legacy_json(path)`, `backup_to(path)`, `schema_version()`.
- `BrokerHandle::quota_snapshot(token_id)` /
  `quota_snapshots()` — phiên/stream đang chạy, byte đã charge vào
  bucket, meter tháng hiện tại, các cap; `TokenQuotaSnapshot` serialize
  được sang JSON.
- `BrokerHandle::revoke_token` / `rotate_token` — đóng phiên ngay.
- `BrokerHandle::replace_tokens(records)` — nạp lại tập token (đóng
  phiên của token biến mất/hết hạn/revoke/đổi hash) và refresh quota
  runtime cho phiên đang chạy.

`TokenRecord` có thêm `tenant`, `max_sessions`, `revoked_at`,
`created_at` (đều tuỳ chọn, JSON cũ đọc được nguyên vẹn). Code dựng
`TokenRecord` bằng struct literal cần thêm `..TokenRecord::default()`,
hoặc dùng `create_token_record` / `TokenStore::create_token`.

## 7. Giới hạn đã biết / chưa chứng minh

- Quota runtime (bucket, đếm phiên/stream) nằm trong **một tiến trình
  broker**. Hai broker cùng dùng một DB sẽ chia sẻ meter tháng đã ghi,
  nhưng cap băng thông/phiên/stream tính riêng từng tiến trình —
  chạy nhiều broker cho cùng một token chưa phải cấu hình được hỗ trợ.
- Meter chỉ đếm payload `Data`; overhead TLS/WebSocket/control frame
  không tính vào quota.
- Reload kho của `serve` là poll 0,5 giây: revoke/rotate qua CLI đóng
  phiên trong tối đa một chu kỳ poll, không phải tức thì tuyệt đối
  (qua `BrokerHandle` thì ngay). Riêng xác thực: token vừa tạo/xoay
  bằng CLI dùng được ngay qua snapshot reader read-only trên WAL
  (trừ snapshot không đọc được: một 401 đồng nhất + reload nền,
  retry/poll kế bắt kịp — SQLite BUSY/in-memory/không mở được
  reader) — khi xác thực
  trượt, broker nạp lại kho một lần nếu kho đã đổi kể từ lần nạp
  trước (chặn theo phiên bản
  kho + một luồng duy nhất, đoán token hàng loạt không ép được
  broker đọc kho liên tục; kho hỏng thì giữ tập cũ và thử lại có
  giãn cách). Token tìm thấy sau nạp lại không bị tính là một lần
  xác thực thất bại của bộ chống brute-force; token sai vẫn 401 và
  vẫn bị khoá như cũ. Cờ lạ hoặc cờ lặp (trừ các cờ lặp được ghi
  trong `--help`) bị từ chối ở mọi lệnh broker, trước mọi tác dụng
  phụ.
- Chưa có giao diện dashboard trong track này; mục 6 là hợp đồng API
  để track dashboard nối vào.
