# Tunnello — Chống lạm dụng hosted (Wave 5 Track A)

Tài liệu này mô tả lớp chống lạm dụng của broker Tunnello khi một
người vận hành cấp tunnel cho nhiều khách trên cùng một broker:
tài khoản hosted, giới hạn tốc độ, quota tổng, chặn slug giả mạo,
báo cáo lạm dụng và gỡ bỏ (takedown), cảnh báo bất thường. Chỉ giới
thiệu Tunnello; đây là hành vi của code hiện tại, không phải cam kết
thương mại. Lõi vẫn là MIT và không chứa hệ thống thu phí.

## 1. Tài khoản hosted (account)

Tài khoản là đơn vị quota/cách ly phía trên token: một tài khoản có
nhiều token, và các hạn mức của tài khoản là **tổng cộng mọi token**
— cấp thêm token không nhân hạn mức lên được.

- Tạo tài khoản: `tunnello-broker account create --db tokens.db
  "<nhãn>" [--monthly-bytes N] [--max-sessions N]` hoặc màn
  **Chống lạm dụng** trên dashboard. Nhãn duy nhất không phân biệt
  hoa/thường; id dạng `acct-…` là khoá ổn định.
- Gắn token: `token create --account <id-hoặc-nhãn>`, trường
  `account_id` khi tạo token trên dashboard, hoặc
  `account assign --token <id> [--account <id>]` (bỏ `--account`
  để gỡ gắn). Token không gắn tài khoản hoạt động như trước.
- Hạn mức tài khoản: dung lượng tháng UTC tổng (cộng mọi token,
  nạp từ kho khi broker khởi động lại nên restart không hồi quota)
  và số phiên đồng thời tổng. Vượt hạn mức đóng phiên theo hướng
  fail-closed, giống quota theo token.
- Khoá tài khoản: `account suspend <id> --reason <mã>` hoặc nút
  trên dashboard. Mọi token của tài khoản ngừng xác thực (401
  thống nhất như token sai), phiên đang chạy bị đóng ngay khi thao
  tác qua dashboard/handle, hoặc trong một chu kỳ nạp lại kho
  (≤0,5 giây) khi thao tác bằng CLI. `account reactivate` mở lại.
- Tài khoản **không có mật khẩu riêng** trong lõi này: token vẫn là
  bí mật duy nhất, do người vận hành cấp/thu hồi. Cổng tự đăng ký /
  tự phục vụ cho khách chưa làm (BLOCK, xem mục 7).

Schema kho nâng từ v3 lên v4 (bảng `accounts`, `abuse_reports`,
cột `tokens.account_id`) bằng cùng cơ chế migration sẵn có: sao lưu
trước khi migrate (`<db>.bak-v3-<unix>`), lỗi thì khôi phục bản sao,
build cũ từ chối DB v4. Token cũ giữ `account_id` trống và chạy
nguyên vẹn.

## 2. Giới hạn tốc độ (rate-limit)

Năm bộ giới hạn cửa sổ trượt 60 giây, mặc định rộng rãi cho khách
sau NAT dùng chung; mọi bộ đều có **trần bộ nhớ cứng** 4.096 mục
(cấu hình tối đa 65.536): khi đầy, mục hết hạn bị dọn trước, sau đó
mục lâu không thấy nhất bị loại — bản đồ không bao giờ vượt trần
dù nguồn tấn công đổi IP/token liên tục. Lần thử bị giới hạn không
được ghi vào cửa sổ nên kẻ tấn công không tự kéo dài thời gian chờ
của chính mình.

| Bộ giới hạn | Mặc định | Điểm áp dụng |
|---|---:|---|
| Lượt nâng cấp WS theo IP nguồn | 300/phút | trước TLS/xác thực |
| Phiên theo token | 60/phút | sau xác thực thành công |
| Phiên theo tài khoản | 180/phút | tổng mọi token của tài khoản |
| Yêu cầu công khai theo IP | 1.200/phút | HTTP/TCP tới tunnel |
| Yêu cầu công khai theo token | 600/phút | khách truy cập một tenant |

Trả lời khi bị giới hạn là 429 thống nhất, không tiết lộ bộ nào
chạm trần. Lớp chống dò token sẵn có (khoá theo IP + tiền tố băm
token, backoff luỹ thừa) vẫn hoạt động phía trong; bản đồ của nó
nay cũng có trần cứng 4.096 mục mỗi phía. Một tenant chạm trần
không tiêu phần của tenant khác; trần chung duy nhất còn lại là
giới hạn phiên/kết nối toàn broker.

Giới hạn đã biết: nhiều khách hợp lệ sau một IP NAT dùng chung một
phần theo IP; mặc định đặt cao để tránh khoá nhầm, người vận hành
có thể chỉnh `AbusePolicy` trong cấu hình broker (chưa có cờ CLI).

Ngoài giới hạn kết nối mới theo phút, bề mặt công khai còn có trần
**đồng thời** (lab.27): pool relay HTTP/HTTPS/TCP chung
`--public-max-connections` (mặc định 4.096, trần cứng 16.384),
trần đồng thời theo IP nguồn `--public-max-per-ip` (mặc định 256,
trần cứng 4.096; HTTP thừa nhận 429, HTTPS/TCP thừa bị đóng ngay
khi accept) và deadline idle `--public-idle-timeout-secs` (mặc
định 900 giây không có byte hai chiều thì relay bị đóng
fail-closed, hoạt động hai chiều đặt lại deadline; không có giá
trị tắt). Ba bound này chạy cùng rate-limit ở trên, không bound
nào nới bound nào; từ chối/idle chỉ đếm tổng trong metrics
`tunnello_public_*`, không ghi IP khách vào metrics/audit/log.

## 3. Chặn slug giả mạo

Slug cố định bị chặn khi thuộc một trong các nhóm **chung** sau
(không chứa tên thương hiệu của bên thứ ba trong lõi công khai):

- tên dành riêng sẵn có (quản trị, xác thực, tiền bạc, cơ quan…);
- đoạn gạch nối giả mạo ở bất kỳ vị trí nào, ví dụ dạng
  `secure-` + từ đăng nhập, từ ngân hàng + `-verify`;
- chuỗi con giả mạo không cần gạch nối, ví dụ dạng ghép liền của
  từ đăng nhập/thanh toán/mật khẩu;
- biến thể leetspeak của các từ trên (số thay chữ, kể cả `1` thay
  `l` ở đầu từ và dạng trộn).

Từ thông thường của một cửa hàng nhỏ (app, shop, blog, demo, help
desk…) không bị chặn theo đoạn. Kiểm tra chạy khi tạo token và
kiểm tra lại khi phiên nhận slug, nên record sửa tay trong file cũ
cũng không qua được. Người vận hành cần chặn thêm tên riêng của
mình dùng file riêng tư `--blocked-slug-file <file>` (mỗi dòng một
từ, dùng cho cả `token create` và `serve`); file đó không thuộc
repo và không vào snapshot công khai. Slug thường bị heuristic
chặn oan được gỡ bằng file riêng tư `--allowed-slug-file <file>`
(mỗi dòng một slug, khớp đúng nguyên văn, truyền cho cả
`token create` và `serve`); allowlist không gỡ được tên dành
riêng hay tên trong file chặn riêng tư, và slug lân cận slug đã
cho phép vẫn bị chặn như thường.

## 4. Báo cáo lạm dụng và gỡ bỏ

- Ghi báo cáo: `abuse report --kind slug|token|domain|account
  --target <ref> --category <mã> [--detail <text>]` hoặc biểu mẫu
  dashboard. Mã loại thuộc danh sách cố định
  (abuse/phishing/spam/fraud/malware/impersonation/other); chi tiết
  tự do bị che token/IP/email/số điện thoại/danh tính và cắt còn
  500 ký tự trước khi
  lưu; không lưu IP hay liên hệ của người báo cáo trong lõi.
  Số báo cáo đang mở có trần cứng 5.000.
- Gỡ bỏ: `abuse takedown --kind … --target … [--reason <mã>]
  [--report <id>]` hoặc nút **Gỡ bỏ ngay** trên dashboard. Theo
  slug/token/tên miền thì thu hồi token sở hữu (tên miền riêng của
  token đóng định tuyến cùng lúc); theo tài khoản thì khoá tài
  khoản. Phiên đang chạy của token liên quan bị đóng; báo cáo gắn
  kèm chuyển trạng thái đã xử lý. `abuse dismiss <id>` bỏ qua báo
  cáo không có căn cứ.
- Audit chỉ ghi loại mục tiêu, mã lý do và số token đã thu hồi —
  không ghi slug/tên miền/token/IP của mục tiêu.

Cổng tiếp nhận báo cáo công khai cho khách truy cập chưa làm:
tiếp nhận hiện là việc của người vận hành qua CLI/dashboard, kênh
liên hệ bên ngoài thuộc người vận hành.

## 5. Cảnh báo bất thường

Bộ đếm tổng hợp theo loại sự kiện (bị giới hạn tốc độ WS/phiên/
công khai, khoá xác thực, quota từ chối, slug bị chặn, báo cáo mở,
gỡ bỏ) hiện trên màn Chống lạm dụng cùng mức dùng của từng bộ giới
hạn (số mục/trần). Mỗi khi một loại chạm mốc 100 sự kiện trong tiến
trình, broker ghi một dòng log và một dòng audit đã che danh tính
(chỉ loại + tổng số) — kẻ tấn công không thể làm ngập audit bằng
cách chạm giới hạn liên tục. Metrics/health sẵn có giữ nguyên
nhãn cố định không danh tính.

## 6. Chặn mã thương mại lọt snapshot công khai

`scripts/check-public-snapshot.sh` quét cây công khai và **chặn**
khi thấy dấu hiệu mạnh của một hệ thống thu phí: thư mục/module
đặt tên theo hệ thống đó, định danh ghép đặc trưng trong code
(kể cả biến thể thông thường của tên biến/khoá cấu hình chứa thành
phần giá/số tiền/phí, tên hoá đơn/quyền sử dụng/cổng thanh toán/
bí mật webhook), khoá cấu hình giá/gói kèm giá trị, hoặc hiển thị
số tiền kèm đơn vị tiền tệ (có hoặc không kèm kỳ). Từ đơn
chung trong văn xuôi trung thực (nói "chưa có" hệ thống đó, từ dành
riêng trong blocklist, bàn về thương mại hoá trong sổ tuyên bố)
**không** bị chặn — chặn cả những chỗ đó chỉ dạy mọi người bỏ qua
cổng kiểm tra. `--self-test` chứng minh cả hai phía bằng fixture:
văn xuôi chung qua, mã trồng sẵn bị chặn. `package.sh` chạy kiểm
tra này trên cây đóng gói và từ chối đóng gói khi có dấu hiệu mạnh.

## 7. Chưa làm / BLOCK

- Cổng tự đăng ký/tự phục vụ, xác thực khách hàng cuối, khôi phục
  tài khoản: chưa có; người vận hành cấp token thủ công.
- Tiếp nhận báo cáo công khai, thông báo cho chủ tài khoản, quy
  trình khiếu nại/phục hồi sau gỡ bỏ: thuộc chính sách người vận
  hành, chưa có trong lõi.
- Nhiều broker cùng một DB: hạn mức tài khoản trong bộ nhớ của một
  tiến trình; chưa gộp xuyên tiến trình (cùng giới hạn đã ghi cho
  quota/token và tên miền riêng).
- Ảnh chụp màn Chống lạm dụng desktop/phone sáng/tối và nghiệm thu
  bằng mắt chưa làm; giao diện theo cùng hệ token/mẫu với 6 màn cũ.
- Phát hành vẫn NO-GO như Wave 4: ký số, pháp lý/nhãn hiệu, ACME
  thật cho tên miền riêng.
