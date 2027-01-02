# Tunnello — HA hai broker (Wave 6 Track A)

Tài liệu này mô tả cách chạy **hai broker** để một broker chết không
làm mất tunnel lâu, và giới hạn thật của cơ chế. Chỉ giới thiệu
Tunnello; đây là hành vi của code hiện tại, không phải cam kết
thương mại. Lõi vẫn là MIT.

## 1. Thiết kế nhỏ nhất: kho SQLite dùng chung + lease slug

Hai tiến trình broker mở **cùng một file SQLite** (`--db`), với
`--broker-id` khác nhau và cổng bind khác nhau:

```bash
tunnello-broker serve --db /var/lib/tunnello/store.db \
  --broker-id broker-a --ws-bind 0.0.0.0:8443 --http-bind 0.0.0.0:8080 \
  --tls-cert cert.pem --tls-key key.pem --base-domain example.com
tunnello-broker serve --db /var/lib/tunnello/store.db \
  --broker-id broker-b --ws-bind 0.0.0.0:8444 --http-bind 0.0.0.0:8081 \
  --tls-cert cert.pem --tls-key key.pem --base-domain example.com
```

Client liệt kê cả hai endpoint, cùng một token:

```bash
tunnello-client --server wss://a.example.com:8443 \
  --fallback-server wss://b.example.com:8444 \
  --http-target 127.0.0.1:8080
```

Kho SQLite là nguồn sự thật duy nhất cho token, slug, quota tháng,
tài khoản, tên miền riêng và audit. Khóa ghi của SQLite tuần tự hoá
mọi lần ghi nên **không có độ trễ nhân bản và không có xung đột hợp
nhất** cho trạng thái control-plane: RPO = 0 với mọi thứ đã commit.
Mỗi broker nạp lại kho mỗi 0,5 giây, nên tạo/thu hồi/xoay token hay
đổi quota qua bất kỳ broker nào (hoặc CLI) đều có hiệu lực trên cả
hai trong ≤0,5 giây.

### Lease slug và chống split-brain

Trạng thái phiên trực tiếp không nằm trong kho, nên broker ghi thêm
một **lease** cho mỗi slug đang phục vụ (bảng `ha_slug_leases`, giao
dịch `BEGIN IMMEDIATE`):

- Broker thứ hai **không claim được** slug khi heartbeat của lease
  còn tươi — kể cả cùng token (client trùng lặp không gây "chiến
  tranh giành slug" qua lại).
- Broker chủ gia hạn lease mỗi `--ha-heartbeat-secs` (mặc định 5).
  Từ lab.28 mỗi nhịp heartbeat + gia hạn chạy trên blocking thread
  (single-flight vì vòng lặp chờ từng nhịp), nên kho treo không
  chiếm async worker; kho bệnh vẫn làm heartbeat trễ và fencing
  chỉ xảy ra ở lần gia hạn thành công đầu tiên sau đó.
  Nếu gia hạn thấy lease đã bị broker khác lấy, broker tự **fence**:
  đóng phiên đó ngay. Hai broker không bao giờ cùng phục vụ một slug
  một cách bền vững.
- Takeover (failover) chỉ được phép khi lease hết hạn hoặc heartbeat
  cũ hơn `--ha-stale-secs` (mặc định 12; TTL lease mặc định 30).
  Broker bị giết ngừng heartbeat, nên client reconnect sang broker
  dự phòng sau khoảng `stale` giây.
- Trần phiên đồng thời theo token được đếm trên các lease còn sống
  trong cùng giao dịch, nên trần giữ đúng **cộng cả hai broker**.
- Quota byte tháng là chính xác giữa hai broker: mỗi lần ghi usage
  trả về tổng có thẩm quyền (`RETURNING`) và broker đồng bộ meter
  trong bộ nhớ lên tổng chung. Token không có trần tháng vẫn ghi
  theo lô (mỗi 256 KiB hoặc khi đóng phiên): broker bị giết đột ngột
  có thể mất tối đa phần chưa ghi đó trong sổ usage — đó là giới hạn
  RPO của số liệu usage không trần, không phải của token/slug.
- Freeze slug (SEC-10) được hợp nhất (merge) vào kho dùng chung thay
  vì ghi đè toàn bảng, nên broker này không xoá freeze broker kia vừa
  ghi; claim cũng kiểm tra freeze trong kho.

Xem trạng thái:

```bash
tunnello-broker ha status --db /var/lib/tunnello/store.db [--json]
```

## 2. Giới hạn thật (đọc trước khi tin)

- **File kho phải nằm trên hệ file có khóa POSIX đúng** dùng chung
  cho hai broker (cùng máy, hoặc block device/clustered FS dùng
  chung). SQLite WAL **không an toàn trên NFS/SMB** — đừng đặt kho ở
  đó. Hai máy không có storage dùng chung thì dùng mục 3.
- Đây **không phải consensus**: mất kho dùng chung là mất trạng thái
  control-plane của cả hai broker. Hãy backup (`store backup`).
- Stream đang chạy **không di chuyển** được. Broker chết thì kết nối
  khách đang mở bị đứt; client tự reconnect sang broker dự phòng và
  dựng lại tunnel với cùng slug/token/quota.
- Bucket băng thông và trần phiên toàn broker là theo tiến trình:
  khi hai broker cùng phục vụ các slug *khác nhau* của cùng một
  token, băng thông tổng có thể tới 2× trần. Quota tháng và trần
  phiên theo token thì chính xác như trên.
- Lệch đồng hồ giữa hai máy làm lệch trực tiếp độ "cũ" của
  heartbeat; giữ NTP đồng bộ cả hai.
- Nếu broker mất kết nối tới kho nhưng vẫn phục vụ client, lease của
  nó sẽ cũ dần và broker kia có thể takeover; khi kho nối lại, lần
  gia hạn đầu tiên sẽ fence broker cũ. Trong cửa sổ phân vùng đó cả
  hai có thể cùng phục vụ một slug — đây là giới hạn của thiết kế
  lease, không phải bảo đảm tuyệt đối.

## 3. Hai máy riêng: snapshot + promote thủ công

Không có storage dùng chung thì broker dự phòng chạy từ bản chụp:

```bash
# Trên máy chính (định kỳ theo RPO chấp nhận được):
tunnello-broker store backup --db store.db --to snap.db
# Chép snap.db sang máy dự phòng bằng kênh của người vận hành, rồi:
tunnello-broker store restore --from snap.db --db store.db [--force]
tunnello-broker serve --db store.db --broker-id broker-b ...
```

`store restore` kiểm tra `integrity_check`, phiên bản schema và sự
hiện diện của bảng token trước khi ghi bất cứ thứ gì; từ chối ghi đè
file đích đang có dữ liệu nếu không có `--force`; xoá lease/heartbeat
cũ trong bản chụp để không chặn broker được promote. RPO bằng tuổi
của bản chụp; promote là thao tác thủ công của người vận hành. Lõi
MIT cố ý không có kênh nhân bản tích hợp sẵn.
