# Tunnello Protocol v2 — đặc tả wire

Trạng thái: Wave 1, đang xây lại, chưa phát hành. Tài liệu này là hợp đồng
giữa đội broker và đội client. API Rust tương ứng nằm ở crate
`tunnello-proto` (không I/O); nếu tài liệu và code lệch nhau, đó là lỗi phải
báo Giám đốc Bé Hầm, không tự đoán.

## 1. Transport

- Một transport duy nhất cho MVP: **WebSocket over TLS, cổng 443** (WSS),
  client kết nối ra ngoài (outbound-only), broker chấm dứt TLS.
- **Một WebSocket binary message = đúng một frame.** Không gộp nhiều frame
  vào một message, không chẻ frame qua nhiều message. Text message là lỗi
  protocol. Broker/client phải đặt giới hạn kích thước message WebSocket
  tối thiểu bằng `HEADER_LEN + MAX_FRAME_PAYLOAD` = 14 + 65536 byte và từ
  chối message lớn hơn trước khi cấp phát bộ nhớ lớn.
- Mã hoá TLS dùng rustls (không tự chế mật mã). Broker chấm dứt TLS nên
  broker nhìn thấy lưu lượng dạng rõ ở tầng tunnel — không tuyên bố
  mã hoá đầu-cuối (E2E) ở bất kỳ đâu.

## 2. Xác thực (trước frame đầu tiên)

- Client gửi token trong header khi nâng cấp WebSocket:
  `Authorization: Bearer tnl_…`
- Token **không bao giờ** đi trong frame, không qua argv (lộ qua `ps`/history),
  không ghi log dạng rõ. Broker chỉ lưu `hash_token` (SHA-256 hex) và so
  sánh constant-time (`verify_token_hash`).
- Token sai/thiếu/thu hồi: broker từ chối nâng cấp WebSocket (HTTP 401) hoặc
  đóng ngay sau nâng cấp kèm frame `Error{code:"auth_failed"}`. Không tiết lộ
  token có tồn tại hay không qua thông điệp lỗi khác nhau.
- Định dạng token: `tnl_` + 32 byte CSPRNG mã hoá base64url không padding
  (43 ký tự). `generate_token` / `parse_token` / `validate_token_format` /
  `hash_token` trong `tunnello-proto`. `Token` có `Debug` che (`Token(***)`)
  và không có `Display`.

## 3. Frame layout

Header cố định 14 byte, mọi số nguyên big-endian:

| Offset | Kích thước | Trường | Giá trị |
|---|---|---|---|
| 0 | 2 | magic | ASCII `TN` (`0x54 0x4E`) |
| 2 | 1 | version | `2` |
| 3 | 1 | opcode | xem bảng mục 4 |
| 4 | 2 | flags (u16) | phải bằng `0` ở v2; khác 0 là lỗi protocol |
| 6 | 4 | stream_id (u32) | `0` = frame cấp session; khác 0 = frame của stream |
| 10 | 4 | payload_len (u32) | `0..=65536` |
| 14 | payload_len | payload | JSON (control) hoặc byte thô (`Data`) |

Giới hạn cứng (kiểm cả hai chiều encode/decode, vi phạm = đóng session):

- `MAX_FRAME_PAYLOAD = 64 KiB`. Payload lớn hơn bị từ chối ngay từ header,
  trước khi đọc/cấp phát payload.
- Chunk `Data` khuyến nghị 32 KiB (`RECOMMENDED_CHUNK`).
- `Data` payload rỗng là lỗi (dùng `HalfClose` cho EOF).
- `HalfClose`/`Close` payload phải rỗng.
- `UdpDatagram` payload là đúng 1 datagram, tối đa
  `MAX_UDP_DATAGRAM = 65.507` byte (payload UDP/IPv4 lớn nhất, ≤ 64 KiB);
  lớn hơn là lỗi protocol ở cả encode/decode, tunnel không phân mảnh.
  Datagram rỗng (0 byte) hợp lệ và được chuyển nguyên trạng.
- Codec: `Frame::encode` / `Frame::encode_into`, `Frame::decode` (trả frame +
  số byte tiêu thụ, cho transport dạng stream), `Frame::decode_exact` (đúng
  một frame, dùng cho WebSocket message; byte thừa là lỗi). Mọi lỗi là
  `ProtoError` typed; codec không panic/unwrap trên dữ liệu của peer.

## 4. Opcode

| Giá trị | Tên | Hướng | stream_id | Payload |
|---|---|---|---|---|
| 1 | `Hello` | client → broker | 0 | JSON `Hello` |
| 2 | `HelloAck` | broker → client | 0 | JSON `HelloAck` |
| 3 | `Open` | broker → client | ≠ 0 | JSON `Open` |
| 4 | `OpenAck` | client → broker | ≠ 0 | JSON `OpenAck` |
| 5 | `Data` | hai chiều | ≠ 0 | byte thô 1..=64 KiB |
| 6 | `WindowUpdate` | hai chiều | ≠ 0 | JSON `WindowUpdate` |
| 7 | `HalfClose` | hai chiều | ≠ 0 | rỗng |
| 8 | `Close` | hai chiều | ≠ 0 | rỗng |
| 9 | `Ping` | hai chiều | 0 | JSON `PingPong` |
| 10 | `Pong` | hai chiều | 0 | JSON `PingPong` |
| 11 | `Error` | hai chiều | 0 | JSON `ErrorPayload` |
| 12 | `UdpRegister` | client → broker | 0 | JSON `UdpRegister` (rỗng, mục 8b) |
| 13 | `UdpRegisterAck` | broker → client | 0 | JSON `UdpRegisterAck` |
| 14 | `UdpDatagram` | hai chiều | ≠ 0 (id mapping) | 1 datagram thô 0..=65.507 byte |

Frame cấp session (`Hello`, `HelloAck`, `Ping`, `Pong`, `Error`,
`UdpRegister`, `UdpRegisterAck`) bắt buộc
`stream_id = 0`; mọi opcode còn lại bắt buộc `stream_id ≠ 0` (đặc biệt
`Data` với stream_id 0 là lỗi protocol). Opcode lạ, magic sai, version khác
2, flags khác 0: đóng session.

## 5. Control payload JSON

Mọi struct dùng `deny_unknown_fields`: trường lạ bị từ chối khi parse.
Trường tuỳ chọn vắng mặt = `None`; khi gửi, `None` bị bỏ khỏi JSON.

```jsonc
// Hello (client → broker, frame đầu tiên của session)
{
  "versions": [2],                       // các version client hỗ trợ
  "capabilities": ["http", "tcp"],       // capability lạ bị bỏ qua, không lỗi
  "client_name": "tunnello-client/0.1.0",
  "tunnels": [                           // MVP: tối đa 1 http + 1 tcp
    { "kind": "http" },
    { "kind": "tcp", "name": "ssh" }     // name = nhãn hiển thị, tuỳ chọn
  ]
}

// HelloAck (broker → client)
{
  "version": 2,                          // version đã thương lượng
  "session_id": "…",                     // id phiên do broker cấp, opaque
  "slug": "0123456789abcdef",            // 16 ký tự Crockford base32 thường
  "hostname": "<slug>.<domain broker>",
  "tcp_port": 41022,                     // chỉ khi được cấp tunnel tcp
  "limits": { /* Limits, mục 9 */ }
}

// Open (broker → client): kết nối công khai mới tới
{ "kind": "http" }                       // CHỈ kind. Xem bất biến mục 6.

// OpenAck (client → broker)
{ "ok": true }
{ "ok": false, "error": "origin refused" }  // error ngắn, không chứa địa chỉ nội bộ

// WindowUpdate (hai chiều): cấp thêm credit gửi cho peer trên stream này
{ "credit": 32768 }                      // credit > 0

// Ping / Pong (hai chiều, cấp session)
{ "nonce": 42, "ts_ms": 1700000000000 }  // Pong echo nguyên nonce của Ping

// UdpRegister (client → broker): đăng ký đích UDP cố định phía client.
// KHÔNG có field đích nào; {} là toàn bộ payload hợp lệ.
{}

// UdpRegisterAck (broker → client): cổng UDP công khai đã bind, hoặc từ chối
{ "ok": true, "udp_port": 41023, "idle_timeout_secs": 30,
  "max_datagram": 65507, "max_sessions": 256 }
{ "ok": false, "idle_timeout_secs": 30, "max_datagram": 65507,
  "max_sessions": 256, "error": "could not allocate a UDP port" }

// Error (hai chiều, cấp session): lỗi fatal, gửi xong đóng session
{ "code": "auth_failed", "message": "…" }
```

Mã lỗi `Error.code` đã chốt: `auth_failed`, `protocol_error`,
`version_unsupported`, `quota_exceeded`, `slug_unavailable`,
`too_many_streams`, `internal`. `message` cho người đọc, không chứa token
hay địa chỉ nội bộ.

## 6. Bất biến chống SSRF (không được phá)

`Open` chỉ chứa `kind` (`http` | `tcp` | `udp`). **Tuyệt đối không có field
host/port/đích/URL trong `Open`** — và `deny_unknown_fields` biến mọi field
như vậy thành lỗi parse (có test khẳng định schema). Client nối stream tới
đích **cố định trong cấu hình local của chính client** theo `kind`
(MVP: một đích http, một đích tcp). Broker — kể cả broker bị chiếm quyền —
không thể ép client nối tới địa chỉ tuỳ ý trong LAN của client. Thêm field
đích vào `Open`/`Hello` là thay đổi phá bất biến này và cần quyết định mới
của anh Lâm kèm rà soát Security-Legal.

Mặc định đích local là localhost; client cảnh báo/xác nhận rõ khi người dùng
cấu hình đích là địa chỉ private/LAN (trách nhiệm đội client, Wave 1).

## 7. Handshake sequence

1. Client mở WSS tới broker, header `Authorization: Bearer tnl_…` khi upgrade.
2. Broker xác thực token (hash + constant-time), kiểm quota/scope. Thất bại:
   401 hoặc `Error{auth_failed}` rồi đóng.
3. Client gửi `Hello` (frame đầu tiên; frame khác tới trước `Hello` là lỗi
   protocol). Broker kiểm `versions` chứa 2, số tunnel ≤ `limits.max_tunnels`,
   cấp slug nguyên tử (va chạm thì sinh lại, không cấp trùng), cấp
   `tcp_port` nếu có tunnel tcp.
4. Broker gửi `HelloAck{version:2, session_id, slug, hostname, tcp_port,
   limits}`. Client chạy `limits.validate()` trước khi tin giá trị.
5. Session sẵn sàng: broker gửi `Open` khi có kết nối công khai; hai bên
   `Ping`/`Pong` giữ liveness (mục 10).

Slug: 16 ký tự Crockford base32 thường (bảng chữ `0-9a-hjkmnp-tv-z`, loại
`i/l/o/u`), sinh từ CSPRNG (`generate_slug`), ≈80 bit entropy — không đoán
được. `is_valid_slug` chỉ chấp nhận dạng thường chuẩn tắc; `is_reserved_slug`
chặn tên hạ tầng/thương hiệu (`www`, `api`, `admin`, `app`, `mail`, `ftp`,
`ns1`, `ns2`, `tunnello`, `support`, `billing`, `dashboard`, `localhost`, …).
Slug hết hạn không tái cấp ngay (chính sách đóng băng thuộc đội broker).

## 8. Stream: cấp phát id, mở, half-close, close

- **Cấp phát stream_id:** broker cấp id **lẻ** bắt đầu từ 1, client cấp id
  **chẵn** bắt đầu từ 2 (`StreamIdAllocator` + `PeerRole`). MVP chỉ broker
  mở stream (kết nối công khai → `Open`); không gian id của client dự trữ
  cho tương lai. Id tăng đơn điệu trong session, **không tái dùng** sau khi
  đóng — frame đến muộn của stream cũ không bao giờ bị hiểu nhầm là stream
  mới. Hết không gian id (`StreamIdExhausted`) thì tái chế session, không
  quay vòng id.
- **Mở stream:** broker gửi `Open{kind}` với stream_id mới; client nối tới
  đích local cố định theo `kind` rồi trả `OpenAck{ok:true}`, hoặc
  `OpenAck{ok:false,error}` nếu đích từ chối — stream chết ngay, broker đóng
  kết nối công khai tương ứng. `Data` cho stream chưa `OpenAck ok` là lỗi
  protocol. Broker không vượt `limits.max_streams` stream đồng thời
  (trần cứng `MAX_STREAMS = 2048`); kết nối công khai vượt trần bị từ chối ở
  phía broker, không gửi `Open`.
- **HalfClose:** phía gửi tuyên bố hết chiều gửi của mình (EOF), vẫn nhận
  `Data` chiều ngược lại. Nhận `HalfClose` = EOF cho phía đọc local
  (nửa đóng socket local), không tự động đóng chiều còn lại. Cả hai phía
  đều `HalfClose` và đã xả hết dữ liệu thì stream kết thúc bình thường.
  `Data` sau khi chính mình đã `HalfClose` là lỗi protocol.
- **Close:** huỷ stream ngay cả hai chiều, bỏ dữ liệu chưa xả. Nhận `Close`
  thì đóng socket local ngay, không trả lời thêm frame nào cho stream đó
  (trừ khi cần `Error` cấp session). Muốn báo lý do thì gửi `Error` cấp
  session trước khi đóng session, không nhét lý do vào `Close`.
- Frame cho stream_id không tồn tại/đã đóng: bỏ qua `Data`/`WindowUpdate`/
  `HalfClose`/`Close` đến muộn (hệ quả của việc không tái dùng id), nhưng
  đếm số lượng bất thường để phát hiện peer lỗi/DoS.

## 8b. UDP datagram forwarding (lab.18)

Tunnel `udp` chuyển datagram qua cùng WebSocket WSS. Quy tắc
fail-closed, chống SSRF/amplification:

1. **Đăng ký trước, bind sau.** Client xin tunnel `udp` trong `Hello`
   (broker kiểm scope token như mọi kind; `max_tunnels` phải đủ) rồi gửi
   `UdpRegister{}` — không field đích, đích UDP cố định trong cấu hình
   local của client. Chỉ khi đăng ký thành công broker mới bind cổng
   UDP công khai và trả `UdpRegisterAck{udp_port,…}`. Chưa đăng ký thì
   không tồn tại cổng UDP của session và không datagram nào được
   chuyển; `UdpDatagram` trước đăng ký là lỗi protocol đóng session.
   Đăng ký khi tunnel `udp` không được cấp cũng là lỗi protocol.
2. **Mapping theo nguồn.** Datagram công khai đầu tiên từ một địa chỉ
   nguồn tạo mapping `stream_id` (id lẻ từ cùng allocator với stream,
   không tái dùng). Payload `UdpDatagram` không chứa địa chỉ ở cả hai
   chiều: client chỉ thấy id mapping, broker chỉ gửi trả về đúng nguồn
   đã tạo mapping. Client không thể khởi tạo lưu lượng tới địa chỉ tuỳ
   ý qua broker.
3. **Hết hạn ngắn.** Mapping hết hạn sau `idle_timeout_secs` (mặc định
   30 giây, broker cấu hình 1ms..=300s) tính từ datagram *vào* cuối;
   datagram trả lời của client không gia hạn. Hết hạn thì broker gửi
   `Close` cho id mapping và giải phóng slot; datagram đến muộn cho id
   đã hết hạn bị bỏ lặng (ngữ nghĩa UDP), không gửi đi đâu.
4. **Trần kích thước.** Một frame = một datagram ≤ 65.507 byte (mục 3).
   Datagram công khai vượt trần bị bỏ nguyên chiếc, không cắt ngắn.
5. **Quota tính vào token.** Mỗi mapping chiếm 1 slot stream của token
   (cùng trần `max_streams` cấp session + quota stream tổng của token;
   thêm trần cứng `MAX_UDP_SESSIONS = 256` mapping/session). Byte
   datagram cả hai chiều tính vào bucket băng thông của token — vượt
   bucket thì **bỏ** datagram (không nợ/delay như `Data`; datagram lớn
   hơn burst của bucket sẽ không qua được khi có trần băng thông) — và
   vào meter byte tháng; vượt meter tháng thì `Error{quota_exceeded}`
   + đóng session như đường `Data`.
6. **Rate-limit chống amplification.** Cửa sổ cố định 1 giây, hai chiều
   cộng chung, mặc định: tối đa 1.000 datagram + 4 MiB mỗi nguồn,
   4.000 datagram + 32 MiB mỗi session; vượt thì bỏ. Thêm ngân sách
   trả lời theo mapping: tổng byte gửi về một nguồn trong đời
   mapping ≤ 4× byte nguồn đó đã gửi vào + 4.096 byte phụ cấp. Từ
   lab.19 operator cấu hình được cả hai nhóm trần phía broker
   (`--udp-rate-*`, `--udp-reply-*`; không đổi protocol/dây) trong
   trần cứng — nguồn ≤10.000 gói/64 MiB/s, session ≤40.000
   gói/256 MiB/s và ≥ nguồn, reply factor 1..=16, phụ cấp
   0..=65.507 byte; ngoài trần/bằng 0/gõ sai flag đều từ chối khởi
   động, không có giá trị không giới hạn. Một gói spoof nguồn vì
   vậy chỉ mua được lượng trả lời bị chặn cứng, hết hạn ngắn, không
   thành reflector mở.
7. `Close` cho id mapping xoá mapping ngay (client chủ động đóng);
   `Data`/`WindowUpdate`/`HalfClose` cho id mapping là frame bất
   thường bị bỏ + đếm. Hàng đợi datagram trả lời phía broker có trần;
   đầy thì bỏ, không chặn vòng nhận WebSocket.

8. **Phía client (lane B).** Đích UDP cố định trong cấu hình local
   (`--udp-target ip:port`, cùng luật chống SSRF như đích http/tcp:
   loopback trừ khi `--allow-private-target`, link-local/metadata
   luôn bị từ chối, hostname không được chấp nhận). Client xin
   tunnel `udp` trong `Hello`, gửi `UdpRegister{}` ngay sau
   `HelloAck` và chỉ coi session là kết nối khi nhận
   `UdpRegisterAck` thành công (`udp_port` công khai hiện như
   `tcp_port`); ack từ chối là lỗi fatal (thiếu scope `udp`/
   `max_tunnels` không đủ), ack với trần ngoài giới hạn cứng
   protocol là lỗi protocol — client không tin số broker quảng bá
   vượt trần cứng. Mỗi mapping là một socket UDP *connected* tới
   đúng đích cố định (kernel bỏ datagram từ nguồn khác, không
   inject được reply từ LAN); frame chỉ chọn id mapping, không bao
   giờ chọn đích. `UdpDatagram` khi chưa đăng ký/không cấu hình
   đích hoặc id chẵn là frame bất thường bị bỏ + đếm; bảng mapping
   đầy theo `max_sessions` của ack hoặc datagram vượt
   `max_datagram` của ack thì bỏ nguyên chiếc; hàng đợi theo
   mapping có trần, đầy thì bỏ (không chặn vòng nhận WebSocket).
   Datagram local vượt trần bị bỏ nguyên chiếc, không cắt ngắn.
   Nhận `Close` thì đóng socket mapping ngay; lỗi socket local
   (vd ICMP port-unreachable) hoặc hết idle + 5 giây ân hạn thì
   client gửi `Close` để broker giải phóng slot.

## 9. Flow-control credit và giới hạn

Mỗi chiều của mỗi stream có cửa sổ credit riêng:

- Cửa sổ ban đầu: `INITIAL_WINDOW = 64 KiB` mỗi chiều mỗi stream (broker có
  thể quảng bá giá trị khác qua `limits.initial_window`, trong trần
  `MAX_WINDOW`).
- Gửi `Data` trừ credit bằng đúng số byte payload. Hết credit thì **dừng
  gửi** stream đó, chờ `WindowUpdate`; không gửi vượt credit trong bất kỳ
  trường hợp nào. `SendWindow::try_consume` thực thi phía gửi.
- Bên nhận cấp thêm credit bằng `WindowUpdate{credit}` khi đã xả bộ đệm.
  `credit = 0` là lỗi protocol. `RecvWindow::on_data` phát hiện peer gửi
  vượt credit đã cấp → lỗi protocol, đóng session.
- Trần cứng mỗi stream: cửa sổ không bao giờ vượt `MAX_WINDOW = 16 MiB`;
  `WindowUpdate` làm vượt trần (kể cả tràn u32) là lỗi protocol.
- Trần cứng cấp session: tổng credit đã cấp đang lưu hành trên mọi stream
  của một session không vượt `MAX_SESSION_WINDOW = 64 MiB`
  (`SessionWindow::try_grant`/`release`; tính cả cửa sổ ban đầu của từng
  stream). Đây là chốt chặn bộ nhớ: 2048 stream không thể ép peer cấp phát
  vô hạn, và một stream chậm không chặn các stream khác (không
  head-of-line blocking ở tầng protocol; đội broker/client vẫn phải tránh
  hàng đợi dùng chung không giới hạn).
- `Limits` dùng chung broker/client: `max_streams` (≤ 2048;
  từ lab.21 broker thực thi giá trị hẹp hơn giữa trần operator
  `serve --max-streams-per-session` 1..=2048, mặc định 2048,
  và cap `--max-streams` của token, mặc định token 128 — operator
  chỉ hạ được mức token đã nâng; phiên toàn broker
  `serve --max-sessions` mặc định 1024, trần cứng 1..=65536,
  0 không bao giờ là không giới hạn; handshake WebSocket đồng
  thời bị giới hạn riêng bằng pool permit fail-closed
  `serve --ws-max-handshakes` mặc định 256, trần cứng 1..=4096,
  0/vượt trần/trùng cờ bị từ chối khởi động — permit giữ từ lúc
  accept tới khi Hello được ack rồi thả, kết nối vượt pool nhận
  503 đồng nhất ngay khi accept trước mọi việc TLS/auth, và TLS
  + upgrade + Hello dùng chung một deadline tổng 10 giây đo từ
  accept nên peer slowloris không mua thêm thời gian ở pha sau;
  từ lab.24 deadline tổng đó bao luôn admission sau Hello
  (quota + claim slug + lease/persist store, chạy trên blocking
  thread dưới cổng store `serve --ws-max-admissions` mặc định
  32, trần cứng 1..=128 từ lab.25) và gửi HelloAck — store
  treo/chậm quá deadline thì broker từ chối fail-closed bằng
  `Error{code:"internal"}` (client retry backoff), thả permit
  ngay và rollback claim hoàn thành muộn, không giữ permit hay
  thread async hostage cho store; từ lab.25 cleanup phiên,
  audit session_open cũng chạy dưới cổng đó sau khi thả
  permit, auth reload-on-miss và quota metrics/doctor dùng
  bounded-wait (try-lock/cache stale + đếm deferred/stale +
  làm mới nền dưới cổng) thay vì xếp hàng sau store treo),
  `max_tunnels` (1..=16, trần cứng `MAX_TUNNELS`; broker thực thi giá
  trị hẹp hơn giữa trần operator `serve --max-tunnels-per-session`
  mặc định 2 và cap của token),
  `bandwidth_bps` (tuỳ chọn), `monthly_bytes` (tuỳ chọn), `initial_window`.
  `None` nghĩa là operator không cấu hình giới hạn đó — không phải tuyên bố
  marketing. `Limits::validate()` kiểm mọi giá trị trong trần cứng; broker
  chạy trên cấu hình operator, client chạy trên `HelloAck` nhận được.
  Thực thi quota (băng thông/tháng, cách ly tenant) thuộc đội broker và phải
  có test riêng — protocol chỉ mang con số.

## 10. Liveness, lỗi, đóng session

- Mỗi bên gửi `Ping` định kỳ (khuyến nghị 20–30 giây) và đặt deadline chờ
  `Pong` echo đúng `nonce` (khuyến nghị 10 giây). Quá deadline: đóng session.
  `ts_ms` chỉ để tham khảo; deadline đo bằng đồng hồ local.
- Mọi vi phạm protocol (magic/version/opcode/flags sai, payload quá lớn,
  stream_id sai quy tắc, JSON control sai schema, vượt credit, cửa sổ tràn)
  là lỗi fatal cấp session: gửi `Error{code:"protocol_error"}` nếu còn gửi
  được, rồi đóng WebSocket. Không "bỏ qua frame lỗi rồi chạy tiếp".
- Đóng bình thường: đóng WebSocket sau khi các stream đã `Close`/`HalfClose`
  xong hoặc hết hạn chờ ngắn. Client reconnect dùng backoff có jitter và
  flap damping (đội client); session mới = slug/id mới theo chính sách
  broker, không khôi phục stream cũ.

## 11. Việc thuộc đội broker/client (không nằm trong crate proto)

TLS/ACME, lưu trữ token hash + scope + thu hồi đóng phiên ngay, cấp slug
nguyên tử + đóng băng slug hết hạn, reverse proxy HTTP/WebSocket/SSE, lắng
nghe cổng TCP/UDP công khai, thực thi quota, metrics/`doctor`, reconnect
jitter/flap damping, cảnh báo đích private ở client, đóng gói. Mỗi mục cần
test riêng theo hợp đồng Wave 1 (≥60 test toàn wave, benchmark 1.000 stream).
