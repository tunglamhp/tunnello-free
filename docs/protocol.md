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

Frame cấp session (`Hello`, `HelloAck`, `Ping`, `Pong`, `Error`) bắt buộc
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

// Error (hai chiều, cấp session): lỗi fatal, gửi xong đóng session
{ "code": "auth_failed", "message": "…" }
```

Mã lỗi `Error.code` đã chốt: `auth_failed`, `protocol_error`,
`version_unsupported`, `quota_exceeded`, `slug_unavailable`,
`too_many_streams`, `internal`. `message` cho người đọc, không chứa token
hay địa chỉ nội bộ.

## 6. Bất biến chống SSRF (không được phá)

`Open` chỉ chứa `kind` (`http` | `tcp`). **Tuyệt đối không có field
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
- `Limits` dùng chung broker/client: `max_streams` (≤ 2048), `max_tunnels`,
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
nghe cổng TCP công khai, thực thi quota, metrics/`doctor`, reconnect
jitter/flap damping, cảnh báo đích private ở client, đóng gói. Mỗi mục cần
test riêng theo hợp đồng Wave 1 (≥60 test toàn wave, benchmark 1.000 stream).
