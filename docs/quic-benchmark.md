# QUIC/UDP cổng benchmark — Wave 4 Track A

Trạng thái: prototype đo lường trong crate riêng `crates/tunnello-quic-proto`
(ngoài workspace members, không sửa broker/client/dashboard). Tài liệu này
ghi **tiêu chí quyết định trước khi đo** (mục 1, viết 2026-12-26 trước mọi
số đo Wave 4), phương pháp (mục 2), thiết kế an toàn (mục 3), rồi mới đến
kết quả (mục 4) và kết luận GO/NO-GO (mục 5). Không tuyên bố số Internet:
mọi số đều loopback hoặc mô phỏng suy hao ở tầng ứng dụng trên loopback.

Bối cảnh Wave 3 (điểm tham chiếu, plain WS loopback qua broker+client+echo):
p95 0,145 ms; throughput 1 stream 3.133,5 Mbit/s, 100 stream 4.851,6 Mbit/s;
reconnect trung vị 0,12 s. Số Wave 4 đo echo trực tiếp 1 chặng nên **không**
so trực tiếp tuyệt đối với số Wave 3 (khác số chặng); phép so công bằng
trong Wave 4 là QUIC echo vs TCP-mux echo cùng payload/stream count/cùng
máy/cùng tiến trình đo. TCP-mux là proxy xấp xỉ cho mux trên một kết nối
TCP duy nhất của WSS (khung WS cộng thêm overhead nhỏ, TLS cộng chi phí
handshake/mã hoá — ghi rõ giới hạn ở mục 2).

## 1. Tiêu chí quyết định (ghi trước khi đo)

Tích hợp QUIC (GO) chỉ khi **tất cả** ngưỡng sau đạt. Thiếu một ngưỡng là
NO-GO giữ WSS làm transport duy nhất (prototype giữ lại làm bằng chứng).

| # | Tiêu chí | Ngưỡng thắng (định trước) |
|---|---|---|
| Q1 | Head-of-line dưới suy hao: 10 stream ping-pong đồng thời, RTT mô phỏng 40 ms, loss 2% | p95 QUIC ≤ 50% p95 TCP-mux |
| Q2 | Throughput loopback sạch, payload đã verify checksum | 1 stream ≥ 200 Mbit/s và 100 stream ≥ 500 Mbit/s; đồng thời 100-stream QUIC ≥ 80% TCP-mux cùng điều kiện |
| Q3 | Latency loopback sạch, payload 64 B ping-pong | p95 QUIC ≤ p95 TCP-mux + 0,5 ms |
| Q4 | Handshake/reconnect: thời gian kết nối mới + echo đầu tiên | Loopback trung vị ≤ 5 ms; dưới RTT mô phỏng 40 ms ≤ 2×RTT + 10 ms (= 90 ms). Không dùng 0-RTT cho phiên có auth (rủi ro replay) |
| Q5 | Tài nguyên: sau 1.000 stream mở/đóng theo đợt | fd về baseline ±5; RSS tăng có giới hạn và được báo số thật, không rò theo số stream |
| Q6 | An toàn prototype | Test đạt: token sai bị từ chối, stream trước auth bị từ chối, Retry/address-validation hoạt động, rate-limit handshake chặn vượt ngưỡng, validator đích local cố định chặn địa chỉ công cộng/DNS, giới hạn stream/kết nối có hiệu lực |

Điều kiện giữ WSS bất kể kết quả đo (không thương lượng):

- WSS/TCP 443 luôn là đường dự phòng bắt buộc: UDP bị chặn/lọc ở nhiều
  mạng doanh nghiệp/khách sạn; QUIC nếu tích hợp cũng chỉ là transport
  tuỳ chọn, tự fallback WSS khi UDP không thông.
- Không tự chế crypto: chỉ quinn + rustls (ring). Chứng chỉ tự ký trong
  prototype chỉ để đo; tích hợp thật phải dùng chứng chỉ ACME như WSS và
  xác thực hostname, hoặc pinning có quy trình xoay khoá rõ ràng.
- Auth giữ nguyên mô hình WSS: broker chỉ lưu SHA-256 hash của token, so
  sánh hằng thời gian; token không vào argv/log.
- Đích local cố định phía client (chống SSRF): broker không ép được
  host/port tuỳ ý, như invariant Wave 1.
- Claim công khai không vượt bằng chứng loopback/mô phỏng; không claim
  tốc độ Internet, không claim QUIC "nhanh hơn" ngoài điều kiện đã đo.

Chi phí vận hành phải cân trong kết luận: mở UDP 443 trên VPS/firewall,
theo dõi mất gói UDP, MTU/fragmentation, thư viện quinn thêm bề mặt phụ
thuộc, và việc duy trì hai transport (test ma trận ×2).

## 2. Phương pháp đo

- Prototype: `crates/tunnello-quic-proto`, quinn 0.11 + rustls 0.23
  (ring), ALPN `tunnello-quic/1`. Server echo mỗi stream hai chiều sau
  khi auth trên stream đầu tiên. Client pin chứng chỉ tự ký theo SHA-256
  của DER (không tắt xác thực).
- Đối chứng: TCP-mux một kết nối, khung `[stream_id u32][len u32][payload]`,
  server echo khung; cùng payload, cùng số stream, cùng cách verify
  (độ dài + tổng byte).
- Suy hao mô phỏng ở tầng ứng dụng (không dùng netem: cần sudo và sửa
  qdisc của máy dùng chung — không an toàn trong đợt này):
  - QUIC qua UDP proxy: mỗi datagram bị drop với xác suất loss và trễ
    một chiều cố định; drop kích hoạt retransmit thật của QUIC.
  - TCP-mux qua TCP proxy: mỗi chunk bị trễ thêm một khoảng stall với
    xác suất loss, giữ nguyên thứ tự byte (mô phỏng stall do retransmit
    + head-of-line của một kết nối TCP). Không drop byte TCP được vì
    TCP không cho phép; đây là mô hình xấp xỉ, thiên về mô tả HoL chứ
    không phải mô hình loss TCP đầy đủ (không mô phỏng congestion
    window sụp, RTO, hay SACK).
  - Giới hạn: proxy chạy cùng máy, cộng CPU/độ trễ riêng; delay cố định
    không có jitter; loss độc lập từng gói, không burst; loopback MTU
    lớn hơn Internet. Kết quả chỉ so tương đối hai transport trong cùng
    mô hình, không dự đoán số Internet.
- Mỗi kịch bản chạy lặp và báo trung vị; payload verify để tránh đo
  đường tắt. CPU/RSS/fd lấy từ `/proc/self` của tiến trình bench
  (client+server+proxy cùng tiến trình — số tuyệt đối là của cả hệ đo,
  chỉ so tương đối và kiểm tra rò rỉ).
- Kịch bản: (a) latency sạch 64 B; (b) HoL 10 stream dưới RTT 40 ms +
  loss 2%; (c) throughput 1×32 MiB và 100×1 MiB sạch; (d) handshake/
  reconnect sạch và dưới RTT 40 ms; (e) 1.000 stream mở/đóng, fd/RSS.

## 3. Thiết kế chống amplification/DoS và auth

- **Address validation / Retry:** server có chính sách `require_retry`:
  mọi kết nối mới nhận Retry packet (quinn `Incoming::retry()`), client
  phải chứng minh nhận được tại địa chỉ nguồn trước khi server cấp phát
  trạng thái handshake đầy đủ. Trước validation, quinn-proto áp giới
  hạn anti-amplification 3× theo RFC 9000 §8.1 (hành vi thư viện, không
  phải mã tự viết). Đánh đổi: +1 RTT handshake. **Mặc định bật**
  (`ServerPolicy::default().require_retry = true`, vá QC Wave 4 M3);
  tắt là opt-out tường minh — kịch bản bench handshake sạch làm vậy để
  giữ số đo không-Retry so sánh được, kịch bản Retry bật tường minh.
  Rate-limit theo IP chạy **sau** Retry với nguồn chưa validate, nên
  nguồn giả mạo không đốt được bucket của chủ địa chỉ thật (M1); khi
  opt-out tắt Retry thì giới hạn đó không còn.
- **Giới hạn handshake/kết nối:** semaphore kết nối đồng thời tối đa,
  token-bucket rate-limit theo IP nguồn cho handshake mới (map bucket
  có trần cứng 4.096 IP, dọn bucket đã refill đầy/TTL 600 giây, test
  regression QC Wave 4 M1), timeout auth, `max_concurrent_bidi_streams`
  và cửa sổ flow-control hữu hạn trong TransportConfig, idle timeout +
  keep-alive có giới hạn. Vượt giới hạn: từ chối/đóng ngay, không xếp
  hàng vô hạn. **BLOCK điều kiện mở lại (M2):** chưa có ngân sách bộ nhớ
  tổng (cửa sổ receive/send 64 MiB × số kết nối, buffer stream) và chưa
  đo RSS dưới tải đầy, chưa có timeout handshake riêng ngoài idle —
  phải đóng trước mọi tích hợp/phát hành QUIC.
- **Auth token hash như WSS:** stream đầu tiên là control/auth; client
  gửi token trong kênh đã mã hoá TLS 1.3 của QUIC, server băm SHA-256
  và so hằng thời gian với hash đã lưu, đúng mô hình
  `tunnello-proto::token`. Stream dữ liệu mở trước khi auth xong bị
  đóng kết nối. Token sai: đóng kết nối, đếm vào rate-limit chống dò.
  Không 0-RTT cho dữ liệu có auth (replay).
- **Anti-SSRF đích local cố định:** client chỉ nối tới đích literal
  loopback/RFC1918/ULA đã cấu hình lúc khởi động; validator từ chối
  hostname (không DNS), địa chỉ công cộng, link-local metadata
  (169.254.0.0/16, fe80::/10), multicast, unspecified. Broker chỉ yêu
  cầu mở stream, không truyền host/port.
- **Giới hạn payload/stream:** kích thước khung/stream tối đa, tổng
  byte theo quota như WSS khi tích hợp (prototype chỉ đặt trần stream
  và cửa sổ; quota token là việc của broker, ngoài phạm vi crate này).

## 4. Kết quả đo

Chạy 2026-12-26 trên lamqt-ev, release build, `--runs 3`, load1 lúc bắt
đầu các lượt đo 2,2–4,2. Lượt đo đầu phát hiện lỗi phương pháp (TCP-mux
server chưa bật TCP_NODELAY, latency TCP 41 ms là Nagle/delayed-ACK chứ
không phải transport) — đã sửa lỗi đo và đo lại; ngưỡng mục 1 không đổi.
Bảng dưới là lượt đo sau khi sửa, trung vị của 3 runs.

| Kịch bản | QUIC (quinn+rustls) | TCP-mux (không TLS/auth) | Ngưỡng | Kết quả |
|---|---|---|---|---|
| Latency sạch 64 B p95 | 0,072 ms | 0,073 ms | Q3: ≤ TCP + 0,5 ms | ĐẠT |
| HoL 10 stream, RTT mô phỏng 40 ms + loss 2%, p95 | 43,959 ms | 82,128 ms (runs: 48,7 / 82,1 / 82,2) | Q1: ≤ 50% TCP (= 41,1 ms) | KHÔNG ĐẠT (tỷ lệ 0,535) |
| Throughput 1 stream × 32 MiB | 2.498,8 Mbit/s | 11.183,8 Mbit/s | Q2: ≥ 200 Mbit/s | Đạt tuyệt đối |
| Throughput 100 stream × 1 MiB | 1.678,9 Mbit/s | 13.041,3 Mbit/s | Q2: ≥ 500 và ≥ 80% TCP | KHÔNG ĐẠT vế tương đối (12,9% TCP) |
| Handshake+auth+echo sạch, trung vị | 2,815 ms (Retry: 3,143 ms, 15/15 Retry issued) | 0,117 ms (không TLS/auth) | Q4: ≤ 5 ms | ĐẠT |
| Handshake+auth+echo RTT mô phỏng 40 ms | 214,156 ms | — | Q4: ≤ 90 ms | KHÔNG ĐẠT |
| 1.000 stream mở/echo/đóng | 0,326 s, fd 28→27, RSS +52 KiB trong pha này | — | Q5: fd ±5 | ĐẠT |
| Test an toàn prototype | 7/7 đạt (auth sai, stream trước auth, Retry, pin cert sai, rate-limit, validator SSRF, token hash) | — | Q6 | ĐẠT |

Ghi chú trung thực về số:

- TCP-mux đối chứng không có TLS/WS/auth nên throughput/latency của nó là
  trần lạc quan cho WSS; WSS thật qua broker Wave 3 đạt 4.851,6 Mbit/s
  (100 stream, plain WS, nhiều chặng hơn). QUIC echo trực tiếp 1.678,9
  Mbit/s vẫn thấp hơn cả số WSS nhiều chặng đó trên cùng máy — chi phí
  UDP userspace + mã hoá + một kết nối QUIC duy nhất là thật ở loopback.
  Trên WAN thật, băng thông đường truyền thường là nút thắt trước CPU,
  nhưng điều đó chưa được đo và không được claim.
- HoL: QUIC p95 ổn định ~44 ms qua 3 runs; TCP-mux p95 dao động
  48,7–82,2 ms tuỳ thời điểm stall xếp hàng. Lợi thế HoL của QUIC có
  thật trong mô hình này nhưng tỷ lệ trung vị 0,535 chưa qua ngưỡng
  0,50 đã ghi trước.
- Handshake RTT 40 ms đo 214 ms ≈ 5,3 RTT. Ngưỡng Q4 (2 RTT + 10 ms)
  tự nó đã chặt hơn mức tối thiểu lý thuyết của thiết kế hiện tại
  (handshake 1 RTT + auth 1 RTT + echo 1 RTT = 3 RTT = 120 ms) — đây là
  lỗi số học khi đặt ngưỡng, ghi nhận tại đây, nhưng không sửa ngưỡng
  hồi tố để đổi kết luận; 214 ms vẫn cao hơn cả mức tối thiểu 120 ms,
  cho thấy còn vòng chờ thừa (handshake-confirmed/PTO/reordering của
  proxy mô phỏng) cần điều tra nếu mở lại.
- RSS tuyệt đối của tiến trình bench sau pha throughput ~157 MB (buffer
  của cả client+server+proxy cùng tiến trình, allocator giữ lại); pha
  1.000 stream chỉ tăng 52 KiB và fd không rò. CPU pha throughput
  (cả hai transport, 3 runs) 4,41 s CPU-time.
- Mô hình suy hao là mô phỏng tầng ứng dụng (mục 2), không phải netem,
  không phải Internet. Loss độc lập, delay cố định không jitter, proxy
  cùng máy.

## 5. Kết luận GO/NO-GO

**NO-GO tích hợp QUIC ở Wave 4; giữ WSS là transport duy nhất.**

Lý do theo tiêu chí ghi trước: Q1 không đạt (0,535 > 0,50), Q2 không đạt
vế tương đối (100-stream QUIC = 12,9% TCP-mux loopback, và thấp hơn cả
số WSS Wave 3 nhiều chặng), Q4 không đạt ở RTT mô phỏng (214 > 90 ms).
Q3/Q5/Q6 đạt. Ba ngưỡng trượt, trong đó throughput là trượt xa, nên
chi phí vận hành hai transport + mở UDP 443 + bề mặt phụ thuộc quinn
chưa được bù bằng lợi thế đo được.

Điều kiện mở lại (vòng sau, tiêu chí ghi trước mới): đo trên WAN/VPS thật
với đối chứng WSS+TLS đầy đủ thay vì TCP-mux trần; tối ưu throughput
QUIC (congestion control, GSO/pacing, nhiều kết nối) và gộp auth vào
vòng handshake đầu; đặt lại ngưỡng Q4 theo số RTT tối thiểu của thiết
kế. Prototype `crates/tunnello-quic-proto` giữ lại làm bằng chứng và
điểm xuất phát, ngoài workspace members, không ảnh hưởng broker/client.
WSS/TCP 443 vẫn là đường bắt buộc kể cả khi QUIC được mở lại (UDP hay bị
chặn). Không claim Internet từ các số này.

Vá sau QC Wave 4 (không đổi kết luận/số đo trên): prototype đạt
fmt/clippy sạch `-D warnings`, test prototype 11/11 (7 integration +
4 unit regression: rate-limiter map trần cứng/dọn refill/TTL và Retry
mặc định bật — M1/M3 mục 3). M2 (ngân sách bộ nhớ tổng + timeout
handshake riêng) vẫn là BLOCK điều kiện mở lại.
