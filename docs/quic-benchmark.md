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
  hàng vô hạn. **M2 đã đóng ở lab.4 (mục 7):** ngân sách bộ nhớ tổng
  tính được từ hằng số (201 MiB ≤ trần 256 MiB), timeout handshake
  riêng 5 giây ngoài idle 30 giây, RSS đo dưới tải đầy thấp xa trần.
  Đóng M2 không đổi kết luận NO-GO tích hợp QUIC.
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
handshake riêng) lúc đó vẫn là BLOCK điều kiện mở lại; đã đóng ở
lab.4 (mục 7).

## 6. Đo lại lab.3: netem thật, đối chứng WSS+TLS (2026-12-26)

Điều kiện mở lại ở mục 5 đã thực hiện một phần: suy hao thật bằng
netem thay mô hình tầng ứng dụng, đối chứng thêm **WSS hiện tại đầy
đủ** (broker + client + echo thật, TLS thật) bên cạnh QUIC prototype
(Retry bật như production) và TCP-mux trần. Chưa phải WAN/VPS thật:
một máy loopback, mỗi ô trong user+net namespace riêng, netem
`delay RTT/2 + loss%` chỉ trên chặng giả lập WAN (kiểm chứng bằng
ping từng ô), delay cố định không jitter, loss độc lập không burst,
**không giới hạn băng thông/hàng đợi** nên ô loss 0 là CPU-bound
cùng máy. Ma trận RTT 20/40/80 ms × loss 0/1/3%, 5 runs/ô, báo
trung vị; load1 đầu mỗi ô 0,32–2,61. **Không claim Internet.**

Ngưỡng cũ mục 1 áp nguyên, không nới. Kết quả theo cổng:

| Cổng | Kết quả lab.3 | Đạt/Trượt |
|---|---|---|
| HoL p95 ≤ 0,50 × TCP-mux, ô loss>0 | Đạt 3/6 (20/1%: 0,444; 40/3%: 0,310; 80/1%: 0,442). Trượt 20/3%: 0,594; 40/1%: 0,508; 80/3%: 0,667. So WSS thật đạt 6/6 (tỷ lệ 0,101–0,482) | **TRƯỢT** |
| Throughput 100 stream ≥ 80% TCP-mux, mọi ô | Ô loss>0 đạt 6/6 (0,985–2,357). Ô loss 0 trượt RTT20 (0,455) và RTT40 (0,686); QUIC RTT20/loss0 453,5 Mbit/s cũng dưới vế tuyệt đối ≥500 | **TRƯỢT** |
| Handshake RTT40 ≤ 90 ms | 166,6 / 170,6 / 172,8 ms (loss 0/1/3, Retry bật); no-Retry 132,2 ms. Ngưỡng thấp hơn tối thiểu lý thuyết 3 RTT = 120 ms của thiết kế handshake+auth+echo — ghi nhận, không sửa hồi tố | **TRƯỢT** |

Số chọn lọc (trung vị 5 runs): dưới loss, QUIC thắng WSS hiện tại ở
throughput 100 stream trong **6/6 ô có loss (1,55–2,55× WSS)** và
HoL p95 bằng 0,10–0,48× WSS; ví dụ RTT40/loss3% HoL p95: WSS
406,2 ms, QUIC 41,2 ms, TCP-mux 132,9 ms; throughput RTT40/loss1%:
WSS 5,9, QUIC 10,5, TCP-mux 4,7 Mbit/s. Ngược lại đường sạch QUIC
thua CPU rõ: RTT20/loss0 throughput WSS 1.208,1 vs QUIC 453,5
Mbit/s (38–47% WSS ở RTT20/40 loss 0). Handshake QUIC (Retry bật)
nhanh hơn WSS ~1,5× ở mọi ô (RTT40/loss0: 166,6 vs 249,7 ms) nhưng
vẫn trên ngưỡng 90 ms. Ô loss 0 phương sai cao (CPU-bound); đọc số
kèm điều kiện ở trên.

**Kết luận lab.3: vẫn NO-GO tích hợp QUIC, giữ WSS là transport duy
nhất** — cả ba nhóm ngưỡng đều có ô trượt, đúng quy tắc cũ. Bằng
chứng đã đổi chất so với Wave 4: lợi thế QUIC dưới loss thật là thật
và lớn so với cả WSS hiện tại lẫn TCP-mux trần (mô hình tầng ứng
dụng cũ đánh giá thấp QUIC); chặn tích hợp nay nằm ở throughput
đường sạch (CPU userspace UDP), ngưỡng handshake, và các BLOCK cũ
chưa đóng (M2 ngân sách bộ nhớ, WAN/VPS thật, UDP qua
firewall/NAT).

Điều kiện mở lại tiếp: (a) tối ưu throughput sạch QUIC
(GSO/pacing, congestion, nhiều kết nối) và đo lại ô loss 0;
(b) thiết kế lại handshake/auth (gộp auth vào vòng đầu / 0-RTT có
kiểm soát replay) kèm **ngưỡng Q4 mới ghi trước khi đo lại**;
(c) đóng BLOCK M2; (d) đo WAN/VPS thật + UDP qua NAT/firewall;
(e) WSS fallback bắt buộc giữ nguyên. Chưa chứng minh: Internet
thật, jitter/burst loss, trần băng thông có hàng đợi
(bufferbloat), nhiều client đồng thời, MTU/fragmentation đường
thật, CPU khi broker/client tách máy.

## 7. Đóng BLOCK M2: ngân sách bộ nhớ + timeout handshake (lab.4, 2026-12-26)

Phạm vi: chỉ prototype `crates/tunnello-quic-proto`. QUIC vẫn NO-GO
tích hợp, WSS giữ nguyên; đóng M2 chỉ gỡ một điều kiện mở lại, các
điều kiện (a), (b), (d), (e) mục 6 còn nguyên.

Trước lab.4: cửa sổ receive 64 MiB + send 64 MiB mỗi kết nối (8 GiB ở
trần 64 kết nối), buffer echo 256 KiB/stream không trần tổng (4 GiB ở
64×256 stream), datagram buffer mặc định của quinn ~2,25 MiB/kết nối
dù prototype không dùng datagram, handshake treo giữ permit tới idle
timeout 30 giây.

Ngân sách sau lab.4 — mọi hạng mục tính được từ hằng số trong
`src/lib.rs` (`memory_budget_bytes()`, unit test khóa số):

| Hạng mục | Tính | MiB |
|---|---|---|
| Receive window | 64 kết nối × 1 MiB | 64 |
| Send window | 64 kết nối × 1 MiB | 64 |
| Buffer echo | semaphore toàn cục 256 stream × 32 KiB | 8 |
| Dự phòng trạng thái/kết nối (TLS/quinn, stream state, task) | 64 × 1 MiB | 64 |
| Dự phòng map rate-limiter (≤4.096 bucket) | — | 1 |
| **Tổng hạch toán** | | **201 ≤ trần 256** |

Stream receive window 256 KiB không cộng thêm: dữ liệu stream đệm
tính vào cả cửa sổ kết nối nên tổng đệm nhận/kết nối không vượt
1 MiB. Datagram buffer tắt cả hai chiều. `max_connections` trong
policy bị kẹp ở 64 để không phá ngân sách. Permit echo lấy trước khi
accept stream nên stream xếp hàng không giữ task/buffer phía server;
echo write kẹt quá 30 giây bị cắt, trả permit. Timeout handshake
riêng 5 giây + auth 5 giây: half-open giữ permit tối đa 10 giây,
không chờ idle 30 giây (test regression: handshake treo sau Retry bị
proxy chặn, kết nối không auth, echo 4 MiB/stream và 64 stream đồng
thời qua cửa sổ mới không deadlock).

Đo RSS thật (release, server/client tách tiến trình qua
`examples/mem_budget_load.rs`, mẫu VmRSS server mỗi 0,1 giây, máy
lamqt-ev loopback, load1 đầu các pha 0,99–2,48; baseline server
~5,3 MiB):

| Pha tải đầy | Peak RSS server | Delta so baseline |
|---|---|---|
| 64 kết nối half-open (handshake xong, không auth) | 8.924 KiB | 3.604 KiB |
| 64 kết nối × 8 stream ghi đầy, không đọc echo (lặp 2 lần) | 88.940 / 91.092 KiB | 83.616 / 85.792 KiB |
| 64 kết nối × 200 stream mở (12.800 stream, 1 byte/stream) | 16.468 KiB | 11.168 KiB |
| 32 full-load × 8 stream + 32 half-open đồng thời | 53.136 KiB | 47.852 KiB |

Peak tuyệt đối cao nhất 91.092 KiB ≈ 89 MiB, thấp xa trần 256 MiB và
dưới tổng hạch toán 201 MiB (không phải mọi cửa sổ đều vật chất hóa
thành RSS). Ghi chú đo: mở 256 stream dữ liệu/kết nối phía client bị
chặn chờ credit (stream auth chiếm một credit) nên pha stream dùng
200/kết nối. Bench cũ chạy lại 1 run hoàn tất (throughput loopback
1 stream 1.631 Mbit/s, 100 stream 2.663 Mbit/s — một run, không so
sánh chính thức với số cũ). Test prototype 16/16 (6 unit + 10
integration), clippy `--all-targets -D warnings` sạch.

**Kết luận M2: ĐÃ ĐÓNG trong prototype.** Còn lại ngoài M2: throughput
đường sạch, ngưỡng handshake Q4, WAN/VPS thật + UDP qua NAT/firewall
— QUIC vẫn NO-GO tích hợp cho tới khi các điều kiện đó đóng bằng
tiêu chí ghi trước mới.
