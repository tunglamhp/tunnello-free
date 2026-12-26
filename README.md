# Tunnello (rebuild)

Tunnello là một tunnel tự host (self-hosted): client chạy sau NAT mở kết nối
WebSocket qua TLS (cổng 443) tới broker do chính người vận hành chạy, và broker
chuyển tiếp lưu lượng HTTP/TCP công khai về dịch vụ local mà client đã cấu hình
cố định.

> **Trạng thái: đang xây lại (Wave 1), CHƯA phát hành.**
> Repo này là bản xây lại từ đầu. Lõi Wave 1 (protocol v2, broker, client,
> echo mẫu, benchmark) đã chạy ghép thật với nhau trên loopback và có test +
> số đo kèm theo (mục dưới). Chưa có bản cài đặt phát hành, chưa có gói
> thương mại, chưa có dashboard/ACME/billing. Tài liệu này không tuyên bố
> điều gì về mức độ ghi log, giới hạn sử dụng hay giá ngoài những gì đã có
> bằng chứng chạy thật.

## Bằng chứng Wave 1 (2026-12-26, máy phát triển, loopback)

- `cargo test --workspace`: **90 test, 0 fail** — proto 41, broker 17,
  client 18, echo 5, bench/integration 9 (broker ↔ client ↔ echo thật:
  HTTP GET/POST + body 1 MiB, TCP echo, WebSocket echo qua tunnel HTTP,
  half-close, token sai bị 401, thu hồi token đóng phiên đang chạy,
  slug/hostname/tcp_port từ `HelloAck` khớp phía client).
- Benchmark loopback (`bash scripts/bench.sh`, broker plain dev loopback
  không TLS + client + echo thật trong cùng tiến trình, mỗi phép đo 3 lần
  lấy trung vị): latency HTTP thêm qua tunnel p95 **0,157 ms** (ngưỡng
  ≤5 ms), throughput TCP 1 stream **3.185 Mbit/s** (≥200), 100 stream
  **4.460 Mbit/s** (≥500), 1.000 stream mở/đóng fd delta **0** (±5),
  reconnect sau broker restart **0,59 s** (≤10 s). Số này là loopback
  cùng máy, không phải hiệu năng qua Internet/WSS.
- Playbook 5 bước Launch/Doctor/Drive/Evidence/Cleanup
  (`bash scripts/playbook.sh`, xem [`docs/playbook.md`](docs/playbook.md))
  đã chạy thật toàn bộ trên loopback.

Chưa chứng minh ở Wave 1: vận hành production (TLS wildcard/ACME, đóng gói,
cài đặt 1 lệnh), hiệu năng/độ ổn định qua Internet, chống lạm dụng hosted,
và mọi tính năng thương mại.

## Cấu trúc workspace

| Crate | Vai trò |
|---|---|
| `crates/tunnello-proto` | Protocol v2: frame codec, control message JSON, flow-control credit, slug, token. Không I/O. |
| `crates/tunnello-broker` | Broker tự host: xác thực token (hash), cấp slug/cổng TCP, reverse proxy HTTP/WebSocket + TCP. |
| `crates/tunnello-client` | Client tunnel: kết nối ra ngoài tới broker, đích local cố định, reconnect backoff. |
| `crates/tunnello-echo` | Origin echo mẫu (HTTP/TCP/WebSocket) cho test/benchmark/playbook. |
| `crates/tunnello-bench` | Harness tích hợp broker↔client↔echo + benchmark loopback. |

Đặc tả wire protocol: [`docs/protocol.md`](docs/protocol.md).
Playbook vận hành local: [`docs/playbook.md`](docs/playbook.md).

## Nguyên tắc an toàn đã chốt trong protocol

- **Đích cố định ở client:** message `Open` chỉ chứa `kind` (`http`/`tcp`),
  tuyệt đối không có host/port/đích. Broker không thể ép client nối tới địa chỉ
  tuỳ ý (bất biến chống SSRF).
- **Token không đi qua frame hay argv:** token gửi qua header
  `Authorization: Bearer …` khi nâng cấp WebSocket; broker chỉ lưu hash SHA-256.
- **Giới hạn cứng trong protocol:** payload frame ≤ 64 KiB, tối đa 2048 stream
  mỗi session, credit flow-control có trần — peer vi phạm bị ngắt session.
- **Broker chấm dứt TLS:** broker nhìn thấy lưu lượng dạng rõ ở tầng tunnel.
  Đây không phải mã hoá đầu-cuối; dịch vụ local được expose phải tự xác thực.

## Giấy phép

MIT — xem [`LICENSE`](LICENSE). Phần lõi theo MIT; mô hình open-core (tính năng
thương mại đóng) là định hướng đã duyệt nhưng chưa tồn tại trong repo này.
