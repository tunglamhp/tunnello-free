# Tunnello (rebuild)

Tunnello là một tunnel tự host (self-hosted): client chạy sau NAT mở kết nối
WebSocket qua TLS (cổng 443) tới broker do chính người vận hành chạy, và broker
chuyển tiếp lưu lượng HTTP/TCP công khai về dịch vụ local mà client đã cấu hình
cố định.

> **Trạng thái: đang xây lại (Wave 2), CHƯA phát hành.**
> Repo này là bản xây lại từ đầu. Wave 1 (protocol v2, broker, client, echo
> mẫu, benchmark) và Wave 2 (ACME DNS-01, đóng gói/cài một lệnh, token expiry,
> giới hạn băng thông theo phiên, slug freeze) đã chạy ghép thật với nhau trên
> loopback/sandbox và có test + số đo kèm theo (mục dưới). Chưa có bản phát
> hành công khai, chưa ký số production, chưa có gói thương mại, chưa có
> dashboard/billing. Tài liệu này không tuyên bố điều gì về mức độ ghi log,
> giới hạn sử dụng hay giá ngoài những gì đã có bằng chứng chạy thật.

## Bằng chứng Wave 2 (2026-12-26, máy phát triển, loopback/sandbox)

- `cargo test --workspace`: **143 test, 0 fail** — proto 41, broker 29,
  client 18, echo 5, bench/integration 9, acme 41 (broker ↔ client ↔ echo
  thật: HTTP GET/POST + body 1 MiB, TCP echo, WebSocket echo qua tunnel HTTP,
  half-close, token sai/hết hạn bị 401, thu hồi token đóng phiên đang chạy,
  giới hạn băng thông theo phiên, slug/hostname/tcp_port từ `HelloAck` khớp
  phía client; ACME test bằng mock ACME/DNS, chưa chạy CA thật).
- Benchmark loopback (`bash scripts/bench.sh`, broker plain dev loopback
  không TLS + client + echo thật trong cùng tiến trình, mỗi phép đo 3 lần
  lấy trung vị): latency HTTP thêm qua tunnel p95 **0,148 ms** (ngưỡng
  ≤5 ms), throughput TCP 1 stream **3.291 Mbit/s** (≥200), 100 stream
  **4.974 Mbit/s** (≥500), 1.000 stream mở/đóng fd delta **0** (±5),
  reconnect sau broker restart **0,25 s** (≤10 s). Số này là loopback
  cùng máy, không phải hiệu năng qua Internet/WSS.
- Đóng gói/cài một lệnh (`bash scripts/package.sh`, `scripts/install.sh`,
  xem [`docs/install.md`](docs/install.md)): tarball deterministic +
  `SHA256SUMS` + `MANIFEST` hash từng file, installer verify checksum trước
  khi giải nén/chạy code, upgrade giữ config/data, rollback bằng symlink
  `previous`, unit systemd hardened mẫu cho broker/client/ACME. Test staging
  sandbox `bash scripts/test-packaging.sh`: **13/13 check PASS** (cài http
  loopback + `file://`, tunnel WSS loopback bằng binary đã cài/đã rollback,
  các đường từ chối checksum/chữ ký/MANIFEST/redirect https→http). Đây là
  bằng chứng sandbox cùng máy, chưa phải cài systemd thật trên máy sạch.
- ACME (`crates/tunnello-acme`, xem [`docs/acme.md`](docs/acme.md)): cấp/gia
  hạn cert wildcard qua DNS-01 (Cloudflare/Porkbun), token DNS không qua argv,
  state 0700/cert-key 0600, export cert cho broker qua hook riêng. **Chưa
  chạy ACME thật** (Pebble/staging/production đều chưa), và token DNS chỉ an
  toàn khi giới hạn ở zone challenge được uỷ quyền — đọc BLOCK B3 trong
  `docs/acme.md` trước khi cấp token.
- Playbook 5 bước Launch/Doctor/Drive/Evidence/Cleanup
  (`bash scripts/playbook.sh`, xem [`docs/playbook.md`](docs/playbook.md))
  đã chạy thật toàn bộ trên loopback.

Chưa chứng minh ở Wave 2: phát hành công khai (ký số minisign bằng khoá
offline của operator, GitHub release thật), ACME thật, cài systemd thật trên
máy sạch, hiệu năng/độ ổn định qua Internet/WSS, reload cert không downtime
(gia hạn hiện cần restart broker), giới hạn băng thông theo token (hiện theo
phiên), chống lạm dụng hosted, và mọi tính năng thương mại.

## Cấu trúc workspace

| Crate | Vai trò |
|---|---|
| `crates/tunnello-proto` | Protocol v2: frame codec, control message JSON, flow-control credit, slug, token. Không I/O. |
| `crates/tunnello-broker` | Broker tự host: xác thực token (hash, expiry), cấp slug/cổng TCP, reverse proxy HTTP/WebSocket + TCP, giới hạn băng thông theo phiên. |
| `crates/tunnello-client` | Client tunnel: kết nối ra ngoài tới broker, đích local cố định, reconnect backoff. |
| `crates/tunnello-acme` | ACME DNS-01 wildcard (Cloudflare/Porkbun), tiến trình/user riêng, không link vào broker. |
| `crates/tunnello-echo` | Origin echo mẫu (HTTP/TCP/WebSocket) cho test/benchmark/playbook. |
| `crates/tunnello-bench` | Harness tích hợp broker↔client↔echo + benchmark loopback. |

Đặc tả wire protocol: [`docs/protocol.md`](docs/protocol.md).
Cài đặt/đóng gói: [`docs/install.md`](docs/install.md).
ACME: [`docs/acme.md`](docs/acme.md).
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
