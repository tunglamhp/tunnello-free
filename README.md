# Tunnello (rebuild)

Tunnello là một tunnel tự host (self-hosted): client chạy sau NAT mở kết nối
WebSocket qua TLS (cổng 443) tới broker do chính người vận hành chạy, và broker
chuyển tiếp lưu lượng HTTP/TCP công khai về dịch vụ local mà client đã cấu hình
cố định.

> **Trạng thái: đang xây lại (Wave 3), CHƯA phát hành.**
> Repo này là bản xây lại từ đầu. Wave 1 (protocol v2, broker, client, echo
> mẫu, benchmark), Wave 2 (ACME DNS-01, đóng gói/cài một lệnh, token expiry,
> slug freeze) và Wave 3 (kho token SQLite + quota theo token, dashboard quản
> trị nhúng, observability) đã chạy ghép thật với nhau trên loopback/sandbox
> và có test + số đo kèm theo (mục dưới). Chưa có bản phát hành công khai,
> chưa ký số production, chưa có gói thương mại/billing. Tài liệu này không
> tuyên bố điều gì vượt quá bằng chứng chạy thật đã ghi.

## Wave 3 có gì

- **Token/quota theo token** (xem [`docs/token-quota.md`](docs/token-quota.md)):
  kho SQLite (`--db`, file mode 600, chỉ lưu hash SHA-256, migration có backup
  + rollback), file JSON cũ (`--store`) vẫn chạy và import sang SQLite không
  cấp lại token. Quota gộp theo token trên mọi phiên: băng thông, byte theo
  tháng UTC, số phiên/stream đồng thời, scope theo loại tunnel; tenant cạn
  quota không ảnh hưởng tenant khác. Xoay/thu hồi token đóng phiên đang chạy;
  chống brute-force token có khoá tăng dần. Audit log chỉ ghi sự kiện + token
  id, chi tiết không chứa slug/tenant/session id/IP/token; retention cấu hình
  được, **mặc định 90 ngày** rồi tự prune.
- **Dashboard quản trị nhúng** (xem [`docs/dashboard.md`](docs/dashboard.md)):
  cổng quản trị riêng tách khỏi cổng tunnel công khai, 5 màn Tổng quan /
  Tunnel / Token / Quota / Nhật ký-Doctor, đăng nhập một admin bằng mật khẩu
  băm Argon2id, phiên phía máy chủ hết hạn tuyệt đối 8 giờ, CSRF mọi form,
  token tạo/xoay chỉ hiện một lần. HTTP thường chỉ bind loopback; mở ra mạng
  ngoài bắt buộc TLS riêng cho cổng quản trị. Chưa có nhiều admin, MFA/passkey
  hay idle-timeout.
- **Observability** (xem [`docs/observability.md`](docs/observability.md)):
  `/metrics`, `/healthz`, `/readyz` trên cổng quản trị; nhãn metric chỉ lấy
  từ tập cố định nên không chứa slug/token/IP/tên khách. Log phiên của broker
  không in slug, session id, token id hay IP nguồn. `scripts/doctor.sh` kiểm
  tra host chỉ-đọc (đĩa, đồng hồ, quyền file kho, hạn chứng chỉ, quota tổng
  hợp) và nằm trong gói đóng gói cùng tài liệu Wave 3. Một số kiểm tra trong
  broker (hạn chứng chỉ, đĩa, đồng hồ) hiện báo **cảnh báo** trung thực vì
  broker chưa tự đo — không báo "đạt" giả. Tunnello không tuyên bố "no-log"
  tuyệt đối: audit/log vận hành đã redact có retention rõ ràng như trên.

## Bằng chứng Wave 3 (2026-12-26, máy phát triển, loopback/sandbox)

- `cargo test --workspace`: **249 test, 0 fail** — proto 41, broker 99
  (unit 33 + integration 26 + dashboard 25 + token/quota 15), client 18,
  echo 5, bench/integration 9, acme 41, obs 36. Broker ↔ client ↔ echo thật:
  HTTP/TCP/WebSocket qua tunnel, token sai/hết hạn/bị thu hồi bị từ chối và
  đóng phiên đang chạy, quota gộp nhiều phiên + cạn quota giữa phiên, scope
  sai bị từ chối, dashboard auth/CSRF/session/XSS, metrics/health không lộ
  danh tính, migration kho + rollback khi lỗi, audit retention prune đúng
  biên. ACME test bằng mock ACME/DNS, chưa chạy CA thật.
- Benchmark loopback (`bash scripts/bench.sh`, broker plain dev loopback
  không TLS + client + echo thật trong cùng tiến trình, mỗi phép đo 3 lần
  lấy trung vị): latency HTTP thêm qua tunnel p95 **0,148 ms** (ngưỡng
  ≤5 ms), throughput TCP 1 stream **2.941 Mbit/s** (≥200), 100 stream
  **3.627 Mbit/s** (≥500, đo khi máy có tải song song), 1.000 stream mở/đóng
  fd delta **0** (±5), reconnect sau broker restart **0,25 s** (≤10 s). Số
  này là loopback cùng máy, không phải hiệu năng qua Internet/WSS.
- Đóng gói/cài một lệnh (`bash scripts/package.sh`, `scripts/install.sh`,
  xem [`docs/install.md`](docs/install.md)): tarball deterministic +
  `SHA256SUMS` + `MANIFEST` hash từng file (gồm `scripts/doctor.sh` và tài
  liệu dashboard/token-quota/observability), installer verify checksum trước
  khi giải nén/chạy code, upgrade giữ config/data, rollback bằng symlink
  `previous`, unit systemd hardened mẫu cho broker/client/ACME. Test staging
  sandbox `bash scripts/test-packaging.sh`: **13/13 check PASS**. Đây là
  bằng chứng sandbox cùng máy, chưa phải cài systemd thật trên máy sạch,
  và gói hiện **chưa ký số** (`signed=0`).
- ACME (`crates/tunnello-acme`, xem [`docs/acme.md`](docs/acme.md)): cấp/gia
  hạn cert wildcard qua DNS-01, token DNS không qua argv, state 0700/cert-key
  0600, export cert cho broker qua hook riêng. **Chưa chạy ACME thật**
  (staging/production đều chưa), và token DNS chỉ an toàn khi giới hạn ở zone
  challenge được uỷ quyền — đọc BLOCK B3 trong `docs/acme.md` trước khi cấp
  token.
- Playbook 5 bước Launch/Doctor/Drive/Evidence/Cleanup
  (`bash scripts/playbook.sh`, xem [`docs/playbook.md`](docs/playbook.md))
  đã chạy thật toàn bộ trên loopback, gồm `scripts/doctor.sh --self-test`
  **12/12 PASS**.

## Chưa chứng minh / BLOCK còn mở

- Phát hành công khai: ký số bằng khoá offline của operator, bản phát hành
  thật, cài systemd thật trên máy sạch — đều chưa.
- ACME thật + zone DNS challenge được uỷ quyền (B3); reload cert không
  downtime (gia hạn hiện cần restart broker).
- Dashboard TLS thật với cert thật chưa staging; một admin duy nhất, chưa
  MFA/passkey/idle-timeout; rate-limit đăng nhập/token theo IP chưa chống
  tấn công phân tán.
- Nhiều broker cùng một kho: meter tháng chia sẻ qua SQLite nhưng cap băng
  thông/phiên/stream tính riêng từng tiến trình — chưa phải cấu hình được
  hỗ trợ. Poll reload kho 0,5 giây nên thu hồi qua CLI không tức thì tuyệt đối.
- Hiệu năng/độ ổn định qua Internet/WSS, chống lạm dụng hosted và mọi tính
  năng thương mại/billing — chưa có, không tuyên bố.

## Cấu trúc workspace

| Crate | Vai trò |
|---|---|
| `crates/tunnello-proto` | Protocol v2: frame codec, control message JSON, flow-control credit, slug, token. Không I/O. |
| `crates/tunnello-broker` | Broker tự host: xác thực token (hash, expiry), kho SQLite + quota theo token, dashboard quản trị, cấp slug/cổng TCP, reverse proxy HTTP/WebSocket + TCP. |
| `crates/tunnello-client` | Client tunnel: kết nối ra ngoài tới broker, đích local cố định, reconnect backoff. |
| `crates/tunnello-acme` | ACME DNS-01 wildcard, tiến trình/user riêng, không link vào broker. |
| `crates/tunnello-obs` | Metrics/health/log-redaction/doctor không danh tính cho broker/dashboard. |
| `crates/tunnello-echo` | Origin echo mẫu (HTTP/TCP/WebSocket) cho test/benchmark/playbook. |
| `crates/tunnello-bench` | Harness tích hợp broker↔client↔echo + benchmark loopback. |

Đặc tả wire protocol: [`docs/protocol.md`](docs/protocol.md).
Cài đặt/đóng gói: [`docs/install.md`](docs/install.md).
Dashboard: [`docs/dashboard.md`](docs/dashboard.md).
Token/quota/audit: [`docs/token-quota.md`](docs/token-quota.md).
Observability/doctor: [`docs/observability.md`](docs/observability.md).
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
