# Tunnello Wave 1 — Playbook (Launch / Doctor / Drive / Evidence / Cleanup)

Trạng thái: Wave 1, đang xây lại, **chưa phát hành**. Playbook này dựng hệ
thống thật (echo + broker + client) trên loopback bằng plain `ws://`
(dev only, không TLS) để kiểm chứng ghép nối; nó không chứng minh đường
WSS/TLS production.

## Chạy một lệnh

```bash
bash scripts/playbook.sh
```

Script dùng binary `target/release/` nếu có, không thì `target/debug/`,
không nữa thì tự build (`CARGO_BUILD_JOBS=2`, `nice -n 10`). Có thể ép
thư mục binary bằng `TUNNELLO_BIN_DIR=/path/to/bin`.

## Năm bước

1. **Launch** — chọn cổng trống ngẫu nhiên trên loopback; tạo token bằng
   `tunnello-broker token create --slug playbook1` (token ghi vào file tạm
   quyền `600`, không bao giờ in ra); dựng `tunnello-echo`,
   `tunnello-broker serve` (base domain `localhost`), rồi
   `tunnello-client --token-file …` expose cả HTTP lẫn TCP target của echo.
   Chờ client log `connected slug=playbook1 … tcp_port=…`.
2. **Doctor** — kiểm 5 cổng đang nghe (echo http/tcp, broker ws/http,
   tunnel tcp), file token đúng quyền `600`, client đã connected, và token
   sai (đúng định dạng nhưng chưa cấp) bị broker từ chối **HTTP 401** khi
   nâng cấp WebSocket.
3. **Drive** — `curl` HTTP GET + POST qua tunnel bằng header
   `Host: playbook1.localhost` tới cổng HTTP của broker, kiểm body echo;
   `nc` gửi `hello-tcp` qua `tcp_port` của tunnel, kiểm echo khớp.
   (WebSocket echo qua tunnel được kiểm bằng integration test
   `websocket_echo_through_http_tunnel`, không nằm trong script này.)
4. **Evidence** — ghi log từng tiến trình, kết quả Drive và `summary.txt`
   (thời gian, slug, cổng, load) vào thư mục evidence tạm
   `/tmp/tunnello-playbook.XXXXXX/evidence/` và in đường dẫn. Token không
   bao giờ nằm trong evidence.
5. **Cleanup** — giết cả 3 tiến trình, xoá file token + token store tạm,
   xác nhận cả 5 cổng đã đóng. Thư mục evidence được giữ lại để đối chiếu;
   xoá tay khi không cần nữa.

Mỗi bước in `PASS`/`FAIL`; bất kỳ FAIL nào cũng dừng script với exit code
khác 0 và vẫn giết tiến trình/xoá token qua trap.

## Benchmark liên quan

```bash
bash scripts/bench.sh /tmp/tunnello-bench.json
```

Đo latency HTTP trực tiếp vs qua tunnel, throughput TCP 1 và 100 stream,
1.000 stream mở/đóng (fd/RSS trước–sau) và reconnect sau khi broker
restart, mỗi phép đo 3 lần lấy trung vị, ngưỡng chốt trước trong hợp đồng
QC Wave 1. Script từ chối đo khi load1 ≥ 6.

## Observability (Wave 3)

Bước Doctor chạy thêm `bash scripts/doctor.sh --self-test` (ngưỡng
cert/quota/store/disk + fixture chống rò danh tính, log vào evidence).
Metrics/health/log/doctor đầy đủ: xem `docs/observability.md`. Endpoint
`/metrics`, `/healthz`, `/readyz` chưa gắn vào broker trong bước này —
đó là việc của bước tích hợp theo hợp đồng trong tài liệu đó.
