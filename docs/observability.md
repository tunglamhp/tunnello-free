# Tunnello — Observability (metrics, health, log, doctor)

Trạng thái: Wave 3, đang xây lại, **chưa phát hành**. Tài liệu này mô tả
crate `tunnello-obs` và cách broker/dashboard đã gắn nó: `/metrics`,
`/healthz`, `/readyz` chạy trên cổng quản trị của broker (xem
`docs/dashboard.md`). Crate không tự mở cổng mạng.

## Nguyên tắc riêng tư (không thương lượng)

- **Không danh tính tenant trong bất kỳ đầu ra nào**: metrics, health,
  log và doctor không chứa slug, token, địa chỉ IP, hostname khách,
  e-mail hay nội dung traffic.
- Số liệu theo từng tài khoản chỉ nằm sau xác thực của dashboard.
  Metrics/doctor chỉ có số tổng hợp (đếm, tỉ lệ, phần trăm).
- Không tuyên bố "no-log" tuyệt đối. Tuyên bố trung thực là: log sự
  kiện vận hành đã redact, không log nội dung; log phiên của broker
  không chứa slug/session id/token id/IP nguồn. Audit trong kho
  SQLite (sự kiện + token id, chi tiết không danh tính) có retention
  cấu hình được, **mặc định 90 ngày** (`--audit-retention-days`,
  prune lúc khởi động + hằng ngày + `audit prune` thủ công; xem
  `docs/token-quota.md` mục 5). Thời gian giữ log file của hệ thống
  do operator cấu hình và phải khớp tuyên bố công khai.
- Endpoint metrics/health là **quản trị**: chỉ bind loopback hoặc sau
  xác thực + allowlist, không bao giờ public cùng cổng tunnel.

## Metrics

Định dạng text exposition của Prometheus (0.0.4), render bằng
`Metrics::render_prometheus()`. Mọi giá trị label lấy từ enum đóng
trong code — không có API nhận label tự do — nên số series bị chặn cứng
ở `MAX_SERIES = 390` bất kể số tenant/phiên. Label duy nhất không phải
enum là `version` trên `tunnello_build_info`, lấy từ hằng số biên dịch
và bị thay bằng `unknown` nếu không đúng dạng phiên bản ngắn. Label
`slot` của gauge generation theo slot (lab.17 lane B) cũng là enum đóng:
`ws`/`https-default`/`admin` cố định, slot tên miền riêng là
`https-custom-<chỉ số>` theo thứ tự cấu hình của operator (không bao
giờ là tên miền khách), chỉ số bị chặn cứng 256 ngay trong module
metrics — setter từ chối chỉ số từ 256 trở lên và không tạo series —
nên trần 390 = 131 series cố định (gồm nhãn protocol `udp` lab.18, 4 series pool bắt tay lab.24, 5 series cổng store lab.25, 1 series cổng handler dashboard/portal lab.27 và 5 series pool relay công khai lab.27, 2 series cổng domain task lab.29, 2 series cổng error-write lab.29, 2 series guard-map evict/fail-closed lab.29, 2 series mail outbox rotation/drop lab.29 và 3 series refusal-audit/shutdown lab.29) + tối đa 259 series slot (3 cố định + 256
tên miền riêng, khớp trần cấu hình cert tên miền riêng của broker); chỉ
slot đã cấu hình mới render.

| Metric | Loại | Label (giá trị cố định) | Ý nghĩa |
|---|---|---|---|
| `tunnello_build_info` | gauge | `component`, `version` | Thông tin bản dựng |
| `tunnello_up` | gauge | `component` | Tiến trình đang chạy |
| `tunnello_ready` | gauge | `component` | Sẵn sàng nhận việc mới (theo readiness) |
| `tunnello_sessions_total` | counter | `result`: accepted/auth_failed/quota_exceeded/slug_unavailable/rate_limited/internal_error | Lượt phiên control-channel |
| `tunnello_streams_total` | counter | `protocol`: http/tcp × `result`: ok/upstream_error/timeout/quota_exceeded/internal_error | Stream đã kết thúc |
| `tunnello_bytes_total` | counter | `direction`: in/out × `protocol` | Byte payload đã chuyển |
| `tunnello_auth_failures_total` | counter | `reason`: invalid/expired/revoked/rate_limited | Lý do nội bộ tổng hợp; client vẫn nhận lỗi đồng nhất |
| `tunnello_active_sessions` | gauge | — | Phiên đang nối |
| `tunnello_active_streams` | gauge | `protocol` | Stream đang mở |
| `tunnello_cert_expiry_seconds` | gauge | — | Giây tới khi cert phục vụ hết hạn sớm nhất trong các listener TLS (âm khi đã hết); vắng mặt tới lần set đầu để cảnh báo `absent()` hoạt động |
| `tunnello_cert_reloads_total` | counter | `result`: ok/failed | Lượt nạp nóng chứng chỉ: `ok` = cặp mới đã phục vụ, `failed` = ứng viên bị từ chối, cert cũ vẫn phục vụ |
| `tunnello_cert_generation` | gauge | — | Tổng generation cert đang phục vụ mọi slot (mỗi slot bắt đầu 1, +1 mỗi lần swap); ack tổng cho hook export sau SIGHUP — generation tăng = một cặp mới đang phục vụ, vắng mặt tới lần set đầu |
| `tunnello_cert_slot_generation` | gauge | `slot`: ws/https-default/admin/https-custom-<chỉ số cấu hình 0..255> | Generation cert đang phục vụ của từng slot (lab.17 lane B); ack không mơ hồ cho đúng một slot — slot khác swap không làm series này tăng; slot tên miền riêng phân biệt bằng chỉ số thứ tự `--custom-domain-tls`, không bao giờ bằng tên miền; chỉ slot đã cấu hình mới có series, trần cardinality 259 series |
| `tunnello_quota_accounts` | gauge | `state`: ok/warning/exhausted | Số tài khoản theo trạng thái quota tổng hợp |
| `tunnello_request_duration_seconds` | histogram | `protocol` | Thời lượng stream/request, bucket cố định 1ms…10s + `+Inf` |
| `tunnello_handshake_duration_seconds` | histogram | — | Thời lượng bắt tay control-channel |
| `tunnello_handshake_pool_capacity` | gauge | — | Permit pool bắt tay WS (`--ws-max-handshakes`, mặc định 256) |
| `tunnello_handshake_pool_in_use` | gauge | — | Permit pool đang giữ (accept → ack/admission xong); bằng capacity = bão hoà, đăng nhập mới nhận 503 |
| `tunnello_handshake_pool_rejected_total` | counter | — | Peer bị từ chối 503 ngay khi accept vì pool đầy (bão reconnect/slowloris), từ lúc khởi động |
| `tunnello_handshake_admission_timeouts_total` | counter | — | Admission sau Hello bị từ chối ở deadline tổng (store chậm/treo hoặc cổng admission đầy), từ lúc khởi động; tăng = kiểm tra store trước khi nâng pool |
| `tunnello_admission_gate_capacity` | gauge | — | Permit cổng store chặn (`--ws-max-admissions`, mặc định 32, trần cứng 128): admission + cleanup + auth-reload/quota nền + audit session_open chạy ngoài async worker dưới cổng này |
| `tunnello_admission_gate_in_use` | gauge | — | Permit cổng store đang giữ; bằng capacity = việc store đang xếp hàng async/defer, kiểm tra store trước khi nâng cổng |
| `tunnello_auth_reload_deferred_total` | counter | — | Reload token khi auth hụt bị hoãn vì store đang contended (upgrade từ chối 401 đồng nhất ngay, reload nền dưới cổng bắt kịp cho retry/poll kế), từ lúc khởi động |
| `tunnello_quota_stale_total` | counter | — | Lượt đọc quota metrics/doctor phục vụ cache cũ vì store contended (scrape không xếp hàng sau store treo; doctor nêu stale), từ lúc khởi động |
| `tunnello_store_task_failures_total` | counter | — | Task store blocking (admission/cleanup/auth-reload/quota/audit) bị panic, từ lúc khởi động; caller fail-closed hoặc ghi log + đếm, không mất việc lặng lẽ |
| `tunnello_admin_gate_rejected_total` | counter | — | Yêu cầu dashboard/portal bị cổng handler chặn fail-closed 503 (cổng đầy 8 chạy + 32 xếp hàng, quá deadline xếp hàng 2 giây/thực thi 60 giây, hoặc handler panic; lab.27), từ lúc khởi động; tăng = kiểm tra store chậm/treo trước, `/healthz`/`/readyz`/metrics loopback không qua cổng này |
| `tunnello_domain_task_gate_rejected_total` | counter | — | Domain verify/ACME-complete bị cổng 4 tác vụ từ chối 503 (lab.29) |
| `tunnello_domain_task_timeout_total` | counter | — | Domain verify/ACME-complete quá deadline await 10 giây (lab.29) |
| `tunnello_http_error_write_rejected_total` | counter | — | Ghi lỗi HTTP công khai bị cổng 256 từ chối, kết nối đóng ngay (lab.29) |
| `tunnello_http_error_write_timeout_total` | counter | — | Ghi lỗi HTTP công khai quá deadline 5 giây bị cắt (lab.29) |
| `tunnello_guard_map_evicted_total` | counter | — | Mục guard map bị evict dưới trần cứng 10.000 (hết hạn trước, rồi không-khoá/không-từ-chối cũ nhất; lab.29) |
| `tunnello_guard_map_fail_closed_total` | counter | — | Admission/ghi failure bị từ chối fail-closed vì mọi slot guard map đều khoá/từ chối; khoá mới bị coi như đang khoá (lab.29) |
| `tunnello_mail_outbox_rotation_total` | counter | — | File mail outbox mock bị rotation xoá dưới trần 100 file/16 MiB (lab.29) |
| `tunnello_mail_outbox_dropped_total` | counter | — | Ghi mail outbox mock bị từ chối: thư quá trần, trần không đạt, quét lỗi fail-closed hoặc ghi lỗi (lab.29) |
| `tunnello_refusal_audit_coalesced_total` | counter | — | Audit từ chối coalesce vào hàng đã xếp (lab.29) |
| `tunnello_refusal_audit_dropped_total` | counter | — | Audit từ chối drop khi hàng coalesce đầy khoá (lab.29) |
| `tunnello_shutdown_drain_cut_total` | counter | — | Task conn/relay/listener bị cắt ở deadline shutdown drain (lab.29) |
| `tunnello_public_pool_capacity` | gauge | — | Permit pool relay công khai HTTP/HTTPS/TCP (`--public-max-connections`, mặc định 4096, trần cứng 16384) |
| `tunnello_public_pool_in_use` | gauge | — | Permit pool công khai đang giữ (accept → relay kết thúc); bằng capacity = bão hoà, khách mới bị từ chối |
| `tunnello_public_pool_rejected_total` | counter | — | Khách công khai bị từ chối vì pool đầy (HTTP 503, HTTPS/TCP đóng ngay), từ lúc khởi động; chỉ đếm tổng, không ghi IP nguồn |
| `tunnello_public_per_ip_rejected_total` | counter | — | Khách bị từ chối vì IP nguồn đã giữ đủ trần đồng thời theo IP (`--public-max-per-ip`, mặc định 256; HTTP 429, HTTPS/TCP đóng ngay), từ lúc khởi động; chỉ đếm tổng, không ghi IP nguồn |
| `tunnello_public_idle_timeouts_total` | counter | — | Relay công khai bị đóng bởi deadline idle (`--public-idle-timeout-secs`, mặc định 900 giây không byte hai chiều; ghi/credit chờ quá deadline cũng đóng), từ lúc khởi động |

Dashboard dùng `Metrics::snapshot()` (JSON tổng hợp, cùng hợp đồng
không-danh-tính) thay vì parse exposition.

### Quy tắc cảnh báo mẫu

`crates/tunnello-obs/alerts/prometheus-rules.yml`: not-ready, metrics
vắng mặt, pool bắt tay bão hoà / admission timeout (store chậm),
cổng store bão hoà / bounded-wait defer-stale-failure (lab.25),
pool relay công khai bão hoà / từ chối theo IP-pool-idle (lab.27),
cert hết hạn <45 ngày (warn) / <14 ngày (critical) /
<3 ngày (last-chance) / nạp nóng bị từ chối / không báo cáo, quota cạn / sắp cạn, tỉ lệ lỗi stream >5%, auth failure
>1/giây, p95 thời lượng >1 giây. Annotation không chứa danh tính
tenant nên gửi được vào kênh chung.

## Health / readiness

`Health` là máy trạng thái vòng đời `Starting → Running → Draining →
Stopped`, cộng `Failed` (terminal). Chuyển trạng thái sai (ví dụ
`Draining → Running`) trả lỗi: tiến trình đã drain phải restart, không
tự nhập lại.

- **Liveness** (`GET /healthz`): xanh khi Starting/Running/Draining —
  vẫn xanh lúc drain để hệ điều phối không giết tiến trình đang tắt
  sạch; đỏ (503) chỉ khi Failed/Stopped.
- **Readiness** (`GET /readyz`): xanh chỉ khi Running **và** mọi check
  critical (`store`, `listener`, `cert`, `disk`, `clock`) là
  Pass/Warn. Critical Fail hoặc Unknown (chưa probe = fail-closed) là
  503. Check `quota` là advisory: tài khoản cạn quota không bao giờ
  làm cả broker not-ready, chỉ đánh dấu `degraded`.
- Thân JSON chỉ gồm tên check cố định + trạng thái enum
  (`status`/`lifecycle`/`live`/`ready`/`checks`), không có chuỗi chi
  tiết do caller truyền vào nên không rò đường dẫn/hostname/lỗi chứa
  bí mật.

## Log cấu trúc + redaction

`LogEvent` render một dòng JSON: `ts_unix_ms`, `level`
(debug/info/warn/error), `event` (tên cố định dạng snake_case `session_accepted`, bắt buộc
có dấu `_` nên slug/hostname không thể đội lốt tên sự kiện; tên sai
dạng render thành `invalid_event`), `msg` tuỳ chọn và các
field có kiểu (`field_str/u64/i64/bool`, khoá `&'static str`).

Redaction hai lớp, áp dụng luôn cả khi caller lỡ đưa bí mật vào:

1. Khoá nhạy cảm (chứa token/authorization/cookie/password/secret/
   api-key/credential/session-id/slug/hostname/remote-addr/client-ip/
   x-forwarded-for/e-mail/username, hoặc đúng `ip`/`host`/`url`/
   `query`/`referer`/`session`) bị thay toàn bộ giá trị bằng
   `[REDACTED]`, bất kể kiểu.
2. Mọi chuỗi còn lại (msg + field) được quét: `Bearer`/`Basic`,
   token tiền tố `tnl_`, chuỗi dạng JWT, cặp `key=value`/`key: value`
   nhạy cảm (kể cả JSON và query string), e-mail, IPv4 (kèm cổng),
   IPv6/MAC, hostname tunnel `<label>.localhost` /
   `<label>.tunnello.top`. Giờ `12:34:56` và phiên bản `0.1.0` không
   bị xoá nhầm.

`redact_json(&Value)` áp cùng quy tắc đệ quy cho JSON tuỳ ý trước khi
log. Redaction là lưới an toàn, không phải giấy phép log bí mật:
caller vẫn phải log sự kiện cố định + số tổng hợp, không log payload
hay danh tính từng tenant.

## Doctor mở rộng

`run_doctor(&DoctorInputs)` trong crate và `scripts/doctor.sh` trên
host dùng **cùng ngưỡng**:

| Check | PASS | WARN | FAIL |
|---|---|---|---|
| cert | còn ≥45 ngày | còn 14–44 ngày, lần nạp nóng gần nhất bị từ chối, hoặc không có cert khi không kỳ vọng TLS | còn <14 ngày (chi tiết critical khi <3 ngày), đã hết hạn, chưa tới ngày hiệu lực, hoặc thiếu cert khi kỳ vọng TLS |
| quota | mọi tài khoản <80% và số liệu tươi | có tài khoản ≥80% (kể cả cạn 100% — advisory, không làm doctor unhealthy), hoặc số liệu stale vì store contended lúc scrape (lab.25) | có tài khoản lưu limit `0` (cấu hình sai) |
| store | probe ok | degraded | unavailable hoặc chưa probe (fail-closed) |
| handshake_pool | occupancy <80%, chưa rejection/admission timeout/deferred/stale nào, cổng store còn chỗ | occupancy ≥80%, hoặc đã có rejection 503/admission timeout/auth-reload deferred/quota stale từ lúc khởi động, cổng store bão hoà/capacity 0, hoặc chưa probe; detail nêu pool + cổng store đang chạy | pool bão hoà (in_use = capacity, đăng nhập mới 503) hoặc capacity 0 (cấu hình sai) |
| clock | lệch ≤2 giây | lệch 3–30 giây hoặc không có mốc tin cậy | lệch >30 giây |
| disk | trống ≥20% và ≥512 MiB | trống 10–19% hoặc chưa probe | trống <10% hoặc <512 MiB |

Quota vào doctor qua trait `QuotaSource` trả `Vec<QuotaUsage>`
(`used_bytes`, `limit_bytes`) — struct **không có trường danh tính**
nên báo cáo không thể lộ tài khoản nào sắp cạn, chỉ có số đếm và phần
trăm xấu nhất. `quota_counts()` dùng cùng ngưỡng để dashboard set
gauge `tunnello_quota_accounts` khớp doctor.

`scripts/doctor.sh` (chỉ đọc, không in nội dung file/hostname):

```bash
bash scripts/doctor.sh --data-dir /var/lib/tunnello \
  --store /var/lib/tunnello/store.json \
  --cert /var/lib/tunnello/certs/fullchain.pem \
  --quota-file /var/lib/tunnello/quota-aggregate.json
bash scripts/doctor.sh --self-test   # fixture tự kiểm, gồm kiểm rò danh tính
```

File quota là JSON không danh tính do bước tích hợp broker/dashboard
ghi ra, ví dụ `[{"used_bytes": 85, "limit_bytes": 100}]`; trường thừa
bị bỏ qua và không bao giờ được in. Exit 0 khi không FAIL (WARN vẫn 0,
`--strict` thì WARN cũng exit 1).

## Hợp đồng tích hợp (bước sau, ngoài Track C)

Broker (không sửa trong Track C vì Track A đang làm song song):

1. Thêm dependency `tunnello-obs`, tạo một `Arc<Metrics>` +
   `Health` lúc khởi động; `mark_running()` sau khi listener/store
   sẵn sàng, `begin_drain()` khi nhận tín hiệu tắt,
   `mark_stopped()`/`mark_failed()` ở cuối đường tắt/lỗi.
2. Gắn `GET /metrics` (text exposition), `GET /healthz`,
   `GET /readyz` (JSON + mã 200/503 từ `Health`) lên listener quản
   trị loopback/xác thực — không gắn lên cổng tunnel public.
3. Tại các điểm sự kiện hiện có: session accept/reject →
   `inc_session` + `inc_auth_failure` (lý do nội bộ, lỗi trả client
   giữ đồng nhất); stream mở/đóng → `stream_opened/closed` +
   `inc_stream` + `observe_request_duration`; byte chuyển →
   `add_bytes`; handshake → `observe_handshake_duration`; mỗi vòng
   probe → `set_check` cho store/listener/cert/disk/clock và
   `set_ready(health.ready())`.
4. Cert: broker tự nạp nóng cặp cert/key khi file thay đổi (poll
   30 giây) hoặc ngay khi nhận SIGHUP (lab.14; kiểm parse/khớp
   key/còn hạn/SAN trước khi swap, lỗi thì giữ cert cũ), tự set
   `set_cert_expiry_seconds` theo cert hết hạn sớm nhất,
   `set_cert_generation` theo tổng generation các slot,
   `set_cert_slot_generation` theo từng slot (lab.17 lane B; slot
   tên miền riêng theo chỉ số cấu hình, trần 256 trong module
   metrics) và đếm `inc_cert_reload(ok)`; ack SIGHUP là dòng log
   per-slot outcome+generation với cùng nhãn slot phân biệt được
   (`https-custom-<chỉ số>`); không set hostname/SAN vào
   metrics/log. Slot ws/admin chỉ kiểm SAN khi operator cấu hình
   tên kỳ vọng (`--tls-expected-name`/`--admin-tls-expected-name`,
   lặp lại được): ứng viên SAN không phủ tên kỳ vọng (khớp đúng
   hoặc wildcard một nhãn phủ tên đó) bị từ chối fail-closed giữ
   cert cũ ở cả đường poll lẫn SIGHUP, khởi động chỉ cảnh báo;
   cấu hình tên kỳ vọng mà không có cặp TLS tương ứng thì từ chối
   khởi động.
5. Log: thay log tự do bằng `LogEvent` với tên sự kiện cố định; bỏ
   slug/IP khỏi câu log (redaction sẽ xoá, nhưng đừng dựa vào nó).

Dashboard:

1. Implement `QuotaSource` trên store tài khoản (chỉ trả
   used/limit), định kỳ `quota_counts()` → `set_quota_accounts()`,
   ghi file quota tổng hợp cho `scripts/doctor.sh`, và hiển thị
   `Metrics::snapshot()` sau xác thực.
2. Cảnh báo quota cho từng tài khoản đi qua kênh riêng của tài khoản
   đó (dashboard/e-mail của chủ tài khoản), không qua metrics/alert
   chung.

Đóng gói: `scripts/doctor.sh` cùng `docs/dashboard.md`,
`docs/token-quota.md`, `docs/observability.md` đã nằm trong gói phát
hành (có hash trong `MANIFEST`, test đóng gói assert có mặt).
Unit/timer chạy doctor định kỳ chưa có.

## Chưa chứng minh / giới hạn

- Endpoint đã gắn vào broker thật và kiểm bằng test/staging loopback;
  chưa scrape bằng hệ giám sát thật, alert rules mới kiểm cú pháp +
  test không-danh-tính, chưa chạy promtool. Kiểm tra cert trong
  broker đã probe thật từ lab.13 (hạn + nạp nóng); disk/clock vẫn
  là cảnh báo trung thực (chưa probe thật).
- Redaction theo mẫu không bắt được bí mật không có tiền tố/dạng quen
  thuộc nằm trong field khoá lành tính; kỷ luật caller (sự kiện cố
  định, không payload) vẫn là tuyến đầu.
- Doctor script kiểm đồng bộ giờ qua `timedatectl` khi có; độ lệch
  giây chính xác là đầu vào của bản Rust (`clock_offset_seconds`).
