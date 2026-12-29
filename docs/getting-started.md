# Bắt đầu với Tunnello trong 5 phút (bản lab)

[English](getting-started.en.md) · [FAQ](faq.md) ·
[Bảo mật nói thẳng](security-plain.md)

> **Đọc trước, 30 giây:** Tunnello hiện là bản **lab/preview
> `v0.1.0-lab.24`, chưa phát hành chính thức, gói chưa ký số
> (`signed=0 signed2=0`)**. Chứng chỉ ACME mới cấp được qua Pebble lab local
> (không được tin công khai), chưa cấp chứng chỉ thật, chưa kiểm chứng
> WSS qua Internet thật. Chỉ cài trong môi trường lab của chính bạn;
> đừng đưa production quan trọng qua đây. Mọi con số trong tài liệu
> này gắn với bằng chứng ở [claim-register.md](claim-register.md).
>
> "5 phút" là **mục tiêu thiết kế cho đường thử loopback ở mục 1**,
> chưa đo với người dùng thật — nếu bạn mất lâu hơn, đó là lỗi tài
> liệu, hãy báo lại chỗ vướng. Đường VPS thật (mục 2) lâu hơn vì còn
> DNS, chứng chỉ và cấu hình dịch vụ.

## Tunnello là gì, nói một câu

Bạn tự cài một **broker** trên VPS của mình; một **client** nhỏ trên
máy nhà/văn phòng kết nối ra ngoài tới broker qua WSS cổng 443, và
dịch vụ chạy trên máy đó (web local, SSH…) có một địa chỉ ổn định
dạng `<slug>.<tên-miền-của-bạn>`. Không mở cổng inbound trên router,
không cần IP tĩnh phía client. Broker chấm dứt TLS nên **không phải
mã hoá đầu-cuối** — đọc [security-plain.md](security-plain.md) trước
khi tin bất kỳ ai nói khác.

## 1. Thử ngay trên một máy (loopback, không cần VPS)

Cần: Linux + Rust ≥ 1.89 (build từ nguồn). Lấy mã nguồn lõi MIT từ
repo công khai `tunglamhp/tunnello-free`, rồi:

```bash
bash scripts/playbook.sh
```

Script tự dựng echo + broker + client trên loopback, chạy kiểm tra
(doctor), gửi HTTP và TCP thật qua tunnel, in `PASS`/`FAIL` từng bước
và giữ evidence ở thư mục tạm. Đây là `ws://` plain trên loopback để
kiểm chứng ghép nối — **không** chứng minh đường WSS/TLS production
(xem [playbook.md](playbook.md)).

## 2. Cài bản lab lên VPS của bạn

Cần có sẵn: một VPS Linux bạn kiểm soát, một tên miền với bản ghi
wildcard `*.<tên-miền>` trỏ về VPS, và một cặp chứng chỉ TLS cho tên
miền đó (ACME thật chưa chạy được — hiện bạn tự cấp chứng chỉ bằng
công cụ ngoài rồi trỏ broker vào, xem [install.md](install.md) và
[acme.md](acme.md)).

Tải installer + checksum từ bản lab, **kiểm checksum trước khi chạy
bất kỳ thứ gì**, không `curl | bash` mù:

```bash
# Từ https://github.com/tunglamhp/tunnello-free/releases/tag/v0.1.0-lab.24 (khi phát hành; trước đó link chưa có)
curl -fsSLO https://github.com/tunglamhp/tunnello-free/releases/download/v0.1.0-lab.24/install.sh
curl -fsSLO https://github.com/tunglamhp/tunnello-free/releases/download/v0.1.0-lab.24/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing   # install.sh phải OK
bash install.sh --version 0.1.0-lab.24 --repo tunglamhp/tunnello-free
```

Trình cài tự verify SHA-256 của tarball **trước khi giải nén**; sai
checksum là từ chối và không ghi gì. Checksum chỉ chứng minh file
không hỏng/không bị sửa sau khi `SHA256SUMS` được tạo — gói **chưa ký
số** nên chưa chứng minh được nguồn phát hành. Sau khi cài, sửa
`/etc/tunnello/broker.env` (tên miền thật, đường dẫn chứng chỉ) rồi
mới bật dịch vụ theo [install.md](install.md); cấu hình mẫu dùng
`example.invalid` và cố ý không phục vụ tên miền thật.

## 3. Kết nối trong hai bước

**Bước 1 — tạo token trên broker** (token thô chỉ in một lần, broker
chỉ lưu hash; chép vào file quyền 600 trên máy client, không dán vào
chat/repo/dòng lệnh):

```bash
tunnello-broker token create --store /var/lib/tunnello/tokens.json \
  --scope http,tcp --ttl 30d
```

**Bước 2 — chạy client trên máy có dịch vụ local** (đích cố định
trong lệnh của chính bạn; broker không ép được client nối chỗ khác):

```bash
tunnello-client --server wss://<tên-miền-của-bạn> \
  --http-target 127.0.0.1:8080 \
  --token-file ~/.config/tunnello/client.token
```

Thêm `--tcp-target 127.0.0.1:22` nếu muốn expose thêm một dịch vụ
TCP. Khi client log đã kết nối kèm slug, mở
`https://<slug>.<tên-miền-của-bạn>` (HTTPS chỉ khi chứng chỉ đã cấu
hình xong). Dịch vụ local của bạn **phải tự có đăng nhập** — tunnel
không thay thế xác thực của ứng dụng.

## 4. Doctor: kiểm tra sức khoẻ

Chạy bất cứ lúc nào sau khi cài; chỉ đọc, không sửa gì:

```bash
bash install.sh --doctor --prefix /opt/tunnello
bash scripts/doctor.sh --data-dir /var/lib/tunnello \
  --cert /var/lib/tunnello-certs/fullchain.pem
```

Đọc kết quả: `PASS` là đạt, `WARN` là việc bạn cần làm tiếp (ví dụ
config còn `example.invalid`, chưa có chứng chỉ — không phải lỗi cài
đặt), `FAIL` là phải sửa trước khi tin hệ thống. Doctor không in
slug/token/hostname nên dán kết quả vào thread hỗ trợ được. Chi tiết:
[observability.md](observability.md). Gặp lỗi cụ thể: [faq.md](faq.md).

## 5. Gỡ / quay lui

```bash
bash uninstall.sh --rollback   # quay về bản trước, không xoá gì
sudo bash uninstall.sh         # gỡ binary/unit, GIỮ config + data
```

Chi tiết upgrade/rollback/purge: [install.md](install.md).

## 6. Sao lưu / khôi phục

Sao lưu kho SQLite, config `/etc/tunnello/*.env`, state ACME
(`/var/lib/tunnello-acme/`: `acme-account.json` + `generations/`
cert/key, không chứa DNS token), file DNS token riêng
`/etc/tunnello-acme/dns-token` (0600), file khoá portal MFA
(`--portal-mfa-key-file`, mode 600 — mất khoá là khách đã bật MFA
không đăng nhập được), file cert/key tên miền riêng nếu bật HTTPS
SNI, và file token client; mã hoá bản sao lưu, giữ offline. Khôi
phục bằng `store restore` rồi chạy doctor. Thứ tự, cảnh báo
RPO/`--force`/schema: [install.md](install.md); hai máy/snapshot:
[ha.md](ha.md).

## Chưa làm được (đừng kỳ vọng)

Chứng chỉ ACME thật, ký số gói cài, dashboard có TLS thật, mở cổng
khách tự phục vụ cho khách thật (bản staging mặc định tắt đã có),
cấp/gia hạn chứng chỉ tự động cho tên miền riêng
(TLS theo SNI bằng file người vận hành tự cấp đã có từ lab.12;
từ lab.13 thay file được nạp nóng không restart và có cảnh báo
hết hạn 45/14/3, nhưng broker không tự cấp/gia hạn), HA hai máy thật,
SSO với IdP thật. Nhãn hiệu còn BLOCK (tiền lệ trùng tên, chưa luật
sư clearance) nên chưa bán hosted (hosted sale NO-GO), chưa thu tiền.
Danh sách đầy đủ kèm bằng chứng: [claim-register.md](claim-register.md).
