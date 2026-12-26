# Ngân sách RAM + cold start (đo lab.3 + lab.4)

> Số đo staging loopback một máy (2026-12-26, binary release,
> dashboard + TLS bật, cert staging tự ký, dữ liệu DEMO) —
> **không phải số đo Internet/VPS thật** và không phải tuyên bố cho
> mọi phần cứng. RSS lấy từ `/proc/<pid>/status`, PSS từ
> `smaps_rollup`, trung vị 5 mẫu sau 1,5 s lắng. Mỗi phiên là một
> tiến trình client riêng + token/slug riêng, request qua tunnel tới
> target loopback ~1 KiB (20 request/phiên ở mức 1–10 phiên,
> 10/phiên ở mức 50).

## RAM theo số phiên (lab.3, nền `ea5d27f`)

| Trạng thái | Broker RSS (KiB) | Broker PSS (KiB) | Client RSS trung vị (KiB) | Request OK |
|---|---:|---:|---:|---:|
| Rỗi sau login + mở 6 trang dashboard, 0 phiên | 7.804 | 5.234 | — | 6/6 trang 200 |
| 1 phiên | 8.468 | 5.898 | 5.808 | 20/20 |
| 10 phiên | 10.780 | 8.209 | 5.902 | 200/200 |
| 50 phiên | 17.380 (16,97 MiB) | 14.676 | 5.716 | 500/500 |

Chi phí biên phía broker: ~257 KiB/phiên (1→10), **~165 KiB/phiên
(10→50)**, trung bình 0→50 ~192 KiB/phiên. Client ổn định
~5,6–5,8 MiB RSS mỗi phiên (max quan sát 6.224 KiB), dưới ngân sách
client rỗi ≤8 MiB. Ba lượt đo cùng cấu hình cho broker rỗi
7.668–7.804 KiB, 50 phiên 17.380–17.912 KiB.

## Đỉnh Argon2 khi đăng nhập dashboard + cổng giới hạn (lab.4)

Mỗi lần verify/hash Argon2id (tham số mặc định thư viện,
m = 19.456 KiB) cấp phát vùng nhớ làm việc ~19 MiB. Trước lab.4
không có giới hạn đồng thời: login là đường chưa xác thực, nên
một đợt login đồng thời nhân đỉnh RAM tuyến tính — đo thật
(broker mới cho mỗi mức, login đúng mật khẩu đồng thời từ barrier,
VmHWM là đỉnh kernel ghi, RSS lấy mẫu mỗi ~2 ms):

| Login đồng thời | Trước cổng: VmHWM | Sau cổng: VmHWM | Sau cổng: kết quả |
|---:|---:|---:|---|
| 1 | 25.972 KiB (25,4 MiB) | 26.272 / 26.128 KiB | 1×303 |
| 2 | 45.612 KiB (44,5 MiB) | 45.588 / 45.544 KiB | 2×303 |
| 4 | 84.532 KiB (82,6 MiB) | 46.236 / 46.188 KiB | 4×303 (2 chạy + 2 chờ) |
| 8 | 162.552 KiB (158,7 MiB) | 46.536 / 46.708 KiB | 6×303 + 2×429 |

(Sau cổng đo hai lượt; baseline trước burst ~7,0 MiB RSS. Mỗi
login đồng thời thêm ~19,6 MiB đỉnh trước cổng — 64 login đồng
thời ngoại suy ~1,25 GiB, chưa đo trực tiếp.)

Từ lab.4, mọi thao tác Argon2 trong tiến trình broker (verify
login, đổi mật khẩu, tạo/đặt lại mật khẩu người dùng) đi qua một
cổng chung `Argon2Gate` (`crates/tunnello-broker/src/dashboard.rs`):
**tối đa 2 chạy đồng thời + 4 chờ, chờ tối đa 5 s, quá thì
fail-closed `429` + `Retry-After: 2`** — không cấp phát thêm,
không đổi trạng thái. Hằng số trong code, không phải núm chỉnh
của operator, để ngân sách tính được từ code. Điểm cần biết:

- Từ chối do bận **không** tính là đăng nhập sai (mật khẩu chưa
  được kiểm tra): flood không khoá được địa chỉ của operator
  thật qua cơ chế lockout, và phản hồi giống nhau cho tên đăng
  nhập tồn tại hay không.
- Permit giữ suốt thời gian chạy Argon2 trong blocking task:
  client ngắt kết nối giữa chừng không giải phóng slot khi vùng
  nhớ còn sống.
- Độ trễ đo được: 1 login ~38–46 ms; 8 đồng thời sau cổng, 6
  lượt được nhận xong trong ~42–156 ms, 2 lượt bị từ chối trả
  lời trong ~8 ms.
- CLI `admin set-password`/`user-add` chạy tiến trình riêng,
  không qua cổng này (operator chạy tay trên máy chủ, không phải
  đường tấn công từ xa).

### RSS lắng sau burst và allocator

Không chỉnh allocator, sau burst 4–8 login RSS broker **giữ
nguyên ở đỉnh ~46 MiB** (đo sau 1 s lắng): ngưỡng mmap động của
glibc tăng sau lần cấp phát lớn đầu tiên nên vùng nhớ Argon2
nằm lại trong malloc arena. Ghim `MALLOC_MMAP_THRESHOLD_=1048576`
(1 MiB) thì cấp phát 19 MiB của Argon2 luôn qua mmap và trả về
OS khi giải phóng: RSS lắng về ~7,8 MiB, độ trễ login không đổi,
buffer tunnel dưới 1 MiB vẫn ở heap như cũ. Unit systemd mẫu đã
đặt sẵn biến này (chỉ glibc; bản musl bỏ qua — hành vi allocator
musl/ARM64 chưa đo).

## Ngân sách ba mức (chốt lab.4)

Ngân sách Phase 0 cũ là một con số broker rỗi ≤16 MiB. Nó vẫn
đúng cho mức rỗi (đạt: 7.804 KiB) nhưng **không** dùng làm giới
hạn bộ nhớ cứng được: 50 phiên là 17.380 KiB và đỉnh login sau
cổng là ~45,6 MiB. Ngân sách tách ba mức:

| Mức | Số đo | Ngân sách |
|---|---:|---:|
| 1. Rỗi thường trực (dashboard+TLS, 0 phiên) | 7.804 KiB | ≤16 MiB |
| 2. Mỗi phiên tunnel cộng thêm | ~165–192 KiB/phiên; 50 phiên 17.380 KiB | ≤256 KiB/phiên biên; 50 phiên ≤24 MiB |
| 3. Đỉnh Argon2 (đã có cổng 2 đồng thời) | VmHWM 46.708 KiB ở 8 login đồng thời, 0 phiên | đỉnh ≤64 MiB ở ≤50 phiên (50 phiên ~17 MiB + delta Argon2 ≤~39 MiB ≈ 56 MiB kế hoạch) |

Công thức định cỡ: `RSS đỉnh ≈ 8 MiB + 0,19 MiB × số phiên +
39 MiB (Argon2, khi có login)`. Client: rỗi ≤8 MiB (đo
5,6–5,8 MiB); đỉnh client dưới tải payload lớn chưa đo nên unit
client **chưa** đặt `MemoryMax` — đặt trần cứng khi chưa đo đỉnh
tải có thể giết tunnel giữa chừng.

### systemd mẫu (broker)

`packaging/systemd/tunnello-broker.service` đặt sẵn theo ngân
sách trên: `MemoryHigh=64M` (chỉ gây áp lực reclaim ngoài vùng
kế hoạch), `MemoryMax=96M` (trần cứng bảo vệ host, ~1,5× ngân
sách đỉnh 64 MiB — không bao giờ giết broker giữa login hợp lệ
trong vùng kế hoạch), `MemorySwapMax=0` (bộ nhớ xử lý credential
không xuống swap), `Environment=MALLOC_MMAP_THRESHOLD_=1048576`
(xem mục allocator). Chạy hơn ~190 phiên thì nâng cả hai mức,
định cỡ `MemoryMax ≥ 48 MiB + 0,25 MiB × số phiên`.

## Cold start (n=15 mỗi loại, dashboard+TLS, lab.3)

Định nghĩa: broker từ spawn `serve` tới `GET /readyz` HTTPS trả 200
(mỗi lần poll là một TLS handshake mới); client từ spawn tới request
đầu tiên qua tunnel trả HTTP 200. Binary/DB đã trong page cache —
đây là cold start tiến trình, không phải cold cache đĩa; độ chính
xác ±2 ms theo nhịp poll.

| Chỉ số | Trung vị | p95 (nearest-rank) |
|---|---:|---:|
| Broker serve → `/readyz` HTTPS 200 | 8,71 ms | 9,67 ms |
| Client spawn → connected (WSS+TLS) | 9,04 ms | 9,09 ms |
| Client spawn → tunnel trả HTTP 200 | 10,16 ms | 10,32 ms |

Cùng cỡ baseline Phase 0 (9 ms, plain HTTP) — không chậm hơn trong
nhiễu đo dù nay có TLS+dashboard, và xa dưới ngân sách ≤100 ms.
Không tuyên bố "nhanh hơn" vì định nghĩa đo khác nhau.

## Lưu ý vận hành: rate limit public theo IP

Cổng public mặc định giới hạn 1.200 request/60 s/IP
(`public_per_ip`, chống flood). Nhiều khách sau một NAT/IP chung
vượt 1.200 request/phút tới cổng public sẽ nhận `429` — hành vi
đúng thiết kế đã quan sát khi đo (đúng 1.200 request được nhận
trước khi 429), cần biết khi định cỡ triển khai sau NAT chung.

## Chưa đo

Soak dài (rò rỉ theo giờ/ngày), payload lớn/nhiều stream mỗi phiên
(gồm đỉnh RAM client dưới tải), tunnel TCP, >50 phiên, login đồng
thời *kèm* 50 phiên tunnel đang tải (đỉnh cộng dồn 56 MiB là cộng
số đo hai mức, chưa đo cùng lúc), cold page-cache/đĩa chậm,
ARM64/musl (gồm allocator), RTT/TLS qua Internet, HTTPS public
production, cert thật (ACME) thay cert staging.
