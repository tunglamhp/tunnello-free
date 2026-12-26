# Ngân sách RAM + cold start (đo lab.3)

> Số đo staging loopback một máy (2026-12-26, nền `ea5d27f`, binary
> release, dashboard + TLS bật, cert staging tự ký, dữ liệu DEMO) —
> **không phải số đo Internet/VPS thật** và không phải tuyên bố cho
> mọi phần cứng. RSS lấy từ `/proc/<pid>/status`, PSS từ
> `smaps_rollup`, trung vị 5 mẫu sau 1,5 s lắng. Mỗi phiên là một
> tiến trình client riêng + token/slug riêng, request qua tunnel tới
> target loopback ~1 KiB (20 request/phiên ở mức 1–10 phiên,
> 10/phiên ở mức 50).

## RAM theo số phiên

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

## Cảnh báo đỉnh Argon2 khi đăng nhập dashboard

Đỉnh RAM broker (VmHWM) sau một lần đăng nhập dashboard:
**26.112 KiB (25,5 MiB)** — cao hơn hẳn RSS thường trực ~7,8 MiB,
do bộ nhớ Argon2id tham số mặc định của thư viện khi verify mật
khẩu. RSS tụt lại ngay sau login nên đây là đỉnh thoáng qua, không
phải rò rỉ; nhưng:

- **Đừng đặt giới hạn bộ nhớ cứng 16 MiB** (container `MemoryMax`,
  systemd `MemoryMax=`, cgroup) cho broker: tiến trình có thể bị
  giết đúng lúc đăng nhập dashboard, dù RSS thường trực thấp.
- Nhiều login đồng thời **chưa đo**: mỗi lần verify có thể cấp phát
  cỡ tương tự, đỉnh có thể nhân lên. Đo login đồng thời trước khi
  chốt giới hạn bộ nhớ khi đóng gói.

## Ngân sách đề xuất (tách ba mức)

Ngân sách Phase 0 cũ là một con số: broker rỗi ≤16 MiB (đạt: rỗi
7.804 KiB, dư 8.580 KiB), client rỗi ≤8 MiB (đạt), khởi động broker
≤100 ms (đạt, xem dưới). Nhưng ở 50 phiên broker là 17.380 KiB —
**vượt 16 MiB nếu áp ngân sách rỗi ở mức 50 phiên (+6,1%)**, và
đỉnh login 25,5 MiB vượt xa. Đề xuất tách ngân sách broker thành
ba mức thay vì một con số (đề xuất, chưa phải quyết định đóng gói):

| Mức | Số đo lab.3 | Ngân sách đề xuất |
|---|---:|---:|
| Rỗi thường trực (dashboard+TLS, 0 phiên) | 7.804 KiB | ≤16 MiB (giữ nguyên) |
| Mỗi phiên cộng thêm | ~165–192 KiB/phiên | định cỡ theo số phiên dự kiến (50 phiên ≈ 17 MiB RSS) |
| Đỉnh login Argon2 (VmHWM) | 26.112 KiB (25,5 MiB) | ngân sách đỉnh riêng ≥ đỉnh đo + biên; không dùng giới hạn cứng 16 MiB |

## Cold start (n=15 mỗi loại, dashboard+TLS)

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

Soak dài (rò rỉ theo giờ/ngày), payload lớn/nhiều stream mỗi phiên,
tunnel TCP, login dashboard đồng thời, >50 phiên, cold page-cache/
đĩa chậm, ARM64, RTT/TLS qua Internet, HTTPS public production,
cert thật (ACME) thay cert staging.
