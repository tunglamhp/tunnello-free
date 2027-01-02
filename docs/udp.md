# UDP qua tunnel — khi nào dùng, giới hạn và chống lạm dụng

[English](udp.en.md) · [Bắt đầu](getting-started.md) ·
[Chống lạm dụng](abuse.md) · [Token và quota](token-quota.md)

> **Trạng thái nói thẳng (lab.34):** Tunnello hỗ trợ
> UDP forwarding tới đúng một đích local cố định từ lab.18, bản
> lab/preview hiện tại `v0.1.0-lab.36` giữ
> cấu hình trần rate-limit/ngân sách trả lời cho operator trong
> trần cứng fail-closed (chưa phát hành chính thức, gói chưa ký số).
> Bằng chứng hợp nhất ở claim-register: test workspace trên máy
> thật gồm socket UDP round-trip và echo client↔đích local. Không
> tuyên bố UDP nhanh hơn TCP, không tuyên bố no-log cho UDP, và
> quota vẫn áp dụng cho UDP như mọi loại tunnel khác. Cách bật:
> token cấp scope `udp`, client `--udp-target ip:port`, broker
> `--udp-bind-ip` (mặc định loopback — muốn nhận gói từ Internet
> operator phải tự đặt địa chỉ bind công khai và mở firewall).

## 1. UDP khác TCP ở chỗ nào (nói cho người thường)

TCP giống cuộc gọi có xác nhận: dữ liệu đến đủ, đúng thứ tự, mất
thì gửi lại. UDP giống gửi từng phong bì riêng: mỗi gói tin
(datagram) đi độc lập, có thể mất, đến sai thứ tự, hoặc đến trùng,
và không ai tự gửi lại hộ. Ứng dụng dùng UDP phải tự chịu được
mất gói — đổi lại nó tránh được chi phí chờ gửi lại của TCP khi
dữ liệu cũ không còn giá trị (ví dụ vị trí nhân vật trong game
một giây trước).

Chuyển tiếp UDP qua tunnel không biến UDP thành TCP: gói vẫn có
thể mất trên đường Internet thật, thứ tự vẫn không được hứa, và
broker vẫn chấm dứt TLS như mọi tunnel khác (xem
[security-plain.md](security-plain.md)).

## 2. Khi nào UDP là lựa chọn đúng

- Game thời gian thực, thoại/video qua mạng (VoIP, WebRTC media)
  và các ứng dụng tự xử lý mất gói/jitter bằng bộ đệm riêng.
- Truy vấn ngắn kiểu hỏi–đáp mà ứng dụng tự thử lại khi không
  thấy trả lời (ví dụ một số dịch vụ DNS nội bộ của chính bạn).
- Dịch vụ của chính bạn đã nói UDP sẵn và bạn chỉ cần đưa đúng
  một cổng đích cố định trên máy local ra ngoài qua broker của
  bạn.

Khi nào **không** dùng UDP: web, truyền file, cơ sở dữ liệu, SSH,
sao lưu — mọi thứ cần dữ liệu đủ và đúng thứ tự thì dùng tunnel
HTTP/TCP sẵn có. Đừng bọc một giao thức tin cậy vào UDP chỉ vì
nghe nói UDP nhẹ hơn; nhẹ hơn ở tầng giao thức không đồng nghĩa
trải nghiệm tốt hơn trên mạng thật, và Tunnello chưa đo đường
Internet thật để hứa điều gì về tốc độ.

## 3. Giới hạn phải biết trước

- **Mất gói và jitter là bình thường.** Nếu ứng dụng của bạn
  không chịu được, UDP là lựa chọn sai, không phải lỗi tunnel.
- **Kích thước datagram có trần.** Gói quá lớn bị phân mảnh
  (fragmentation) và dễ mất hơn; ứng dụng nên giữ datagram nhỏ
  (thường dưới ~1.200 byte là vùng an toàn cho đường Internet có
  tunnel bọc ngoài). Trần cứng của broker là 65.507 byte một
  datagram (rỗng hợp lệ, lớn hơn bị bỏ nguyên chiếc, không phân
  mảnh/cắt ngắn); datagram lớn hơn burst của bucket băng thông
  token sẽ không qua khi token có trần bps.
- **Phiên UDP có thời gian sống.** UDP không có kết nối nên
  broker suy ra "phiên" (mapping) từ địa chỉ nguồn và đóng sau
  30 giây không có datagram *vào* (trả lời của dịch vụ local
  không gia hạn). Ứng dụng gửi thưa hơn timeout sẽ thấy phiên
  bị đóng và phải bắt đầu lại; luồng server-đẩy dài không có
  gói vào cũng đứt sau idle timeout; NAT của nhà mạng cũng có
  timeout riêng ngoài tầm kiểm soát của broker. Mỗi mapping
  chiếm 1 slot stream của token, trần cứng 256 mapping/session.
- **Chỉ đích cố định.** Mô hình an toàn là đích local cố định do
  chủ client cấu hình (như HTTP/TCP hiện tại), không mở mọi cổng
  và không cho người gửi bên ngoài chọn đích tuỳ ý. Broadcast/
  multicast không đi qua tunnel.
- **Doctor probe UDP rất hẹp.** `tunnello-client doctor` chỉ
  probe đúng đích UDP đã lưu trong cấu hình (địa chỉ gõ kèm
  `--udp-target` chỉ là giá trị sửa khi `--fix`, không bị probe
  trước khi lưu), gửi đúng một datagram rỗng trên socket
  connected, không thử lại: có trả lời là OK, ICMP port
  unreachable là FAIL, im lặng là WARN (UDP không bắt tay nên im
  lặng không chứng minh dịch vụ chết). Đích công cộng,
  multicast/broadcast, link-local/metadata, unspecified và cổng
  0 không bao giờ bị probe; đích private/unique-local chỉ probe
  khi cấu hình đã bật `allow_private_target`.
- **Scope riêng theo token.** Token chỉ được mở loại tunnel
  trong scope của nó; UDP phải là scope riêng để token HTTP cũ
  không tự nhiên mở được UDP.
- **Metadata vẫn tồn tại.** Broker cần metadata vận hành (thời
  gian, token id, số byte/gói, sự kiện quota/lạm dụng) để vận
  hành và chống lạm dụng, có thời gian lưu giữ rõ ràng như audit
  hiện tại. Không tuyên bố ẩn danh tuyệt đối: ai cần mức đó thì
  đây không phải công cụ đó.

## 4. Khuếch đại (amplification) và lạm dụng — vì sao UDP nhạy cảm

UDP không có bắt tay xác nhận địa chỉ nguồn, nên kẻ tấn công có
thể giả địa chỉ nguồn (spoofing). Nếu một dịch vụ trả lời gói
nhỏ bằng gói lớn hơn nhiều, kẻ tấn công gửi yêu cầu nhỏ với địa
chỉ nguồn giả là nạn nhân, và nạn nhân nhận dòng trả lời lớn —
đó là tấn công phản xạ/khuếch đại (reflection/amplification).
Một tunnel UDP mở cẩu thả có thể biến broker và dịch vụ local
của bạn thành một mắt xích trong tấn công đó, hoặc thành relay
mở cho quét cổng/spam.

Mô hình chống lạm dụng đã triển khai ở lab.18 (số cụ thể kèm
bằng chứng test ở claim-register):

1. **Đích cố định, không relay mở.** Chỉ chuyển tới đúng
   host/cổng local chủ client đã cấu hình; người gửi bên ngoài
   không chọn được đích, cổng đích hay giao thức khác.
2. **Chỉ trả lời khi có phiên hợp lệ.** Gói trả lời từ dịch vụ
   local chỉ đi ra cho nguồn đã gửi vào trong phiên còn sống;
   gói không thuộc phiên nào bị bỏ, không tự tạo đường ra mới.
3. **Trần tỷ lệ trả lời.** Mặc định tổng byte gửi về một nguồn
   trong đời một mapping ≤ 4× byte nguồn đó đã gửi vào + 4.096
   byte. Từ lab.19 operator cấu hình được bằng
   `--udp-reply-factor` + `--udp-reply-allowance-bytes` trong
   trần cứng (factor 1..=16, phụ cấp 0..=65.507 byte) — đặt
   ngoài trần, bằng 0 (factor) hoặc gõ sai tên flag đều bị từ
   chối khởi động, không âm thầm giữ mặc định, và không có giá
   trị "không giới hạn". Dịch vụ trả lời lớn hơn ngân sách này
   (ví dụ DNS TXT lớn) sẽ bị bỏ datagram trả lời; nới factor là
   tự nhận thêm rủi ro khuếch đại trong trần cứng. Dịch vụ vốn trả lời lớn hơn yêu cầu
   nhiều lần (một số dịch vụ DNS/NTP công khai) là ứng viên
   khuếch đại kinh điển — không expose chúng qua UDP tunnel ra
   Internet.
4. **Giới hạn tốc độ.** Cửa sổ cố định 1 giây, hai chiều cộng
   chung, mặc định: 1.000 gói + 4 MiB cho mỗi địa chỉ nguồn,
   4.000 gói + 32 MiB cho mỗi session, tối đa 4.096 nguồn được
   theo dõi — vượt thì bỏ gói (fail-closed), không phình bộ nhớ
   theo kẻ tấn công. Từ lab.19 operator cấu hình được bằng
   `--udp-rate-source-packets`/`--udp-rate-source-bytes`/
   `--udp-rate-session-packets`/`--udp-rate-session-bytes`
   trong trần cứng (nguồn ≤10.000 gói/64 MiB, session ≤40.000
   gói/256 MiB, session phải ≥ nguồn; 0 không phải không giới
   hạn). Trần 4.096 nguồn theo dõi là trần bộ nhớ, không cấu
   hình được. Quota token/tài khoản hiện có vẫn áp dụng như
   mục 5.
5. **Quota tính cả hai chiều.** Byte vào và byte ra đều tính vào
   quota token/tài khoản (mục 5); chỉ tính chiều vào là mời gọi
   khuếch đại miễn phí.
6. **Gỡ bỏ nhanh.** Thu hồi token/khoá tài khoản phải đóng phiên
   UDP đang sống như phiên TCP; báo cáo lạm dụng và takedown áp
   dụng như [abuse.md](abuse.md) mục 4.
7. **Không expose dịch vụ nhạy cảm.** Đừng đưa DNS resolver mở,
   NTP, SNMP, memcached hay dịch vụ quản trị nội bộ ra UDP công
   khai qua tunnel. Nếu chỉ cần cho chính bạn, giới hạn nguồn
   được phép ở tầng broker/firewall thay vì mở cho cả Internet.

Người vận hành vẫn chịu trách nhiệm pháp lý và chính sách cho
lưu lượng qua broker của mình; tài liệu này không phải tư vấn
pháp lý.

## 5. Quota cho UDP

- Mọi cap hiện có vẫn áp dụng: băng thông gộp theo token, dung
  lượng tháng UTC, số phiên đồng thời, và hạn mức tổng theo tài
  khoản hosted — cấp thêm token không nhân hạn mức lên.
- UDP cộng thêm trần riêng đã nêu ở mục 4: gói/giây theo nguồn
  và session, trần 256 mapping/session, vì một triệu gói tí
  hon tốn CPU/bộ nhớ hơn hẳn cùng số byte trong gói lớn.
- Vượt quota tháng đóng phiên theo hướng fail-closed như TCP;
  vượt trần tốc độ thì bỏ gói (UDP không có cơ chế bóp tốc độ
  giữ dữ liệu như TCP — gói bị bỏ là mất, ứng dụng tự thử lại).
- Meter đếm payload datagram hai chiều; overhead TLS/WebSocket/
  đóng gói tunnel không tính vào quota như quy ước hiện tại, nên
  băng thông thật trên VPS luôn cao hơn số meter.

## 6. Checklist người vận hành trước khi bật UDP

- [x] Claim-register đã có dòng UDP hợp nhất kèm bằng chứng test
      (lab.18 tích hợp, socket UDP thật trên máy thật).
- [ ] Token được cấp scope UDP riêng, có cap băng thông/tháng/
      phiên; tài khoản hosted có hạn mức tổng.
- [ ] Đích local cố định, không phải dịch vụ khuếch đại kinh
      điển, không phải cổng quản trị.
- [ ] Đã hiểu giới hạn tốc độ/trần phiên/idle timeout (mặc định
      lab.18, cấu hình operator trong trần cứng từ lab.19, mục
      3–4) và thử vượt trần với dịch vụ của bạn
      (gói bị bỏ, broker không phình bộ nhớ); `--udp-bind-ip` chỉ
      đặt công khai khi thật sự muốn nhận gói từ Internet.
- [ ] Đã thử thu hồi token khi phiên UDP đang sống: phiên đóng.
- [ ] Kênh nhận báo cáo lạm dụng và quy trình takedown sẵn sàng
      như [abuse.md](abuse.md).

## Câu hỏi thẳng

**Tốc độ UDP qua Tunnello thế nào?** Chưa đo trên Internet thật
và không tuyên bố UDP nhanh hơn TCP. Mọi số đo công bố tới nay
là loopback/mô phỏng kèm điều kiện trong claim-register.

**Có giới hạn không?** Có: quota token/tài khoản, giới hạn tốc
độ, trần phiên và trần kích thước datagram đều áp dụng; số cụ
thể ở mục 3–5 kèm bằng chứng claim-register.

**Broker có ghi log UDP không?** Có metadata vận hành và audit
đã che danh tính như tunnel khác, với thời gian lưu giữ rõ ràng;
nội dung datagram không nằm trong audit. Không tuyên bố no-log.

**Khi nào dùng được?** Từ lab.18 (bản lab/preview hiện tại
`v0.1.0-lab.36`) với
token scope `udp` + `--udp-target` phía client + `--udp-bind-ip`
phía broker như đầu trang. Đây vẫn là bản lab chưa ký số, chưa
đo Internet thật — đừng đưa production quan trọng qua đây.
