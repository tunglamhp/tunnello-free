# Giấy phép phụ thuộc — nghĩa vụ thực hành khi phân phối

[English](licences.en.md)

Nguồn: `scripts/sbom-licences.json` tại lock lab.12 (không đổi từ
lab.10) — licence thật cho cả
337/337 mục trong `Cargo.lock` (330 package registry + 7 crate
workspace), lấy từ trường licence khai trong manifest từng crate qua
`cargo metadata`, validator SBOM chính thức PASS. SBOM kèm bản lab
(CycloneDX 337 component + SPDX 338 package) là bản đối chiếu khi
phân phối.

Trang này là thông tin thực hành để vận hành, **không phải kết luận
pháp lý và không phải tư vấn pháp lý**. Licence chưa được rà soát
pháp lý từng crate; BLOCK giữ nguyên — cần luật sư rà soát trước bất
kỳ bước thương mại/hosted nào. SBOM là toàn bộ `Cargo.lock`, không
phải từng binary: trước khi phân phối phải đối chiếu crate nào thật
sự biên dịch vào từng binary (broker/client/acme) — mức chạm từng
binary (per-binary reachability) chưa đo.

## MPL-2.0 — 5 crate, không có lựa chọn thay thế

| Crate | Phiên bản | Biểu thức |
|---|---|---|
| crypto-glue | 0.2.3 | MPL-2.0 |
| webauthn-rs | 0.6.3 | MPL-2.0 |
| webauthn-rs-core | 0.6.3 | MPL-2.0 |
| webauthn-rs-proto | 0.6.3 | MPL-2.0 |
| webauthn-attestation-ca | 0.6.3 | MPL-2.0 |

Nghĩa vụ thực hành khi phân phối binary chứa các crate này
(copyleft mức file của MPL-2.0, nói gọn để vận hành):

- Giữ nguyên thông báo licence/bản quyền của các file MPL; kèm văn
  bản MPL-2.0 và thông báo trong gói phân phối (file notices).
- Người nhận phải được biết mã nguồn của các file/crate MPL có ở đâu
  và lấy được đúng phiên bản đã dùng (trỏ crates.io/SBOM kèm gói);
  sửa file MPL thì phần sửa đó vẫn theo MPL-2.0 và phải công bố mã
  nguồn phần sửa khi phân phối.
- Phần còn lại của sản phẩm (lõi MIT) không bị MPL kéo toàn bộ theo
  kiểu copyleft mạnh, với điều kiện tuân thủ các nghĩa vụ trên cho
  phần MPL — điểm này cần luật sư xác nhận trước khi bán.
- MPL có cấp phép sáng chế kèm điều khoản chấm dứt khi kiện sáng
  chế; không cấp quyền nhãn hiệu.

## LGPL-2.1-or-later — chỉ là một lựa chọn trong biểu thức OR

| Crate | Phiên bản | Biểu thức |
|---|---|---|
| r-efi | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| r-efi | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |

Nghĩa vụ thực hành: chọn MIT hoặc Apache-2.0 cho r-efi, ghi rõ lựa
chọn đó trong file notices của gói phân phối và giữ thông báo bản
quyền/licence tương ứng; khi đã chọn nhánh MIT/Apache-2.0 thì không
vận hành theo nghĩa vụ LGPL cho crate này (cần luật sư xác nhận cách
ghi lựa chọn). Đồng thời kiểm chứng r-efi có thật sự vào binary
Linux phát hành hay chỉ nằm trong lock cho target khác — chưa tuyên
bố either way khi chưa đo per-binary.

## Toàn cảnh licence còn lại (337 mục)

MIT OR Apache-2.0: 172 (+50 ghi ngược thứ tự, +11 cú pháp gạch chéo
cũ, +1 "Apache-2.0 / MIT"); MIT: 43 (gồm 7 crate workspace);
Unicode-3.0: 18 (+1 kết hợp AND); Unlicense OR MIT: 11; Apache-2.0:
6; MPL-2.0: 5; CDLA-Permissive-2.0: 3; Apache-2.0 WITH
LLVM-exception OR Apache-2.0 OR MIT: 3; Apache-2.0 OR ISC OR MIT: 3;
r-efi (OR có LGPL): 2; ISC: 2; BSD-2-Clause OR Apache-2.0 OR MIT: 2;
còn lại mỗi loại 1 (Zlib OR Apache-2.0 OR MIT, MIT OR Apache-2.0 OR
BSD-1-Clause, BSD-3-Clause, Apache-2.0 AND ISC). Tổng 337.

## Checklist phân phối binary (thực hành, chờ luật sư duyệt)

- File THIRD-PARTY-NOTICES kèm gói: tên/phiên bản/licence/thông báo
  từng crate thật sự có trong binary.
- Văn bản licence MPL-2.0 + MIT/Apache-2.0 kèm gói.
- Đường lấy mã nguồn 5 crate MPL đúng phiên bản đã dùng.
- Ghi lựa chọn MIT/Apache-2.0 cho r-efi trong notices.
- SBOM CycloneDX/SPDX kèm gói như bản lab.12.
- Không dùng nhãn hiệu của upstream.
- Trạng thái unsigned (`signed=0 signed2=0`) ghi riêng — không liên
  quan licence, và không gỡ BLOCK ký số/nhãn hiệu/hosted.
