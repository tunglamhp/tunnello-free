# Kiểm tra xác định (deterministic checks) + SBOM validator

Lab.8 Lane B. Mục đích: lỗi báo cáo lặp lại phải bị máy chặn, không
phụ thuộc trí nhớ người viết. Mỗi check sinh từ một lỗi thật đã xảy
ra, ghi rõ nguồn gốc để sau này không ai gỡ check vì "thừa".

## Lỗi gốc → check

| Lỗi thật | Check chặn |
|---|---|
| Lane lab.7 báo "+209 package"; đo gốc Cargo.lock là +159 mục (184→343) | Số package trạng thái hiện tại trong README vi/en tính lại từ `Cargo.lock`, lệch là FAIL |
| README giữ dòng "quét OSV 177 package ngoài" không nhãn lịch sử tới lab.7 trong khi lock đã 336 package registry | Số cũ chỉ được ở lại khi câu ghi rõ nhãn lịch sử (`lab.N`, "số cũ", "lúc đó", "historical"); nhãn mơ hồ kiểu "đợt lab" không được miễn |
| SBOM SPDX lab.7 chưa qua validator chính thức và thực tế **không hợp lệ**: thiếu quan hệ `SPDXRef-DOCUMENT DESCRIBES ...` | `scripts/validate-sbom.sh` chạy validator chính thức CycloneDX + SPDX, gắn CI |
| Generator SBOM ad-hoc lab.7 để đồ thị CycloneDX trỏ tới 7 crate workspace không có trong components (dangling ref), SPDX ID chứa `+` từ version wasi (`0.11.1+wasi-...`) bị validator SPDX từ chối | SBOM phải khớp tập package của `Cargo.lock` chính xác, mọi ref phải resolve, checksum khớp lock |
| Tuyên bố marketing sai sự thật từng xuất hiện ở website/seed cũ ("unlimited", server public MIT...) | Danh sách claim cấm quét README + `docs/*.md`; chỉ qua khi cùng đoạn văn phủ định/BLOCK |
| Guard thương mại từng là lệnh chạy tay, dễ quên | Guard + self-test của nó chạy trong check tổng và CI |
| Ngân sách size binary (broker/acme 6 MiB, client 3 MiB) chỉ kiểm ở CI ARM64 | Check tổng kiểm size ghi trong README và binary thật khi có `--bin-dir`; CI ARM64 gọi check này trên artifact vừa build |

## SBOM: phạm vi và số đếm

`scripts/generate-sbom.py` sinh từ `Cargo.lock` (không còn script
scratch ngoài repo như các đợt lab trước):

- CycloneDX 1.5: 1 component cho mỗi package trong lock (registry +
  workspace), root application ở `metadata.component`, đồ thị phụ
  thuộc đóng (mọi ref resolve).
- SPDX 2.3: 1 package cho mỗi package trong lock + 1 root package,
  `DESCRIBES` root, root `DEPENDS_ON` các crate workspace, mỗi
  package `DEPENDS_ON` phụ thuộc đã resolve từ lock.
- Tại lock lab.7 (`dfc39de3…adf96`): 343 mục = 336 registry + 7
  workspace → CycloneDX 343 component, SPDX 344 package (343 + root).
  SBOM lab.7 cũ là 336/336 (chỉ registry) — số cũ đó là lịch sử,
  không so trực tiếp với số mới.
- Licence không khẳng định từ lock (lock không có dữ liệu licence):
  SPDX `NOASSERTION`, CycloneDX bỏ qua, thay vì bịa.
- Timestamp theo `SOURCE_DATE_EPOCH` nếu đặt; serialNumber/namespace
  suy từ hash lock + version nên sinh lại từ cùng lock là ổn định.

Validator chính thức, ghim phiên bản trong `scripts/validate-sbom.sh`:

- CycloneDX CLI 0.33.1 (dự án CycloneDX), tải từ GitHub release,
  kiểm SHA-256 ghim trước khi chạy.
- spdx-tools 0.8.5 / `pyspdxtools` (dự án SPDX), cài vào venv cục
  bộ; phụ thuộc pip bắc cầu chưa ghim — ghi rõ giới hạn này.

## Chạy tay (giống hệt CI)

```sh
python3 scripts/check-deterministic.py --self-test
python3 scripts/generate-sbom.py --version 0.1.0-lab.8 --out-dir dist/sbom
python3 scripts/check-deterministic.py --sbom-dir dist/sbom
scripts/validate-sbom.sh dist/sbom
# khi đã có binary stripped:
python3 scripts/check-deterministic.py --bin-dir dist/arm64
```

`--self-test` trồng từng lỗi (số package sai, claim cấm, lệch số
test vi/en, binary quá ngân sách, SBOM bị cắt component/mất
DESCRIBES) và chứng minh check bắt được, đồng thời văn bản phủ
định/nhãn lịch sử trung thực vẫn qua. CI:
`.github/workflows/ci-checks.yml` (push/PR chạm README/docs/scripts/
Cargo.lock) + bước size trong `.github/workflows/ci-arm64.yml`.

## Giới hạn nói thẳng

- Check số test chỉ bắt lệch vi/en, không chứng minh số test đúng —
  số đó vẫn từ lượt chạy QC thật.
- Claim cấm là danh sách đóng: claim sai mới ngoài danh sách vẫn
  lọt; thêm vào danh sách khi phát hiện, kèm self-test.
- Phủ định xét theo đoạn văn: đoạn dài chứa cả claim lẫn phủ định
  không liên quan có thể qua oan; viết đoạn ngắn, phủ định sát claim.
- Validator chứng minh SBOM hợp lệ về cấu trúc/ngữ nghĩa theo
  chuẩn, không chứng minh SBOM đầy đủ so với binary đã build —
  phần khớp lock do check tổng đảm nhiệm.
