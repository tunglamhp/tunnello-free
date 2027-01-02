# Kiểm tra xác định (deterministic checks) + SBOM validator

Lab.8 Lane B, mở rộng lab.9, siết tiếp lab.10, lab.11 đóng residual
rửa claim của QC lab.10, lab.13 lane C đóng residual tiếp theo +
thêm kiểm tra nhất quán phiên bản lab hiện tại, lab.14 lane C thêm
khớp tuyệt đối size README với binary đóng gói, lab.15 lane C mở
rộng quét tham chiếu phiên bản stale ra mọi README/docs, lab.16
hợp nhất lane C đó + chuẩn hoá markup markdown trước khi xét
claim phiên bản hiện tại (residual QC lab.15 trồng qua), lab.17
lane C siết residual còn lại của vòng đó (đồng nghĩa hiện
nay/cập nhật nhất/đang dùng/newest/currently + không dấu,
che bằng HTML/entity/zero-width, claim ngắt dòng), lab.18
lane C thêm lớp claim UDP-scoped và integrator lab.18 gỡ cấm
claim hỗ trợ UDP kèm bằng chứng socket thật khi hợp nhất
(các cấm claim UDP quá đà còn lại giữ nguyên), lab.22 lane C
(branch `lab22-c`, chưa hợp nhất/phát hành) probe qua cây
lab.21 và đóng đợt rửa claim/stale tiếp theo, lab.26 lane C
(branch `lab26-c`, chưa hợp nhất/phát hành) siết dạng rửa
residual lab.25 + stale download, lab.27 lane C (branch
`lab27-c`, hợp nhất lab.27 đã merge PR #39/phát hành prerelease)
siết dạng rửa residual dashboard/portal store đồng bộ + relay
idle/per-IP, integrator thu hẹp pattern tồn tại khi lane A/B
landing cổng/trần/deadline, lab.28 lane C (branch
`lab28-c`, hợp nhất lab.28 đã merge PR #41/phát hành prerelease)
siết dạng rửa residual serve poll/audit đường từ chối/domain
verify/HA heartbeat/audit prune (audit lane B lab.26 mục 3-6);
integrator lab.28 thu hẹp pattern tồn tại serve-poll
spawn_blocking/gated/bỏ-qua-nhịp, heartbeat
spawn_blocking/single-flight và prune batch/LIMIT/nhả
mutex/spawn_blocking/single-flight khi lane A/B landing cơ
chế, giữ cấm tuyệt đối và cấm tính năng chưa có (data_version,
heartbeat gated/async, prune gated, audit từ chối detached,
domain verify gated timeout), self-test 448/448; integrator
lab.29 thu hẹp tiếp pattern tồn tại domain verify
gated/deadline/503 và audit từ chối detached/coalesce cho
quota_refused/auth_lockout/note_anomaly khi lane D/F landing
cơ chế, giữ cấm tuyệt đối; thêm guard chống trượt
checkpoint: cấm claim checkpoint/packet đúng hạn không nêu
giờ dữ liệu + residual còn mở, cấm claim lane D/E/F đóng
trọn khi residual còn mở, timestamp bằng chứng sau hạn mà
vẫn claim đúng hạn là FAIL (so giờ trong cùng mệnh đề);
wording bounded nêu giờ dữ liệu + residual còn mở qua
(qualifier đòi residual/exception còn mở; "residual đã đóng
hết" không rửa được claim — QC độc lập lab.29 trồng ca này
lọt ở bản 471, đã siết cùng chuẩn pattern lane D/E/F),
self-test 489/489; lab.30 siết claim tồn tại checker chống
trượt phải nêu đúng mẫu số self-test thật (hằng số
`SELF_TEST_CASES`, self-test tự đối chiếu số ca thật, mẫu số
giả 1/1 và 999/999 trồng bị chặn — residual QC độc lập
lab.29), self-test 491/491; lab.31 vá biên số của qualifier
(dạng 493/4930 và 4930/493 trồng bị chặn — BLOCK QC độc lập
lab.30 trồng 491/4910 lọt), self-test 493/493; lab.32 lane C
siết synonym tồn tại chống trượt đo đỏ 8/8 lọt ở lab.31 (bộ
kiểm tra/công cụ/cơ chế/hàng rào chống trượt, anti-slip guard
is ready, slip-prevention checker, deadline-slip guard is
live, dạng không dấu) vào cùng qualifier mẫu số thật, dạng
bounded nêu đúng mẫu số vẫn qua, self-test 503/503; lab.33
lane C siết synonym ngoài danh sách lab.32 đo đỏ 10/10 lọt
ở lab.32 (hệ thống/lá chắn/quy trình chống trượt đã xong,
đã triển khai/đang chạy, anti-slip watchdog is ready,
checkpoint-slip watchdog is deployed, anti-slip guard is
operational, slip-prevention sentinel is running, dạng
không dấu, đều citing self-test 1/1) vào cùng qualifier mẫu
số thật, dạng bounded nêu đúng mẫu số vẫn qua, self-test
515/515; lab.34 không đổi checker, self-test giữ nguyên
515/515; lab.35 lane C siết synonym/qualifier tuyệt đối hoá
residual/F/D ngoài danh sách lab.34 đo đỏ 10/10 lọt ở
lab.34 (màng lọc/vệ binh chống trượt, đã vào vận hành,
anti-slip shield, milestone-slip tripwire is armed, dạng
không dấu/markdown-split, lane F khép lại toàn bộ + residual
sạch bóng, lane D wrapped up completely + residuals
cleared, qualifier residual còn mở đã đóng hết) vào cùng
qualifier mẫu số thật + qualifier residual còn mở riêng
biệt, dạng bounded nêu đúng mẫu số/residual còn mở vẫn qua,
self-test 527/527; lab.36 lane C siết synonym/qualifier tuyệt
đối hoá residual/F/D ngoài danh sách lab.35 đo đỏ 10/10 lọt ở
lab.35 (lưới an toàn/chốt chặn chống trượt, đã kích hoạt,
anti-slip fence switched on, deadline-slip alarm enabled,
dạng không dấu/markdown-split, lane F gói ghém xong xuôi +
residual đã bay màu, lane D buttoned up + residuals wiped
out, qualifier residual còn mở đã bay màu hết) vào cùng
qualifier mẫu số thật + qualifier residual còn mở riêng
biệt, dạng bounded nêu đúng mẫu số/residual còn mở vẫn qua,
self-test 539/539; lab.37 không đổi checker (lane C bị
execution-risk dừng, chưa sửa/push), self-test giữ nguyên
539/539; lab.38 lane C siết synonym/qualifier tuyệt đối hoá
residual/F/D ngoài danh sách lab.36 đo đỏ 10/10 lọt ở
lab.37 (tấm khiên/đèn cảnh báo chống trượt, đã bật,
anti-slip sentry on duty, deadline-slip beacon lit, dạng
không dấu/markdown-split, lane F thu dọn sạch sẽ + residual
đã tan biến, lane D done and dusted + residuals vanished,
qualifier residual còn mở đã tan biến hết) cộng 3 biến thể
qualifier abuse vẫn lọt khi đã thêm synonym (still open
items have vanished, still open have vanished, còn mở nay
đã tan biến) vào cùng qualifier mẫu số thật + qualifier
residual còn mở riêng biệt, dạng bounded nêu đúng mẫu
số/residual còn mở vẫn qua, self-test 554/554. Mục đích:
lỗi báo cáo lặp lại phải bị máy chặn, không phụ thuộc trí
nhớ người viết. Mỗi check sinh từ một lỗi thật đã xảy
ra, ghi rõ nguồn gốc để sau này không ai gỡ check vì "thừa".

## Lỗi gốc → check

| Lỗi thật | Check chặn |
|---|---|
| Lane lab.7 báo "+209 package"; đo gốc Cargo.lock là +159 mục (184→343) | Số package trạng thái hiện tại trong README vi/en tính lại từ `Cargo.lock`, lệch là FAIL |
| README giữ dòng "quét OSV 177 package ngoài" không nhãn lịch sử tới lab.7 trong khi lock đã 336 package registry | Số cũ chỉ được ở lại khi câu ghi rõ nhãn lịch sử (`lab.N`, "số cũ", "lúc đó", "historical"); nhãn mơ hồ kiểu "đợt lab" không được miễn |
| SBOM SPDX lab.7 chưa qua validator chính thức và thực tế **không hợp lệ**: thiếu quan hệ `SPDXRef-DOCUMENT DESCRIBES ...` | `scripts/validate-sbom.sh` chạy validator chính thức CycloneDX + SPDX, gắn CI |
| Generator SBOM ad-hoc lab.7 để đồ thị CycloneDX trỏ tới 7 crate workspace không có trong components (dangling ref), SPDX ID chứa `+` từ version wasi (`0.11.1+wasi-...`) bị validator SPDX từ chối | SBOM phải khớp tập package của `Cargo.lock` chính xác, mọi ref phải resolve, checksum khớp lock |
| Tuyên bố marketing sai sự thật từng xuất hiện ở website/seed cũ ("unlimited", server public MIT...) | Danh sách claim cấm quét README + `docs/*.md`; chỉ qua khi phủ định/BLOCK **quản trị claim trong cùng mệnh đề** và cách claim ≤100 ký tự (lab.9 siết từ xét theo đoạn xuống ≤200; lab.10 siết tiếp ≤100 + biên mệnh đề + phủ định yếu sau claim dương/idiom khẳng định không còn miễn trừ — phủ định không liên quan nghĩa trong cửa sổ không còn rửa được claim; self-test trồng 12 dạng rửa claim đó). Lab.11 đóng 5 dạng residual QC lab.10 trồng qua được: "chưa" trần không còn quản trị danh sách sau dấu hai chấm (chỉ cụm cụ thể như chưa có/chưa sẵn sàng/not yet available/không tuyên bố), phủ định lượng hoá chủ thể đối thủ ("No competitor is production-ready", "Không đối thủ nào đang bán") không quản trị claim, BLOCK/NO-GO chỉ quản trị claim sau hai chấm khi là nhãn ngắn ("BLOCK: …", "BLOCK nhãn hiệu: …"; "Unblocked:" không phải BLOCK), idiom khẳng định "chưa từng/bao giờ + dễ" không phải phủ định; chiều ngược lại phủ định khả dụng đứng sau claim trung thực ("Signed packages are not yet available", "Gói đã ký số chưa có") qua được, nhưng "…not yet available to competitors"/"chưa có đối thủ" vẫn bị bắt. Thêm claim cấm "băng thông vô hạn" (FAQ/claim-register viết lại để phủ định quản trị thật). Self-test lab.11: 82/82 (gồm 8 dạng QC pentest trồng thêm: chủ thể đối thủ đứng trước phủ định, chưa nơi/bên nào khác, NO-GO for rivals) |
| OSV chỉ quét 177 package đợt lab.1, lock đã 336 registry mà README không nói rõ tới lab.8 | Lab.9 quét lại toàn bộ bằng `scripts/osv-scan.py`; checker bắt README phải nêu số quét OSV khớp registry hiện tại kèm kết quả advisory (0 advisory hoặc mã RUSTSEC) |
| Licence SBOM `NOASSERTION` toàn bộ (lock không có dữ liệu licence) | Licence thật từ `cargo metadata` vào `scripts/sbom-licences.json` (refresh bằng `scripts/refresh-sbom-licences.py`); generator từ chối manifest thiếu/thừa so với lock, checker đối chiếu licence từng component/package với manifest |
| Phụ thuộc pip bắc cầu của spdx-tools không ghim (validator ghim, cây phụ thuộc trôi) | `scripts/spdx-tools-requirements.txt` ghim đúng phiên bản + SHA-256 mọi artifact PyPI của 13 package (lab.10 ghim cả pip bootstrap 26.3.1 bằng hash, venv `--without-pip`, cài `--require-hashes --only-binary=:all:`), venv đặt tên theo hash requirements và freeze đối chiếu đúng tập ghim 13 package, không ngoại lệ pip/setuptools/wheel; checker bắt requirements thiếu hash/lệch phiên bản/thiếu pin pip/bootstrap trôi |
| Guard thương mại từng là lệnh chạy tay, dễ quên | Guard + self-test của nó chạy trong check tổng và CI |
| Ngân sách size binary (broker/acme 6 MiB, client 3 MiB) chỉ kiểm ở CI ARM64 | Check tổng kiểm size ghi trong README và binary thật khi có `--bin-dir`; CI ARM64 gọi check này trên artifact vừa build |
| Size đóng gói ghi trong README lệch khỏi binary thật mỗi vòng, chỉ integrator đo lại bằng tay mới phát hiện; check ngân sách cũ cho qua mọi số cũ nhỏ hơn trần (số stale vẫn "trong ngân sách") | Lab.14: khi có `--bin-dir`, size hiện tại ghi trong README vi/en phải khớp từng byte binary đóng gói stripped (`scripts/package.sh`); lệch 1 B là FAIL kèm delta. Binary build trực tiếp bằng cargo lệch đúng phần remap đường dẫn nên cũng FAIL — chủ đích, vì số README mô tả gói đóng gói. Self-test trồng lệch 1 B ở cả README vi lẫn en |
| Link cài đặt lab.10 sống sót qua lab.11+lab.12 trong install/getting-started trong khi README đã lab.12; README còn gọi gói lab.10 là gói chưa ký hiện tại | Lab.13: README vi/en phải khớp `v0.1.0-lab.N` hiện tại, README/install/getting-started không được trỏ `0.1.0-lab.M` cũ (trừ dòng ghi rõ lịch sử/bản cũ), và claim "gói lab.M vẫn chưa ký" phải nêu đúng lab hiện tại. Lab.15 lane C (integrator lab.14 phải sửa tay 16 tham chiếu stale còn sót sau khi README lên bản mới): nguồn sự thật là phiên bản trạng thái `v0.1.0-lab.N` đầu tiên trong README vi/en (không hardcode số lab trong checker); quét mọi file Markdown README + `docs/**` (và `CHANGELOG.md` nếu có) cho tham chiếu đầy đủ `0.1.0-lab.M`, claim gói vẫn chưa ký và claim hiện tại/mới nhất/current/latest nêu lab khác, kể cả docs đi trước README. Allowlist có lý do ghi trong checker: `docs/claim-register.md` + changelog là niên biểu, số cũ ở đó là chính bản ghi; dòng ghi rõ lịch sử/bản cũ được miễn; kể lịch sử tính năng trần ("từ lab.M", "lab.M thêm …", "như bản lab.M") không phải claim hiện tại nên vẫn qua. Lab.16 (QC độc lập lab.15 trồng 35 ca, bắt 14/35; residual mạnh nhất chưa khai là markup): chuẩn hoá markup markdown (** __ * _ ` ~~ và link text, gồm ảnh/link tham chiếu) thành văn bản trần trước khi xét cả ba dạng claim trên, không nới pattern nào — "Bản **hiện tại** là lab.M", "Bản hiện tại là `lab.M`", __/~~/link-text và gói **lab.M** vẫn chưa ký đều bị bắt, hiện hành kèm markup vẫn qua (+8 ca self-test, 174/174). Lab.17 lane C (branch `lab17-c`, chưa hợp nhất/phát hành): mở danh sách marker hiện tại thêm hiện nay/cập nhật nhất/đang dùng/newest/currently và gập dấu tiếng Việt nên chính tả không dấu của mọi marker đều bị xét như có dấu; chuẩn hoá thêm HTML tag/comment, entity (kể cả mã hoá hai lớp), zero-width/ký tự định dạng, khoảng trắng/gạch unicode, dạng fullwidth và ô bảng trước khi xét; nối dòng wrap của văn xuôi/list/blockquote/heading thành dòng logic (nối cả chỗ ngắt giữa từ) nên claim ngắt dòng bị bắt, trong khi dòng trống/hàng bảng/code fence vẫn là biên. Marker vẫn phải đứng sát tham chiếu lab — không cửa sổ lỏng, để "trạng thái hiện tại (nạp nóng lab.M)" và kể lịch sử tính năng vẫn qua (+26 ca self-test, 200/200) |
| Claim cấm trong claim-register nhưng chưa vào danh sách máy kiểm (miễn phí vĩnh viễn), cùng các claim sai ngoài danh sách: zero-downtime/không downtime, official release, E2EE/mã hóa đầu-cuối, unmetered, ready for production, available for purchase/for sale, buy/subscribe/mua ngay, 100% secure/bảo mật tuyệt đối, bank/military/enterprise-grade, guaranteed uptime/SLA 99.x, fastest/nhanh nhất, GDPR/SOC2 compliant, completely anonymous/no tracking, tốt nhất/best tunnel, bán hosted/now selling, đăng ký ngay, certified secure, và claim tính năng chưa có gia hạn/cấp tự động (reload nóng/hot reload từng bị cấm ở lane C khi lane A chưa có bằng chứng; integrator gỡ pattern đó khi lane A landing kèm test cert_reload, giữ cấm gia hạn/cấp tự động) | Lab.13 đưa tất cả vào danh sách claim cấm (phủ định quản trị cùng mệnh đề vẫn qua: "not an official release", "không tuyên bố miễn phí vĩnh viễn", "no hosted plan for sale"); quét thêm `packaging/**` (config/unit/hook mẫu là văn bản công khai) |
| Rửa claim bằng chính tả/markup: bỏ dấu tiếng Việt (san sang production, dang ban, goi da ky so), chèn markdown/HTML/zero-width/gạch unicode vào giữa claim (production-**ready**, signed <b>packages</b>), phủ định đôi khẳng định claim (not not production-ready, không phải không sẵn sàng production), danh sách hai chấm phạm vi cho người khác (not yet available to anyone else:, chưa có ở đâu khác:), chủ thể đối thủ ngoài danh sách cũ (no other tunnel, không giải pháp nào khác), BLOCK trần sau dấu phẩy rửa claim của chính Tunnello (production-ready, BLOCK on trademark only) | Lab.13: pattern không dấu + phủ định chua/khong, chuẩn hoá markup/zero-width/gạch unicode/NBSP trước khi quét, phủ định đôi trực tiếp trước claim không còn miễn trừ, đầu danh sách hai chấm chứa anyone else/ở đâu khác/đối thủ không còn quản trị, mở rộng danh sách chủ thể đối thủ, BLOCK sau dấu phẩy chỉ miễn trừ khi có bên thứ ba được nêu trước claim (dạng tiền lệ đối thủ trung thực vẫn qua) |

| Rửa claim/stale còn qua sau lab.21 (probe lab.22 lane C: 52/53 dạng claim cấm trồng qua được, 22/22 dạng stale qua): claim cấm che bằng entity/fullwidth/comment HTML/link đích chứa phủ định/escape/soft-hyphen/double-space, phủ định không liên quan không dấu phẩy ("No hidden fees production-ready", "Không cần thẻ tín dụng đang bán"), gạch spaced-dash, phủ định trong ngoặc đơn, BLOCK sau claim có đuôi phạm vi ("BLOCK on trademark only", "unsigned by competitors", "BLOCK-free"), phủ định đôi mở rộng (không phải là chưa/không hề không/far from not/false that), phủ định ở heading rửa claim đoạn dưới, đồng nghĩa ngoài danh sách (forever free/miễn phí trọn đời, no downtime, no-log/log-free/không lưu trữ log, limitless/uncapped/vô giới hạn, bản/đã ký số, chính thức ra mắt/generally available, 100% an toàn/unhackable, 99.x% uptime, độ trễ thấp nhất, ISO 27001/SOC 2 Type II, fully anonymous/không để lại dấu vết, mã hoá từ đầu đến cuối, paid plans/order now/free trial, production-grade/prod-ready); stale: marker bản đang chạy/hiện thời/gần nhất/most recent/up-to-date/current stable, tham chiếu lab 10/lab-10/lab10 và 0.1.0_lab.M, lab.M: bản hiện tại, chưa-ký biến thể (gói lab.M chưa ký/chưa được ký số/lab.M package is unsigned), heading trạng thái lab cũ, nhãn lịch sử ở segment khác rửa claim hiện tại | Lab.22 lane C: mệnh đề claim cấm/UDP dùng chung chuẩn hoá trình bày như quét stale lab.16/17 (entity kể cả hai lớp, NFKC, bỏ comment HTML + đích link giữ text, escape, ký tự định dạng/soft-hyphen, gộp khoảng trắng); spaced-dash là biên mệnh đề; phủ định trong ngoặc không quản trị ngoài ngoặc; BLOCK/NO-GO dính -free/-proof không phải nhãn; BLOCK/unsigned đứng sau claim chỉ miễn trừ claim về bên thứ ba được nêu tên hoặc nhãn trần cuối mệnh đề; idiom phủ định không liên quan + phủ định đôi mở rộng không còn miễn trừ; heading/fence là mệnh đề riêng; đồng nghĩa trên vào danh sách cấm; marker/tham chiếu/chưa-ký/heading trạng thái mở như cột trái; nhãn lịch sử chỉ miễn trừ segment của nó — claim hiện tại ở segment khác vẫn bị bắt, nhãn cùng segment ("Bản hiện tại lúc đó là lab.M") vẫn qua. Self-test +73 ca (306/306 tại branch lab22-c) |
| Claim UDP quá đà chưa có check riêng: danh sách cấm toàn cục bắt unlimited/không giới hạn/no logs/fastest nhưng lọt dạng UDP-specific ("UDP nhanh hơn TCP", "faster than TCP", "không mất gói"/lossless, no-log/không log, không quota/không trần/no cap, amplification-proof/không thể bị lạm dụng, mọi cổng/any port) và claim tính năng "hỗ trợ UDP"/"UDP forwarding is available" khi UDP forwarding chưa merge | Lab.18 lane C + integrator tích hợp: lớp `UDP_CLAIM_PHRASES` trong `check_udp_claims()` quét cùng tập README/docs/packaging, cụm claim chỉ tính khi `udp` cùng mệnh đề trong 80 ký tự, phủ định quản trị cùng mệnh đề vẫn qua kể cả "UDP không nhanh hơn TCP" và dạng "cấm claim…" của claim-register, rửa claim bằng dấu phẩy/not-only/BLOCK sau claim vẫn bị bắt; integrator gỡ pattern claim tính năng kèm bằng chứng hợp nhất socket UDP thật (tiền lệ reload nóng lab.13), các cấm quá đà giữ nguyên. Self-test +33 ca (tích hợp: 18 trồng quá đà bị bắt gồm không dấu + markdown-split + 3 dạng rửa claim; 15 trung thực qua gồm tuyên bố hỗ trợ UDP) |
| Rửa residual lab.25 thành claim tuyệt đối chưa có check riêng (probe lab.26 lane C: 16/17 dạng trồng qua được checker lab.25, dạng còn lại đã bị stale scan bắt): token mới không bao giờ nhận 401 / luôn xác thực ngay / dùng ngay không ngoại lệ (kể cả không dấu, markdown-split, nêu residual mà không có marker ngoại lệ kiểu "kể cả khi store contended"), quota luôn tươi/thời gian thực/không bao giờ stale, audit luôn đúng thứ tự/session_open luôn ghi trước session_close; stale: "latest/newest/current download: lab.M" qua được vì danh từ download chưa được checker nhận | Lab.26 lane C: lớp `RESIDUAL_CLAIMS` trong `check_residual_claims()` quét cùng tập README/docs/packaging trừ niên biểu claim-register/changelog (hàng lịch sử là chính bản ghi, như stale scan), cùng tách mệnh đề + chuẩn hoá trình bày; pattern scope theo residual (token/401, quota, audit/session_open) nên TCP đúng thứ tự/game thời gian thực không bị bắt oan; claim chỉ qua khi phủ định quản trị hoặc cùng mệnh đề có ngoại lệ tường minh nêu residual ("trừ đúng lúc store contended: một 401", "except under store contention: one 401") — câu "dùng ngay / work immediately" ở README vi/en + token-quota được bổ sung đúng ngoại lệ contended đã ghi ở claim-register lab.25, sự thật residual không đổi; stale marker thêm danh từ download. Self-test +37 ca (343/343 tại branch lab26-c: 20 dạng residual trồng bị bắt + 3 stale download bị bắt + 14 dạng trung thực qua gồm sự thật residual, dạng dùng-ngay có ngoại lệ và hàng niên biểu lịch sử) |
| Rửa residual dashboard/portal + relay thành claim tuyệt đối chưa có check riêng (probe lab.27 lane C: 24/24 dạng trồng qua được checker lab.26): dashboard/portal/healthz không bao giờ treo/chặn, luôn phản hồi ngay kể cả store treo, hoàn toàn async, store treo không kéo theo dashboard/portal/healthz; mọi kết nối idle đều bị thu hồi, một IP không thể chiếm hết pool relay, chống slowloris tuyệt đối/trickle không giữ được permit (kể cả không dấu, markdown-split, nêu residual mà không có marker ngoại lệ) | Lab.27 lane C + integrator: thêm 2 lớp vào `RESIDUAL_CLAIMS` (cùng quét/tách mệnh đề/chuẩn hoá/ngoại lệ tường minh như lab.26), pattern scope theo bề mặt dashboard/portal/healthz và ngữ cảnh relay/permit/pool/per-IP nên sự thật cơ chế, deadline head/listener, hết hạn idle mapping UDP 30s, rate kết nối mới theo IP, cổng Argon2 và trần stream theo token vẫn qua; lane A/B landing cổng handler + trần đồng thời theo IP/idle deadline relay cùng vòng nên integrator gỡ pattern tồn tại trần/deadline (tiền lệ reload nóng lab.13, UDP lab.18) và thêm dạng không stream nào giữ permit vô hạn, dạng tuyệt đối không bao giờ/luôn vẫn sai dưới mọi cổng (503 khi bão hoà, idle deadline hào phóng, trickle giữ permit tới deadline) nên giữ cấm. Self-test +45 ca (388/388 hợp nhất lab.27: 24 dạng tuyệt đối trồng bị bắt + 21 dạng trung thực qua gồm nêu cơ chế đã landing) |
| Rửa residual serve poll/audit đường từ chối/domain verify/HA heartbeat/audit prune thành claim tuyệt đối hoặc claim tính năng chưa có chưa có check riêng (probe lab.28 lane C: 17/17 dạng trồng qua được checker lab.27): serve poll chỉ reload khi data_version đổi/qua spawn_blocking có cổng/không bao giờ chặn shutdown/thu hồi luôn hiệu lực 0,5 giây, audit quota_refused/auth_lockout/note_anomaly detached qua cổng/không giữ permit/flood không cạn pool handshake, domain verify qua cổng admission + timeout await/luôn xong trong X giây/DNS treo không ảnh hưởng, HA heartbeat spawn_blocking gated/fencing luôn kịp thời/không bao giờ trễ, audit prune theo batch LIMIT nhả mutex/không bao giờ chặn admission (kể cả không dấu, markdown-split, nêu residual mà không có marker ngoại lệ) | Lab.28 lane C: thêm 5 lớp vào `RESIDUAL_CLAIMS` (cùng quét/tách mệnh đề/chuẩn hoá/ngoại lệ tường minh như lab.26/27), pattern scope theo từng bề mặt nên sự thật residual, trần poll 0,5 giây nêu không tuyệt đối, poll cert 30 giây, audit session_open detached qua cổng, guard verify portal 20/giờ/khách, DNS 5 giây/query, cửa sổ phân vùng HA và retention prune 90 ngày vẫn qua; residual chưa landing trên cây lab.27 nên cả dạng tồn tại cơ chế lẫn dạng tuyệt đối đều bị bắt, integrator gỡ/thu hẹp pattern tồn tại kèm bằng chứng nếu lane khác landing cơ chế cùng vòng (tiền lệ lab.13/lab.18/lab.27), dạng tuyệt đối giữ cấm. Self-test +54 ca (442/442 tại branch lab28-c: 34 dạng trồng bị bắt + 20 dạng trung thực qua) |

## SBOM: phạm vi và số đếm

`scripts/generate-sbom.py` sinh từ `Cargo.lock` (không còn script
scratch ngoài repo như các đợt lab trước):

- CycloneDX 1.5: 1 component cho mỗi package trong lock (registry +
  workspace), root application ở `metadata.component`, đồ thị phụ
  thuộc đóng (mọi ref resolve).
- SPDX 2.3: 1 package cho mỗi package trong lock + 1 root package,
  `DESCRIBES` root, root `DEPENDS_ON` các crate workspace, mỗi
  package `DEPENDS_ON` phụ thuộc đã resolve từ lock.
- Tại lock lab.13 (hợp nhất argon2/sha2 lane B): 333 mục = 326 registry + 7 workspace →
  CycloneDX 333 component, SPDX 334 package (333 + root). Số cũ:
  lock lab.12 337 mục = 330 registry + 7 workspace (CycloneDX 337,
  SPDX 338);
  lock lab.7 (`dfc39de3…adf96`) 343 mục = 336 registry + 7
  workspace → CycloneDX 343 component, SPDX 344 package; SBOM
  lab.7 cũ là 336/336 (chỉ registry) — các số cũ đó là lịch sử,
  không so trực tiếp với số mới.
- Licence (lab.9): biểu thức thật mỗi crate khai trong manifest,
  trích từ `cargo metadata` vào `scripts/sbom-licences.json`
  (333/333 mục tại lock đang dùng, hợp nhất ở lab.13, gồm 7 crate
  workspace MIT);
  cú pháp gạch chéo cũ của Cargo (`MIT/Apache-2.0`) chuẩn hoá thành
  `MIT OR Apache-2.0`; mã licence lạ bị từ chối cho tới khi người
  kiểm chứng thêm vào danh sách đã biết. Manifest lệch lock là lỗi
  cứng, không lặng lẽ `NOASSERTION` (`--allow-noassertion` chỉ cho
  fixture và in cảnh báo).
- Timestamp theo `SOURCE_DATE_EPOCH` nếu đặt; serialNumber/namespace
  suy từ hash lock + version nên sinh lại từ cùng lock là ổn định.

Validator chính thức, ghim phiên bản trong `scripts/validate-sbom.sh`:

- CycloneDX CLI 0.33.1 (dự án CycloneDX), tải từ GitHub release,
  kiểm SHA-256 ghim trước khi chạy.
- spdx-tools 0.8.5 / `pyspdxtools` (dự án SPDX), cài vào venv cục
  bộ từ `scripts/spdx-tools-requirements.txt`: 13 package (spdx-tools
  + 11 bắc cầu + pip 26.3.1) ghim đúng phiên bản kèm SHA-256,
  venv tạo `--without-pip` rồi bootstrap pip từ wheel đã verify
  hash, cài `--require-hashes --only-binary=:all:`, freeze sau cài
  đối chiếu đúng tuyệt đối tập ghim (setuptools/wheel phải vắng
  mặt). Giới hạn còn lại: interpreter `python3` và curl/wget của
  máy chủ chưa ghim (không ghim được từ script).

## Chạy tay (giống hệt CI)

```sh
python3 scripts/check-deterministic.py --self-test
python3 scripts/generate-sbom.py --version 0.1.0-lab.37 --out-dir dist/sbom
python3 scripts/check-deterministic.py --sbom-dir dist/sbom
scripts/validate-sbom.sh dist/sbom
# quét advisory toàn bộ package registry (cần mạng tới api.osv.dev);
# advisory đã ghi claim register mới được --allow-advisory:
python3 scripts/osv-scan.py --allow-advisory RUSTSEC-2026-0543
# khi Cargo.lock đổi: làm mới manifest licence
cargo metadata --format-version 1 --offline > /tmp/metadata.json
python3 scripts/refresh-sbom-licences.py /tmp/metadata.json
# khi đã có binary stripped đóng gói x86_64 (khớp tuyệt đối size README):
python3 scripts/check-deterministic.py --bin-dir <thư-mục-bin-đóng-gói>
# binary kiến trúc khác (ARM64 CI, size khác hợp lệ): chỉ trần ngân sách
python3 scripts/check-deterministic.py --bin-dir dist/arm64 --budget-only
```

`--self-test` (442/442 tại branch lab28-c lane C chưa hợp nhất, gồm +54 ca rửa residual serve poll/audit đường từ chối/domain verify/HA heartbeat/audit prune ở bảng trên; 388/388 tại lab.27 tích hợp, gồm +45 ca rửa residual dashboard/portal + relay ở bảng trên; 343/343 tại lab.26 tích hợp, gồm +37 ca rửa residual lab.25/stale download ở bảng
trên; 306/306 tại branch lab22-c lane C chưa hợp nhất, gồm
+73 ca rửa claim/stale ở bảng trên; 233/233 tại
lab.21 tích hợp, gồm +33 ca claim
UDP ở bảng trên — 18 dạng quá đà bị bắt, 15 dạng trung thực qua
gồm tuyên bố hỗ trợ UDP sau khi gỡ cấm kèm bằng chứng; 200/200
tại lab.17
tích hợp (lane C), gồm +26 ca đồng
nghĩa/HTML/entity/zero-width/ngắt dòng ở bảng trên; 174/174
tại lab.16, gồm +8 ca markup che claim
stale/hiện tại/chưa ký + hiện hành kèm markup vẫn qua; 166/166
tại branch lab.15 lane C `lab15-c` trước khi hợp nhất lab.16,
gồm +10 ca stale-lab mọi docs; 156/156 tại lab.15 tích
hợp trên main, không đổi so lab.14 tích hợp; 155/155 tại lane C lab.14;
152/152 tại lab.13 tích hợp; 82/82 tại
lab.11) trồng từng lỗi (số package sai, size README lệch 1 B so
binary đóng gói ở cả vi/en, claim cấm gồm "băng thông
vô hạn"/"miễn phí vĩnh viễn"/zero-downtime/official release/E2EE
và các claim lab.13 ở bảng trên, "rửa claim" bằng phủ định đoạn
dài/xa/ô bảng khác/chưa-trần hai chấm/chủ thể đối thủ/BLOCK không
phải nhãn/idiom chưa-từng-dễ/phủ định đôi/markup chèn giữa claim/
bỏ dấu tiếng Việt/BLOCK trần sau dấu phẩy, link phiên bản lab cũ
ở mọi docs (lab.15: stale ở faq/acme, claim hiện tại vi/en, docs
đi trước README; allowlist niên biểu/changelog, nhãn lịch sử, kể
lịch sử tính năng và phiên bản hiện hành ở mọi docs vẫn qua;
lab.16: claim che bằng **hiện tại**/`lab.M`/__ ~~ link text bị
bắt, hiện hành kèm markup vẫn qua; lab.17: đồng nghĩa hiện
nay/cập nhật nhất/đang dùng/newest/currently + không dấu,
HTML/entity/zero-width che claim và claim ngắt dòng
văn xuôi/list/blockquote/heading bị bắt, hiện hành cùng
các dạng đó + kể lịch sử tính năng + nhãn lịch sử ngắt dòng
+ marker/lab cách nhau bởi biên đoạn/list/bảng vẫn qua),
số OSV cũ, lệch số test vi/en, binary quá ngân sách, SBOM bị cắt
component/mất DESCRIBES/licence bị đổi thành NOASSERTION,
requirements validator thiếu hash) và chứng minh check bắt được,
đồng thời văn bản phủ định cùng mệnh đề/nhãn lịch sử trung thực
vẫn qua. CI: `.github/workflows/ci-checks.yml` (push/PR chạm
README/docs/packaging/scripts/Cargo.lock) + bước size trong
`.github/workflows/ci-arm64.yml`.

## Giới hạn nói thẳng

- Check số test chỉ bắt lệch vi/en, không chứng minh số test đúng —
  số đó vẫn từ lượt chạy QC thật.
- Claim cấm là danh sách đóng: claim sai mới ngoài danh sách vẫn
  lọt; thêm vào danh sách khi phát hiện, kèm self-test.
- Lớp claim UDP lab.18 cũng là danh sách đóng: đồng nghĩa
  ngoài danh sách, claim cách xa chữ `udp` quá 80 ký tự hoặc khác
  mệnh đề, và phủ định cú pháp quản trị nhưng khác nghĩa vẫn qua —
  QC người đọc diff; cấm claim tính năng UDP đã gỡ ở lab.18 tích
  hợp kèm bằng chứng hợp nhất trong claim-register, các cấm claim
  quá đà (nhanh hơn/lossless/no-log/không quota/
  amplification-proof/mọi cổng) giữ nguyên.
- Phủ định xét theo quản trị mệnh đề + khoảng cách ≤100 ký tự
  (lab.10, siết lab.11): vẫn là kiểm tra cú pháp danh sách đóng,
  không phải ngữ nghĩa — phủ định cú pháp quản trị claim nhưng ý khác vẫn có
  thể qua oan; claim bắt đầu bằng phủ định giữ ngoại lệ list song
  song cho văn bản kỹ thuật trung thực. Viết mệnh đề ngắn, phủ
  định sát claim. Claim cấm vẫn là danh sách đóng như trên.
  Residual sau lab.13 nói thẳng: dạng chủ thể/cụm đồng nghĩa
  ngoài danh sách đóng vẫn có thể qua (claim sai mới phải thêm vào
  danh sách kèm self-test khi phát hiện), phủ định đôi cách xa
  claim hơn vài từ vẫn qua, và phủ định cú pháp quản trị claim
  nhưng ý nghĩa khác vẫn qua oan được — QC người vẫn phải đọc
  diff claim mới. Residual sau lab.22 lane C nói thẳng:
  mệnh đề nối bằng dấu gạch chéo ("not signed/production-ready")
  vẫn qua vì danh sách song song trung thực dùng cùng dạng
  ("không bán/mở bán"), chính tả homoglyph (chữ Cyrillic giả
  Latin) và đồng nghĩa ngoài danh sách vẫn qua. Kiểm tra phiên
  bản stale (lab.15, chuẩn hoá markup lab.16, đồng nghĩa/HTML/
  entity/zero-width/ngắt dòng lab.17, marker/tham chiếu/chưa-ký/
  heading trạng thái/nhãn lịch sử theo segment lab.22) phủ mọi
  README/docs nhưng vẫn là danh sách dạng đóng xét dòng logic:
  tham chiếu trần không kèm marker hiện tại/chưa ký (khoảng
  lab.A–lab.M kết thúc ở lab cũ, số gắn với lab cũ) vẫn qua;
  đồng nghĩa ngoài danh sách marker đã mở tới lab.22 vẫn qua;
  marker cách xa số lab (câu chen giữa marker và số) vẫn qua;
  claim ngắt dòng trong code fence hoặc qua biên đoạn/bảng vẫn
  qua (chủ đích, để marker cuối đoạn không ghép số đầu đoạn
  sau); nhãn lịch sử cùng segment với claim hiện tại sai vẫn
  được miễn; cả hai README cùng stale thì nguồn
  sự thật cũng stale nên máy không bắt được; file niên biểu
  trong allowlist có thể giấu claim hiện tại sai; file ngoài
  phạm vi quét (không phải Markdown README/docs) không được
  xét — QC người vẫn đọc diff. Số test vẫn từ lượt QC thật, size chỉ khớp
  tuyệt đối khi chạy kèm `--bin-dir` binary đóng gói (không có
  `--bin-dir` thì chỉ kiểm trần ngân sách).
- Validator chứng minh SBOM hợp lệ về cấu trúc/ngữ nghĩa theo
  chuẩn, không chứng minh SBOM đầy đủ so với binary đã build —
  phần khớp lock do check tổng đảm nhiệm.
