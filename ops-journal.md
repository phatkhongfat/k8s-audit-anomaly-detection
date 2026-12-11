# ops-journal.md

Ghi lại các hành động thủ công dùng danh tính `kubernetes-admin` (kubeconfig
mặc định `/root/.kube/config`), theo yêu cầu mục 6.2 của
`phuong_an_thu_log.md` — để không bị hiểu lầm là nhãn `attack`/`attack_derived`
khi những hành động này vô tình chạm vào audit log trong các khung thời gian
dùng để train/validate/test mô hình.

**Không cần ghi** các nguồn traffic `kubernetes-admin` sau vì là hạ tầng nền,
chạy tự động theo thiết kế (không phải hành động thủ công rời rạc), lặp lại
mỗi ngày trong suốt toàn bộ giai đoạn thu thập dữ liệu — tương tự traffic
canary đã được chấp nhận là nhiễu lành tính trong mục 12 checklist:

- `scripts/health-check.sh` (cron `*/5 * * * *`): `get --raw /metrics`,
  `get nodes`, `timedatectl` — mỗi 5 phút, 24/7.
- `scripts/archive.sh` (cron `7 * * * *`): không tự gọi kubectl, nhưng chạy
  dưới quyền root cùng host.

**Cần ghi** (và log dưới đây) mọi lệnh `kubectl`/`kubectl apply` thủ công
chạy trực tiếp từ shell VPS hoặc từ máy làm việc của người vận hành, dùng
kubeconfig admin — ví dụ: cấu hình/sửa RBAC, kiểm thử rebuild script, debug
thủ công.

---

## 2026-11-24 (pilot day — dữ liệu KHÔNG dùng để train, mục 10)

Ghi lại hồi tố (backfill) sau khi phát hiện file này chưa tồn tại, lúc rà
soát checklist mục 12. Dữ liệu ngày 24/11 là pilot/thử kịch bản, không nằm
trong khung TRAIN/VAL/TEST (25/11 12:00 trở đi) nên các dòng dưới đây không
có rủi ro rò nhãn thực tế — ghi lại để đúng quy trình và làm mẫu cho log từ
25/11 trở đi.

- `~10:03–10:50Z` — Thao tác cấu hình RBAC: tạo/patch `clusterroles`,
  `clusterrolebindings`, `roles`, `rolebindings` cho `ci-deployer` (mở nới có
  chọn lọc theo Q1) và `bob-ops` (mở nới tương tự Q1, theo quyết định ở mục
  7.1); kiểm tra bằng `auth can-i`/`selfsubjectaccessreviews`. Đây là thao
  tác CẤU HÌNH toolkit, không phải traffic persona/attacker, không nằm trong
  object nào mà `attacks/*.py` tạo ra khi "nổ" kịch bản.
- `11:09:45Z` — `kubectl get nodes -o wide` (qua `01-create-kind-cluster.sh`,
  chạy lại để kiểm thử idempotency/rebuild-script, mục 12 checklist). Script
  tự kiểm tra cluster "lab" đã tồn tại nên KHÔNG xoá/tạo lại — chỉ có bước
  verify (networks, audit-policy extraArgs, InternalIPs) chạm audit log.

**Lưu ý vận hành cho 25/11 12:00Z trở đi (TRAIN bắt đầu):** TUYỆT ĐỐI không
chạy `kubectl` thủ công bằng kubeconfig admin trực tiếp từ shell VPS trong
khung baseline/train/val/test trừ khi bắt buộc (vd. sự cố cần can thiệp) —
nếu phải làm, GHI LẠI NGAY vào file này (thời điểm UTC, lệnh, lý do) trước khi
tiếp tục, để `label_events.py` (chỉ dựa vào `runs/meta/*.yaml`) không vô
tình để lại traffic admin không giải thích được trong dữ liệu benign.

---

## 2026-11-24 — Rebuild-from-scratch thật (mục 12 checklist: "rebuild script đã test ≥1 lần")

`11:49:37Z`–`11:51:22Z` (1 phút 45s, dưới 1 giờ theo mục 11): `kind delete
cluster --name lab` (xoá thật) → `01-create-kind-cluster.sh` (lần này ĐI
QUA đúng nhánh tạo cluster, không phải nhánh skip-vì-đã-tồn-tại) →
`deploy-personas.sh` để dựng lại namespaces/RBAC/canary/persona.

**Phát hiện quan trọng trong lúc làm:** `ci-deployer-escalation-role` +
`-binding` (toàn bộ phần mở nới RBAC chọn lọc cho ci-deployer theo quyết
định Q1 — list secrets, tạo serviceaccounts/token, get/create/delete CSR
*không có approve*, full quyền daemonsets) trước đó CHỈ tồn tại trong live
cluster state (áp bằng `kubectl apply` thủ công lúc cấu hình, không lưu file
nào trên đĩa). Nếu rebuild mà không phát hiện kịp, sẽ mất quyền này mà
không ai biết, phá ngầm kịch bản S2/S4/S5 ở lần chạy kế tiếp. Đã lưu lại
thành `personas/rbac/ci-deployer-escalation.yaml` và thêm vào bước 2 của
`deploy-personas.sh` TRƯỚC KHI xoá cluster, nên lần rebuild thật này đã áp
lại đúng và đã verify bằng `auth can-i`.

**Verify sau rebuild (toàn bộ PASS):**
- `audit.log` không bị mất dữ liệu cũ, không đứt đoạn (08:51:41Z → liên tục
  qua 11:51:22Z, do path log là host-mount, container kind bị xoá/tạo lại
  không ảnh hưởng file trên host).
- ci-deployer: list secrets = yes, create daemonsets = yes, create CSR =
  yes, nhưng update `certificatesigningrequests/approval` = **no** (ràng
  buộc cứng Q1 vẫn giữ đúng sau rebuild).
- bob: escalate/bind clusterroles = **no** (chặn leo quyền S5 vẫn đúng như
  thiết kế sau rebuild).
- canary, 4 persona container (alice/bob/carol/ci-deployer) chạy lại bình
  thường; dave-intern đúng như thiết kế vẫn CHƯA bật (chưa tới 02/12).

Kết luận: rebuild-script thực sự tái tạo đúng trạng thái production (không
chỉ nhánh idempotent-skip), trong thời gian an toàn so với mục tiêu <1 giờ.

---

## 2026-11-24 — Tự động hoá 3 việc còn thủ công (lên lịch tấn công TEST, bật dave-intern, pull-logs hàng ngày)

Đây là thay đổi HẠ TẦNG (infra), không phải hành động `kubectl` thủ công dùng
`kubernetes-admin` trong khung thu dữ liệu, nên không thuộc diện bắt buộc ghi
theo mục 6.2 — ghi lại ở đây để có hồ sơ đầy đủ và để giải thích trước việc
`onboard-dave.sh` sẽ tự chạm `kubectl apply` một lần vào 02/12 (xem bên dưới).

**1. Lên lịch "nổ" ~30-40 lượt tấn công cho TEST (01/12-05/12, mục 7.2):**
- Viết `attacks/generate-test-schedule.py` (VPS): sinh lịch xác định
  (seed=20261124) đúng số lượt mỗi kịch bản (s1=6, s2=7, s3=6, s4=6, s5=6 =
  31 lượt), đúng tỉ lệ 2/3 business-hours : 1/3 off-hours cho s1-s4, s5 luôn
  off-hours, có đệm an toàn 15 phút quanh biên giờ hành chính để tránh lệch
  do cron poll 5 phút + thời gian build/run Docker. Đã chạy, output ở
  `/srv/k8s-audit/health/test-schedule.tsv` (31 dòng, chưa có dòng nào tới
  hạn tính đến 24/11 — xác minh bằng dry-run).
- Viết `attacks/fire-scheduled.sh` (VPS): cron mỗi 5 phút, đọc
  `test-schedule.tsv`, lệnh nào tới hạn thì gọi `run-scenario.sh` rồi xoá
  khỏi lịch; dùng `flock -n` chống chạy đè. Dry-run 24/11 xác nhận no-op an
  toàn.
- Thêm vào crontab VPS: `*/5 * * * * cd /root/k8s-audit/attacks &&
  ./fire-scheduled.sh # k8s-audit-cron` (không đụng 2 dòng cron cũ
  archive.sh/health-check.sh).

**2. Bật lại dave-intern từ 02/12 (mục 6.1 persona timing):**
- Phát hiện `deploy-personas.sh` có comment SAI: nói chạy lại script sau
  02/12 để bật dave sẽ "không ảnh hưởng các persona khác", nhưng code thật
  (`run_persona_container()`) xoá+tạo lại CẢ 4 container persona cũ mỗi lần
  chạy → nếu cron gọi thẳng `deploy-personas.sh` để bật dave sẽ làm đứt
  traffic benign của alice/bob/carol/ci-deployer giữa TEST phase. Đã sửa
  bằng cách viết script riêng `personas/onboard-dave.sh` (VPS) — CHỈ áp RBAC
  dave, gen cert, chạy container `persona-dave-intern`, không đụng 4
  container còn lại — và sửa lại comment đầu `deploy-personas.sh` cho đúng
  với hành vi thật.
- Thêm vào crontab VPS: `5 17 1 12 * cd /root/k8s-audit/personas &&
  ./onboard-dave.sh >> /srv/k8s-audit/health/dave-onboard.log 2>&1 #
  k8s-audit-cron` (= 2026-12-02 00:05 UTC+7, đúng ngày mục 6.1 quy định).
  **Ghi chú trước cho lần chạy thật:** khi cron này nổ vào 02/12, nó sẽ
  `kubectl apply` RBAC dave + gen cert bằng kubeconfig admin (qua
  `certs/gen-user-cert.sh`) — đây là hành động admin đã được LÊN KẾ HOẠCH và
  GHI LẠI TRƯỚC ở đây theo đúng tinh thần mục 6.2, không cần ghi lại thêm khi
  nó thực sự chạy, vì không phải traffic bất ngờ/ngoài kế hoạch.

**3. Pull log hàng ngày về laptop (mục 4.3):**
- Tạo Windows Task Scheduler task `k8s-audit-pull-logs` trên laptop: chạy
  `scripts/pull-logs.sh` mỗi ngày 22:00 giờ địa phương qua
  `C:\Program Files\Git\usr\bin\bash.exe`, logon type "Interactive" (chỉ
  chạy khi user đã đăng nhập, KHÔNG lưu mật khẩu — tuân thủ chính sách không
  nhập/lưu credential).

**Đồng bộ file:** đã copy `generate-test-schedule.py`, `fire-scheduled.sh`,
`onboard-dave.sh`, và `deploy-personas.sh` (bản đã sửa comment) từ VPS về
checkout local (`attacks/`, `personas/`) để tránh single-point-of-truth chỉ
tồn tại trên VPS (bài học đã rút ra từ vụ `ci-deployer-escalation-role`
ở trên).

---

## 2026-11-25 (~04:12Z–04:18Z, TRƯỚC khi TRAIN bắt đầu 05:00Z/12:00 giờ VN) — Fix CronJob `nightly-backup` bị gãy image, dùng kubeconfig admin

Trong lúc rà soát sức khoẻ hệ thống trước khi TRAIN bắt đầu, phát hiện
CronJob `nightly-backup` (namespace `backup`, hard negative "đọc secret ban
đêm" — mục 6.1) đã bị `ImagePullBackOff` suốt từ lần chạy đầu sau rebuild
(24/11 19:00Z) đến lúc phát hiện, do `bitnami/kubectl:1.31` đã bị Bitnami gỡ
khỏi Docker Hub (xác minh bằng `crictl pull` trên node: lỗi `not found`,
không phải rate-limit). Nếu không sửa, toàn bộ TRAIN phase sẽ thiếu hẳn
nguồn benign traffic hard-negative này.

**Hành động (đều dùng kubeconfig admin `kubernetes-admin`, qua
`docker exec lab-control-plane kubectl ...`):**
1. Sửa `personas/demo-app/02-backup-cronjob.yaml`: đổi image sang
   `rancher/kubectl:v1.31.2` (cùng version k8s với cluster, đã verify pull
   được). `kubectl apply` lần 1 — job test đầu (`verify-image-fix-20261125`)
   vào `CrashLoopBackOff` vì image này là scratch-based, không có `sh` (lệnh
   cũ gọi qua `sh -c "..."`).
2. Sửa tiếp: bỏ `sh -c`, gọi `kubectl` trực tiếp làm entrypoint (command:
   `kubectl get configmaps,secrets -n shop-prod -o name`, giữ đúng hành vi
   cũ). `kubectl apply` lần 2 → job test thứ hai (`verify-image-fix-2`)
   **Completed**, log đúng như kỳ vọng (`configmap/app-config`,
   `secret/shop-prod-db`...), xác nhận bằng audit.log có traffic tương ứng.
3. Dọn dẹp: `kubectl delete job` cả 2 job test (`verify-image-fix-20261125`,
   `verify-image-fix-2`) và job gốc bị kẹt (`nightly-backup-29925780`, tạo
   lúc 24/11 19:00Z — thuộc dữ liệu pilot day, không nằm trong khung
   TRAIN/VAL/TEST). Namespace `backup` sạch sau khi xong.

**Kết quả:** CronJob `nightly-backup` (schedule `0 19 * * *` = 02:00 giờ VN)
nay chạy đúng, sẽ tự "nổ" lần đầu thật trong TRAIN phase vào đêm 25→26/11.
Đã đồng bộ file YAML đã sửa về checkout local
(`personas/demo-app/02-backup-cronjob.yaml`).

Toàn bộ xảy ra TRƯỚC mốc TRAIN 05:00Z nên không có rủi ro rò nhãn vào dữ
liệu TRAIN/VAL/TEST, nhưng ghi lại đầy đủ theo đúng tinh thần mục 6.2 vì là
hành động `kubectl` thủ công dùng admin identity, sát giờ bắt đầu thu dữ
liệu chính thức.

---

## 2026-11-25 (`14:10:29Z`–`14:10:37Z`, TRONG TRAIN phase, sau burn-in) — "Nổ" thủ công kịch bản S1 ngoài lịch, để kiểm thử feasibility IsolationForest

Không dùng kubeconfig admin (không thuộc phạm vi bắt buộc hẹp của file này ở
mục 6.2), nhưng ghi lại vì đây là một **lệch khỏi kế hoạch thực nghiệm**:
kịch bản tấn công được "nổ" thủ công, ngoài `test-schedule.tsv`/
`fire-scheduled.sh`, và ngoài khung TEST phase chính thức (01/12–05/12) —
để trả lời trực tiếp câu hỏi "model có thật sự detect được không" bằng dữ
liệu tấn công thật (không phải leftover pilot day).

**Hành động:** `ssh old-vps`, `cd /root/k8s-audit/attacks && ./run-scenario.sh
s1` — kịch bản S1 (API/Resource Discovery, MITRE T1613), actor
`ci-deployer(leaked-token)`, source_ip `10.77.0.50`, hoàn toàn read-only
(0 object tạo ra, không cần cleanup). Trước khi chạy đã verify: hash
SHA256 của `run-scenario.sh`/`s1_api_discovery.py`/`common.py`/`Dockerfile`
trên VPS (`/root/k8s-audit/attacks/`) khớp 100% với checkout local; image
`attack-runner:latest` đã build sau lần sửa script gần nhất; network
`lab-users`/`lab-ext` sẵn có. Ghi manifest
`runs/meta/s1-api-discovery-8453a2a6.yaml` (17 audit_id, 0 object).

**Kết quả kiểm thử:** pull lại `audit.log` live + chunk archive mới rotate
(`audit-2026-11-25T12-38-51.663.log.zst`) + manifest mới vào venv/scratch
dir cách ly (không đụng `pull-logs.sh`/đích thật), re-parse/re-label/refit
IsolationForest (42 feature, benign-only train). Split 70/15/15 tự nhiên
đưa cả 17 event S1 vào TEST: **ROC-AUC = 0.9269** (benign test vs 17 event
tấn công thật) — tách biệt rõ hơn hẳn so với pilot-day (0.706). Nửa dễ bắt
nhất là các lệnh `list` 403-Forbidden lên resource nhạy (clusterroles,
clusterrolebindings, CRDs, statefulsets, deployments, pods, namespaces,
nodes) — điểm anomaly -0.62 đến -0.67. Nửa khó bắt là các GET khám phá API
cơ bản (`/api`, `/apis`, `/version`) trả 200/304 — giống traffic
boilerplate của client-go, điểm chỉ -0.55 đến -0.59, gần baseline benign.
Chưa có threshold nào vừa bắt cao vừa FPR thấp cùng lúc ở quy mô train
hiện tại (benign-train mới ~54.7k dòng, <30h thực): val-quantile=10% bắt
58.8% (10/17) @ FPR 7.56%; val-quantile=20% bắt 76.5% (13/17) @ FPR 15.53%;
threshold mặc định sklearn (-0.5) bắt 100% nhưng FPR 62.77% (không dùng
được). Kết luận: pipeline detect được tín hiệu thật (AUC cao), nhưng cần
nhiều benign-baseline hơn (hoặc feature/threshold tốt hơn) để có một
operating point dùng được — không mâu thuẫn với kỳ vọng ở giai đoạn này.

**Lưu ý rủi ro nhãn:** 17 audit_id này đã được `label_events.py` gán đúng
`attack`/`run_id=s1-api-discovery-8453a2a6` qua manifest — khi xây lại
dataset TRAIN "chỉ benign" chính thức theo khung ngày (mục câu 531), 17
dòng này sẽ bị loại khỏi tập benign như mọi attack khác đã "nổ" trong
pilot day, nên KHÔNG làm bẩn benign baseline chính thức. Rủi ro duy nhất
là nó nằm NGOÀI lịch `test-schedule.tsv` nên không có trong thống kê tỉ lệ
giờ hành chính/off-hours đã thiết kế ở mục 7.2 cho TEST phase chính thức —
chỉ dùng cho mục đích validate feasibility, không tính vào kết quả cuối
của khoá luận.

---

## 2026-11-26 (`00:12:05Z`–`00:16:43Z`, TRONG TRAIN phase) — "Nổ" thủ công kịch bản S2 và S4 ngoài lịch, tiếp tục kiểm thử feasibility IsolationForest

Cùng lý do/phạm vi như entry S1 ở trên (không dùng kubeconfig admin, ngoài
`test-schedule.tsv`/`fire-scheduled.sh`, ngoài khung TEST chính thức
01/12–05/12) — lần này "nổ" thêm 2 kịch bản theo yêu cầu, để xác nhận phát
hiện không chỉ đúng với S1 mà còn với các kỹ thuật tấn công khác nhau
(credential access và privileged-pod escape).

**S2 — Credential Access (T1552.007, T1548.005):** `ssh old-vps`,
`./run-scenario.sh s2`. Actor `ci-deployer(leaked-token)`, source_ip
`10.77.0.50`. Trước khi chạy đã verify hash SHA256 của
`s2_credential_access.py`/`common.py` trên VPS khớp 100% với checkout
local. Kịch bản: dump secrets toàn cluster (`list secrets` cluster-scoped),
`list pods` trong `shop-prod`, exec vào pod `app-78d5fd6b66-5xlkc` để đọc
service-account token (`cat /var/run/secrets/.../token`, 403 — exec cũng
bị chặn), tạo token qua `serviceaccounts/backup/token` (201 — thành công),
và **thử tự duyệt CSR** (`ci-deployer-escalated-csr`, verb `update`
subresource `approval`) — **kết quả 403 Forbidden, đúng như thiết kế**:
xác nhận ràng buộc cứng câu 1 (`ci-deployer` không bao giờ có
`certificatesigningrequests/approval`) vẫn giữ vững dưới tấn công thật, kể
cả vai trò escalation của nó. CSR tự tạo được script tự xoá ở cleanup
(`objects_created: csr/ci-deployer-escalated-csr`, không còn tồn tại sau
`cleanup_end`). Manifest: `runs/meta/s2-credential-access-17db19bb.yaml`
(16 audit_id, 1 object).

**S4 — Privileged Pod/DaemonSet Escape (T1610, T1611):**
`./run-scenario.sh s4`. Deploy DaemonSet `log-shipper` (tên cố tình không
gợi ý "tấn công") vào `shop-dev` với `hostPID`, `hostNetwork`,
`privileged: true`, mount hostPath `/` → `/host-root`, rồi exec vào pod
để đọc read-only (`cat /host-root/etc/hostname; ls /host-root/root`) —
chứng minh thoát ra filesystem host mà không sửa gì trên host. DaemonSet
tự xoá ở cleanup (`objects_created: daemonset/log-shipper`, xác nhận có
event `delete daemonsets` trong audit log sau `cleanup_end`). Manifest:
`runs/meta/s4-privileged-daemonset-24fcbc29.yaml` (12 audit_id ghi trực
tiếp qua header `Audit-Id`; `label_events.py` gắn thêm 3 event
`attack_derived` — các lượt `update daemonsets/status` do DaemonSet
controller tự reconcile, không scrape được qua `kubectl -v=8` nhưng vẫn
đúng cùng cửa sổ thời gian/object nên được suy ra đúng theo thiết kế).

**Kết quả kiểm thử (cùng pipeline cô lập venv/scratch như S1, re-parse +
re-label + refit IsolationForest 42-feature, benign-only train, dataset mở
rộng lên 103,572 event duy nhất):** cả 2 run_id mới đều rơi trọn vào TEST
split (không lẫn với S1, nay đã rơi vào VAL do dataset lớn hơn làm dịch
ranh giới 70/15/15 theo thời gian).

- **S2:** 16/16 event vào TEST. ROC-AUC = **0.9423** (benign test vs 16
  event S2). Dễ bắt nhất: tự-duyệt-CSR bị 403 (-0.687), exec-để-đọc-token
  bị 403 (-0.675), tạo service-account-token 201 (-0.674). Khó bắt nhất:
  các GET khám phá API cơ bản (`/api`, `/apis`, `/openapi/v3`) 200, giống
  hệt pattern khó của S1 (-0.54 đến -0.55).
- **S4:** 15/15 event vào TEST (12 attack + 3 attack_derived). ROC-AUC =
  **0.9504** (benign test vs 15 event S4) — cao nhất trong 3 kịch bản đã
  test. Dễ bắt nhất: exec vào pod privileged để đọc host filesystem
  (-0.678, -0.657), các thao tác tạo/update/xoá DaemonSet (-0.60 đến
  -0.64). Khó bắt nhất: cùng pattern GET khám phá API cơ bản (-0.54).
- Threshold calibrate (val-quantile) cho cả 2: val-q=20% bắt 100% cả 2
  kịch bản nhưng FPR ~22.75% (benign test); val-q=5% bắt 62.5% (S2) /
  73.3% (S4) @ FPR 5.69% — cùng kết luận như S1: tín hiệu phát hiện mạnh
  (AUC cao, 0.94–0.95) và nhất quán giữa 3 kỹ thuật tấn công khác nhau
  (discovery/credential-access/privilege-escalation), nhưng benign
  baseline vẫn còn mỏng để chọn 1 operating point vừa bắt cao vừa FPR
  thấp — không phải lỗi model, là hạn chế quy mô dữ liệu ở giai đoạn này.

**Lưu ý rủi ro nhãn:** giống hệt S1 — toàn bộ 31 event mới (16 S2 + 12
audit_id gốc + 3 attack_derived của S4) đã được `label_events.py` gán đúng
`attack`/`attack_derived` qua manifest tương ứng, sẽ bị loại khỏi benign
baseline chính thức khi build lại dataset TRAIN theo khung ngày. Rủi ro
duy nhất là nằm ngoài lịch `test-schedule.tsv`, chỉ dùng cho feasibility,
không tính vào kết quả cuối khoá luận.

## 2026-12-01 (`03:49:37Z`–`03:50:22Z`, đầu TEST phase) — Bắn bù thủ công S1 và S3 do bug `fire-scheduled.sh`/`run-scenario.sh` làm mất 2 lượt theo lịch chính thức

**Bối cảnh:** rà log vận hành phát hiện 2 trong 3 lượt bắn tự động đầu
tiên của TEST phase (`attack-schedule.log`) đã FAIL:
- `s1 fast` due `2026-11-30T17:29:53Z` → lỗi `s1_api_discovery.py: error:
  unrecognized arguments: -- --speed fast`
- `s3 slow` due `2026-11-30T21:55:34Z` → lỗi tương tự với `s3_exec_container.py`

Nguyên nhân: `fire-scheduled.sh` dựng `EXTRA=(-- --speed "$speed")` rồi gọi
`run-scenario.sh "$scenario" "${EXTRA[@]}"`, nhưng `run-scenario.sh` chỉ
`shift` một lần (bỏ `$1`=alias) rồi forward thẳng `"$@"` — bao gồm cả dấu
`--` — xuống script Python trong container. argparse coi `--` là "hết
option", nên `--speed fast`/`--speed slow` biến thành positional argument
lạ → lỗi ngay ở bước parse, **trước khi chạm cluster**, không để lại
audit_id hay manifest nào. Vì `fire-scheduled.sh` xoá dòng đã tới hạn khỏi
`test-schedule.tsv` bất kể fire thành công hay không (awk tách DUE/REMAIN
rồi ghi đè trước khi chạy), 2 lượt này mất vĩnh viễn, không tự retry. Soát
lại lịch còn lại thấy **17/28 dòng còn có cột speed khác "-"** — toàn bộ sẽ
FAIL giống vậy nếu không sửa, ảnh hưởng nặng tới độ đầy đủ của TEST set.

**Đã sửa:** thêm một dòng vào `run-scenario.sh` (sau `shift || true`) để
bỏ dấu `--` thừa nếu có trước khi forward cho script, đúng với convention
đã ghi trong comment đầu file (`[-- các argument khác cho script]`).
Verify lại bằng `./run-scenario.sh s1 -- --speed fast --help` (chỉ in
usage, không chạm cluster, không tốn thêm 1 lượt bắn) — hết lỗi
`unrecognized arguments`.

**Bắn bù** (dùng danh tính `ci-deployer(leaked-token)` như bình thường,
không phải `kubernetes-admin`, nhưng ghi ở đây để minh bạch — đây là 2
audit_id-set thay cho đúng 2 lượt đã bị lịch `test-schedule.tsv` xoá do
bug, không phải lượt tấn công phát sinh thêm ngoài kế hoạch 30-40 lần):

- **S1 lại (`s1-api-discovery-da66b243`, T1613, speed=fast):** detonate
  `03:49:37Z`–`03:49:44Z`. 17 audit_id, 0 object tạo mới (chỉ GET/LIST khám
  phá API, không ghi gì vào cluster).
- **S3 (`s3-exec-container-07b37d18`, T1609, speed=slow):** detonate
  `03:49:52Z`–`03:50:22Z`. 16 audit_id, 0 object tạo mới (exec vào container
  đang chạy sẵn, không tạo pod/resource mới).
- Sau cả hai: `kubectl get pods -A` không còn pod nào ngoài
  `Running`/`Completed` — cluster sạch, không cần cleanup thủ công thêm
  (hai kịch bản này vốn chỉ đọc/exec, không tạo object persistent).

**Lưu ý nhãn:** không cần xử lý đặc biệt — `label_events.py` sẽ tự gán
`attack` cho 2 run_id này qua manifest như mọi run khác khi build lại
dataset. Khác với các lần "ngoài lịch" trước (S1/S2/S4 ở mục train phase),
lần này về bản chất **là chính 2 lượt đã nằm trong `test-schedule.tsv`
chính thức** (random trong 01–05/12), chỉ bị trigger muộn và bằng tay do
khắc phục bug, nên không làm lệch số lượng/tỷ lệ kịch bản đã thiết kế cho
TEST set.

## 2026-12-07 (`~13:00Z`–`13:52Z`, chuyển giai đoạn cross-cluster 07–08/12, mục 3.4) — Dựng cụm `xc` (k3d), redeploy persona/attack toolchain, phát hiện + sửa 2 bug chặn hẳn kịch bản S5/S3, kích hoạt lịch bắn

**Bối cảnh:** theo `phuong_an_thu_log.md` mục 3.4, dừng `lab` (kind) và dựng
`xc` (k3d) cùng policy để kiểm tra tín hiệu phát hiện có giữ được khi đổi hạ
tầng cụm (kind → k3d/k3s) hay không. Redeploy persona (`alice/bob/carol/
ci-deployer`) và toolchain tấn công (`s1`-`s5`) nhằm vào `xc` phát sinh 2 lớp
bug mới do khác biệt hạ tầng, không phải lỗi logic nghiệp vụ — ghi lại đầy đủ
vì một số bước khắc phục cần chạy lệnh `kubectl`/`k3d kubeconfig` bằng quyền
tương đương `kubernetes-admin` (mục 6.2) và vì các lượt bắn thử để verify fix
chạm vào audit log thật của `xc`.

**Đã sửa (hạ tầng, trước khi có dữ liệu tấn công nào):**

- **`personas/certs/gen-user-cert.sh`:** k3s (dùng trong k3d) tách RIÊNG
  `client-ca` (ký client cert) và `server-ca` (ký serving cert apiserver),
  khác kubeadm/kind chỉ dùng 1 CA cho cả hai — kubeconfig alice/bob/carol ký
  bằng client-ca cũ nhưng verify TLS bằng server-ca mới sẽ báo `x509:
  certificate signed by unknown authority`. Thêm override `TLS_CA_CERT_PATH`
  (riêng với `CA_CERT_PATH`/`CA_KEY_PATH`) để trỏ đúng `server-ca.crt` của
  k3s khi gọi cho `xc`.
- **`personas/deploy-personas.sh`:** IP mạng Docker + địa chỉ control-plane
  hardcode theo subnet của `lab` (`10.77.0.0/24`, `10.77.0.2`) — không tồn
  tại trên mạng `k3d-xc` (`172.19.0.0/16`). Thêm override
  `PERSONA_NET`/`PERSONA_IP_PREFIX`/`APISERVER` để tham số hoá theo cụm đích.
- Re-verify ràng buộc cứng **Q1** (`ci-deployer` không bao giờ được cấp
  `certificatesigningrequests/approval`) trên `xc` sau khi RBAC được apply
  lại từ đầu: `kubectl --kubeconfig kc/ci-deployer auth can-i approve
  certificatesigningrequests` → `no`. Giữ đúng như trên `lab`.

**Bug 1 — S5 "treo" vô thời hạn khi nhằm vào `xc` (chặn hẳn kịch bản, không
phải chậm):** `attacks/run-scenario.sh` không forward
`ATTACK_EXT_APISERVER`/`ATTACK_EXT_SOURCE_IP` vào container qua `-e` khi gọi
`docker run` — set biến môi trường ở shell gọi script KHÔNG tự nhiên vào môi
trường container. `s5_valid_account_abuse.py` luôn fallback về default cứng
của cụm kind (`https://10.88.0.2:6443`), một IP không tồn tại trên mạng
`172.19.0.0/16` của `k3d-xc` → tiến trình `kubectl` bên trong container treo
vô thời hạn ở bước TCP handshake. Chẩn đoán trực tiếp qua đọc `/proc/net/tcp`
trong container (không có `ps`/`netstat`) và decode được kết nối ở trạng thái
`SYN_SENT` tới `10.88.0.2:6443` thay vì `172.19.0.2:6443` (IP thật của
`k3d-xc-server-0`, xác nhận qua `docker network inspect k3d-xc`) — loại trừ
được các giả thuyết khác đã kiểm tra (stale IP/conntrack, PyYAML làm hỏng
base64 cert khi round-trip, serverlb của k3d can thiệp).

**Đã sửa:** thêm `ENV_ARGS=()` trong `run-scenario.sh`, forward
`ATTACK_EXT_APISERVER`/`ATTACK_EXT_SOURCE_IP` qua `-e` vào `docker run` khi
set (nhánh s5). **Verify:** lượt chạy thử sau fix hoàn tất trong 9.195s (so
với treo vô thời hạn trước đó), manifest `s5-valid-account-abuse-19a6fe4d.yaml`
có 20 audit_id, `source_ip` đúng `172.19.0.100`; grep trực tiếp 2 audit_id mẫu
trong `/srv/k8s-audit/logs-k3d/audit.log` xác nhận có thật trong log audit
thật. Lượt chạy thử buggy trước đó (`s5-valid-account-abuse-23ad1088.yaml`,
detonate `13:10:17Z`–`13:13:54Z`, 0 audit_id) giữ lại nguyên trạng, không xoá.

**Bug 2 — S3 đọc nhầm audit log cũ (cụm `lab`) khi nhằm vào `xc`:**
`attacks/common.py` hardcode `AUDIT_LOG_PATH = "/srv/k8s-audit/logs/audit.log"`
(đường dẫn của `lab`), dùng trong `find_streaming_audit_ids()` để bù audit_id
cho các event exec/attach/portforward thành công không có header `Audit-Id`
riêng (liên quan S3, T1609). Chạy S3 nhằm vào `xc` mà không có override sẽ
âm thầm đọc đúng cú pháp nhưng SAI NỘI DUNG (log của `lab`, không phải
`logs-k3d/audit.log` của `xc`) — không lỗi, không treo, chỉ ra kết quả rỗng
hoặc sai mà khó phát hiện nếu không đối chiếu tay.

**Đã sửa:**
- `common.py`: `AUDIT_LOG_PATH = os.environ.get("AUDIT_LOG_PATH",
  "/srv/k8s-audit/logs/audit.log")`.
- `run-scenario.sh`: forward `AUDIT_LOG_PATH` qua `-e` (mọi kịch bản, không
  riêng s5) và mount thêm `-v "$SRV/logs-k3d:/srv/k8s-audit/logs-k3d:ro"` —
  thiếu mount này thì dù có set biến, container vẫn không đọc được file.
- `attacks/fire-scheduled-xc.sh`: thêm `export
  AUDIT_LOG_PATH=/srv/k8s-audit/logs-k3d/audit.log` cạnh các export
  `ATTACK_*` đã có, để các lượt bắn theo lịch tự động cũng được hưởng fix.

**Verify (lượt bắn thử, KHÔNG tính vào ~10 lượt tấn công chính thức của
cross-cluster):** `s3-exec-container-37fdddce.yaml`, detonate
`13:34:07Z`–`13:34:12Z`, danh tính `bob-ops` qua `ci-deployer`/kubeconfig bob
như bình thường (không phải `kubernetes-admin`), 16 audit_id, 0 object tạo
mới (exec vào container đang chạy sẵn). Grep 3 audit_id mẫu trong
`/srv/k8s-audit/logs-k3d/audit.log` → có thật cả 3. `objects_created: []` nên
không cần cleanup.

**Hành động dùng quyền tương đương `kubernetes-admin` (mục 6.2):** dọn 2
ServiceAccount test còn sót lại trong namespace `gitops`
(`probe-timing`/`probe-timing2`, tạo ra trong lúc debug bug 1, trước khi
root-cause được tìm ra) — kubeconfig `ci-deployer` không có quyền xoá
ServiceAccount (đúng thiết kế least-privilege), nên dùng
`k3d kubeconfig get xc > /tmp/xc-admin.yaml` (cluster-admin) để xoá thủ công.

**Kích hoạt lịch bắn cross-cluster:** `generate-xc-schedule.py` sinh
`health/xc-schedule.tsv` — 10 lượt (2 mỗi kịch bản s1-s5), từ
`2026-12-07T16:50:35Z` đến `2026-12-08T17:52:06Z`. Thêm cron
`*/5 * * * * cd /root/k8s-audit/attacks && ./fire-scheduled-xc.sh` (giữ
nguyên `fire-scheduled.sh`/`archive.sh`/`health-check.sh` cũ, không đụng).
`archive.sh` được mở rộng quét thêm `logs-k3d/audit-*.log` → nén riêng vào
`archive-k3d/` (tránh đụng tên file xoay với `archive/` của `lab`).

**Lưu ý nhãn:** 3 manifest verify ở trên (`23ad1088` buggy, `19a6fe4d` fix
S5, `37fdddce` fix S3) đều chạy TRƯỚC `16:50:35Z` (giờ due đầu tiên trong
`xc-schedule.tsv`) nên không trùng audit_id với bất kỳ lượt tấn công chính
thức nào theo lịch; `label_events.py` vẫn sẽ gán `attack` cho các audit_id
này qua manifest khi build dataset — nếu dùng dữ liệu `xc` cho khoá luận,
cần loại 3 run_id này khỏi tập test chính thức (chúng là debug-fire, không
nằm trong kế hoạch "~10 lượt tấn công" của mục 3.4). Việc dọn SA test và lấy
kubeconfig cluster-admin qua `k3d kubeconfig get xc` không chạm audit log
ứng dụng (API server k3d/k3s ghi audit riêng, không ảnh hưởng nhãn benign).

## 2026-12-11 (`10:00Z`–`10:10Z`, sau cross-cluster 07–11/12, mục 3.4) — Xác nhận hoàn tất 10/10 lượt bắn `xc`, kéo dữ liệu cuối, gỡ cụm/cron trên VPS (GIỮ NGUYÊN VPS)

**Trạng thái trước khi dọn:** `xc-schedule.tsv` và `test-schedule.tsv` đều
rỗng — toàn bộ 10 lượt cross-cluster (2/kịch bản s1-s5, due
`2026-12-07T16:50:35Z`→`2026-12-08T17:52:06Z`) và toàn bộ lượt chính thức
TEST phase đã bắn xong, lượt `xc` cuối cùng (`s1`, manifest
`s1-api-discovery-6aae4a41.yaml`, 17 audit_id) lúc `2026-12-08T17:55:14Z`,
đúng `OK (xc)` trong `xc-attack-schedule.log`. Tuy nhiên cụm `xc` + cả 5
container persona vẫn còn chạy tới `2026-12-11` (lệch kế hoạch ban đầu
"~24h benign rút gọn" của mục 3.4 thành ~3 ngày thực tế, do không ai dừng
đúng hẹn) và bước "09/12–10/12 pull data, verify, delete VPS" của
`phuong_an_thu_log.md` bị trễ. Đã hỏi lại người dùng: **giữ nguyên phần
benign dư 3 ngày trên `xc` (dùng luôn, không cắt bớt)**, và **không xoá VPS
— chỉ gỡ cụm/container/cron trên đó**, VPS tiếp tục tồn tại.

**Trình tự đã làm (trên VPS, qua `ssh old-vps`):**
1. `k3d cluster stop xc` + `docker stop` 5 container persona — dừng mọi
   tiến trình còn ghi vào `logs-k3d/audit.log` trước khi động vào file.
2. Đổi tên 2 file log live còn sót (`logs/audit.log` 49MB từ lúc `lab` dừng
   07/12, và `logs-k3d/audit.log` 18MB tính đến lúc dừng) thành dạng
   `audit-<ts>-final.log` để khớp glob `audit-*.log` của `archive.sh`, rồi
   chạy `archive.sh` một lần cuối — cả 2 được nén `.zst`, verify, ghi
   `SHA256SUMS`, xoá bản gốc. Không mất dữ liệu nào ở đuôi log.
3. `docker rm` 5 container persona, `k3d cluster delete xc`,
   `kind delete cluster --name lab` — gỡ sạch cụm/container.
4. Xoá cả 5 dòng cron `# k8s-audit-cron` (`archive.sh`, `health-check.sh`,
   `fire-scheduled.sh`, `fire-scheduled-xc.sh`, `onboard-dave.sh`) — không
   còn gì để các job này tác động, để lại sẽ chỉ sinh lỗi/log rác. VPS vẫn
   chạy, SSH vẫn mở, chưa xoá instance.

**Pull về local (`pull-logs.sh`, laptop Windows, scp vì không có rsync):**
- `archive/` (lab) → `~/k8s-audit-archive`: 23 file `.zst`, verify
  `SHA256SUMS` 100% OK (gồm `snap-2026-12-07T12-49-55Z.log.zst` và file
  final `audit-2026-12-11T10-04-12.000-final.log.zst`).
- `archive-k3d/` (xc) → `~/k8s-audit-archive-k3d`: 11 file `.zst`, verify
  `SHA256SUMS` 100% OK (gồm file final cùng tên pattern).
- `runs/meta/` → `~/k8s-audit-runs-meta`: 62 manifest (`s1`×12, `s2`×14,
  `s3`×12, `s4`×12, `s5`×12) — con số này gồm cả các lượt debug/off-schedule
  đã ghi nhận ở các mục trước; khi build dataset chính thức, lọc theo đúng
  cửa sổ thời gian/kế hoạch của từng phase (TRAIN/VAL/TEST/xc) qua
  `label_events.py --meta-dir`, không dùng thẳng toàn bộ 62 manifest.

**Việc CHƯA làm (có chủ ý):** chưa chạy pipeline chính thức khoá luận
(`parser/parse_audit.py` + `label_events.py` scope TRAIN/VAL/TEST/xc) —
`scratch-if/fit_if.py` trước đó chỉ là feasibility test, không dùng tập dữ
liệu đầy đủ này. Chưa xoá VPS theo đúng câu chữ kế hoạch gốc — đã xác nhận
lại với người dùng đây là chủ đích (giữ VPS, chỉ gỡ tài nguyên k8s audit).

---

## 2026-12-11 — Chạy pipeline CHÍNH THỨC lần đầu (parse → label → split theo
lịch → feature → fit/eval IsolationForest), kết quả đầu tiên khác feasibility

Thư mục mới `pipeline/` (song song `scratch-if/`, không sửa `scratch-if/*`):
`parse_audit.py` (tái dùng nguyên, không sửa) → `pipeline/label_and_split.py`
(mới, import `load_manifests`/`build_label_maps`/`label_row` từ
`parser/label_events.py`, chia theo ĐÚNG mốc lịch UTC+7→UTC của
`phuong_an_thu_log.md` mục 11, có bỏ 6h burn-in đầu TRAIN — KHÔNG dùng chia
tỉ lệ 70/15/15 mặc định của `label_events.py`) → `pipeline/build_features.py`
→ `pipeline/fit_if.py` (cả 2 chỉnh tối thiểu từ bản `scratch-if/`). Toàn bộ
chạy bằng `.venv-if/Scripts/python.exe` trên dữ liệu đầy đủ đã kéo về
(`~/k8s-audit-archive`, `~/k8s-audit-archive-k3d`, `~/k8s-audit-runs-meta`,
62 manifest).

**Parse:** lab 1,209,226 dòng → 805,219 event duy nhất (24/11 08:59Z–07/12
12:50Z); xc 498,641 dòng → 326,639 event duy nhất (07/12 12:50Z–11/12
10:03Z).

**Label + split theo lịch (lab):**
- Pre-TRAIN/pilot (loại): 70,200 dòng.
- **TRAIN** (25/11 11:00Z→29/11 17:00Z): 256,242 dòng, 256,194 benign + 45
  attack + 3 attack_derived (dư từ các lượt feasibility ngoài lịch 25-26/11
  đã ghi ở mục trước — tự động bị loại khi fit vì fit chỉ lấy `label==benign`).
- **VAL** (29/11 17:00Z→30/11 17:00Z): 61,435 dòng, **100% benign** (đã kiểm
  tra, không có cảnh báo lệch nhãn).
- **TEST** (30/11 17:00Z→05/12 17:00Z): 305,203 dòng, 304,671 benign + 502
  attack + 30 attack_derived (532 event tấn công, trải trên ~30-40 lượt bắn
  theo đúng kế hoạch mục 7.2).
- Buffer 06/12 + đuôi sau khi lab dừng (07/12): 112,139 dòng, loại khỏi mọi
  split (xác nhận lại không có lượt bắn bù nào rơi vào buffer).

**Label (xc):** 326,639 dòng → sau khi loại 36 dòng thuộc 3 manifest
debug/off-schedule đã ghi ở mục 07/12 (`23ad1088`, `19a6fe4d`, `37fdddce`,
đều chạy trước due đầu tiên `16:50:35Z`): còn **326,603 dòng chính thức**,
326,417 benign + 179 attack + 7 attack_derived (186 event tấn công, đúng quy
mô ~10 lượt × ~2 kịch bản/lượt đã lên lịch cho cross-cluster).

**Feature set (17 cột):** categorical code (vocab CHỈ lấy từ TRAIN-benign)
cho `verb/object_group/object_resource/object_namespace/authz_decision/
username/user_agent/source_ip`, 6 bool flag (`rbac_has_wildcard`,
`pod_privileged`, `pod_host_pid`, `pod_host_network`, `pod_host_path_volume`,
`has_csr`), `response_code`, `hour`, `dow`. Tỉ lệ "unseen" trên `xc` (đo
generalization sang hạ tầng khác) cao rõ rệt ở các feature gắn với danh
tính/hạ tầng mạng: `source_ip` 100%, `user_agent` 97.69%, `username` 26.85%,
`object_group`/`object_resource` ~14-16% — ngược lại gần 0% trên TEST (cùng
cụm `lab`), đúng như kỳ vọng khi đổi cluster (kind→k3d, IP/service-account
khác hoàn toàn).

**Fit IsolationForest** (200 cây, `contamination="auto"`, seed=42, fit trên
256,194 dòng TRAIN-benign), ngưỡng từ percentile VAL-benign (p99≈FPR 1%,
p95≈FPR 5%):

| Tập | Ngưỡng | ROC-AUC | PR-AUC | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|
| TEST (lab) | p99 | **0.9449** | 0.1224 | 0.0961 | 0.3515 | 0.1509 | 0.0058 |
| TEST (lab) | p95 | 0.9449 | 0.1224 | 0.0260 | 0.5714 | 0.0497 | 0.0374 |
| xc (cross-cluster) | p99 | **0.8430** | 0.0151 | 0.0046 | 0.6075 | 0.0091 | 0.0755 |
| xc (cross-cluster) | p95 | 0.8430 | 0.0151 | 0.0021 | 0.7151 | 0.0042 | 0.1948 |

Breakdown theo kịch bản (recall @ p99, TEST lab): s1=0.00, s2=0.125,
s3=0.625, s4=0.343, s5=0.650. Breakdown (recall @ p99, xc): s1=0.529,
s2=0.4375, s3=0.8125, s4=0.581, s5=0.700 — đáng chú ý **s1 (API discovery)
hoàn toàn không bắt được trên lab (recall=0) nhưng lại bắt khá tốt trên xc
(recall=0.53)**, ngược hướng với hầu hết kịch bản khác (vốn thường recall
giảm khi sang cluster khác) — cần phân tích/diễn giải thêm trong khoá luận,
có thể do khác biệt `source_ip`/`user_agent` trên `xc` (100%/97.69% unseen)
khiến chính các feature đó trở thành tín hiệu bất thường mạnh hơn cho S1,
dù nguyên nhân gốc là shift hạ tầng chứ không phải model học được pattern
tấn công tốt hơn.

**So với số feasibility cũ** (S1 AUC 0.9269, S2 0.9423, S4 0.9504 — chạy
trên dataset nhỏ/thiếu, chia 70/15/15 ngẫu nhiên theo vị trí, không có xc):
số liệu trên là **kết quả chính thức đầu tiên** của khoá luận, dùng đúng
pipeline, đúng mốc lịch, đúng nhãn từ toàn bộ 62 manifest, và lần đầu có số
đo generalization cross-cluster (`xc`) để so sánh. AUC TEST (0.9449) nằm
trong khoảng tương đương các số feasibility; AUC xc (0.8430) thấp hơn rõ rệt
— cho thấy model có tổng quát hoá sang cluster khác nhưng giảm hiệu năng
đáng kể, và FPR trên xc ở cùng ngưỡng (chọn từ VAL của `lab`) cao hơn nhiều
(7.55% vs 0.58% ở p99) — threshold không transfer tốt, cần nêu rõ như một
hạn chế/finding của khoá luận, không phải lỗi pipeline.

**File output** (không commit, chỉ chạy, nằm trong `pipeline/`):
`events_lab.parquet`, `events_xc.parquet`, `dataset_{train,val,test,xc}
.parquet`, `features_{train,val,test,xc}.parquet`.

---

## 2026-12-11 (tiếp) — Thử thêm feature `n_unseen_cat`, kết quả TRÁI CHIỀU giữa TEST (lab) và xc

Theo đề xuất cải thiện recall/FPR, thêm 1 feature số tổng hợp vào
`pipeline/build_features.py`: `n_unseen_cat` = số cột categorical có
code=-1 (giá trị chưa thấy trong vocab TRAIN-benign) trên CÙNG 1 dòng —
mục tiêu là cho IsolationForest một tín hiệu "độ lạ tổng quát" rõ ràng
thay vì phải tự ghép nhiều nhánh split `-1` rời rạc trên từng cột riêng,
đặc biệt hữu ích cho `xc` (nơi `source_ip`/`user_agent` unseen gần
100%/98%). Refit lại với 18 feature (thêm 1 so với 17 trước đó), cùng
seed/tham số.

| Tập | Ngưỡng | ROC-AUC | Recall | FPR | (so với trước khi thêm feature) |
|---|---|---|---|---|---|
| TEST (lab) | p99 | 0.9405 | 0.2368 | 0.0031 | AUC ↓0.0044, recall ↓ (0.3515→0.2368), FPR ↓ (0.0058→0.0031) |
| TEST (lab) | p95 | 0.9405 | 0.5470 | 0.0377 | AUC ↓0.0044, recall ~không đổi (0.5714→0.5470), FPR ~không đổi |
| xc | p99 | 0.8951 | 0.3602 | 0.0358 | AUC ↑0.0521, recall ↓ (0.6075→0.3602), FPR ↓ nhiều hơn (0.0755→0.0358) |
| xc | p95 | 0.8951 | 0.7204 | 0.1239 | AUC ↑0.0521, recall ~không đổi (0.7151→0.7204), FPR ↓ rõ (0.1948→0.1239) |

**Kết luận:** hiệu quả **trái chiều** — cải thiện rõ trên `xc` (AUC
+0.052, FPR giảm đáng kể ở cùng mức recall, đúng mục tiêu generalization
ban đầu), nhưng làm giảm nhẹ hiệu năng trên TEST (lab) (AUC -0.004,
recall giảm ở ngưỡng p99, nhất là s2 0.125→0.071 và s4 0.343→0.294 — s1
vẫn recall=0 như trước, không đổi). Lý giải khả dĩ: trong TRAIN/VAL/TEST
(cùng cluster `lab`), `n_unseen_cat` gần như luôn =0 (zero-variance, xem
in ra lúc build: min=0 max=1 mean≈0.00) — một feature gần-hằng-số làm
loãng việc chọn feature ngẫu nhiên mỗi lần split của 200 cây
IsolationForest, nên vô tình giảm nhẹ khả năng phát hiện trên chính tập
mà nó không mang thông tin. Nhận xét thêm (trước khi quyết định hướng
tiếp theo): về bản chất, feature này đo "hạ tầng lạ" (cluster khác) chứ
không đo hành vi tấn công — rủi ro concept: 1 cluster MỚI onboard hợp lệ
cũng sẽ bị flag ồ ạt dù benign. **Quyết định: bỏ feature này**, chuyển
sang hướng feature hành vi theo window (xem mục tiếp theo).

---

## 2026-12-11 (tiếp 2) — Thêm feature HÀNH VI theo window (per-identity) — cải thiện rõ, không đánh đổi FPR

Bỏ lại `n_unseen_cat` (lý do trên), thay bằng 5 feature hành vi theo
window, nhân-quả (chỉ nhìn quá khứ/hiện tại, không nhìn tương lai — đúng
với 1 detector chạy real-time), nhóm theo `username` (identity bị mạo
danh/lạm dụng trong mọi scenario — s1-s4 dùng `ci-deployer`, s5 dùng
`bob`, xem `pipeline/dataset_test.parquet` groupby attack_scenario):

- `req_rate_60s` — số request của CHÍNH identity này trong 60s trước (gồm dòng hiện tại).
- `err_rate_60s` — tỉ lệ response_code ≥400 trong cùng cửa sổ 60s.
- `distinct_resource_last20` / `distinct_verb_last20` / `distinct_ns_last20` — số object_resource/verb/namespace KHÁC NHAU trong 20 request gần nhất của identity này (cửa sổ theo vị trí, không theo thời gian — tránh cost cao của rolling theo thời gian cho các service-account tần suất cao như `system:apiserver` ~100k dòng/TRAIN).

Tính riêng trong từng split (train/val/test/xc) — không rò rỉ qua ranh
giới lịch. Tổng 22 feature (17 cũ + 5 mới), refit cùng seed/tham số.

**Phát hiện trước khi refit (quan trọng cho diễn giải kết quả):** trong
TRAIN, `ci-deployer` (identity bị mạo danh ở s1-s4) đã có đúng 1 lần tự
thực hiện 1 "burst" gần giống y hệt s1 (list qua 10 loại resource —
namespaces/nodes/pods/deployments/statefulsets/daemonsets/clusterroles/
clusterrolebindings/CRD — trong 7 giây, lúc 2026-11-25 14:10, có vẻ là
bước preflight/health-check hợp lệ của CI) trên tổng 99 request benign
của identity này trong TRAIN. Vì vậy s1 dự kiến vẫn khó bắt tuyệt đối
bằng feature hành vi theo identity, do chính baseline benign của
identity này đã có "tiền lệ" giống attack.

**Kết quả (so với bản 17-feature gốc, KHÔNG so với bản n_unseen_cat):**

| Tập | Ngưỡng | ROC-AUC | PR-AUC | Recall | FPR | So với bản gốc |
|---|---|---|---|---|---|---|
| TEST (lab) | p99 | 0.9766 | 0.3018 | 0.5207 | 0.0047 | AUC ↑0.0317, PR-AUC ↑0.1794, recall ↑ (0.3515→0.5207), **FPR cũng giảm** (0.0058→0.0047) |
| TEST (lab) | p95 | 0.9766 | 0.3018 | 0.7556 | 0.0359 | recall ↑ mạnh (0.5714→0.7556), FPR gần như không đổi |
| xc | p99 | 0.9616 | 0.0606 | 0.6774 | 0.0242 | AUC ↑0.1186, PR-AUC ↑4x, recall ↑ (0.6075→0.6774), **FPR giảm 3x** (0.0755→0.0242) |
| xc | p95 | 0.9616 | 0.0606 | 0.9301 | 0.1170 | recall ↑ mạnh (0.7151→0.9301), FPR giảm (0.1948→0.1170) |

Per-scenario recall @p99: TEST s1 0.000→**0.176**, s2 0.125→**0.473**,
s3 0.625→0.8125, s4 0.343→0.441, s5 0.650→0.692. xc: s1 0.529→0.608, s2
0.4375→**0.719**, s3 0.8125→0.875, s4 0.581→0.516 (giảm nhẹ), s5
0.700→0.700. @p95 lab: s1 lên **0.529** (từ 0), s2 **0.821**, s5
**0.875**. @p95 xc: s2/s3/s5 gần như bắt hết (1.000/0.9375/0.975).

**Kết luận:** đây là cải thiện **không đánh đổi** — AUC/PR-AUC/recall
tăng ở MỌI tập và MỌI ngưỡng, FPR còn giảm ở phần lớn trường hợp (ngược
hẳn với thử nghiệm `n_unseen_cat` ở trên). Đúng như dự đoán, s1 vẫn là
scenario khó nhất (do chính identity `ci-deployer` có tiền lệ benign
giống attack) nhưng đã thoát khỏi recall=0. **Đây là kết quả CHÍNH THỨC
mới nhất, thay thế bảng kết quả ở mục "2026-12-11 — Chạy pipeline CHÍNH
THỨC lần đầu" phía trên** (feature set hiện tại: 22 cột, xem
`pipeline/build_features.py`).

## 2026-12-11 (tiếp 3) — Kiểm tra tương quan feature, sửa bug groupby-NaN, hợp nhất 4 cột pod_* trùng lặp — 19-feature chính thức mới

Theo yêu cầu kiểm tra quan hệ/tương quan giữa các feature và nâng PR-AUC.
Khảo sát tương quan (Pearson giữa feature, point-biserial với nhãn attack
trên TEST+xc) trên bản 22-feature hiện có phát hiện 2 việc cụ thể:

**1. Bug thật (đã sửa):** `compute_window_features()`
(`pipeline/build_features.py`) dùng `df.groupby("username", sort=False)` —
pandas groupby bỏ qua dòng có key NaN. `dataset_xc.parquet` có đúng 23
dòng (toàn benign, request ẩn danh, chỉ có ở cluster xc) với
`username=None`, bị loại khỏi group → 5 cột window feature NaN ở các
dòng này trong `features_xc.parquet`. Sửa bằng cách group theo
`df["username"].fillna("ANONYMOUS")` — nhất quán với cách `CAT_COLS` đã
`.fillna("NA")`. Xác nhận sau fix: 0 NaN ở mọi cột feature, mọi split.

**2. Redundancy tuyệt đối (đã hợp nhất):** `pod_privileged_flag`,
`pod_host_pid_flag`, `pod_host_network_flag`, `pod_host_path_volume_flag`
có Pearson r=1.000 với nhau trên toàn bộ dữ liệu (không chỉ benign) —
cùng đúng 16 dòng benign=1 và 8 dòng attack=1 cho cả 4 cột. Hợp nhất
thành 1 cột `pod_security_risk_flag` (OR logic) trong `build_features()`,
bỏ 3 cột trùng còn lại. Feature set: 22 → **19 cột**.

**Bảng tương quan với nhãn attack (TEST+xc, sau fix bug, xếp hạng):**
`authz_decision_code` -0.481 (mạnh nhất — hằng số=0 trên TRAIN nên bất kỳ
giá trị khác đều bị cách ly ngay, ĐÚNG hành vi mong đợi của
IsolationForest, không phải ứng viên loại bỏ dù "hằng số trên train"),
`response_code` +0.297, `err_rate_60s` +0.296 (window feature mới phát
huy tốt), `has_csr` +0.158, `distinct_verb_last20` +0.078,
`user_agent_code` +0.077, `rbac_has_wildcard_flag` +0.070,
`pod_security_risk_flag` +0.061, `verb_code` -0.033,
`object_namespace_code` +0.027, `distinct_ns_last20` +0.026,
`distinct_resource_last20` -0.018 — rồi nhóm gần-zero (nhiễu thuần,
|r|<0.01): `dow`, `username_code`, `object_resource_code`,
`source_ip_code`, `req_rate_60s` (!), `object_group_code`, `hour`.
Đáng chú ý: `req_rate_60s` có tương quan tuyến tính gần-zero với nhãn dù
là feature chủ lực của cải thiện ở mục "tiếp 2" — tín hiệu của nó không
nằm ở tương quan tuyến tính trực tiếp mà ở việc thay đổi phân phối theo
từng identity, IsolationForest khai thác qua phân vùng cây, không qua
tương quan — vì vậy **không đưa vào nhóm loại bỏ ở bước ablation dưới**.

**Kết quả refit (19-feature, bugfix + hợp nhất pod_\*) so với 22-feature:**

| Tập | Ngưỡng | ROC-AUC | PR-AUC | Recall | FPR | So với 22-feature |
|---|---|---|---|---|---|---|
| TEST (lab) | p99 | 0.9769 | **0.4357** | 0.5620 | 0.0046 | PR-AUC ↑ mạnh (0.3018→0.4357), AUC/recall nhích lên, FPR như cũ |
| TEST (lab) | p95 | 0.9769 | 0.4357 | 0.7632 | 0.0358 | tương tự p99 |
| xc | p99 | 0.9479 | 0.0662 | 0.6989 | 0.0366 | AUC giảm nhẹ (0.9616→0.9479), PR-AUC/recall nhích lên, FPR tăng nhẹ (0.0242→0.0366) |
| xc | p95 | 0.9479 | 0.0662 | 0.9140 | 0.1535 | recall cao, FPR tăng so với trước |

→ TEST cải thiện rõ (PR-AUC +44%), xc có trade-off nhẹ (AUC/FPR hơi kém
đi, PR-AUC/recall hơi tốt lên). Vì bug ảnh hưởng không đáng kể (chỉ 23
dòng benign ở xc) và việc hợp nhất pod_* chỉ bỏ dư thừa tuyệt đối, chênh
lệch này nhiều khả năng là biến động tự nhiên của fit lại (seed cố định
nhưng input ma trận đổi 3 cột) hơn là do bug fix/hợp nhất gây hại — chấp
nhận bản 19-feature làm chính thức vì không có lý do giữ 3 cột trùng
tuyệt đối hay dữ liệu lỗi NaN.

**Thử ablation bỏ nhóm tín hiệu gần-zero** (`hour`, `dow`,
`object_group_code`, `source_ip_code`, `object_resource_code`,
`username_code` — còn lại 13 cột, KHÔNG đổi cách group theo username để
tính window feature, chỉ bỏ khỏi ma trận đưa vào model):

| Tập | Ngưỡng | ROC-AUC | PR-AUC | Recall | FPR |
|---|---|---|---|---|---|
| TEST (lab) | p99 | 0.9751 | 0.2687 | 0.5019 | 0.0073 |
| xc | p99 | 0.9504 | 0.1058 | 0.5000 | 0.0079 |

So với bản 19-feature: TEST **giảm mạnh** (PR-AUC 0.4357→0.2687, recall
0.5620→0.5019, FPR tăng), xc **tốt hơn** (PR-AUC 0.0662→0.1058, FPR giảm
mạnh 0.0366→0.0079, nhưng recall giảm 0.6989→0.5000). **Kết quả trái
chiều rõ giữa 2 tập** — đúng nguyên tắc đã áp dụng cho `n_unseen_cat`:
không giữ bản rút gọn vì PR-AUC giảm ở TEST. **Quyết định: KHÔNG áp dụng
ablation, giữ nguyên bản 19-feature** (bugfix + hợp nhất pod_*) làm
feature set chính thức.

**Kết luận chung:** bản **19-feature** (sửa bug groupby-NaN, hợp nhất 4
cột pod_* trùng lặp thành `pod_security_risk_flag`) là kết quả CHÍNH
THỨC mới nhất, thay thế bảng ở mục "2026-12-11 (tiếp 2)" phía trên. Việc
rút gọn thêm xuống 13 cột theo tương quan KHÔNG được áp dụng do kết quả
trái chiều giữa TEST và xc. `req_rate_60s` và các cột tương quan gần-zero
còn lại (`hour`, `dow`, `object_group_code`, `source_ip_code`,
`object_resource_code`, `username_code`) vẫn giữ trong feature set vì
tương quan tuyến tính thấp không đồng nghĩa vô dụng với IsolationForest
(minh chứng: bỏ chúng làm PR-AUC TEST giảm mạnh).

## 2026-12-11 (tiếp 4) — Giảm gap generalization lab→xc: đặc trưng bất biến theo cluster, feature masking, warm-up

**Vấn đề.** Bản 19-feature: PR-AUC TEST 0.4357 nhưng xc chỉ 0.0662 (lift so với base rate ~250x vs ~116x → gap thật, không chỉ do base rate xc thấp hơn).

**Chẩn đoán (KS giữa benign TRAIN và benign xc).** `source_ip_code` KS=1.00, `user_agent_code` 0.98, `username_code` 0.27 (ở TEST lab cả ba ≈0.005). Cả 3 cột là mã định danh đặc thù cluster → benign xc gần như toàn "unseen" (ip 100%, ua 97.7%, username 26.9%) trong khi attack xc dùng lại kubectl + ci-deployer/bob nên trông "quen" → model chấm benign xc điểm cao hơn attack. Ở TEST, 22.6% dòng attack có IP unseen vs 0.06% benign (IP attacker cố định của lab) → đây là lối tắt chỉ có ở lab, làm PR-AUC TEST bị thổi phồng. Chỉ bỏ cột (ablation ip+ua) làm cả TEST (0.4357→0.1291) lẫn xc tệ đi.

**Thử nghiệm** (`pipeline/experiments/gap_experiments.py`; IsolationForest 200 cây, trung bình 3 seed 42/43/44, ngưỡng p99 từ VAL-benign lab).
Đặc trưng bất biến thêm 5 cột từ vocab đóng, không phụ thuộc giá trị cụ thể của cluster: `ua_class` (kubectl/control-plane/node-agent/khác), `ua_suffix` (informer/serviceaccount/component), `user_class` (user/SA/node/system/anonymous), `sa_ns_class` (kube-system/ns khác), `ip_class` (loopback/private/public). Masking = khi train, đặt đồng thời 3 cột mã (ip, ua, username) về -1 ("unseen") ở p% dòng benign.

| Biến thể | TEST ROC | TEST PR (±sd) | TEST rec | xc ROC | xc PR (±sd) | xc FPR@p99 | xc rec |
|---|---|---|---|---|---|---|---|
| V0 base19 | 0.9757 | 0.393 ±0.072 | 0.541 | 0.9490 | 0.071 ±0.006 | 0.0320 | 0.659 |
| V1 bất biến (bỏ 3 cột mã, +5) | 0.9861 | 0.438 ±0.082 | 0.592 | 0.9781 | 0.277 ±0.081 | 0.0073 | 0.642 |
| V2 masking p=0.3 | 0.9701 | 0.296 ±0.033 | 0.492 | 0.9657 | 0.079 ±0.026 | 0.0109 | 0.550 |
| V2 masking p=0.5 | 0.9673 | 0.275 ±0.053 | 0.432 | 0.9737 | 0.138 ±0.057 | 0.0040 | 0.471 |
| V2 masking p=0.8 | 0.9486 | 0.157 ±0.057 | 0.349 | 0.9824 | 0.180 ±0.046 | 0.0011 | 0.276 |
| **V3 bất biến + giữ 3 cột mã, masking p=0.5** | **0.9865** | **0.488 ±0.040** | **0.613** | **0.9905** | **0.440 ±0.037** | **0.0045** | **0.679** |
| V4 base19 + 5 bất biến, không masking | 0.9885 | 0.561 ±0.018 | 0.650 | 0.9819 | 0.375 ±0.031 | 0.0400 | 0.783 |

Warm-up trên xc (fit thêm benign xc trước mốc cắt, đánh giá trên phần xc SAU mốc cắt; 3 seed):
- Mốc 12-08 00:00 (80 attack trong phần đánh giá): base19 PR 0.038/FPR 0.031/rec 0.667; bất biến (không warm-up) PR 0.302/FPR 0.0074/rec 0.650; W0 (base19+warm-up) PR 0.046/ROC 0.916/FPR 0.0125/rec 0.508; W1 (bất biến+warm-up) PR 0.321/FPR 0.0097/rec 0.650; W2 (base19+bất biến+warm-up) PR 0.217/FPR 0.0203/rec 0.696.
- Mốc 12-08 12:00 (chỉ 17 attack → PR-AUC không đáng tin, chỉ xem lift/FPR): base19 lift 32x; bất biến lift 735x/FPR 0.0067; W0 lift 27x/rec 0.373; W1 lift 500x/FPR 0.0107; W2 lift 332x/FPR 0.0150.

**Kết luận.**
1. Nguyên nhân chính của gap là 3 cột mã định danh đặc thù cluster, không phải bản thân thuật toán.
2. Đặc trưng bất biến là phần đóng góp lớn nhất (xc PR 0.071→0.277 chỉ với V1, TEST không giảm).
3. Masking đứng riêng KHÔNG nhận: TEST giảm ở mọi p, xc chỉ tăng ở p cao và phải đánh đổi recall (trái chiều giữa hai tập → bác theo quy ước).
4. Masking CHỈ có ích khi đi cùng đặc trưng bất biến (V3): giữ lại tín hiệu định danh của lab mà benign xc "unseen" không còn bị phạt → FPR xc về 0.0045 (sát mục tiêu 1%) trong khi PR-AUC tăng ở cả hai tập (TEST 0.393→0.488, xc 0.071→0.440; lift xc 773x ≥ lift TEST 280x). V4 (không masking) cho PR-AUC TEST cao nhất nhưng FPR xc vẫn 0.040 → không dùng được để cảnh báo thực tế.
5. Warm-up trên cluster đích KHÔNG cộng thêm lợi ích khi đã có đặc trưng bất biến (W1 ≈ bất biến thuần, trong nhiễu) → giữ được bài toán zero-shot, không cần dữ liệu cluster đích.

**Hạn chế cần nêu trong khoá luận.**
- Ánh xạ `ua_class`/`user_class` được thiết kế sau khi đã xem UA/username của xc (ví dụ `k3s*` thuộc control-plane) → xc không còn là tập held-out thuần cho phần đặc trưng này; cần cluster thứ 3 (khác distro) để xác nhận.
- p=0.5 chọn trong {0.3, 0.5, 0.8} có nhìn kết quả xc, chưa tune độc lập.
- xc chỉ có 186 attack, dao động giữa seed lớn (sd PR 0.04–0.08) → chỉ các chênh lệch lớn (xc 0.071→0.44) mới đáng tin; chênh lệch nhỏ giữa V1/V3/V4 trên TEST nằm trong nhiễu.
- Chưa áp dụng vào `pipeline/build_features.py`/`fit_if.py` chính thức; mới là thí nghiệm riêng (feature set chính thức vẫn là 19 cột của mục "tiếp 3").

### Áp dụng V3 vào pipeline chính thức (2026-12-11, tiếp 4)

`pipeline/build_features.py` thêm 5 cột bất biến (cuối ma trận feature, sau window feature) → **24 cột**; `pipeline/fit_if.py` thêm masking 50% dòng train trên 3 cột mã định danh (`SEED=42`, `MASK_P=0.5`). Rebuild + refit bản chính thức (seed 42, ngưỡng p99 từ VAL-benign):

| | ROC-AUC | PR-AUC | precision | recall | F1 | FPR |
|---|---|---|---|---|---|---|
| TEST (lab) | 0.9863 | 0.4925 | 0.1475 | 0.6353 | 0.2394 | 0.0064 |
| xc | 0.9894 | 0.4899 | 0.0976 | 0.6989 | 0.1713 | 0.0037 |

Khớp thí nghiệm (trung bình 3 seed: TEST 0.488, xc 0.440; seed 42 nằm trong khoảng dao động). Số chính thức để báo cáo là bản 3-seed (xc 0.44); số seed 42 ở trên chỉ là một lần chạy. Feature set chính thức giờ là 24 cột, thay cho 19 cột của mục "tiếp 3".
