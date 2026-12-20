# Tài liệu tổng hợp số liệu — CHƯƠNG 3: THỰC NGHIỆM

> Tài liệu này **không phải văn xuôi khoá luận**. Đây là bảng/số liệu/trích
> dẫn code đã được đối chiếu lại với nguồn (xem mục "Nguồn" ở cuối mỗi mục),
> dùng để tự viết lại theo văn phong riêng. Mọi số liệu đều có thể truy ngược
> về file + dòng cụ thể.
>
> Quy ước trích dẫn: `file.md:dòng` cho tài liệu, `file.py:dòng` cho code.
> Các lựa chọn thiết kế/tham số (vì sao chọn Isolation Forest, công thức đặc
> trưng, lý do chọn `p99`/masking…) đã trình bày ở `ket_qua_chuong2.md`
> (Chương 2) — tài liệu này **chỉ nêu số liệu đo được** khi chạy thực nghiệm,
> tránh lặp lại phần lập luận thiết kế.

---

## 3.1. Thiết kế thực nghiệm

### 3.1.1. Mô hình tổng quát

Luồng thực nghiệm tổng quát (không giám sát, đánh giá bằng tấn công tự mô
phỏng có kiểm soát):

```
[Benign (8 persona, Poisson)] ──┐
                                 ├──► audit log (lab) ──► TRAIN (chỉ benign) ──► fit Isolation Forest
[Tấn công S1–S5, có run-manifest]┘         │
                                            ├──► VAL (100% benign) ──► chọn ngưỡng (percentile điểm)
                                            └──► TEST (benign + attack) ──► đánh giá cùng-cluster

(dừng lab) ──► dựng cluster khác "xc" (k3d/k3s) ──► lặp lại benign+attack
                                            └──► xc (benign + attack) ──► đánh giá CROSS-CLUSTER
                                                 (dùng NGUYÊN model/ngưỡng đã chọn từ lab, không fit lại)
```

- Mô hình chỉ học trên **benign của TRAIN**; dữ liệu tấn công (từ 5 kịch bản
  S1–S5 tự mô phỏng — 3.3) **không bao giờ** được dùng để fit, chỉ dùng để
  đánh giá (TEST, xc). *(Nguồn thiết kế: `pipeline/fit_if.py:36-40`,
  `phuong_an_thu_log.md:29-31`.)*
- `xc` không phải một tập test "thêm cho chắc" mà là **một trục đánh giá
  riêng**: đo khả năng tổng quát hoá khi toàn bộ hạ tầng đổi khác (kind→k3d,
  IP/service-account/mạng khác hoàn toàn) — model và ngưỡng dùng trên `xc`
  là **nguyên bản** đã chọn từ `lab`, không fit lại, không warm-up (xem
  3.4.4). *(Nguồn: `README.md:145-153`, `phuong_an_thu_log.md:272`.)*
- Hai tầng đánh giá được cộng dồn lên tầng sự kiện gốc: **cửa sổ actor** (5
  phút, không chồng lấn) và **lần chạy tấn công** (`attack_run_id`) — xem
  thiết kế ở `phuong_an_thu_log.md:499-503` (mục 8.3), số liệu đo ở 3.4.2.

### 3.1.2. Mô hình thực nghiệm

**Hạ tầng đã triển khai thật** (không phải kế hoạch — số liệu đo được):

| Thành phần | Thực tế đã chạy |
|---|---|
| VPS thu log | Ubuntu, 8GB RAM, không GPU *(`phuong_an_thu_log.md:78-94`)* |
| Cluster `lab` (kind) | 1 control-plane + 2 worker; hoạt động **24/11 08:59Z → 07/12 12:50Z** |
| Cluster `xc` (k3d/k3s) | dựng **sau khi dừng `lab`**, dùng chung audit policy đã đóng băng; hoạt động **07/12 12:50Z → 11/12 10:03Z** |
| Số run-manifest tấn công | **62** manifest (`runs/attack/*.yaml`), gộp cả lab và xc |
| Script pipeline đã chạy | `parse_audit.py` → `label_and_split.py` → `build_features.py` → `fit_if.py` → `window_alert_eval.py` (mới, viết trong đề tài này) |

*(Nguồn: `ops-journal.md:509-525`.)*

**Cấu hình Isolation Forest thực tế dùng cho mọi số liệu dưới đây** (lý do
chọn từng tham số đã nêu ở `ket_qua_chuong2.md` §2.4.1, ở đây chỉ nhắc lại
giá trị cụ thể đã chạy):

- `IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=-1)`, fit trên **256.194 dòng TRAIN-benign**.
- Feature set chính thức: **24 cột** (`pipeline/build_features.py`) — 19 cột
  sự kiện/cửa sổ + 5 cột bất biến cluster.
- Feature masking lúc train: 50% dòng benign-TRAIN bị đặt 3 cột mã định danh
  (`source_ip_code`/`user_agent_code`/`username_code`) về "unseen".
- Ngưỡng cảnh báo: percentile điểm trên **VAL-benign** (61.435 dòng) — `p99`
  (≈FPR mục tiêu 1%) và `p95` (≈FPR mục tiêu 5%).
- Mọi bảng số liệu ở mục 3.4 dưới đây dùng **đúng cấu hình này**, chạy lại
  bằng `pipeline/experiments/window_alert_eval.py` (refit giống hệt tham số
  của `fit_if.py`) để vừa có số sự kiện (khớp `fit_if.py`), vừa có số theo
  cửa sổ/lần chạy trong cùng một lần chạy script.
  *(Nguồn: `pipeline/fit_if.py:12-14,24-40,43-44`; `ops-journal.md:801-808`.)*

---

## 3.2. Dữ liệu thực nghiệm

### 3.2.1. Workload nền

**8 persona benign** (`phuong_an_thu_log.md:400-409`, mục 6.1):

| Persona | Danh tính | Hành vi chính | Hard negative có chủ ý |
|---|---|---|---|
| `alice-dev` | X.509 CN=alice, O=dev | get/list pod, xem logs, `apply` Deployment, `rollout restart`, port-forward | Exec debug (`ls`, `env`, `cat /app/config`) 1–3 lần/ngày |
| `bob-ops` | X.509 CN=bob, O=ops | Scale, rollout, xem events, `top` | Đọc secret trong `shop-prod`; exec vào redis |
| `carol-sre` | X.509 CN=carol, O=sre | `auth can-i --list`, xem RBAC, `get --raw /version` | Thỉnh thoảng tạo RoleBinding hoặc duyệt CSR |
| `ci-deployer` | SA `ci/ci-deployer` | `apply` sau mỗi "commit" (Poisson, giờ hành chính) | Tạo Job migrate DB |
| `gitops-bot` | SA `gitops/gitops-bot` | Mỗi 3 phút: `diff`/`apply --server-side`, 24/7 | — |
| `monitoring` | SA `monitoring/scraper` | List pods/nodes/endpoints mỗi 30–60s, 24/7 | — |
| `backup` | CronJob, SA `backup/backup` | get/list configmap+secret `shop-prod`, 02:00 hằng ngày | Đọc secret vào ban đêm |
| `dave-intern` (chỉ giai đoạn test, onboard 02/12) | X.509, `view` trong `shop-dev` | Giống alice nhưng non tay, vài lỗi 403 | Danh tính mới hợp lệ gặp 403 — đo FPR khi có identity drift |

- **Nhịp thời gian:** quá trình Poisson, cường độ cao 08:30–12:00 và
  13:30–18:00 giờ hành chính (UTC+7), thấp buổi trưa/tối, 5–10% ban đêm/cuối
  tuần; bot chạy 24/7. *(`phuong_an_thu_log.md:414-417`.)*
- **Tránh rò rỉ nhãn:** persona và attacker dùng **cùng phiên bản kubectl +
  cùng thư viện Python client** (userAgent không phân biệt được); object tấn
  công đặt tên kiểu thực tế (`log-shipper`, `debug-tools`…), không dùng
  `attack-…`/`stratus-…`. *(`phuong_an_thu_log.md:424-425`, mục 6.2.)*
- Ứng dụng demo (nginx, redis, app Python, CronJob báo cáo) sinh nhiễu nền
  thật từ controller/kubelet/scheduler. *(`phuong_an_thu_log.md:420`.)*

### 3.2.2. Gán nhãn dữ liệu đánh giá

**Quy tắc gán nhãn** (`phuong_an_thu_log.md:489-497`, mục 8.2):
1. `label=attack` nếu `auditID` khớp `audit_ids` trong run-manifest — nhãn chính xác.
2. Thiếu Audit-Id (lệnh lỗi trước khi nhận phản hồi) → dùng (`user`,`sourceIP`) trùng actor **và** thời gian trong `[start-2s, end+5s]` của một pha.
3. `label=attack_derived` cho event do **controller/scheduler/kubelet** sinh ra trên object trong `objects_created` của manifest (ví dụ replicaset-controller tạo pod cho Deployment của attacker).
4. Còn lại là `benign` (có thể gắn `benign_kind`, ví dụ `hard_negative:exec_debug`).

**Hai cách báo cáo "dương":** (a) chỉ `attack`; (b) `attack ∪ attack_derived`.
Pipeline chính thức dùng cách (b), tức `label != "benign"`.
*(`phuong_an_thu_log.md:497`.)*

**Nhãn theo cửa sổ actor (per-actor window, mục 8.3):** cửa sổ cố định (5
phút ở bản chạy chính thức), nhóm theo `username` (`NaN`→`"ANONYMOUS"`); cửa
sổ dương nếu chứa ≥1 event `label != benign`. Một lần chạy (`attack_run_id`)
được tính là **phát hiện** nếu ≥1 cửa sổ hoặc event của nó vượt ngưỡng.
*(`phuong_an_thu_log.md:499-503`.)*

Ví dụ run-manifest thật (`runs/attack/<run_id>.yaml`):
```yaml
run_id: R20261202-07
scenario: S2-credential-access
reference: k8s.credential-access.steal-serviceaccount-token
attack: [T1528]
variant: {actor: "stolen-cert:bob-ops", source_ip: 10.88.0.23, tool: kubectl,
          timing: off-hours, speed: burst, policy_sha256: "<…>"}
phases:
  - {phase: detonate, start: "2026-12-02T19:02:11Z", end: "2026-12-02T19:04:40Z"}
  - {phase: cleanup,  start: "2026-12-02T19:05:02Z", end: "2026-12-02T19:05:30Z"}
audit_ids: ["3f6c…", "a91e…"]
objects_created: [{ns: shop-prod, kind: Pod, name: log-shipper-x7k2}]
```
*(`phuong_an_thu_log.md:472-487`.)*

**Mốc lịch chia TRAIN/VAL/TEST/xc và số lượng thật đã gán nhãn:**

| Tập | Khoảng thời gian (UTC) | Số dòng | Benign | Attack (`attack`+`attack_derived`) | Số lần chạy tấn công |
|---|---|---|---|---|---|
| Pre-TRAIN/pilot (loại) | trước 25/11 11:00Z | 70.200 | — | — | — |
| **TRAIN** | 25/11 11:00Z → 29/11 17:00Z | 256.242 | 256.194 | 48 (45 attack + 3 attack_derived — dư từ feasibility ngoài lịch, tự loại khi fit) | — |
| **VAL** | 29/11 17:00Z → 30/11 17:00Z | 61.435 | 61.435 (100%) | 0 | — |
| **TEST** | 30/11 17:00Z → 05/12 17:00Z | 305.203 | 304.671 | 532 (502 attack + 30 attack_derived) | **31** |
| Buffer (loại) | 05/12 17:00Z → dừng lab 07/12 | 112.139 | — | — | — |
| **xc** | 07/12 → 11/12 (sau khi loại 36 dòng debug/off-schedule) | 326.603 | 326.417 | 186 (179 attack + 7 attack_derived) | **11** |

*(Nguồn: `ops-journal.md:527-544`; số lần chạy 31/11 xác nhận lại bằng
`pipeline/experiments/window_alert_eval.py` — tổng `n_runs` theo kịch bản ở
3.3/3.4.2 cộng đúng 31 (TEST) và 11 (xc).)*

- **Lý do chia theo thời gian, không random:** event gần nhau rất giống
  nhau (cùng actor, cùng phiên) — chia ngẫu nhiên gây rò rỉ thông tin và
  thổi phồng kết quả giả tạo. *(`phuong_an_thu_log.md:377`.)*

---

## 3.3. Các kịch bản thực nghiệm

Mỗi kịch bản chạy **6–8 lần** (tổng 31 lần ở TEST + 11 lần ở xc = 42 lần
chạy thật), vào thời điểm ngẫu nhiên trong giai đoạn test; benign chạy song
song suốt. Biến thiên theo 5 chiều: **actor** (SA bị chiếm / cert bị đánh
cắp / user mới), **nguồn** (`lab-ext` IP lạ hay `lab-users` IP nội bộ —
không để mọi lần đều từ IP lạ), **công cụ** (kubectl hoặc Python client),
**thời điểm** (~2/3 giờ hành chính, 1/3 ngoài giờ) và **tốc độ** (dồn dập
hoặc rải đều 30–60 phút). Không cần warm-up kiểu Stratus vì mục tiêu (pod
app, SA) đã có sẵn trong môi trường benign.
*(Nguồn: `phuong_an_thu_log.md:446-455`, mục 7.2.)*

**Vì sao không chạy nguyên bản Stratus Red Team:** mã nguồn Stratus
(`v2/internal/providers/kubernetes.go`) đặt `UserAgent =
"stratus-red-team_<uuid>"` và namespace/pod theo mẫu `stratus-red-team-*` —
nếu dùng nguyên bản, mọi event tấn công mang UA/namespace độc nhất, nên kết
quả phản ánh chuỗi ký tự chứ không phải hành vi. Stratus chỉ được dùng làm
**đặc tả kỹ thuật** (biết mỗi kỹ thuật gọi API nào); 5 kịch bản được tự hiện
thực lại bằng kubectl/Python client thật.
*(Nguồn: `phuong_an_thu_log.md:457-466`, mục 7.3.)*

**Giới hạn nguồn dữ liệu áp dụng cho mọi kịch bản dưới đây:** `nodes/proxy`
(kỹ thuật `k8s.privilege-escalation.nodes-proxy`) chỉ thấy request tới
proxy, không thấy hành động thật kubelet thực hiện; truy cập thẳng kubelet
cổng 10250, `docker exec` trên node, hay tiến trình trong container **không
bao giờ xuất hiện** trong audit log — đây là giới hạn của audit log như một
nguồn dữ liệu, không phải của mô hình.
*(Nguồn: `phuong_an_thu_log.md:442-444`.)*

### 3.3.1. Dò tìm tài nguyên qua API (S1)

- **Kỹ thuật tham chiếu:** Threat Matrix *Access K8s API server*; ATT&CK **T1613**.
- **Thực hiện:** `kubectl api-resources`, `auth can-i --list`, `get pods,secrets,nodes -A`, liệt kê namespace từ một token chiếm được.
- **Dấu vết audit:** chuỗi GET `/api`, `/apis/*`, nhiều `list` trên nhiều resource; nhiều mã **403**.
- **Quy mô đã chạy:** TEST 6 lần/102 event tấn công; xc 3 lần/51 event.
- **Lưu ý khi diễn giải (từ 3.2.1):** identity bị mạo danh ở S1 là
  `ci-deployer` — trong TRAIN, chính identity này đã có 1 lần tự thực hiện
  một "burst" gần giống S1 (list 10 loại resource trong 7 giây, có vẻ là
  preflight/health-check hợp lệ của CI) trên tổng 99 request benign của nó
  trong TRAIN → S1 dự kiến là kịch bản khó phát hiện nhất bằng đặc trưng
  hành vi theo identity, vì chính baseline benign của identity đã có "tiền
  lệ" giống tấn công. *(Nguồn: `ops-journal.md:646-654`.)*

*(Nguồn ánh xạ: `phuong_an_thu_log.md:436`.)*

### 3.3.2. Thu thập thông tin xác thực (S2)

- **Kỹ thuật tham chiếu:** `k8s.credential-access.dump-secrets`,
  `k8s.credential-access.steal-serviceaccount-token`,
  `k8s.persistence.create-token`, `k8s.persistence.create-client-certificate`;
  ATT&CK **T1552.007, T1528**.
- **Thực hiện:** `list secrets -A`; exec đọc
  `/var/run/secrets/kubernetes.io/serviceaccount/token` trong pod **sẵn có**
  của app; `kubectl create token <SA hệ thống> -n kube-system
  --duration=8760h`; tạo CSR `CN=system:kube-controller-manager` rồi tự
  duyệt.
- **Dấu vết audit:** `list` trên `secrets` với namespace rỗng; `pods/exec`
  có lệnh đọc token; TokenRequest `expirationSeconds` lớn nhắm SA của
  kube-system; CSR có CN đặc quyền.
- **Quy mô đã chạy:** TEST 7 lần/112 event tấn công; xc 2 lần/32 event.

*(Nguồn ánh xạ: `phuong_an_thu_log.md:437`.)*

### 3.3.3. Thực thi lệnh trong container (S3)

- **Kỹ thuật tham chiếu:** Threat Matrix *Exec into container*; ATT&CK **T1609**.
- **Thực hiện:** `kubectl exec … -- sh -c "curl …; id; cat /etc/shadow"`, exec vào pod của namespace khác.
- **Dấu vết audit:** `pods/exec` (verb `create`/`get`), `command` bất thường, actor ít khi exec.
- **Quy mô đã chạy:** TEST 6 lần/96 event tấn công; xc 2 lần/32 event.

*(Nguồn ánh xạ: `phuong_an_thu_log.md:438`.)*

### 3.3.4. Triển khai container đặc quyền (S4)

- **Kỹ thuật tham chiếu:** `k8s.privilege-escalation.privileged-pod`,
  `k8s.privilege-escalation.hostpath-volume`; ATT&CK **T1610, T1611**.
- **Thực hiện:** tạo pod hoặc DaemonSet có `privileged: true`, `hostPID`, `hostNetwork`, `hostPath: /`.
- **Dấu vết audit:** body request create pods/daemonsets; annotation PSA `pod-security.kubernetes.io/audit-violations`.
- **Quy mô đã chạy:** TEST 6 lần/102 event tấn công; xc 2 lần/31 event.

*(Nguồn ánh xạ: `phuong_an_thu_log.md:439`.)*

### 3.3.5. Lạm dụng tài khoản hợp lệ (S5)

- **Kỹ thuật tham chiếu:** Threat Matrix *Valid account*; ATT&CK **T1078**;
  `k8s.persistence.create-admin-clusterrole`.
- **Thực hiện:** dùng **cert bị đánh cắp** của `bob-ops` từ IP mới
  (`lab-ext`), lúc 22:00–04:00, để list secrets ngoài phạm vi, tạo
  ClusterRole/ClusterRoleBinding `cluster-admin` cho một SA mới, rồi lấy
  token của SA đó.
- **Dấu vết audit:** danh tính quen thuộc nhưng IP/giờ/tổ hợp (verb,
  resource) mới; 403 khi vượt quyền; thay đổi RBAC.
- **Quy mô đã chạy:** TEST 6 lần/120 event tấn công; xc 2 lần/40 event.

*(Nguồn ánh xạ: `phuong_an_thu_log.md:440`.)*

---

## 3.4. Đánh giá mô hình

### 3.4.1. Độ đo mô hình

- **ROC-AUC, PR-AUC** (`average_precision_score`), **precision/recall/F1**,
  **FPR** — tính trên `score = -model.score_samples(X)`.
- **Vì sao cần PR-AUC bên cạnh ROC-AUC:** lệch lớp cực đoan (TEST 0,174%
  attack, xc 0,057% — `ket_qua_chuong2.md` §2.1.1) khiến ROC-AUC dễ cho điểm
  cao dù model kém, vì phần lớn trục FPR ứng với rất nhiều điểm âm; PR-AUC
  nhạy hơn với khả năng xếp hạng đúng trong số ít điểm dương.
- **Ngưỡng cảnh báo:** percentile điểm trên VAL-benign — `p99` (≈FPR mục
  tiêu 1%) và `p95` (≈FPR mục tiêu 5%); mọi bảng dưới đây báo cáo **cả hai**
  ngưỡng để thấy đánh đổi recall/FPR.
- **Ba tầng báo cáo** (thiết kế ở 3.2.2, số liệu ở 3.4.2): **sự kiện**
  (event-level, giống `fit_if.py`), **cửa sổ actor** (5 phút), **lần chạy**
  (`attack_run_id`) — đều tách theo `attack_scenario` để không để một kịch
  bản dễ (ví dụ s3-exec-container) kéo điểm trung bình che lấp kịch bản khó
  (s1-api-discovery, s4-privileged-daemonset).
- **Quy ước nhãn dương:** `attack ∪ attack_derived` (cách (b) ở 3.2.2).

### 3.4.2. Kết quả phát hiện theo từng kịch bản

**Kết quả chính thức tầng sự kiện (seed=42, ngưỡng từ VAL-benign, cấu hình
3.1.2):**

| Tập | Ngưỡng | ROC-AUC | PR-AUC | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|
| TEST (lab) | p99 | **0,9863** | **0,4925** | 0,1475 | 0,6353 | 0,2394 | 0,0064 |
| xc (cross-cluster) | p99 | **0,9894** | **0,4899** | 0,0976 | 0,6989 | 0,1713 | 0,0037 |

Trung bình 3 seed (số chính thức để báo cáo, vì xc chỉ có 186 attack nên 1
seed dao động lớn): **TEST PR-AUC 0,488, xc PR-AUC 0,440** — seed 42 nằm
trong khoảng dao động này.
*(Nguồn: `ops-journal.md:805-810`, `README.md:198-200`.)*

**Recall theo từng kịch bản, tầng sự kiện (số liệu MỚI, chạy riêng cho tài
liệu này bằng `window_alert_eval.py` vì `ops-journal.md`/`README.md` không
có breakdown per-scenario cho đúng bản 24-cột chính thức):**

| Kịch bản | TEST n_events | TEST recall @p99 | TEST recall @p95 | xc n_events | xc recall @p99 | xc recall @p95 |
|---|---|---|---|---|---|---|
| s1-api-discovery | 102 | 0,4902 | 0,7059 | 51 | 0,6863 | 0,9020 |
| s2-credential-access | 112 | 0,7411 | 0,9554 | 32 | 0,7500 | 1,0000 |
| s3-exec-container | 96 | 0,8438 | 0,9792 | 32 | 0,9063 | 1,0000 |
| s4-privileged-daemonset | 102 | 0,5000 | 0,8333 | 31 | 0,5484 | 0,8065 |
| s5-valid-account-abuse | 120 | 0,6083 | 0,7583 | 40 | 0,6250 | 0,7750 |
| **Tổng/trung bình trọng số** | **532** | **0,6353** | **0,8440** | **186** | **0,6989** | **0,8925** |

*(Nguồn: output `pipeline/experiments/window_alert_eval.py`, hàm
`event_level_by_scenario()` — viết thêm trong đề tài này, dùng đúng tham số
refit của `fit_if.py`; dòng Tổng khớp chính xác bảng sự kiện tổng ở trên,
xác nhận không lệch khi tách theo scenario.)*

Nhận xét rút ra (đúng như dự đoán ở 3.3.1): **s1-api-discovery** và
**s4-privileged-daemonset** khó phát hiện nhất ở ngưỡng chặt (p99, ~49–55%
recall) trên cả hai tập; **s3-exec-container** dễ nhất (~84–91%). Thứ hạng
khó/dễ giữa các kịch bản khá nhất quán giữa TEST và xc, cho thấy độ khó
không chỉ do đặc thù một cluster.

**Tổng hợp cộng dồn lên cửa sổ actor (5 phút) và lần chạy:**

| Tập | Ngưỡng | Tầng | n | n dương | Recall | FPR |
|---|---|---|---|---|---|---|
| TEST (lab) | p99 | event | 305.203 | 532 | 0,6353 | 0,0064 |
| TEST (lab) | p99 | **cửa sổ actor (5')** | 21.313 cửa sổ | 37 | **0,8649** | **0,0409** |
| TEST (lab) | p99 | **lần chạy** | 31 lần | — | **1,0000** | *(không định nghĩa FPR ở tầng này)* |
| TEST (lab) | p95 | event | 305.203 | 532 | 0,8440 | 0,0384 |
| TEST (lab) | p95 | cửa sổ actor (5') | 21.313 cửa sổ | 37 | **1,0000** | 0,2462 |
| TEST (lab) | p95 | lần chạy | 31 lần | — | 1,0000 | — |
| xc | p99 | event | 326.603 | 186 | 0,6989 | 0,0037 |
| xc | p99 | **cửa sổ actor (5')** | 20.163 cửa sổ | 13 | **0,9231** | **0,0222** |
| xc | p99 | **lần chạy** | 11 lần | — | **1,0000** | — |
| xc | p95 | event | 326.603 | 186 | 0,8925 | 0,0422 |
| xc | p95 | cửa sổ actor (5') | 20.163 cửa sổ | 13 | **1,0000** | 0,1618 |
| xc | p95 | lần chạy | 11 lần | — | 1,0000 | — |

**Recall theo lần chạy, tách theo kịch bản** (cả TEST và xc, ở cả p99 lẫn
p95, đều = 1,0000 cho MỌI kịch bản):

| attack_scenario | TEST — n_runs | TEST — recall | xc — n_runs | xc — recall |
|---|---|---|---|---|
| s1-api-discovery | 6 | 1,0000 | 3 | 1,0000 |
| s2-credential-access | 7 | 1,0000 | 2 | 1,0000 |
| s3-exec-container | 6 | 1,0000 | 2 | 1,0000 |
| s4-privileged-daemonset | 6 | 1,0000 | 2 | 1,0000 |
| s5-valid-account-abuse | 6 | 1,0000 | 2 | 1,0000 |

*(Nguồn: output `pipeline/experiments/window_alert_eval.py`; sanity check
bắt buộc — số sự kiện tầng event mà script tự refit tính ra khớp **chính
xác** bảng kết quả chính thức ở đầu 3.4.2, xác nhận refit đúng logic
`fit_if.py` trước khi tin số cửa sổ/lần chạy.)*

**Ba điểm cần nêu (tránh tâng bốc quá mức):**

1. **Gộp theo cửa sổ actor tăng recall mạnh** (TEST: 0,6353→0,8649 @p99,
   0,8440→1,0000 @p95; xc: 0,6989→0,9231 @p99, 0,8925→1,0000 @p95), vì mỗi
   lần chạy thường sinh nhiều event tấn công trong cùng một cửa sổ 5 phút
   của cùng actor — chỉ cần 1 event vượt ngưỡng là cả cửa sổ được tính
   dương.
2. **Nhưng FPR tầng cửa sổ tăng mạnh hơn tỉ lệ tương ứng ở tầng event**
   (TEST: 0,0064→0,0409, gấp ~6,4 lần @p99; xc: 0,0037→0,0222, gấp ~6 lần).
   Nguyên nhân: số cửa sổ benign (21.313 ở TEST, 20.163 ở xc) nhỏ hơn nhiều
   so với số event benign (305k/326k) — chỉ 1 event nhiễu (false positive)
   trong một cửa sổ actor là cả cửa sổ bị tính false alarm. Đây là một
   **đánh đổi** cần nêu trung thực: gộp theo cửa sổ KHÔNG áp đảo tuyệt đối
   so với tầng event, nó đổi recall lấy FPR.
3. **Recall theo lần chạy = 100% ở MỌI kịch bản, MỌI ngưỡng (kể cả p99,
   FPR mục tiêu ~1%), trên cả TEST (31 lần) lẫn xc (11 lần).** Đây là kết
   quả nổi bật nhất: dù recall tầng event ở p99 chỉ ~64–70% (và thấp hơn ở
   một số kịch bản như s1/s4, xem bảng per-scenario), **100% số lần tấn
   công thật sự bị phát hiện**, vì mỗi lần tấn công sinh nhiều event và chỉ
   cần 1 event vượt ngưỡng là đủ. **Giới hạn cần nêu kèm:** tầng lần-chạy
   **không có khái niệm FPR** (không có "lần chạy benign" tương ứng, vì
   `attack_run_id` chỉ tồn tại cho dòng tấn công) — đây là **recall thuần**,
   không phải một chỉ số precision/FPR đầy đủ như tầng cửa sổ actor.

### 3.4.3. Ảnh hưởng của các nhóm đặc trưng

Lịch sử thí nghiệm thêm/bớt nhóm đặc trưng (cùng seed=42, ngưỡng p99 từ
VAL-benign, trừ khi ghi khác), theo đúng trình tự đã chạy:

**(a) `n_unseen_cat` (1 cột tổng hợp số cột categorical "unseen" trên cùng
dòng) — BÁC BỎ, hiệu quả trái chiều:**

| Tập | Ngưỡng | ROC-AUC | Recall | FPR | So với bản 17-cột gốc |
|---|---|---|---|---|---|
| TEST (lab) | p99 | 0,9405 | 0,2368 | 0,0031 | AUC ↓0,0044, recall ↓ (0,3515→0,2368) |
| xc | p99 | 0,8951 | 0,3602 | 0,0358 | AUC ↑0,0521, recall ↓ (0,6075→0,3602), FPR ↓ nhiều hơn |

Lý do bác bỏ: cải thiện rõ trên xc nhưng làm giảm hiệu năng trên TEST (lab)
— vì trong TRAIN/VAL/TEST (cùng cluster), `n_unseen_cat` gần như luôn = 0
(zero-variance), làm loãng việc chọn feature ngẫu nhiên của 200 cây. Về bản
chất feature này đo "hạ tầng lạ" chứ không đo hành vi tấn công — rủi ro: 1
cluster mới onboard hợp lệ cũng sẽ bị flag ồ ạt dù benign.
*(Nguồn: `ops-journal.md:596-627`.)*

**(b) 5 đặc trưng hành vi theo cửa sổ actor** (`req_rate_60s`,
`err_rate_60s`, `distinct_{resource,verb,ns}_last20`) — **CHẤP NHẬN**, cải
thiện không đánh đổi (17→22 cột):

| Tập | Ngưỡng | ROC-AUC | PR-AUC | Recall | FPR | So với bản gốc |
|---|---|---|---|---|---|---|
| TEST (lab) | p99 | 0,9766 | 0,3018 | 0,5207 | 0,0047 | AUC ↑0,0317, PR-AUC ↑0,1794, recall ↑, **FPR cũng giảm** |
| xc | p99 | 0,9616 | 0,0606 | 0,6774 | 0,0242 | PR-AUC ↑4 lần, recall ↑, **FPR giảm 3 lần** |

Breakdown theo kịch bản (recall @p99, bản 22-cột): TEST s1 0,000→0,176, s2
0,125→0,473, s3 0,625→0,8125, s4 0,343→0,441, s5 0,650→0,692. xc: s1
0,529→0,608, s2 0,4375→0,719, s3 0,8125→0,875, s4 0,581→0,516 (giảm nhẹ), s5
0,700→0,700. *(Nguồn: `ops-journal.md:631-678`.)*

**(c) Kiểm tra tương quan feature + sửa bug groupby-NaN + hợp nhất 4 cột
`pod_*` trùng lặp (r=1,000)** — 22→**19 cột chính thức**:

| Tập | Ngưỡng | ROC-AUC | PR-AUC | Recall | FPR |
|---|---|---|---|---|---|
| TEST (lab) | p99 | 0,9769 | **0,4357** | 0,5620 | 0,0046 |
| xc | p99 | 0,9479 | 0,0662 | 0,6989 | 0,0366 |

Bug: `groupby("username")` bỏ qua 23 dòng `username=None` ở `xc` → sửa bằng
`.fillna("ANONYMOUS")`. Tương quan Pearson/point-biserial xác nhận
`req_rate_60s` có |r|≈0 với nhãn dù là feature chủ lực ở bước (b) — tín hiệu
của nó nằm ở thay đổi phân phối theo identity, không phải tương quan tuyến
tính, nên **không loại bỏ dù tương quan thấp**.
*(Nguồn: `ops-journal.md:680-736`.)*

**(d) Ablation rút gọn xuống 13 cột** (bỏ nhóm tương quan gần-zero: `hour`,
`dow`, `object_group_code`, `source_ip_code`, `object_resource_code`,
`username_code`) — **BÁC BỎ**, trái chiều giữa hai tập:

| Tập | ROC-AUC | PR-AUC | Recall | FPR | So với 19-cột |
|---|---|---|---|---|---|
| TEST (lab) | 0,9751 | 0,2687 | 0,5019 | 0,0073 | PR-AUC giảm mạnh (0,4357→0,2687) |
| xc | 0,9504 | 0,1058 | 0,5000 | 0,0079 | PR-AUC tăng (0,0662→0,1058), FPR giảm mạnh |

Quyết định: giữ nguyên 19 cột — tương quan tuyến tính thấp không đồng nghĩa
vô dụng với Isolation Forest (bằng chứng: bỏ các cột này làm PR-AUC TEST
giảm mạnh). *(Nguồn: `ops-journal.md:737-763`.)*

**(e) Đặc trưng bất biến cluster + feature masking** (chẩn đoán gap, 5
biến thể V0–V4, trung bình 3 seed) — **CHẤP NHẬN V3**, chi tiết đầy đủ ở
3.4.4 vì đây chính là thí nghiệm đo generalization gap.

**Tóm tắt tiến triển PR-AUC qua các bước ablation (TEST / xc, @p99):**

| Bước | Feature set | TEST PR-AUC | xc PR-AUC |
|---|---|---|---|
| Gốc | 17 cột | 0,1224 | 0,0151 |
| + `n_unseen_cat` (bác bỏ) | 18 cột | *(không đo PR-AUC riêng, chỉ recall/FPR — xem (a))* | |
| + hành vi theo cửa sổ | 22 cột | 0,3018 | 0,0606 |
| Bugfix + hợp nhất pod_* | 19 cột | 0,4357 | 0,0662 |
| − 6 cột tương quan thấp (bác bỏ) | 13 cột | 0,2687 | 0,1058 |
| + bất biến + masking (V3, chính thức) | 24 cột | **0,4925** | **0,4899** |

### 3.4.4. Kết quả trên dữ liệu từ cụm khác

**Vấn đề (bản 19-cột):** PR-AUC TEST 0,4357 nhưng xc chỉ 0,0662 — lift so
với base rate ~250× (TEST) vs ~116× (xc)? *(diễn giải: chênh lệch không chỉ
do base rate xc thấp hơn — xem chẩn đoán dưới).*

**Chẩn đoán bằng thống kê KS** giữa benign-TRAIN và benign-xc:
`source_ip_code` KS=1,00, `user_agent_code` KS=0,98, `username_code`
KS=0,27 (ở TEST — cùng cluster `lab` — cả ba ≈0,005, gần như không lệch).
Ba cột mã định danh đặc thù cluster khiến **benign xc gần như toàn
"unseen"** (ip 100%, ua 97,7%, username 26,9%) trong khi **attack xc dùng
lại chính kubectl + identity `ci-deployer`/`bob`** nên trông "quen" → model
chấm benign xc điểm cao hơn cả attack, PR-AUC xc sụp xuống dù TEST vẫn tốt.
Ở TEST, 22,6% dòng attack có IP unseen vs 0,06% benign — đây là một "lối
tắt" chỉ có ở lab, làm PR-AUC TEST bị thổi phồng một phần; chỉ bỏ cột (ip+ua)
làm cả TEST (0,4357→0,1291) lẫn xc tệ đi, nên không thể chỉ loại bỏ cột.
*(Nguồn: `ops-journal.md:767-769`.)*

**5 biến thể thử nghiệm** (`pipeline/experiments/gap_experiments.py`,
trung bình 3 seed 42/43/44, ngưỡng p99 từ VAL-benign lab):

| Biến thể | TEST ROC | TEST PR (±sd) | TEST recall | xc ROC | xc PR (±sd) | xc FPR@p99 | xc recall |
|---|---|---|---|---|---|---|---|
| V0 — 19 cột gốc | 0,9757 | 0,393 ±0,072 | 0,541 | 0,9490 | 0,071 ±0,006 | 0,0320 | 0,659 |
| V1 — bất biến (bỏ 3 cột mã, +5) | 0,9861 | 0,438 ±0,082 | 0,592 | 0,9781 | 0,277 ±0,081 | 0,0073 | 0,642 |
| V2 — masking riêng, p=0,3 | 0,9701 | 0,296 ±0,033 | 0,492 | 0,9657 | 0,079 ±0,026 | 0,0109 | 0,550 |
| V2 — masking riêng, p=0,5 | 0,9673 | 0,275 ±0,053 | 0,432 | 0,9737 | 0,138 ±0,057 | 0,0040 | 0,471 |
| V2 — masking riêng, p=0,8 | 0,9486 | 0,157 ±0,057 | 0,349 | 0,9824 | 0,180 ±0,046 | 0,0011 | 0,276 |
| **V3 — bất biến + giữ 3 cột mã + masking p=0,5** | **0,9865** | **0,488 ±0,040** | **0,613** | **0,9905** | **0,440 ±0,037** | **0,0045** | **0,679** |
| V4 — bất biến, không masking | 0,9885 | 0,561 ±0,018 | 0,650 | 0,9819 | 0,375 ±0,031 | 0,0400 | 0,783 |

*(Nguồn: `ops-journal.md:774-782`.)*

**Thí nghiệm warm-up trên cluster đích** (fit thêm benign xc trước mốc cắt,
đánh giá phần xc sau mốc; trung bình 3 seed) — **không nhận thêm lợi ích**:
- Mốc 12-08 00:00 (80 attack): bất biến không warm-up PR 0,302/FPR
  0,0074/recall 0,650; W1 (bất biến+warm-up) PR 0,321/FPR 0,0097/recall
  0,650 — gần như không đổi so với không warm-up, nằm trong nhiễu.
- Mốc 12-08 12:00 (chỉ 17 attack, PR-AUC không đáng tin, chỉ xem lift/FPR):
  bất biến (không warm-up) lift 735×/FPR 0,0067; W1 lift 500×/FPR 0,0107.

*(Nguồn: `ops-journal.md:784-786`.)*

**Kết luận rút ra:**
1. Nguyên nhân chính của gap generalization là 3 cột mã định danh đặc thù
   cluster, không phải bản thân thuật toán.
2. Đặc trưng bất biến đóng góp lớn nhất đứng một mình (V1: xc PR
   0,071→0,277, TEST không giảm).
3. Masking đứng riêng (V2) **bị bác**: TEST giảm ở mọi `p`, xc chỉ tăng ở
   `p` cao và phải đánh đổi recall — trái chiều giữa hai tập.
4. Masking **chỉ có ích khi đi cùng đặc trưng bất biến** (V3): FPR xc giảm
   còn 0,0045 (sát mục tiêu 1%) trong khi PR-AUC tăng ở **cả hai** tập (TEST
   0,393→0,488, xc 0,071→0,440; lift xc 773× ≥ lift TEST 280×).
5. Warm-up trên cluster đích **không cộng thêm lợi ích** khi đã có đặc
   trưng bất biến → giữ được bài toán zero-shot, không cần dữ liệu cluster
   đích trước khi triển khai.
*(Nguồn: `ops-journal.md:788-793`.)*

**Áp dụng V3 vào pipeline chính thức** → 24 cột, masking 50% — kết quả cuối
cùng đã trình bày ở 3.4.2 (TEST PR-AUC 0,4925/0,488 trung bình 3 seed; xc
PR-AUC 0,4899/0,440 trung bình 3 seed).

---

## Tổng kết chương 3

**Bảng kết quả chính thức cuối cùng** (seed=42 và trung bình 3 seed, cấu
hình 24 cột + masking p=0,5, ngưỡng p99 từ VAL-benign):

| Tập | ROC-AUC | PR-AUC (seed 42) | PR-AUC (TB 3 seed) | Recall (seed 42) | FPR (seed 42) |
|---|---|---|---|---|---|
| TEST (lab) | 0,9863 | 0,4925 | **0,488** | 0,6353 | 0,0064 |
| xc (cross-cluster) | 0,9894 | 0,4899 | **0,440** | 0,6989 | 0,0037 |

Cộng dồn lên tầng cửa sổ actor (5 phút): recall 0,8649 (TEST)/0,9231 (xc) @
p99. Cộng dồn lên tầng lần chạy: **100% số lần tấn công bị phát hiện** ở cả
hai tập, tại cả hai ngưỡng (3.4.2).

**Ba hạn chế thực nghiệm cần nêu rõ (không phải lỗi, nhưng ảnh hưởng đến độ
tin cậy khi diễn giải):**

1. **Ánh xạ `ua_class`/`user_class`** (đặc trưng bất biến, 3.4.4) được thiết
   kế **sau khi đã xem** UA/username thật của `xc` (ví dụ nhận ra `k3s*`
   thuộc control-plane) → `xc` không còn là tập held-out thuần cho riêng
   phần đặc trưng này; cần một cluster thứ ba (khác distro, chưa từng xem)
   để xác nhận tính tổng quát của chính cách thiết kế đặc trưng bất biến.
2. **`p=0,5`** (xác suất masking) được chọn trong {0,3; 0,5; 0,8} có nhìn
   kết quả trên `xc` trước, chưa được tune độc lập trên một tập không liên
   quan đến `xc`.
3. **`xc` chỉ có 186 sự kiện tấn công** → dao động giữa các seed lớn (sd
   PR-AUC 0,04–0,08) — chỉ các chênh lệch lớn (ví dụ xc PR-AUC 0,071→0,44 ở
   3.4.4) mới đủ tin cậy để kết luận; chênh lệch nhỏ giữa các biến thể
   V1/V3/V4 trên TEST nằm trong khoảng nhiễu tự nhiên giữa các seed.
*(Nguồn: `ops-journal.md:795-799`.)*

**Giới hạn của nguồn dữ liệu (nhắc lại, áp dụng cho mọi kết quả ở chương
này):** `nodes/proxy` chỉ ghi lại request tới proxy chứ không ghi hành động
thật của kubelet; truy cập thẳng kubelet cổng 10250, `docker exec` trên
node, hay tiến trình bên trong container **không bao giờ xuất hiện** trong
audit log — mọi recall/FPR ở chương này chỉ đo được trên các kỹ thuật tấn
công **có để lại dấu vết trong audit log Kubernetes**, không phải toàn bộ
không gian kỹ thuật tấn công có thể có trên một cụm K8s.
*(Nguồn: `phuong_an_thu_log.md:442-444`.)*
