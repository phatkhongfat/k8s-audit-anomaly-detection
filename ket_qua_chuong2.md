# Tài liệu tổng hợp số liệu — CHƯƠNG 2: Tích hợp học máy không giám sát vào giám sát audit logs

> Tài liệu này **không phải văn xuôi khoá luận**. Đây là bảng/số liệu/trích
> dẫn code đã được đối chiếu lại với nguồn (xem mục "Nguồn" ở cuối mỗi mục),
> dùng để tự viết lại theo văn phong riêng. Mọi số liệu đều có thể truy ngược
> về file + dòng cụ thể.
>
> Quy ước trích dẫn: `file.md:dòng` cho tài liệu, `file.py:dòng` cho code.

---

## 2.1. Cơ sở lựa chọn thuật toán

### 2.1.1. Ràng buộc của bài toán

- **Không có nhãn tấn công đa dạng khi triển khai thật.** Nhãn tấn công
  trong đề tài này có được **hoàn toàn nhờ tự mô phỏng tấn công có kiểm
  soát** (5 kịch bản S1–S5, chạy thủ công, ghi run-manifest) — không tồn
  tại sẵn trong audit log thật của một cụm K8s vận hành bình thường. Vì
  vậy bài toán phải đặt ra là **không giám sát** (unsupervised/semi-
  supervised trên benign): chỉ huấn luyện trên dữ liệu benign, tấn công chỉ
  dùng để **đánh giá**, không dùng để fit.
  *(Nguồn: `pipeline/fit_if.py:36-40` — `model.fit(X_train)` chỉ nhận
  `train_benign`; thiết kế gốc ở `phuong_an_thu_log.md:29-31`.)*

- **Lệch lớp cực đoan (extreme class imbalance).** Tỉ lệ tấn công/tổng số
  dòng:
  | Tập | Tổng số dòng | Số dòng tấn công (`attack`+`attack_derived`) | Tỉ lệ |
  |---|---|---|---|
  | TEST (lab, 01–05/12) | 305.203 | 532 | **0,174%** |
  | xc (cross-cluster, 07–11/12) | 326.603 | 186 | **0,057%** |

  *(Nguồn: `ops-journal.md:534`, `ops-journal.md:543-544`.)* Đây là lý do
  chính phải dùng thêm PR-AUC bên cạnh ROC-AUC (xem 2.4.3), và lý do chọn
  ngưỡng cảnh báo theo percentile của **điểm benign** (không dùng F1/accuracy
  trực tiếp vì lớp dương quá hiếm).

- **Ràng buộc tài nguyên hạ tầng thu thập.** Toàn bộ pipeline thu log chạy
  trên **1 VPS Ubuntu 8GB RAM** (không GPU, không cụm riêng cho ML), ước
  tính RAM cho cluster `lab` (kind, 1 control-plane + 2 worker + app demo +
  7 persona) khoảng 3–4GB, còn dư khoảng 4GB *(nguồn:
  `phuong_an_thu_log.md:78-94`, bảng RAM mục 2.1)*. Ràng buộc này loại trực
  tiếp các giải pháp cần hạ tầng giám sát riêng (ELK, Prometheus, Argo —
  xem `phuong_an_thu_log.md:94`: "Không dùng Prometheus, ELK hay Argo").

- **Ràng buộc nhân–quả / real-time.** Mọi đặc trưng tầng cửa sổ (2.3.3)
  chỉ được phép nhìn **quá khứ và hiện tại** của chính actor đó, không nhìn
  tương lai — để khớp với một detector chạy thời gian thực trong vận hành
  thật, chứ không phải một phân tích hồi cứu toàn cục.
  *(Nguồn: `pipeline/build_features.py:7-9` — "chi dung du lieu
  TRUOC/toi thoi diem hien tai, khong nhin tuong lai"; cách hiện thực ở
  `pipeline/build_features.py:130-144` dùng `np.searchsorted` trên
  timestamp đã sort tăng dần, chỉ lấy cửa sổ `[t-60s, t]`.)*

- **Giới hạn nguồn dữ liệu (audit log không phải nguồn toàn vẹn).** Một số
  kỹ thuật tấn công **không bao giờ xuất hiện** trong audit log dù hệ
  thống phát hiện có hoàn hảo đến đâu: truy cập trực tiếp kubelet cổng
  10250, `docker exec` trên node, hay request `nodes/proxy` (audit chỉ
  thấy request tới proxy, không thấy hành động thật kubelet thực hiện).
  *(Nguồn: `phuong_an_thu_log.md:442-444`.)* Đây là giới hạn của **nguồn dữ
  liệu**, cần nêu rõ để không quy kết nhầm thành hạn chế của mô hình.

### 2.1.2. Tiêu chí lựa chọn thuật toán

- **Đối chiếu tài liệu đã đọc (bảng tổng hợp [1]–[12] ở
  `phuong_an_thu_log.md:38-51`):**
  - [6] Malak & Mohamed (ITC-Egypt 2026) dùng **Isolation Forest hai tầng**
    (toàn cục rồi theo từng người dùng) trên 1,94 triệu event CloudTrail,
    Precision@100 = 76% — củng cố việc IF phù hợp với log hành vi actor,
    và gợi ý hướng tổng hợp theo actor (→ 2.4.2).
  - [7] Pamungkas & Sutopo (Rabit 2026) cho thấy đặc trưng ngữ cảnh (API
    hiếm, IP lạ, giờ bất thường, đột biến hoạt động) nâng tỉ lệ phát hiện
    của IF từ 4,62% lên 85,62% — lý do đề tài đầu tư vào đặc trưng tầng
    cửa sổ (2.3.3) thay vì chỉ dùng đặc trưng tầng sự kiện thô.
  - *(Nguồn đầy đủ: `phuong_an_thu_log.md:38-51`.)*

- **Vì sao không chọn OC-SVM / LOF / Autoencoder:** với quy mô
  ~256.000 dòng TRAIN-benign (`ops-journal.md:529-531`), One-Class SVM và
  LOF có độ phức tạp gần bậc hai theo số mẫu (kernel/khoảng cách từng cặp),
  không khả thi trên VPS 8GB không GPU; Autoencoder cần nhiều dữ liệu hơn
  và công sức tune kiến trúc/siêu tham số hơn để ổn định trên dữ liệu
  categorical hỗn hợp. Isolation Forest (`sklearn.ensemble.IsolationForest`)
  có độ phức tạp trung bình gần tuyến tính (`O(n log n)` khi xây rừng), chỉ
  có vài siêu tham số (`n_estimators`, `contamination`), và cho điểm bất
  thường liên tục qua `score_samples` — dễ hiệu chỉnh ngưỡng theo percentile
  (2.4.1) hơn là một quyết định nhị phân cứng.
- **`contamination="auto"`:** không cần biết trước tỉ lệ tấn công thật (vốn
  không biết được khi triển khai thật — xem 2.1.1), ngưỡng được xác định
  **riêng, sau khi fit**, từ percentile điểm trên VAL-benign (2.4.1), tách
  biệt hoàn toàn khỏi bước fit mô hình.
  *(Nguồn: `pipeline/fit_if.py:43` — `IsolationForest(n_estimators=200,
  contamination="auto", random_state=SEED, n_jobs=-1)`.)*

---

## 2.2. Thiết kế kiến trúc hệ thống

### 2.2.1. Kiến trúc tổng thể

Sơ đồ hạ tầng thu thập (dựng lại từ mô tả gốc ở `phuong_an_thu_log.md:62-76`). Các thành phần theo thứ tự luồng dữ liệu: (1) persona benign gọi API từ mạng `lab-users`; (2) container tấn công gọi API từ mạng `lab-ext`; (3) apiserver ghi `audit.log` vào `/srv/k8s-audit/`; (4) cron trên VPS nén + sha256 (1h), health/metrics (5'), canary (5'); (5) laptop kéo dữ liệu qua SSH (scp/rsync hằng ngày, tunnel 6443 để quản trị); (6) `parser/parse_audit.py`; (7) `pipeline/label_and_split.py`; (8) `pipeline/build_features.py`; (9) `pipeline/fit_if.py`; (10) `pipeline/experiments/window_alert_eval.py`.

```
┌──────────────────────────── VPS Ubuntu (8 GB) ─────────────────────────────┐
│ Docker                                                                      │
│  ┌─ kind cluster "lab" ─────────────────────────────────────────────┐       │
│  │ lab-control-plane (apiserver+etcd+cm+sched)  ── audit.log ──┐    │       │
│  │ lab-worker, lab-worker2 (app demo, CronJob, bot SA)          │    │       │
│  └──────────────────────────────────────────────────────────────┼───┘       │
│   mạng lab-users 10.77.0.0/24: p-alice .11, p-bob .12, p-carol .13, …        │
│   mạng lab-ext   10.88.0.0/24: container tấn công "từ ngoài"                │
│  /srv/k8s-audit/{policy,logs,archive,runs,health,kc,scripts}  ◄─────────────┘│
│  cron: nén+sha256 (1h) · health+metrics (5') · canary (5')                   │
└──────────────── SSH (key-only) ─────────────────────────────────────────────┘
          ▲ kéo dữ liệu hằng ngày (scp/rsync) + tunnel 6443 để quản trị
   Laptop: data/raw → parse → Parquet → feature → Isolation Forest
```

Cluster thứ hai (`xc`, k3d/k3s) dựng **sau khi dừng `lab`** để đo khả năng
tổng quát hoá sang hạ tầng khác (cross-cluster), dùng chung audit policy đã
đóng băng. *(Nguồn: `phuong_an_thu_log.md:272`, `README.md:145-153`.)*

### 2.2.2. Các thành phần chính của hệ thống

Cấu trúc thư mục mã nguồn (`README.md:13-22`):

| Thư mục | Vai trò |
|---|---|
| `scripts/` | Bootstrap VPS, tạo cluster kind/k3d, audit policy, cron (archive + health-check), pull-logs |
| `personas/` | RBAC, Dockerfile persona-runner, `personas.yaml`, `run_persona.py`, demo-app, canary, certs |
| `attacks/` | Dockerfile attack-runner, `common.py` (RunManifest), `s1..s5_*.py`, `run-scenario.sh` |
| `parser/` | `parse_audit.py` (JSONL/zst → events.parquet), `label_events.py` (gán nhãn + chia 70/15/15 — chỉ dùng cho `scratch-if/`, KHÔNG dùng cho kết quả chính thức) |
| `scratch-if/` | Thử nghiệm feasibility ban đầu, chia ngẫu nhiên — **không dùng cho số liệu khoá luận** |
| `pipeline/` | **Pipeline chính thức khoá luận** (xem danh sách script dưới) |

5 script của pipeline chính thức, theo đúng thứ tự chạy (`README.md:162-169`):

1. `pipeline/parse_audit.py` — parse JSONL/zst → `events_{lab,xc}.parquet` (dùng chung `parser/parse_audit.py`).
2. `pipeline/label_and_split.py` — gán nhãn từ run-manifest + chia **theo đúng mốc lịch** (không random) → `dataset_{train,val,test,xc}.parquet`.
3. `pipeline/build_features.py` — trích đặc trưng tầng sự kiện + tầng cửa sổ actor + đặc trưng bất biến cluster → `features_{train,val,test,xc}.parquet` (24 cột).
4. `pipeline/fit_if.py` — fit Isolation Forest trên TRAIN-benign (có feature masking), xác định ngưỡng từ VAL-benign, báo cáo AUC/recall/FPR trên TEST và xc (tầng **sự kiện**).
5. `pipeline/experiments/window_alert_eval.py` — **script mới trong đề tài này**, refit đúng tham số của (4), tổng hợp cảnh báo theo **cửa sổ actor** và theo **lần chạy tấn công** (tầng gộp — mục 2.4.2).

### 2.2.3. Luồng xử lý dữ liệu

```
audit.log (apiserver) → archive (zstd + sha256, mỗi giờ) → pull về laptop (hằng ngày)
   → parse_audit.py (dedup theo auditID, chuẩn hoá trường)        [2.3.1]
   → label_and_split.py (gán attack/attack_derived/benign từ run-manifest;
                          chia TRAIN/VAL/TEST/xc theo mốc thời gian)
   → build_features.py (đặc trưng tầng sự kiện + tầng cửa sổ actor
                         + đặc trưng bất biến cluster)             [2.3.2, 2.3.3]
   → fit_if.py (fit IsolationForest trên TRAIN-benign, ngưỡng từ VAL-benign,
                đánh giá tầng sự kiện trên TEST/xc)                [2.4.1]
   → window_alert_eval.py (gộp điểm/dự đoán theo cửa sổ actor 5 phút
                            và theo lần chạy, đánh giá trên TEST/xc) [2.4.2]
```

Điểm quan trọng: **chia tập luôn theo thời gian** (train → val → test →
xc), không xáo trộn ngẫu nhiên, vì các event gần nhau rất giống nhau và sẽ
làm kết quả đẹp giả tạo. *(Nguồn: `phuong_an_thu_log.md:377`.)* Mốc lịch cụ
thể dùng để chia, xem bảng ở 2.4.3.

---

## 2.3. Xây dựng mô-đun trích xuất đặc trưng

### 2.3.1. Chuẩn hóa bản ghi

**Quy tắc khử trùng (dedup) theo `auditID`:**
- Mỗi `auditID` chỉ giữ 1 event, ưu tiên stage theo thứ tự
  `ResponseComplete` > `Panic` > `ResponseStarted`.
- Request chạy lâu (watch, exec) có thể phát sinh cả `ResponseStarted` lẫn
  `ResponseComplete`: giữ nội dung của `ResponseComplete` nhưng lấy thời
  điểm của `ResponseStarted`.
*(Nguồn: `phuong_an_thu_log.md:338-340`; hiện thực tham khảo ở
`phuong_an_thu_log.md:369-373`: `best[k] = ev` chỉ ghi đè khi
`ev["stage"] in ("ResponseComplete", "Panic")`.)*

**Các nhóm trường được giữ lại sau chuẩn hoá** (`phuong_an_thu_log.md:344-350`):

| Nhóm | Trường |
|---|---|
| Định danh & thời gian | `auditID`, `requestReceivedTimestamp`, `stageTimestamp` (UTC), `stage` |
| Chủ thể | `user.username`, `user.groups`, `impersonatedUser`, `sourceIPs[0]`, `userAgent` (chỉ giữ họ công cụ: `kubectl`/`python`, bỏ chuỗi đầy đủ) |
| Hành động | `verb`, `objectRef.{apiGroup,resource,subresource,namespace,name}`, `requestURI` đã chuẩn hoá; tách `command` nếu là `exec` |
| Kết quả | `responseStatus.code`, `annotations["authorization.k8s.io/decision"]`, `annotations["authorization.k8s.io/reason"]`, `pod-security.kubernetes.io/audit-violations` |
| Body (mức Request) | Pod/workload: `hostNetwork`, `hostPID`, `hostIPC`, `containers[].securityContext.{privileged, allowPrivilegeEscalation, capabilities.add}`, `volumes[].hostPath.path`, `serviceAccountName`, `image`, `nodeName`. RBAC: `roleRef.name`, `rules[]` có `*` hay không, `subjects[]`. TokenRequest: `spec.expirationSeconds`. CSR: `signerName`, subject CN/O |

Lý do chỉ ghi Request (không RequestResponse toàn bộ như K8NTEXT [1]):
secret/configmap chỉ ghi Metadata nên **không chứa bí mật**; body chỉ cần
cho thao tác tạo/sửa Pod/workload/RBAC/CSR/TokenRequest để thấy được
`privileged`/`hostPath`. *(Nguồn: `phuong_an_thu_log.md:10-14`,
`phuong_an_thu_log.md:42` — đối chiếu KubeFence [3].)*

**Quy mô dữ liệu thô sau parse** (`ops-journal.md:523-525`):
- lab: 1.209.226 dòng thô → **805.219 event duy nhất** (24/11 08:59Z – 07/12 12:50Z).
- xc: 498.641 dòng thô → **326.639 event duy nhất** (07/12 12:50Z – 11/12 10:03Z).

### 2.3.2. Đặc trưng tầng sự kiện

Nguồn: `pipeline/build_features.py:23-30, 40-109, 183-188`. Tổng **19
cột** tầng sự kiện (không tính 5 cột tầng cửa sổ ở 2.3.3):

- **8 cột categorical code** (vocab học **chỉ từ TRAIN-benign**, giá trị
  chưa thấy → mã hoá `-1`): `verb_code`, `object_group_code`,
  `object_resource_code`, `object_namespace_code`, `authz_decision_code`,
  `username_code`, `user_agent_code`, `source_ip_code`.
  *(`pipeline/build_features.py:23-24, 172-175`.)*
- **1 cờ nhị phân:** `rbac_has_wildcard_flag`.
  *(`pipeline/build_features.py:25, 176-178`.)*
- **1 cờ hợp nhất:** `pod_security_risk_flag` = OR logic của 4 cột
  `pod_privileged`/`pod_host_pid`/`pod_host_network`/`pod_host_path_volume`
  — 4 cột này có **Pearson r = 1,000** với nhau trên toàn bộ dữ liệu (benign
  lẫn attack), nên hợp nhất để tránh loãng tín hiệu khi IsolationForest lấy
  mẫu ngẫu nhiên tập con feature ở mỗi lần split cây.
  *(`pipeline/build_features.py:26-30, 179-183`; phát hiện + quyết định ở
  `ops-journal.md:695-700`.)*
- **1 cột:** `has_csr` = có `csr_usages` hay không.
  *(`pipeline/build_features.py:184`.)*
- **1 cột:** `response_code` (numeric). *(`pipeline/build_features.py:185`.)*
- **2 cột thời gian:** `hour`, `dow` (ngày trong tuần).
  *(`pipeline/build_features.py:186-187`.)*
- **5 cột đặc trưng bất biến theo cluster** (thêm sau khi phát hiện
  generalization gap — xem 2.4.1): `ua_class` (kubectl/control-plane/
  node-agent/khác), `ua_suffix` (informer/serviceaccount/component),
  `user_class` (user/SA/node/system/anonymous), `sa_ns_class` (SA thuộc
  `kube-system` hay namespace khác), `ip_class` (loopback/private/public) —
  tất cả dùng **vocab đóng**, không phụ thuộc giá trị cụ thể của một
  cluster, nên giữ ý nghĩa khi chuyển từ `lab` sang `xc`.
  *(`pipeline/build_features.py:40-109`; lý do kỹ thuật đầy đủ ở
  `ops-journal.md:765-793`.)*

**Tỉ lệ "unseen" (đo generalization sang hạ tầng khác)** đo trên bản 17 cột
đầu tiên (cùng 8 categorical vocab, không đổi qua các bản sau):
`source_ip` 100% unseen trên xc (vs ~0% trên TEST cùng cluster `lab`),
`user_agent` 97,69%, `username` 26,85%, `object_group`/`object_resource`
khoảng 14–16%. *(Nguồn: `ops-journal.md:550-555`.)* Đây chính là bằng
chứng định lượng cho generalization gap xử lý ở 2.4.1.

### 2.3.3. Đặc trưng tầng cửa sổ actor

5 cột, tính **nhân–quả** (chỉ nhìn quá khứ/hiện tại), nhóm theo
`username` (điền `NaN` → `"ANONYMOUS"` trước khi group, vì
`pandas.groupby` bỏ qua key `NaN` — xem bugfix dưới), tính **riêng trong
từng split** (train/val/test/xc), không rò rỉ qua ranh giới thời gian:

| Cột | Cửa sổ | Ý nghĩa |
|---|---|---|
| `req_rate_60s` | 60 giây gần nhất (theo thời gian) | Số request của chính identity này, gồm dòng hiện tại |
| `err_rate_60s` | 60 giây gần nhất | Tỉ lệ `response_code ≥ 400` trong cùng cửa sổ |
| `distinct_resource_last20` | 20 request gần nhất (theo vị trí) | Số `object_resource` khác nhau |
| `distinct_verb_last20` | 20 request gần nhất | Số `verb` khác nhau |
| `distinct_ns_last20` | 20 request gần nhất | Số `object_namespace` khác nhau |

*(Nguồn: `pipeline/build_features.py:32-33, 112-167`.)* Cửa sổ "20 request
gần nhất" dùng **vị trí** chứ không phải thời gian thực, để tránh chi phí
tính rolling-theo-thời-gian cao cho các service-account tần suất rất lớn
(ví dụ `system:apiserver` ~100.000 dòng/TRAIN).
*(Nguồn: `ops-journal.md:641`.)*

**Lý do thêm nhóm đặc trưng này:** bắt các mẫu "quét" liên tục (ví dụ
s1-api-discovery — nhiều `list` trên nhiều resource liên tiếp) mà **từng
request riêng lẻ nhìn giống bình thường**. *(Nguồn: `README.md:171-177`.)*

**Bugfix groupby-NaN:** `dataset_xc.parquet` có đúng **23 dòng benign**
(request ẩn danh) với `username=None`; `df.groupby("username")` mặc định
bỏ qua các dòng này → 5 cột cửa sổ bị `NaN`. Sửa bằng
`df["username"].fillna("ANONYMOUS")` trước khi group; xác nhận sau fix:
0 `NaN` ở mọi cột feature, mọi split. *(Nguồn: `ops-journal.md:686-693`.)*

**Tương quan tuyến tính với nhãn `attack` (Pearson/point-biserial, trên
TEST+xc, xếp theo |r|):** `authz_decision_code` **-0,481** (mạnh nhất),
`response_code` **+0,297**, `err_rate_60s` **+0,296**, `has_csr` +0,158,
`distinct_verb_last20` +0,078, `user_agent_code` +0,077,
`rbac_has_wildcard_flag` +0,070, `pod_security_risk_flag` +0,061,
`verb_code` -0,033, `object_namespace_code` +0,027,
`distinct_ns_last20` +0,026, `distinct_resource_last20` -0,018 — nhóm còn
lại gần-zero (|r|<0,01): `dow`, `username_code`, `object_resource_code`,
`source_ip_code`, **`req_rate_60s`**, `object_group_code`, `hour`.
*(Nguồn: `ops-journal.md:702-713`.)*

**Điểm cần nêu khi viết (nghịch lý thú vị):** `req_rate_60s` gần như
không tương quan tuyến tính với nhãn (|r|<0,01) dù là feature **chủ lực**
của cải thiện PR-AUC ở vòng thêm đặc trưng cửa sổ (xem 2.4.1) — tín hiệu
của nó không nằm ở tương quan tuyến tính trực tiếp mà ở việc **thay đổi
phân phối theo từng identity**, được Isolation Forest khai thác qua phân
vùng cây (axis-aligned splits), không qua tương quan tuyến tính toàn cục.
Vì vậy một ablation thử bỏ các cột tương quan gần-zero (`hour`, `dow`,
`object_group_code`, `source_ip_code`, `object_resource_code`,
`username_code`, còn 13 cột) **không được áp dụng**: PR-AUC TEST giảm
mạnh (0,4357 → 0,2687) dù xc có vẻ tốt hơn — kết quả trái chiều giữa hai
tập, bị bác theo đúng nguyên tắc "không giữ thay đổi chỉ tốt trên một tập".
*(Nguồn: `ops-journal.md:737-753`.)*

---

## 2.4. Tích hợp Isolation Forest

### 2.4.1. Huấn luyện mô hình và xác định ngưỡng cảnh báo

**Tham số chính thức** (`pipeline/fit_if.py:12-14, 24-40, 43-44`):

```python
SEED = 42
MASK_P = 0.5
MASK_COLS = ["source_ip_code", "user_agent_code", "username_code"]
...
model = IsolationForest(n_estimators=200, contamination="auto",
                         random_state=SEED, n_jobs=-1)
model.fit(X_train)          # chỉ TRAIN-benign, sau feature masking
```

- **Fit chỉ trên benign của TRAIN** (256.194 dòng — xem mốc lịch ở 2.4.3).
- **Feature masking** khi train: với **50%** các dòng benign-TRAIN (chọn
  ngẫu nhiên, `rng = np.random.default_rng(42)`), đặt đồng thời cả 3 cột
  mã định danh `source_ip_code`/`user_agent_code`/`username_code` về
  `-1` ("unseen") — mô phỏng tình huống identity lạ ngay trong lúc train,
  để model không học cách coi "mã định danh unseen = bất thường" một cách
  tuyệt đối (nguyên nhân chính của generalization gap — xem dưới). VAL/
  TEST/xc **không bị mask**. *(`pipeline/fit_if.py:30-35`.)*
- **Ngưỡng cảnh báo** lấy từ percentile điểm bất thường
  (`score = -model.score_samples(X)`) trên **VAL-benign** (61.435 dòng,
  100% benign — `ops-journal.md:532-533`): `p99` (≈ FPR mục tiêu 1%) và
  `p95` (≈ FPR mục tiêu 5%). *(`pipeline/fit_if.py:48-50`.)*

**Vì sao cần feature masking + đặc trưng bất biến (lý do kỹ thuật):**
- Chẩn đoán phân phối (KS) giữa benign-TRAIN và benign của cluster khác
  cho thấy 3 cột mã định danh (`source_ip_code`, `user_agent_code`,
  `username_code`) lệch rất mạnh giữa hai hạ tầng, trong khi cùng một
  cluster thì gần như không lệch — đây là nguyên nhân chính của
  **generalization gap**: model học "mã định danh lạ = bất thường" một
  cách tuyệt đối, nên khi đổi hạ tầng, phần lớn benign mới bị coi là bất
  thường trong khi attack (dùng lại identity/công cụ quen thuộc) lại trông
  "bình thường". Số liệu KS cụ thể và bảng so sánh các biến thể (giữ/bỏ 3
  cột mã, có/không masking, có/không đặc trưng bất biến) đã đo thực
  nghiệm — xem **Chương 3, mục 3.4.4**.
- Giải pháp thiết kế: (a) thêm 5 cột **đặc trưng bất biến cluster** (2.3.2)
  dùng vocab đóng, không phụ thuộc giá trị cụ thể của một cluster; (b)
  **feature masking** khi train — với một tỉ lệ dòng benign-TRAIN được
  chọn ngẫu nhiên, đặt cả 3 cột mã định danh về "unseen" ngay trong lúc
  train, để model không tuyệt đối hoá "mã định danh lạ = bất thường".
  *(`pipeline/fit_if.py:30-35`.)*
- Biến thể chính thức được chọn (gọi "V3" ở Chương 3): **giữ cả 5 cột bất
  biến lẫn 3 cột mã định danh gốc, cộng với masking `p=0,5`** — tổ hợp duy
  nhất cải thiện đồng thời cả hai tập đánh giá trong số các biến thể đã
  thử (chỉ bất biến, chỉ masking, masking ở các tỉ lệ khác, có/không
  warm-up). Lý do loại từng biến thể còn lại và bảng số liệu đầy đủ — xem
  **Chương 3, mục 3.4.4**.

**Áp dụng vào pipeline chính thức** → feature set 24 cột
(`pipeline/build_features.py`), masking `p=0,5` trong `pipeline/fit_if.py`.
Kết quả đo được (ROC-AUC/PR-AUC/recall/FPR trên TEST và xc, cả seed đơn lẫn
trung bình 3 seed) và breakdown theo từng kịch bản S1–S5 — xem **Chương 3,
mục 3.4.2 và 3.4.3**.

### 2.4.2. Tổng hợp cảnh báo theo cửa sổ actor

**Khoảng trống trước đề tài này:** thiết kế đã có ở
`phuong_an_thu_log.md:499-503` (mục 8.3): cửa sổ cố định theo actor, dương
nếu chứa ≥1 event `attack`; một lần "nổ" được tính là phát hiện nếu ≥1 cửa
sổ hoặc event của nó vượt ngưỡng — nhưng **chưa có script nào chạy ra số
liệu thật**. Script `pipeline/experiments/window_alert_eval.py` (viết
trong đề tài này, không sửa `fit_if.py`/`build_features.py`) lấp khoảng
trống này:

- Refit **đúng tham số chính thức** của `fit_if.py` (200 cây, seed=42,
  masking 50%×3 cột) để đảm bảo số liệu nhất quán với 2.4.1.
- **Cửa sổ actor:** cố định **5 phút**, không chồng lấn, theo từng
  `username` (điền `NaN`→`"ANONYMOUS"`). Cửa sổ dương nếu chứa ≥1 dòng
  `label != benign`; cửa sổ bị gắn cờ nếu chứa ≥1 dòng có điểm vượt
  ngưỡng.
- **Lần chạy (run-level):** nhóm theo `attack_run_id`; một lần chạy được
  tính là **phát hiện** nếu ≥1 dòng của nó có điểm vượt ngưỡng, báo cáo
  theo từng `attack_scenario`.
- **Kiểm tra bắt buộc trước khi tin số liệu mới:** số liệu **tầng sự
  kiện** mà script này tự tính phải khớp **chính xác** với kết quả chính
  thức ở 2.4.1 — xác nhận refit đúng logic `fit_if.py` trước khi dùng số
  liệu tầng cửa sổ/lần chạy.

Kết quả đo được (recall/FPR theo cả ba tầng — sự kiện, cửa sổ actor, lần
chạy — tách theo từng kịch bản, trên cả TEST và xc) cùng những điểm cần
lưu ý khi diễn giải (đánh đổi recall lấy FPR khi gộp theo cửa sổ, và giới
hạn của recall thuần ở tầng lần-chạy, vốn không có khái niệm FPR) — xem
**Chương 3, mục 3.4.2**.

### 2.4.3. Phương pháp đánh giá

**Chia TRAIN/VAL/TEST/xc theo mốc thời gian** (không ngẫu nhiên): dữ liệu
mỗi cluster được cắt tuần tự theo trục thời gian thành các đoạn liên
tiếp — TRAIN (chỉ benign, dùng để fit) → VAL (100% benign, dùng để chọn
ngưỡng) → TEST (benign+attack, đánh giá cùng cluster) → xc (cluster khác,
đánh giá cross-cluster); có một đoạn "buffer" bị loại bỏ giữa TEST và lúc
dừng cluster `lab` để tránh rò rỉ biên giữa hai đoạn liền kề. Mốc lịch cụ
thể theo đề cương gốc ở `phuong_an_thu_log.md:525-536` (bỏ 6 giờ burn-in
đầu TRAIN). Số dòng/số lần tấn công thật của từng đoạn sau khi gán nhãn —
xem **Chương 3, mục 3.2.2**.

- **Lý do chia theo thời gian, không random:** event gần nhau rất giống
  nhau (cùng actor, cùng phiên làm việc) — chia ngẫu nhiên sẽ làm rò rỉ
  thông tin giữa train/test và thổi phồng kết quả giả tạo.
  *(Nguồn: `phuong_an_thu_log.md:377`.)*
- **Lý do dùng PR-AUC bên cạnh ROC-AUC:** lệch lớp cực đoan (0,174% ở
  TEST, 0,057% ở xc — xem 2.1.1) khiến ROC-AUC dễ cho điểm cao ngay cả khi
  mô hình kém, vì phần lớn trục FPR ứng với rất nhiều điểm âm; PR-AUC nhạy
  hơn với khả năng xếp hạng đúng trong số ít điểm dương.
- **`xc` là một trục đánh giá riêng, không chỉ "test thêm":** mục tiêu là
  đo **generalization gap** khi chuyển hạ tầng (kind→k3d, toàn bộ
  IP/service-account đổi khác hoàn toàn) — không phải một tập test cùng
  phân phối. Lý do kỹ thuật ở 2.4.1; số liệu đo gap và cách giảm gap — xem
  Chương 3 §3.4.4.
- **Hai cách tính "dương" khi báo cáo** (tuỳ chọn thiết kế gốc, có thể nêu
  khi viết): (a) chỉ tính `attack` là dương; (b) tính cả `attack ∪
  attack_derived` là dương. Pipeline chính thức dùng cách (b)
  (`label != "benign"` — `pipeline/fit_if.py:...`, xem `eval_split`).
  *(Nguồn thiết kế: `phuong_an_thu_log.md:497`.)*
- **Breakdown bắt buộc theo `attack_scenario` (s1–s5)** ở cả ba tầng
  (event, cửa sổ actor, lần chạy), trên cả TEST và xc, để không che giấu
  việc một kịch bản (ví dụ s1-api-discovery, vốn khó nhất do chính
  identity `ci-deployer` có tiền lệ benign giống attack — xem
  `ops-journal.md:646-654`) có thể kéo điểm trung bình lên dù recall riêng
  kịch bản đó thấp hơn hẳn. Số liệu breakdown — xem Chương 3 §3.4.2.

---

## Tổng kết chương 2

Chương này trình bày cơ sở lựa chọn Isolation Forest (2.1), kiến trúc hệ
thống thu thập và xử lý audit log (2.2), thiết kế mô-đun trích xuất đặc
trưng ở cả tầng sự kiện và tầng cửa sổ actor (2.3), và cách tích hợp
Isolation Forest — tham số huấn luyện, cơ chế chống generalization gap
(đặc trưng bất biến + feature masking), cơ chế tổng hợp cảnh báo theo cửa
sổ actor/lần chạy, và phương pháp đánh giá (2.4). Đây là phần **thiết kế
và phương pháp**; toàn bộ số liệu đo được khi chạy thực nghiệm trên dữ
liệu thật — kết quả theo từng kịch bản tấn công, ảnh hưởng của từng nhóm
đặc trưng, kết quả cross-cluster, và các hạn chế rút ra từ số liệu — được
trình bày trong **Chương 3: Thực nghiệm**.
