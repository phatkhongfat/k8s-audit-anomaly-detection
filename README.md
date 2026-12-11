# K8s Audit Log Dataset cho Isolation Forest

Toolkit dựng một cụm Kubernetes (kind) trên một VPS 8GB RAM, mô phỏng 8
persona benign (hành vi Poisson theo giờ hành chính UTC+7 + hard negatives)
và 5 kịch bản tấn công thủ công (không dùng Stratus Red Team, để tránh rò
nhãn qua userAgent/tên object), rồi thu thập + gán nhãn audit log phục vụ
huấn luyện Isolation Forest phát hiện bất thường.

Toàn bộ thiết kế (lý do chọn tham số, lịch chạy, checklist vận hành) nằm ở
[`phuong_an_thu_log.md`](phuong_an_thu_log.md) — README này chỉ là **thứ tự
lệnh thực thi** cho toolkit đã viết.

## Cấu trúc thư mục

```
scripts/     bootstrap VPS, tạo cluster kind/k3d, audit policy, cron (archive + health-check), pull-logs (laptop)
personas/    RBAC, Dockerfile persona-runner, personas.yaml, run_persona.py, demo-app, canary, certs, deploy-personas.sh
attacks/     Dockerfile attack-runner, common.py (RunManifest), s1..s5_*.py, run-scenario.sh
parser/      parse_audit.py (JSONL/zst -> events.parquet), label_events.py (gán nhãn + chia train/val/test)
scratch-if/  thử nghiệm feasibility ban đầu (chia 70/15/15 ngẫu nhiên, KHÔNG dùng cho kết quả khoá luận)
pipeline/    pipeline CHÍNH THỨC khoá luận — xem mục 10
```

## 0. Yêu cầu

- VPS Ubuntu, 8GB RAM, Docker đã cài sẵn.
- Dùng được tới khoảng 12/2026 (xem checklist ngày tháng ở mục 6 dưới).
- Laptop dùng để pull log cần `rsync`, `ssh` tới VPS qua alias (ví dụ
  `old-vps` trong `~/.ssh/config`), và Python 3.12 + `pip install -r
  parser/requirements.txt` để chạy parser.

## 1. Bootstrap VPS

```powershell
ssh old-vps
sudo bash scripts/00-vps-setup.sh
```

Tạo swap 4GB, giới hạn log Docker/journald, cài `kubectl` v1.31.2 + `kind`
v0.25.0 + `k3d` + `jq`/`zstd`, tạo `/srv/k8s-audit/{policy,logs,archive,runs,health,kc,scripts}`,
và chốt `audit-policy.yaml` v1.0 vào `/srv/k8s-audit/policy/` (ghi SHA256 vào
`CHANGELOG` — **không sửa file này sau khi đã bắt đầu thu dữ liệu thật**, vì
toàn bộ lý luận `level: Request` vs `Metadata` trong `parser/parse_audit.py`
dựa trên đúng nội dung đã chốt).

## 2. Dựng cluster kind

```powershell
cd scripts
bash 01-create-kind-cluster.sh
```

Tạo 2 mạng Docker (`lab-users` 10.77.0.0/24 cho persona + s1-s4,
`lab-ext` 10.88.0.0/24 cho s5), cluster `lab` (1 control-plane + 2 worker,
audit log mount vào `/srv/k8s-audit/logs/audit.log`), nối control-plane vào
cả 2 mạng với IP cố định (10.77.0.2 / 10.88.0.2 — bắt buộc để sourceIP trong
audit log ổn định và để kubeconfig trong container trỏ đúng). Nếu bước 4 báo
lỗi `extraArgs`, xoá cluster (`kind delete cluster --name lab`) và chạy lại
với `kind-lab-listform.yaml`.

## 3. Dựng persona benign + demo-app + canary

```powershell
cd personas
bash deploy-personas.sh
```

Apply RBAC + demo-app + backup cronjob, canary (dùng bởi `health-check.sh`),
tạo kubeconfig X.509 cho alice/bob/carol (ký bằng CA của cluster, hết hạn 60
ngày) + kubeconfig token cho ci-deployer (90 ngày), build image
`persona-runner`, chạy 4 container persona (`alice-dev`, `bob-ops`,
`carol-sre`, `ci-deployer`) trên `lab-users` với IP cố định. `dave-intern`
**không** bật tới khi hệ thống tới ngày `2026-12-02` (UTC+7) — script tự
kiểm tra ngày và idempotent, chạy lại sau mốc đó để bật dave mà không ảnh
hưởng 4 persona kia.

Theo dõi: `docker logs -f persona-alice-dev`. Log hành động riêng của mỗi
persona (không phải audit log của apiserver) nằm ở
`/srv/k8s-audit/runs/benign/<persona>.jsonl`.

## 4. Cài cron thu + kiểm tra sức khoẻ

```powershell
sudo bash scripts/install-cron.sh
```

Cài 2 job cho root: `archive.sh` (nén `.zst` + checksum + xoá file gốc đã
xoay, mỗi giờ) và `health-check.sh` (ghi CSV: audit_error/audit_event từ
`/metrics`, canary, RAM, disk, docker, node NotReady, NTP — mỗi 5 phút).

## 5. Thu baseline + mô phỏng tấn công

Để persona chạy một khoảng thời gian (theo lịch mục 10 của
`phuong_an_thu_log.md`) trước khi tấn công, để có baseline benign đủ dài.
Sau đó "nổ" từng kịch bản, rải ra nhiều ngày/giờ khác nhau (biến thể
timing/speed — xem docstring mỗi script để biết actor/MITRE ATT&CK ID):

```powershell
cd attacks
bash run-scenario.sh s1              # API/resource discovery (T1613) — ci-deployer token rò rỉ
bash run-scenario.sh s2              # Credential access (T1552.007/T1548.005)
bash run-scenario.sh s3              # Exec vào container để trinh sát (T1609)
bash run-scenario.sh s4              # Privileged DaemonSet thoát host (T1610/T1611)
bash run-scenario.sh s5              # Lạm dụng tài khoản hợp lệ bị đánh cắp + persistence (T1078.004/T1098), chạy ngoài giờ hành chính thật hoặc thêm --force
```

Mỗi lần "nổ" ghi một run-manifest YAML vào `/srv/k8s-audit/runs/meta/` (chứa
toàn bộ `auditID` phát sinh + object đã tạo + mốc thời gian
`detonate_start`/`detonate_end`/`cleanup_start`/`cleanup_end`) — đây là cơ sở
**duy nhất** để `label_events.py` gán nhãn, không bao giờ suy luận nhãn từ
nội dung hành vi.

## 6. Pull log về laptop

Chạy **trên laptop** (không phải trên VPS), hàng ngày:

```powershell
bash scripts/pull-logs.sh old-vps
```

Đồng bộ `archive/*.zst` (xác minh `SHA256SUMS`) và `runs/meta/*.yaml` (run-
manifest) về `~/k8s-audit-archive` và `~/k8s-audit-runs-meta` (đổi bằng biến
môi trường `LOCAL_DIR`/`LOCAL_META_DIR` nếu cần). Không xoá/sửa gì ở VPS.

## 7. Parse + gán nhãn

```powershell
python parser/parse_audit.py ~/k8s-audit-archive -o events.parquet
python parser/label_events.py events.parquet --meta-dir ~/k8s-audit-runs-meta --out-dir ./dataset
```

- `parse_audit.py`: đọc trực tiếp `.jsonl`/`.jsonl.zst` (không cần giải nén
  tay), dedup theo `auditID` (ưu tiên `ResponseComplete` > `Panic` >
  `ResponseStarted`), flatten identity/time/subject/action/result + các
  field request-body đáng chú ý (RBAC wildcard, pod/workload
  privileged/hostPID/hostNetwork/hostPath, TokenRequest, CSR) ra một file
  `events.parquet` duy nhất, chưa gán nhãn, chưa chia tập.
- `label_events.py`: đọc `events.parquet` + mọi run-manifest trong
  `--meta-dir`, gán `attack` (khớp `auditID`), `attack_derived` (object
  trong `objects_created` bị chạm trong khung `detonate_start..cleanup_end`
  của đúng run, chưa được gán `attack`), còn lại `benign`; rồi chia
  `train/val/test` **theo thời gian** (không xáo trộn, mặc định 70/15/15 —
  đổi bằng `--train`/`--val`) ra `dataset/dataset_{train,val,test}.parquet`.

## 8. (Tuỳ chọn) Cross-cluster với k3d

Tuần 3 của kế hoạch, kiểm tra model có generalize sang cluster khác không.
Nếu RAM eo hẹp, dừng `lab` trước:

```powershell
docker stop lab-control-plane lab-worker lab-worker2
bash scripts/02-create-k3d-cluster.sh
```

## 9. Pipeline chính thức khoá luận (sau khi đã pull đủ dữ liệu TRAIN/VAL/TEST/xc)

Khác với bước 7 (parser tổng quát, chia 70/15/15 ngẫu nhiên — chỉ dùng cho
feasibility ở `scratch-if/`), `pipeline/` chia **theo đúng mốc lịch** của
`phuong_an_thu_log.md` mục 11 (UTC+7→UTC, có bỏ 6h burn-in) và tách `xc` làm
tập cross-cluster riêng, không trộn vào train/val/test:

```powershell
cd pipeline
../.venv-if/Scripts/python.exe parse_audit.py ~/k8s-audit-archive -o events_lab.parquet       # (dùng chung parser/parse_audit.py)
../.venv-if/Scripts/python.exe parse_audit.py ~/k8s-audit-archive-k3d -o events_xc.parquet
../.venv-if/Scripts/python.exe label_and_split.py   # -> dataset_{train,val,test,xc}.parquet
../.venv-if/Scripts/python.exe build_features.py    # -> features_{train,val,test,xc}.parquet (24 cột: feature hành vi theo window + đặc trưng bất biến theo cluster)
../.venv-if/Scripts/python.exe fit_if.py             # fit trên TRAIN-benign, ngưỡng từ VAL, báo cáo AUC/recall/FPR trên TEST và xc
```

`build_features.py` ngoài feature theo từng request (categorical/bool/giờ)
còn tính thêm **feature hành vi theo window**, nhân-quả, nhóm theo
`username` (chỉ nhìn quá khứ/hiện tại — khớp với 1 detector chạy
real-time): `req_rate_60s`, `err_rate_60s` (60 giây gần nhất), và
`distinct_resource_last20` / `distinct_verb_last20` / `distinct_ns_last20`
(20 request gần nhất) — giúp bắt các mẫu "quét" liên tục (ví dụ
s1-api-discovery) mà từng request riêng lẻ nhìn giống bình thường.

4 cột `pod_privileged_flag`/`pod_host_pid_flag`/`pod_host_network_flag`/
`pod_host_path_volume_flag` trùng lặp tuyệt đối (Pearson r=1.000 với
nhau trên toàn bộ dữ liệu) đã được hợp nhất thành 1 cột
`pod_security_risk_flag` (OR logic); một bug groupby bỏ sót 23 dòng
`username=None` ở xc (khiến window feature của chúng bị NaN) cũng đã
được sửa (22 → 19 cột). Một ablation rút gọn xuống 13 cột theo tương quan
với nhãn đã được thử nhưng **không áp dụng** (PR-AUC giảm mạnh trên TEST) —
xem ops-journal mục "tiếp 3".

**Giảm gap generalization lab → xc (cấu hình hiện tại, 24 cột).** Ba cột mã
định danh `source_ip_code`/`user_agent_code`/`username_code` lệch hoàn toàn
giữa các cluster (KS 1.00/0.98/0.27), khiến benign xc bị chấm "lạ". Cấu hình
chính thức hiện tại:
- thêm 5 **đặc trưng bất biến theo cluster** (`ua_class`, `ua_suffix`,
  `user_class`, `sa_ns_class`, `ip_class` — vocab đóng, không phụ thuộc giá
  trị cụ thể của cluster) → 19 + 5 = **24 cột**;
- **feature masking** trong `fit_if.py`: khi train, đặt đồng thời 3 cột mã
  định danh về "unseen" (-1) ở 50% dòng benign (val/test/xc không bị che).

Kết quả (seed 42, ngưỡng p99): TEST PR-AUC 0.4925 / xc PR-AUC 0.4899 (so với
bản 19 cột: 0.4357 / 0.0662); xc FPR 0.0037, recall 0.699. Trung bình 3 seed
trong thí nghiệm: TEST 0.488, xc 0.440. Chi tiết, các biến thể đã bác (masking
đứng riêng, warm-up) và các hạn chế (ánh xạ UA/user thiết kế sau khi đã xem
xc, xc chỉ 186 attack nên dao động lớn) xem [`ops-journal.md`](ops-journal.md)
mục 2026-12-11 "tiếp 4"; script thí nghiệm ở
`pipeline/experiments/gap_experiments.py`.

## 10. Checklist bảo trì (ngày tháng quan trọng)

| Việc | Hạn | Lệnh gia hạn |
|---|---|---|
| Onboard dave-intern | từ 2026-12-02 (UTC+7) | chạy lại `personas/deploy-personas.sh` |
| Kubeconfig X.509 alice/bob/carol/dave | hết hạn sau 60 ngày | `bash personas/certs/gen-user-cert.sh <name> [org]` |
| Token ci-deployer / canary | hết hạn sau 90 ngày (2160h) | chạy lại bước tương ứng trong `deploy-personas.sh` / `canary/setup-canary.sh` |
| VPS khả dụng | tới khoảng 12/2026 | — |

Theo dõi sức khoẻ thu log: `/srv/k8s-audit/health/health.csv` (cảnh báo tự
in ra `health-check.log` khi audit lỗi, canary lỗi, RAM <1GB, disk >80%,
node NotReady).
