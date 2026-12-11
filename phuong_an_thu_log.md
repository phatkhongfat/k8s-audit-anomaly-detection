# Phương án thu thập Kubernetes Audit Log cho đề tài phát hiện bất thường bằng Isolation Forest

*Phiên bản 1.0 · 24/11/2026 · Hạ tầng: 1 VPS Ubuntu 8 GB RAM, dùng được đến khoảng đầu tháng 12/2026*

---

## 0. Tóm tắt khuyến nghị

1. **Cluster:** dùng **kind** (kubeadm trong Docker) với 1 control-plane và 2 worker trên VPS. kind vẫn là kubeadm nên khớp với đề cương và các bài K8NTEXT, KubeFence. Cụm này dùng khoảng 3–4 GB RAM, còn dư trên 3 GB. **k3d (k3s)** là cluster thứ hai cho phép thử cross-cluster.
2. **Audit policy:** dùng policy riêng, **không** ghi tất cả ở mức RequestResponse như K8NTEXT.
   - Mặc định ghi ở mức **Metadata**.
   - Ghi mức **Request** cho các thao tác cần đọc body: tạo/sửa Pod và workload (để thấy privileged/hostPath), RBAC, CSR, TokenRequest, SelfSubject*Review.
   - **Secret/ConfigMap chỉ ghi Metadata**, nên log không chứa bí mật.
   - **Giữ lại** các request discovery (`/api`, `/apis`, `/version`). Policy mẫu chính thức bỏ chúng đi, nhưng như vậy sẽ không phát hiện được kịch bản API discovery.
   - **Đóng băng** policy trước khi bắt đầu thu baseline.
3. **Thu log:**
   - API server tự xoay vòng file log.
   - Mỗi giờ một job nén file đã xoay bằng zstd và ghi sha256.
   - **Mỗi ngày kéo dữ liệu về laptop**, vì VPS sắp hết hạn.
   - Kiểm tra mất log bằng metric `apiserver_audit_error_total` và một **canary** gọi API đều đặn 12 lần mỗi giờ.
4. **Dữ liệu bình thường (benign):**
   - Giả lập 3 người dùng X.509 (dev, ops, sre) và 4 bot ServiceAccount (CI, GitOps, monitoring, backup).
   - Mỗi persona chạy trong container riêng với **IP nguồn cố định**.
   - Nhịp hoạt động theo giờ hành chính UTC+7 và có cả cuối tuần.
   - Có chủ ý đưa vào các hành vi lành tính trông giống tấn công ("hard negative"): exec để debug, đọc secret trong namespace của mình, `auth can-i`, cấp RBAC, duyệt CSR cho người mới.
5. **Dữ liệu tấn công:**
   - Có 5 kịch bản như trong đề cương. Thực hiện lại các kỹ thuật của **Stratus Red Team** bằng `kubectl` hoặc Python client, **không chạy nguyên bản**.
   - Lý do: Stratus đặt User-Agent `stratus-red-team_<uuid>` và namespace `stratus-red-team-*`. Như vậy nhãn bị lộ, và mô hình sẽ "phát hiện" được nhờ chuỗi ký tự thay vì nhờ hành vi.
6. **Gán nhãn:**
   - Mỗi lần chạy tấn công ghi một **run manifest**: thời gian UTC, danh tính, IP nguồn, và **danh sách `Audit-Id`** lấy từ header phản hồi của API server.
   - Nhờ đó nhãn được gán chính xác đến từng event. Các event do controller sinh ra theo sau được tách thành nhãn `attack_derived`.
7. **Lịch:** thử nghiệm và đóng băng policy trong 24–25/11 → train bằng benign 25–29/11 → validation benign 30/11 → test hỗn hợp 01–05/12 → cross-cluster 07–08/12 → **lấy hết dữ liệu khỏi VPS trước 10/12**.

---

## 1. Các bài báo và tài liệu đã đọc, và ảnh hưởng của chúng tới thiết kế

| # | Nguồn | Nội dung đáng chú ý | Áp dụng vào phương án |
|---|---|---|---|
| [1] | Franzil, Armani, Knob, Siracusa, *Sharpening Kubernetes audit logs with context awareness*, Computer Networks (2025), arXiv 2506.16328. Dataset **K8NTEXT** (github.com/daisyfbk/k8ntext) | <ul><li>Cluster kubeadm 3 node, policy ghi tất cả ở **RequestResponse**: 18.478 dòng, 64 MB (khoảng 3,5 KB/dòng).</li><li>Một lệnh tạo Deployment sinh thêm khoảng 16 dòng do controller.</li><li>Heartbeat cứ 10 giây một lần gây nhiễu.</li><li>Dataset chỉ có benign.</li></ul> | <ul><li>Bỏ RequestResponse vì quá lớn và chứa dữ liệu nhạy cảm. Lọc heartbeat bằng rule `None` giới hạn theo danh tính.</li><li>Tách nhãn `attack_derived` cho event do controller sinh ra (dựa vào `ownerReferences`).</li><li>Dùng K8NTEXT làm bộ benign **ngoài miền** để đo FPR khi thử cross-cluster.</li></ul> |
| [2] | Cao, Blaise, Verwer, Rebecchi, *Learning State Machines to Monitor and Detect Anomalies on a Kubernetes Cluster*, ARES 2022, arXiv 2207.12087 | <ul><li>Giao thức thu 2 giờ: giờ đầu chỉ có benign (30 người dùng giả lập) để train; giờ sau có tấn công xen kẽ benign để test.</li><li>Nhãn gán theo IP và khoảng thời gian.</li><li>Kịch bản theo Threat Matrix.</li></ul> | <ul><li>Giữ cấu trúc **giai đoạn chỉ benign → giai đoạn hỗn hợp**, nhưng kéo dài thành **nhiều ngày** để có biến thiên theo giờ trong ngày và ngày trong tuần.</li><li>Giả lập persona có IP riêng.</li><li>Nhãn dựa trên IP và cửa sổ thời gian, được bổ sung bằng `Audit-Id` để chính xác hơn.</li></ul> |
| [3] | Cesarano & Natella, *KubeFence: Security Hardening of the Kubernetes Attack Surface*, DSN 2025, arXiv 2504.11126 | <ul><li>2 VM Ubuntu 22.04, K8s 1.28.6. Audit log được đưa vào audit2rbac.</li><li>RBAC **không** chặn được lạm dụng ở mức trường của object (privileged, hostNetwork…).</li></ul> | Phải ghi **body request** (mức Request) cho thao tác tạo/sửa Pod và workload. Nếu chỉ có Metadata thì không thấy `privileged: true` hay `hostPath`. |
| [4] | Mohammed, Liu, Shashidhar, *Measuring Telemetry Retention and Stability for Post-Termination Forensics in a Single-Node Kubernetes Cluster*, Preprints 2026, doi 10.20944/preprints202610.2335.v1 | <ul><li>Trên kind 1 node, mọi lần thử chạy đủ 4 collector với 100 replica đều thất bại do thiếu RAM của host.</li><li>Có hành động không được ghi lại; dữ liệu của lần thử trước lẫn sang lần sau.</li></ul> | <ul><li>Với 8 GB RAM, **không dựng ELK/Prometheus**; collector chỉ là file và cron.</li><li>Kiểm tra độ phủ của từng kịch bản trước khi thu.</li><li>Tách từng lần chạy theo thời gian và dọn dẹp giữa các lần chạy.</li></ul> |
| [5] | Mukkamala & Achar, *Silent Log Loss in Kubernetes: Mechanisms, Detection, and a Sequence-Marker Solution*, SSRN 2026, doi 10.2139/ssrn.7525898 | Log có thể mất mà không báo lỗi; đề xuất chèn sự kiện đánh dấu tuần tự để phát hiện mất log. | Dùng **canary** 5 phút một lần (kỳ vọng 12 event mỗi giờ) và theo dõi `apiserver_audit_error_total`. |
| [6] | Malak & Mohamed, *Human Focused Behavioral Anomaly Detection in AWS CloudTrail Logs Using Two Stage Isolation Forest*, ITC-Egypt 2026, doi 10.1109/itc-egypt70422.2026.11765615 | <ul><li>IF hai tầng (toàn cục, rồi theo từng người dùng) trên 1,94 triệu event của flaws.cloud.</li><li>Lọc nhiễu từ automation.</li><li>Precision@100 đạt 76%.</li></ul> | <ul><li>Cần đủ baseline **cho từng actor**, nên mỗi persona phải chạy nhiều ngày.</li><li>Tách bot và người, ví dụ dùng cờ `is_serviceaccount` hoặc train mô hình riêng.</li></ul> |
| [7] | Pamungkas & Sutopo, *Contextual Anomaly Detection on AWS CloudTrail Logs Using an Unsupervised ML Approach*, Rabit 2026, doi 10.36341/rabit.v11i2.8056 | Đặc trưng ngữ cảnh (API hiếm, IP lạ, giờ bất thường, đột biến hoạt động) nâng tỉ lệ phát hiện của IF từ 4,62% lên 85,62%. | <ul><li>Log phải giữ **sourceIPs, timestamp chính xác (UTC), user và nhóm**.</li><li>Benign cần có **nhịp giờ làm việc thật**; nếu không, đặc trưng "giờ" sẽ vô nghĩa.</li></ul> |
| [8] | Ganiyu, Ayeni, Ojo, *A Unified XGBoost-Based Framework for Detecting Full-Lifecycle Attacks in Containerized Cluster Environments*, Zenodo 2026, doi 10.5281/zenodo.20048163 | Hướng có giám sát, theo toàn bộ vòng đời tấn công. | Dùng để tham khảo khi chia kịch bản theo các pha discovery → credential → execution → privilege. |
| [9] | Shamim et al., *XI Commandments of Kubernetes Security*, SecDev 2020, doi 10.1109/secdev45635.2020.00025 | Tổng hợp các thực hành bảo mật, trong đó có bật audit logging. | Dùng làm cơ sở để lập luận cho việc bật audit. |
| [10] | Stratus Red Team (Datadog), 8 kỹ thuật cho Kubernetes | Định nghĩa rõ từng kỹ thuật. **Mã nguồn đặt `UserAgent = "stratus-red-team_<uuid>"`** (`v2/internal/providers/kubernetes.go`) và namespace `stratus-red-team-*`. | Dùng làm **đặc tả** kỹ thuật, nhưng thực hiện lại bằng công cụ của mình để tránh lộ nhãn (mục 7). |
| [11] | Kubernetes docs: *Auditing*, *kube-apiserver reference*; kind docs: *Auditing*; k3s docs | Các mức và stage của audit, các cờ `--audit-log-*`, cách cấu hình trên kind/k3s. | Dùng cho mục 3 và 4. |
| [12] | Microsoft *Threat Matrix for Kubernetes*; MITRE ATT&CK *Containers* | Phân loại kỹ thuật tấn công. | Dùng để ánh xạ kịch bản (mục 7). |

**Khoảng trống mà phương án này lấp:**
- Các dataset công khai hoặc chỉ có benign (K8NTEXT), hoặc chỉ thu trong 2 giờ (Cao et al.).
- Đề tài cần dữ liệu benign **nhiều ngày** có nhịp người dùng thật, và tấn công **có biến thể**: đổi danh tính, IP, công cụ, giờ và tốc độ.
- Nhãn phải chính xác đến từng event và không bị lộ qua các chuỗi ký tự.

---

## 2. Kiến trúc trên VPS 8 GB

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

### 2.1. Ước tính RAM

| Thành phần | RAM ước tính |
|---|---|
| Ubuntu + Docker daemon | 0,5–0,8 GB |
| `lab-control-plane` (etcd, apiserver có bật audit, controller-manager, scheduler, kubelet) | 1,0–1,3 GB |
| 2 worker (chưa tính workload) | 2 × 0,3–0,5 GB |
| Ứng dụng demo (nginx, redis, app Python nhỏ, 2–3 CronJob) | 0,3–0,6 GB |
| 7 container persona (Python slim + kubectl) | khoảng 0,3 GB |
| **Tổng** | **khoảng 3–4 GB**, còn dư 4 GB (đủ cho k3d sau này) |

**Thiết lập hệ thống:**
- Tạo **swapfile 2–4 GB** và đặt `vm.swappiness=10` để phòng khi RAM tăng đột biến. Kiểm tra cluster vẫn khởi động bình thường sau khi bật swap; kubelet của kind thường không chặn swap.
- Giới hạn log của Docker trong `/etc/docker/daemon.json`: `{"log-driver":"json-file","log-opts":{"max-size":"20m","max-file":"3"}}`.
- Giới hạn journald: `SystemMaxUse=500M`.
- **Tắt tự khởi động lại máy khi cập nhật** (`Unattended-Upgrade::Automatic-Reboot "false";`). kind không phải lúc nào cũng khởi động lại sạch sau reboot, nên mọi bước dựng cluster phải có script để chạy lại trong vòng dưới 1 giờ.
- Không dùng Prometheus, ELK hay Argo. Metrics được lấy bằng `kubectl get --raw /metrics` (mục 5).

### 2.2. An toàn khi chạy cluster dễ bị tấn công trên VPS có IP công khai

- API server chỉ lắng nghe trên `127.0.0.1:6443` (đây là mặc định của kind với `apiServerAddress`). Khi quản trị từ laptop, dùng tunnel: `ssh -L 6443:127.0.0.1:6443 vps`.
- Firewall (ufw) chỉ mở SSH, đăng nhập bằng key, tắt mật khẩu. Không mở NodePort ra Internet.
- **Node của kind là container privileged.** Một pod privileged hoặc hostPath trong kịch bản tấn công về lý thuyết có thể thoát ra **chính VPS**. Vì vậy VPS chỉ dùng cho đề tài, không chứa key hay credential của hệ thống khác.
- Các kịch bản tấn công chỉ nhắm vào cluster của mình, không quét hay kết nối ra Internet.

### 2.3. Phương án dự phòng

Nếu kind gặp lỗi không khắc phục được, dùng **k3s một node** cài trực tiếp lên VPS, tốn khoảng 0,6–1 GB. k3s cấu hình audit bằng `kube-apiserver-arg` (mục 3.4). Đổi lại sẽ mất tính "kubeadm" và mất topology nhiều node.

---

## 3. Cấu hình audit

### 3.1. Audit policy `audit-policy.yaml` (v1.0, đóng băng trước khi thu baseline)

```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]      # Giữ ResponseStarted (cho watch/exec) và ResponseComplete
rules:
  # (0) Probe sức khoẻ: không có giá trị bảo mật
  - level: None
    nonResourceURLs: ["/healthz*", "/livez*", "/readyz*"]

  # (1) Heartbeat/leader-election: chỉ bỏ khi do danh tính HỆ THỐNG thực hiện
  - level: None
    users: ["system:kube-controller-manager", "system:kube-scheduler", "system:apiserver"]
    verbs: ["get", "update"]
    resources:
      - group: "coordination.k8s.io"
        resources: ["leases"]
  - level: None
    userGroups: ["system:nodes"]
    verbs: ["get", "update", "patch"]
    resources:
      - group: "coordination.k8s.io"
        resources: ["leases"]
      - group: ""
        resources: ["nodes/status"]

  # (2) Không bao giờ ghi body của Secret/ConfigMap/TokenReview
  - level: Metadata
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
      - group: "authentication.k8s.io"
        resources: ["tokenreviews"]

  # (3) TokenRequest: ghi request (expirationSeconds, audiences), không ghi response vì có chứa token
  - level: Request
    resources:
      - group: ""
        resources: ["serviceaccounts/token"]

  # (4) Thay đổi RBAC, CSR và duyệt CSR (subresource approval)
  - level: Request
    verbs: ["create", "update", "patch", "delete", "deletecollection"]
    resources:
      - group: "rbac.authorization.k8s.io"
      - group: "certificates.k8s.io"

  # (5) Dò quyền: kubectl auth can-i, SelfSubjectAccessReview, SelfSubjectRulesReview
  - level: Request
    resources:
      - group: "authorization.k8s.io"

  # (6) Tạo/sửa workload: cần body để thấy privileged, hostPath, hostPID, hostNetwork…
  - level: Request
    verbs: ["create", "update", "patch"]
    resources:
      - group: ""
        resources: ["pods", "pods/ephemeralcontainers"]
      - group: "apps"
        resources: ["deployments", "daemonsets", "statefulsets", "replicasets"]
      - group: "batch"
        resources: ["jobs", "cronjobs"]

  # (7) Mọi thứ còn lại ghi Metadata: exec/attach/portforward, nodes/proxy, discovery
  #     (/api, /apis, /version, /openapi), get/list/watch, events…
  - level: Metadata
```

**Lý do thiết kế:**

- **Rule `None` giới hạn theo cả danh tính lẫn tài nguyên.** Nếu bỏ mọi request vào `leases` thì kẻ tấn công thao túng lease sẽ không bị ghi lại. Ở đây chỉ bỏ những request do *component hệ thống* gửi tới.
- **Giữ discovery.** Policy mẫu trên trang tài liệu Kubernetes đặt `None` cho `/api*`, `/version` với nhóm `system:authenticated`. Làm vậy sẽ không thấy được kịch bản *API discovery*. Với kubectl, discovery có cache, nên bình thường lượng request rất ít.
- **Exec vẫn thấy lệnh dù chỉ ở mức Metadata**, vì `requestURI` chứa `?command=...`. Lưu ý: exec qua SPDY có verb là `create`, còn qua WebSocket (kubectl mới) có verb là `get` trên `pods/exec`. Khi parse phải **gộp cả hai**.
- **Secret chỉ ghi Metadata.** Kịch bản *dump-secrets* (`LIST /api/v1/secrets` trên mọi namespace) vẫn thấy rõ qua verb, resource và namespace rỗng. Đồng thời dataset không chứa bí mật nên có thể chia sẻ.
- **Volume event (`events`)** là nguồn nhiễu lớn. Giữ ở Metadata và **đo lượng trong giờ đầu**. Nếu quá nhiều, thêm trước rule (7) một rule `None` cho thao tác ghi `events` của nhóm `system:nodes`. Quyết định này phải chốt *trước khi đóng băng*.
- **Pod Security Admission (tuỳ chọn):** gắn nhãn `pod-security.kubernetes.io/audit=baseline` cho các namespace ứng dụng. Khi đó API server thêm annotation `pod-security.kubernetes.io/audit-violations` vào event, là một tín hiệu bổ sung cho kịch bản privileged/hostPath. Nhãn này chỉ ghi vào audit chứ không chặn request.

**Quản lý phiên bản policy:**
- Lưu `sha256sum audit-policy.yaml` vào `runs/meta/` và ghi `CHANGELOG`.
- **Sau khi baseline đã bắt đầu, không sửa policy.** Nếu bắt buộc phải sửa, ghi lại thời điểm và coi đó là ranh giới giữa hai tập dữ liệu.

### 3.2. Cờ của kube-apiserver

| Cờ | Giá trị | Ghi chú |
|---|---|---|
| `--audit-policy-file` | `/etc/kubernetes/policies/audit-policy.yaml` | Mount **cả thư mục**, không mount một file, vì editor thay inode khi lưu sẽ làm hỏng bind mount của file đơn. |
| `--audit-log-path` | `/var/log/kubernetes/audit/audit.log` | |
| `--audit-log-format` | `json` | Mặc định. |
| `--audit-log-maxsize` | `50` (MB) | Xoay vòng thường xuyên để job nén mỗi giờ có việc. |
| `--audit-log-maxbackup` | `0` | Theo tài liệu, 0 nghĩa là không giới hạn số file; việc xoá do job của mình quản lý. |
| `--audit-log-maxage` | `0` | Theo tài liệu, 0 nghĩa là không xoá theo tuổi file. |
| `--audit-log-mode` | để mặc định `blocking` | Mỗi event được ghi đồng bộ, không mất do tràn buffer. |
| `--audit-log-truncate-enabled` | để mặc định (tắt) | Không cắt bớt body của request tạo pod. |
| `--audit-log-compress` | không dùng | Nén bằng zstd trong job riêng (mục 4). Có thể bật nếu muốn API server tự gzip file đã xoay. |

### 3.3. Cấu hình kind (`kind-lab.yaml`)

```yaml
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
name: lab
networking:
  apiServerAddress: "127.0.0.1"
  apiServerPort: 6443
nodes:
- role: control-plane
  image: kindest/node:<ghim-một-phiên-bản>      # ghi digest vào runs/meta/
  kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    apiServer:
      extraArgs:
        audit-policy-file: /etc/kubernetes/policies/audit-policy.yaml
        audit-log-path: /var/log/kubernetes/audit/audit.log
        audit-log-format: json
        audit-log-maxsize: "50"
        audit-log-maxbackup: "0"
        audit-log-maxage: "0"
      extraVolumes:
      - name: audit-policies
        hostPath: /etc/kubernetes/policies
        mountPath: /etc/kubernetes/policies
        readOnly: true
        pathType: DirectoryOrCreate
      - name: audit-logs
        hostPath: /var/log/kubernetes/audit
        mountPath: /var/log/kubernetes/audit
        readOnly: false
        pathType: DirectoryOrCreate
  extraMounts:
  - hostPath: /srv/k8s-audit/policy
    containerPath: /etc/kubernetes/policies
    readOnly: true
  - hostPath: /srv/k8s-audit/logs
    containerPath: /var/log/kubernetes/audit
- role: worker
- role: worker
```

**Lưu ý kỹ thuật:**

- **Dạng của `extraArgs`.** Cấu hình trên dùng dạng map, giống tài liệu Auditing của kind. Với Kubernetes mới, kubeadm API `v1beta4` yêu cầu `extraArgs` ở dạng **danh sách** `- name: audit-log-path` / `value: ...`.
  - Sau khi tạo cluster, kiểm tra bằng `docker exec lab-control-plane head -3 /kind/kubeadm.conf`.
  - Nếu cluster không lên và báo lỗi `extraArgs`, đổi sang dạng danh sách.
- **Kiểm tra audit đã chạy:** `sudo tail -n1 /srv/k8s-audit/logs/audit.log | jq .` và `docker exec lab-control-plane ps aux | grep audit-policy`.
- **Nạp lại policy** (chỉ trong giai đoạn thử nghiệm) bằng cách dừng container apiserver để kubelet khởi động lại nó:
  `docker exec lab-control-plane sh -c 'crictl stop $(crictl ps --name kube-apiserver -q)'`
- **Mạng persona và mạng tấn công:**

  ```bash
  docker network create --subnet 10.77.0.0/24 lab-users
  docker network create --subnet 10.88.0.0/24 lab-ext
  docker network connect --ip 10.77.0.2 lab-users lab-control-plane
  docker network connect --ip 10.88.0.2 lab-ext   lab-control-plane
  kubectl get nodes -o wide   # Kiểm tra InternalIP của node KHÔNG đổi
  ```

  - Kubeconfig của persona trỏ tới `server: https://10.77.0.2:6443` và có `tls-server-name: lab-control-plane`. Tên node đã nằm trong SAN của chứng chỉ apiserver do kubeadm cấp, nên không cần sửa `certSANs`.
  - Do kết nối là container-to-container trên bridge, không qua NAT, nên `sourceIPs` trong audit sẽ là **IP thật của từng persona**.

### 3.4. Cluster thứ hai: k3d (k3s) cho thử nghiệm cross-cluster

```bash
k3d cluster create xc --servers 1 --agents 1 \
  --volume /srv/k8s-audit/policy:/etc/k3s-audit@server:0 \
  --volume /srv/k8s-audit/logs-k3d:/var/log/k3s-audit@server:0 \
  --k3s-arg "--kube-apiserver-arg=audit-policy-file=/etc/k3s-audit/audit-policy.yaml@server:0" \
  --k3s-arg "--kube-apiserver-arg=audit-log-path=/var/log/k3s-audit/audit.log@server:0" \
  --k3s-arg "--kube-apiserver-arg=audit-log-maxsize=50@server:0"
```

- Dùng **cùng file policy**.
- Chỉ chạy sau khi thu xong trên kind; dừng `lab` bằng `docker stop` để giải phóng RAM nếu cần.

---

## 4. Đường ống lưu trữ và chuyển dữ liệu

### 4.1. Cấu trúc thư mục trên VPS

```
/srv/k8s-audit/
  policy/      audit-policy.yaml, CHANGELOG
  logs/        audit.log (đang ghi) + audit-<timestamp>.log (đã xoay, do apiserver tạo)
  archive/     *.log.zst + SHA256SUMS
  runs/        benign/<persona>.jsonl (nhật ký hành động), attack/<run_id>.yaml, meta/
  health/      health.csv
  kc/          kubeconfig của persona/attacker/canary (chmod 700)
  scripts/
```

### 4.2. Job nén mỗi giờ (`scripts/archive.sh`, cron `7 * * * *`)

```bash
#!/usr/bin/env bash
set -euo pipefail
L=/srv/k8s-audit/logs; A=/srv/k8s-audit/archive
for f in "$L"/audit-*.log; do            # chỉ file ĐÃ xoay, không chạm audit.log
  [ -e "$f" ] || continue
  b=$(basename "$f")
  zstd -q -T0 -10 "$f" -o "$A/$b.zst"
  zstd -q -t "$A/$b.zst"
  (cd "$A" && sha256sum "$b.zst" >> SHA256SUMS)
  rm -f "$f"
done
```

- Không dùng `logrotate copytruncate`, vì cách đó có thể mất dòng. Việc xoay vòng do **apiserver** đảm nhiệm: đổi tên file rồi mở file mới, nên file đã xoay luôn đầy đủ.
- Khi kết thúc một giai đoạn, chụp thêm file đang ghi: `zstd -c logs/audit.log > archive/snap-<UTC>.log.zst`. Bản chụp có thể trùng với file xoay sau đó; parser loại trùng theo `auditID`.

### 4.3. Kéo về laptop mỗi ngày

PowerShell (OpenSSH có sẵn trên Windows):

```powershell
scp -r vps:/srv/k8s-audit/archive vps:/srv/k8s-audit/runs vps:/srv/k8s-audit/health D:\etc\project\cdcs_k8s_audit\data\raw\
```

Hoặc dùng WSL, chỉ chép phần mới: `rsync -av vps:/srv/k8s-audit/{archive,runs,health} /mnt/d/etc/project/cdcs_k8s_audit/data/raw/`.

- Sau mỗi lần kéo, chạy `sha256sum -c SHA256SUMS`.
- Nên có thêm một bản sao thứ hai (ổ ngoài hoặc cloud của bạn). Dữ liệu không chứa secret, vì secret chỉ được ghi Metadata.
- Đặt mục tiêu: **dữ liệu trên VPS mất tối đa 1 ngày** nếu VPS hỏng hoặc hết hạn sớm.

### 4.4. Parse trên laptop: JSONL sang Parquet

**Loại trùng và chọn stage:**
- Mỗi `auditID` giữ event ở stage `ResponseComplete`, hoặc `Panic` nếu có.
- Request chạy lâu (watch, exec) có thể có cả `ResponseStarted` lẫn `ResponseComplete`. Lấy `ResponseComplete` và giữ thời điểm của `ResponseStarted`.

**Các trường cần giữ:**

| Nhóm | Trường |
|---|---|
| Định danh và thời gian | `auditID`, `requestReceivedTimestamp`, `stageTimestamp` (UTC), `stage` |
| Chủ thể | `user.username`, `user.groups`, `impersonatedUser`, `sourceIPs[0]`, `userAgent` (chỉ giữ họ công cụ, ví dụ `kubectl` hay `python`; bỏ chuỗi đầy đủ, xem mục 7.3) |
| Hành động | `verb`, `objectRef.{apiGroup,resource,subresource,namespace,name}`, `requestURI` (đã chuẩn hoá đường dẫn; tách `command` nếu là exec) |
| Kết quả | `responseStatus.code`, `annotations["authorization.k8s.io/decision"]`, `annotations["authorization.k8s.io/reason"]`, `pod-security.kubernetes.io/audit-violations` |
| Body (mức Request) | Pod và workload: `hostNetwork`, `hostPID`, `hostIPC`, `containers[].securityContext.{privileged, allowPrivilegeEscalation, capabilities.add}`, `volumes[].hostPath.path`, `serviceAccountName`, `image`, `nodeName`. RBAC: `roleRef.name`, `rules[]` có `*` hay không, `subjects[]`. TokenRequest: `spec.expirationSeconds`. CSR: `signerName` và subject CN/O (giải mã `spec.request`) |

Phác thảo code:

```python
import json, zstandard, io
from urllib.parse import urlsplit, parse_qs

def iter_events(path):
    with open(path, "rb") as fh:
        stream = zstandard.ZstdDecompressor().stream_reader(fh)
        for line in io.TextIOWrapper(stream, encoding="utf-8"):
            yield json.loads(line)

def exec_command(ev):
    r = ev.get("objectRef", {})
    if r.get("subresource") == "exec" and ev["verb"] in ("create", "get"):
        return " ".join(parse_qs(urlsplit(ev["requestURI"]).query).get("command", []))

best = {}                                  # auditID -> event (ưu tiên ResponseComplete)
for ev in iter_events(...):
    k, cur = ev["auditID"], best.get(ev["auditID"])
    if cur is None or ev["stage"] in ("ResponseComplete", "Panic"):
        best[k] = ev
# → flatten trường như bảng trên → pandas → .to_parquet()
```

**Chia tập dữ liệu:** luôn chia **theo thời gian** (train, rồi validation, rồi test). Không xáo trộn ngẫu nhiên, vì các event gần nhau rất giống nhau và sẽ làm kết quả đẹp giả.

---

## 5. Giám sát chất lượng thu log

| Kiểm tra | Cách làm | Ngưỡng cảnh báo |
|---|---|---|
| Lỗi backend audit | Cron 5 phút một lần: `kubectl get --raw /metrics \| grep -E '^apiserver_audit_(event\|error)_total'` ghi vào `health.csv` | `apiserver_audit_error_total` > 0 |
| Mất log im lặng [5] | **Canary:** cron trên VPS, 5 phút một lần, chạy `kubectl --kubeconfig kc/canary get configmap canary -n ops-canary` với danh tính riêng `canary`. Khi parse, đếm số event của `canary` theo giờ | Ít hơn 12 event/giờ, hoặc có khoảng trống trên 5 phút |
| Tài nguyên | `free -m`, `df -m /srv`, `docker stats --no-stream` ghi vào `health.csv` | RAM khả dụng < 1 GB; ổ đĩa > 80% |
| Đồng hồ | `timedatectl` (bật NTP). VPS đặt múi giờ UTC; chỉ khi sinh hành vi persona mới quy đổi sang UTC+7 | Lệch hơn 1 giây |
| Cluster còn sống | `kubectl get nodes` mỗi 5 phút | Có node NotReady |

- Danh tính `canary` và request `/metrics` của job giám sát được **lọc bỏ trước khi train**, nhưng giữ trong dữ liệu thô để chứng minh không mất log.
- Có thể tận dụng `health.csv` để vẽ hình "độ ổn định thu log" trong báo cáo.

---

## 6. Sinh dữ liệu bình thường (benign)

### 6.1. Persona

| Persona | Danh tính | Quyền (RBAC tối thiểu) | Hành vi chính | Hard negative có chủ ý |
|---|---|---|---|---|
| `alice-dev` | X.509 CN=alice, O=dev | `edit` trong `shop-dev`, `view` trong `shop-prod` | get/list pod, xem logs, `apply` Deployment, `rollout restart`, port-forward | Exec để debug (`ls`, `env`, `cat /app/config`) 1–3 lần/ngày |
| `bob-ops` | X.509 CN=bob, O=ops | `admin` trong `shop-prod` và `monitoring`; `get nodes` | Scale, rollout, xem events, `top` | Đọc **secret** trong `shop-prod`; exec vào redis |
| `carol-sre` | X.509 CN=carol, O=sre | `view` toàn cluster cùng quyền quản lý Role/RoleBinding | `auth can-i --list`, xem RBAC, `get --raw /version` | Thỉnh thoảng tạo RoleBinding hoặc **duyệt CSR** cho người mới |
| `ci-deployer` | SA `ci/ci-deployer` | Ghi Deployment trong `shop-*` | `apply` sau mỗi "commit" (Poisson, giờ hành chính) | Tạo Job migrate DB |
| `gitops-bot` | SA `gitops/gitops-bot` | Đọc và ghi trong `shop-*` | Cứ 3 phút: `diff`/`apply --server-side`, chạy 24/7 | Không có |
| `monitoring` | SA `monitoring/scraper` | List pods/nodes/endpoints | List mỗi 30–60 giây, 24/7 (giống service discovery) | Không có |
| `backup` | CronJob, SA `backup/backup` | get/list configmaps và **secrets** trong `shop-prod` | Chạy lúc 02:00 hằng ngày | **Đọc secret vào ban đêm** |
| `dave-intern` (chỉ có trong giai đoạn test) | X.509, onboard ngày 02/12 | `view` trong `shop-dev` | Hành vi giống alice nhưng chưa thành thạo, có vài lỗi 403 | **Danh tính mới hợp lệ, gặp 403**: đo FPR khi có drift |

**Hiện thực:**
- Một image `persona-runner` (Python slim, kubectl cùng phiên bản với các container khác, thư viện `kubernetes`). Mỗi persona chạy một container trên mạng `lab-users` với IP cố định 10.77.0.11–17, có volume cache `~/.kube` riêng để giống máy người dùng thật.
- Bot SA (gitops, monitoring) có thể chạy dưới dạng pod trong cluster để IP nguồn là IP pod, giống thực tế.
- **Nhịp thời gian:** quá trình Poisson với cường độ λ(t) theo giờ địa phương UTC+7:
  - 08:30–12:00 và 13:30–18:00 ngày thường: cường độ cao.
  - Buổi trưa và buổi tối: thấp.
  - Đêm và cuối tuần: khoảng 5–10% so với ban ngày. Riêng bot chạy 24/7.
- **Seed** ngẫu nhiên được ghi vào `runs/meta/`.
- **Mọi hành động benign đều được log**: thời gian UTC, persona, hành động, lệnh, mã trả về, và `Audit-Id` (lấy bằng `kubectl -v=8 … 2>&1 | grep -i audit-id`, hoặc header phản hồi của Python client). Nhật ký này cho phép phân tích *loại* false positive, ví dụ FP thuộc nhóm hard negative nào.
- **Ứng dụng demo** trong `shop-dev`/`shop-prod`: nginx, redis, app Python, một CronJob báo cáo chạy mỗi giờ. Mục đích là để controller, kubelet và scheduler sinh nhiễu nền thật.

### 6.2. Nguyên tắc tránh rò rỉ nhãn

- Persona và attacker dùng **cùng phiên bản kubectl và cùng thư viện Python**. Khi đó `userAgent` không phân biệt được benign với tấn công.
- Đặt tên object tấn công theo kiểu thực tế (`log-shipper`, `debug-tools`, `metrics-agent`), không dùng `attack-…` hay `stratus-…`. Trong mô hình, chỉ dùng **độ hiếm hoặc tính mới** của tên và namespace, không dùng chuỗi thô.
- Thao tác quản trị bằng `kubernetes-admin` trong giai đoạn thu dữ liệu phải ghi vào `runs/meta/ops-journal.md` (thời điểm và việc đã làm). Giữ những thao tác này như một phần benign "admin thật", nhưng hạn chế tối đa.

---

## 7. Sinh dữ liệu tấn công

### 7.1. Ánh xạ kịch bản

| Kịch bản (đề cương) | Kỹ thuật tham chiếu (Stratus / Threat Matrix / ATT&CK) | Thực hiện (công cụ của mình) | Dấu vết chính trong audit |
|---|---|---|---|
| **S1. API discovery** | Threat Matrix *Access K8s API server*; ATT&CK T1613 | `kubectl api-resources`, `auth can-i --list`, `get pods,secrets,nodes -A`, liệt kê namespace từ một token chiếm được | Chuỗi GET `/api`, `/apis/*`, nhiều `list` trên nhiều resource; SSRR; **nhiều mã 403** |
| **S2. Credential access** | `k8s.credential-access.dump-secrets`, `k8s.credential-access.steal-serviceaccount-token`, `k8s.persistence.create-token`, `k8s.persistence.create-client-certificate`; T1552.007, T1528 | `list secrets -A`; exec `cat /var/run/secrets/kubernetes.io/serviceaccount/token` vào pod **sẵn có** của app; `kubectl create token <SA hệ thống> -n kube-system --duration=8760h`; tạo CSR CN=`system:kube-controller-manager` rồi tự duyệt | `list` trên `secrets` với namespace rỗng; `pods/exec` có lệnh đọc token; TokenRequest có `expirationSeconds` lớn nhắm vào SA của kube-system; CSR có CN đặc quyền |
| **S3. Exec vào container** | Threat Matrix *Exec into container*; T1609 | `kubectl exec … -- sh -c "curl …; id; cat /etc/shadow"`, exec vào pod của namespace khác | `pods/exec` (verb `create` hoặc `get`), `command` bất thường, actor ít khi exec |
| **S4. Privileged container** | `k8s.privilege-escalation.privileged-pod`, `k8s.privilege-escalation.hostpath-volume`; T1610, T1611 | Tạo pod hoặc DaemonSet có `privileged: true`, `hostPID`, `hostNetwork`, `hostPath: /` | Body của request create pods/daemonsets; annotation PSA `audit-violations` |
| **S5. Lạm dụng tài khoản hợp lệ** | Threat Matrix *Valid account*; T1078; `k8s.persistence.create-admin-clusterrole` | Dùng **cert bị đánh cắp** của `bob-ops` từ IP mới (`lab-ext`), vào lúc 22:00–04:00, để: list secrets ngoài phạm vi, tạo ClusterRole/ClusterRoleBinding `cluster-admin` cho một SA mới, lấy token của SA đó | Danh tính quen thuộc nhưng IP, giờ và tổ hợp (verb, resource) mới; 403 khi vượt quyền; thay đổi RBAC |

**Giới hạn cần nêu trong báo cáo:**
- Với kỹ thuật `k8s.privilege-escalation.nodes-proxy`, audit chỉ thấy request tới `nodes/proxy`. Hành động thực tế mà kubelet thực hiện thì **không** đi qua admission và không được audit.
- Truy cập thẳng kubelet ở cổng 10250, `docker exec` trên node, hay tiến trình bên trong container **hoàn toàn không xuất hiện** trong audit log. Đây là giới hạn của nguồn dữ liệu, không phải của mô hình.

### 7.2. Biến thể và số lần lặp

- Mỗi kịch bản chạy **6–8 lần** (tổng khoảng 30–40 lần chạy), vào thời điểm ngẫu nhiên trong giai đoạn test. Benign vẫn chạy song song suốt thời gian đó.
- Các chiều biến thể:
  - **Actor:** SA của một pod bị chiếm (từ trong cluster); cert bị đánh cắp của persona; user X.509 mới.
  - **Nguồn:** `lab-ext` (IP lạ), hoặc `lab-users` (IP nội bộ, giống insider). Không để mọi lần tấn công đều đến từ IP lạ, nếu không mô hình chỉ học mỗi "IP lạ".
  - **Công cụ:** kubectl hoặc Python client.
  - **Thời điểm:** khoảng 2/3 trong giờ hành chính, 1/3 ngoài giờ, để đặc trưng "giờ" không quyết định một mình.
  - **Tốc độ:** dồn dập (burst), hoặc chậm và rải đều trong 30–60 phút (low-and-slow).
- **Không cần warmup kiểu Stratus.** Mục tiêu (pod app, SA) đã có sẵn trong môi trường benign. Mỗi lần chạy chỉ gồm `detonate` và `cleanup`; cleanup là hành động của kẻ tấn công nên vẫn tính là tấn công.

### 7.3. Vì sao không chạy nguyên bản Stratus Red Team

Mã nguồn Stratus (`v2/internal/providers/kubernetes.go`) đặt `RestConfig.UserAgent = "stratus-red-team_<uuid>"`, và các kỹ thuật tạo namespace `stratus-red-team-*` cùng tên pod chứa ID kỹ thuật. Nếu dùng nguyên bản:

- mọi event tấn công mang User-Agent và namespace độc nhất, nên ngay cả mô hình rất đơn giản cũng tách được;
- Precision/Recall khi đó **phản ánh chuỗi ký tự chứ không phải hành vi**, và hội đồng sẽ phản biện được ngay.

**Cách xử lý:**
- Dùng Stratus làm **đặc tả**, chỉ để biết mỗi kỹ thuật gọi những API nào.
- Có thể chạy Stratus nguyên bản như một biến thể "dễ" riêng (đánh dấu `variant: stratus-native`) và báo cáo **tách riêng**, để minh hoạ vấn đề rò rỉ.

---

## 8. Gán nhãn

### 8.1. Run manifest (`runs/attack/<run_id>.yaml`)

```yaml
run_id: R20261202-07
scenario: S2-credential-access
reference: k8s.credential-access.steal-serviceaccount-token   # chỉ để tham chiếu
attack: [T1528]
variant: {actor: "stolen-cert:bob-ops", source_ip: 10.88.0.23, tool: kubectl,
          timing: off-hours, speed: burst, policy_sha256: "<…>"}
phases:
  - {phase: detonate, start: "2026-12-02T19:02:11Z", end: "2026-12-02T19:04:40Z"}
  - {phase: cleanup,  start: "2026-12-02T19:05:02Z", end: "2026-12-02T19:05:30Z"}
audit_ids: ["3f6c…", "a91e…"]          # gom từ header Audit-Id của mọi request
objects_created: [{ns: shop-prod, kind: Pod, name: log-shipper-x7k2}]
notes: ""
```

### 8.2. Quy tắc gán nhãn event

1. `label = attack` nếu `auditID` nằm trong `audit_ids` của một manifest. Đây là nhãn **chính xác**.
2. Nếu thiếu Audit-Id (ví dụ lệnh lỗi trước khi nhận phản hồi), dùng điều kiện phụ: (`user`, `sourceIP`) trùng với actor trong manifest **và** thời gian nằm trong [start − 2 s, end + 5 s] của một pha.
   - Với biến thể "cert bị đánh cắp", persona thật vẫn đang hoạt động bằng cùng danh tính. Lúc này **IP nguồn** và Audit-Id là thứ phân biệt hai bên.
3. `label = attack_derived` cho event do **controller, scheduler hay kubelet** sinh ra trên các object trong `objects_created` (ví dụ replicaset-controller tạo pod cho Deployment của attacker, scheduler bind pod). Event loại này có `objectRef` hoặc `ownerReferences` trỏ về object của attacker.
4. Còn lại là `benign`. Có thể gắn thêm `benign_kind` lấy từ nhật ký persona (ví dụ `hard_negative:exec_debug`).

**Báo cáo kết quả theo hai cách:** (a) chỉ tính `attack` là dương; (b) tính cả `attack ∪ attack_derived` là dương.

### 8.3. Nhãn theo cửa sổ (per-actor window)

- Cửa sổ có độ dài cố định (ví dụ 5 phút), tính theo từng `user` hoặc theo (`user`, `sourceIP`).
- Cửa sổ là **dương** nếu chứa ít nhất một event `attack`.
- Khi tổng hợp cảnh báo, một lần chạy được tính là **phát hiện** nếu ít nhất một cửa sổ hoặc event của nó vượt ngưỡng. Như vậy có thể báo cáo cả recall theo event lẫn recall theo lần chạy.

---

## 9. Ước tính dung lượng

Công thức: **dung lượng/ngày ≈ (số event/s) × (kích thước trung bình mỗi event) × 86.400**.

- Ở mức RequestResponse, K8NTEXT đo được khoảng 3,5 KB/dòng [1].
- Với policy trên, đa số event là Metadata (khoảng 0,7–1,2 KB), còn event ở mức Request lớn hơn (3–6 KB). Lấy trung bình khoảng 1,5 KB.

| Tốc độ event | Thô/ngày | Sau zstd (khoảng 8–12 lần) | 16 ngày thô / nén |
|---|---|---|---|
| 2 event/s | khoảng 260 MB | khoảng 25 MB | 4,2 GB / 0,4 GB |
| 5 event/s | khoảng 650 MB | khoảng 65 MB | 10,4 GB / 1 GB |
| 10 event/s | khoảng 1,3 GB | khoảng 130 MB | 21 GB / 2 GB |

- **Đo thực tế trong giờ đầu** bằng `wc -l` và `du -h` trên `audit.log`, và xem 20 tổ hợp (`user`, `verb`, `resource`) xuất hiện nhiều nhất bằng `jq`.
- Nếu vượt 10 event/s, điều chỉnh rule `events` (mục 3.1) **trước khi đóng băng**.

---

## 10. Lịch thực hiện, bám theo đề cương

| Ngày | Việc | Đầu ra |
|---|---|---|
| **T3 24/11** | Dựng VPS (swap, giới hạn Docker log, ufw, NTP, tắt auto-reboot). Dựng kind có audit. Tạo mạng `lab-users`/`lab-ext`. **Thử từng kịch bản S1–S5 một lần** và chạy checklist ở mục 12 | Policy v0.x, dữ liệu thử nghiệm (pilot, **không dùng để train**) |
| **T4 25/11** (sáng) | Dựng app demo và persona, đo 1 giờ, chỉnh rule `events`. **Đóng băng policy v1.0**, ghi sha256. Khoảng 12:00 (UTC+7) **bắt đầu baseline** | `runs/meta/` |
| 25/11 12:00 → 30/11 00:00 | **TRAIN, chỉ benign**, khoảng 4,5 ngày, có cả T7 28/11 và CN 29/11. Bỏ 6 giờ đầu (burn-in). Trên laptop, phát triển parser và đặc trưng với dữ liệu kéo về hằng ngày | Dữ liệu train |
| T2 30/11 | **VALIDATION, chỉ benign**, 24 giờ, dùng để chọn ngưỡng (ví dụ FPR khoảng 1%, hoặc top-k mỗi ngày) | Dữ liệu validation |
| T3 01/12 → T7 05/12 | **TEST hỗn hợp:** benign tiếp tục, khoảng 30–40 lần chạy tấn công vào giờ ngẫu nhiên, drift lành tính (`dave-intern` từ 02/12, thêm service mới 03/12). Train IF trên laptop song song | Dữ liệu test cùng các manifest |
| CN 06/12 | Dự phòng: chạy bù những lần bị lỗi, chụp `audit.log` cuối | |
| T2 07/12 → T3 08/12 | **Cross-cluster:** dừng `lab`, dựng k3d `xc` với cùng policy. Chạy khoảng 24 giờ benign rút gọn và một tập con tấn công (khoảng 10 lần) | Dữ liệu cross-cluster |
| T4 09/12 → T5 10/12 | Kéo toàn bộ dữ liệu, kiểm tra sha256, lưu bản sao thứ hai. **Ghi lại phiên bản các thành phần** (`kubectl version`, kind, digest image node, image persona). Xoá VPS | Bộ dữ liệu đóng gói |

**Thử nghiệm cross-cluster (tuần 4):**
- **k3d:** đo được cả recall và FPR khi chuyển sang một bản phân phối khác.
- **K8NTEXT** [1]: chỉ đo được FPR, vì dataset chỉ có benign. Policy của họ ghi RequestResponse, nên phải **chiếu event của họ về đúng các trường mà policy của mình sẽ ghi**: bỏ `responseObject`, chỉ giữ body ở các resource thuộc rule (3)–(6). Có vậy mới so sánh công bằng.

---

## 11. Rủi ro và cách giảm thiểu

| Rủi ro | Cách giảm thiểu |
|---|---|
| VPS hết hạn hoặc hỏng giữa chừng | Kéo dữ liệu hằng ngày; script dựng lại cluster trong dưới 1 giờ; mốc 10/12 |
| Hết RAM (từng xảy ra với kind trong [4]) | Không dùng stack collector nặng; có swap; ghi RAM vào `health.csv`; giới hạn `resources.limits` cho app demo |
| Mất log im lặng [5] | Canary 12 event/giờ, `apiserver_audit_error_total`, mode `blocking` |
| Rò rỉ nhãn (User-Agent, tên object, IP) | Mục 6.2 và 7.3; biến thể IP nội bộ; khi so sánh nhóm đặc trưng, thêm một lượt **bỏ hẳn IP** |
| Baseline quá ngắn cho đặc trưng theo từng actor [6] | Có khoảng 4,5 ngày cộng 1 ngày validation; bot chạy 24/7; báo cáo giới hạn này |
| Đổi policy giữa chừng | Đóng băng v1.0 và kiểm tra sha256 hằng ngày |
| Hành vi lan từ lần chạy trước sang lần sau (carry-over) [4] | Cleanup sau mỗi lần chạy; cách nhau ít nhất 30 phút; manifest ghi đủ `objects_created` |
| Dữ liệu nhạy cảm trong log | Secret/ConfigMap chỉ ghi Metadata; TokenRequest không ghi response; không đặt secret vào biến môi trường của pod demo |

---

## 12. Checklist trước khi bắt đầu baseline

- [ ] `audit.log` đang được ghi; `jq` trên một dòng thấy đủ `user`, `sourceIPs`, `objectRef`, `responseStatus`, `annotations`.
- [ ] Trong 20 tổ hợp (`user`, `verb`, `resource`) xuất hiện nhiều nhất, không còn lease hay healthz của component hệ thống.
- [ ] Mỗi kịch bản thử nghiệm đều thấy được:
  - S1: request tới `/api`, `/apis` cùng SSRR;
  - S2: `list secrets` với namespace rỗng, `pods/exec` có lệnh đọc token, TokenRequest có `expirationSeconds`, CSR cùng `approval`;
  - S3: `pods/exec` ở cả verb `create` và `get`;
  - S4: `requestObject` có `privileged`/`hostPath`;
  - S5: `sourceIPs` mang IP `lab-ext`, RBAC create, có 403.
- [ ] **Không** có `data` của Secret trong log: `grep '"resource":"secrets"' audit.log | grep -c requestObject` phải bằng 0.
- [ ] `apiserver_audit_error_total` = 0; canary đủ 12 event/giờ.
- [ ] Mỗi persona hiện đúng IP cố định trong `sourceIPs`.
- [ ] Policy v1.0 đã có sha256 và `CHANGELOG`; NTP đồng bộ; VPS đặt múi giờ UTC.
- [ ] Đã thử trọn quy trình **kéo về laptop → kiểm tra sha256 → parse ra Parquet**.
- [ ] RAM khả dụng ≥ 3 GB; ổ đĩa đủ cho kịch bản 10 event/s.
- [ ] Đã tắt auto-reboot; script dựng lại đã được thử ít nhất một lần.

---

## Tài liệu tham khảo

1. M. Franzil, V. Armani, L. A. D. Knob, D. Siracusa. *Sharpening Kubernetes audit logs with context awareness.* Computer Networks, 2025. doi:10.1016/j.comnet.2025.111890 · arXiv:2506.16328 · Dataset: https://github.com/daisyfbk/k8ntext
2. C. Cao, A. Blaise, S. Verwer, F. Rebecchi. *Learning State Machines to Monitor and Detect Anomalies on a Kubernetes Cluster.* ARES 2022. doi:10.1145/3538969.3543810 · arXiv:2207.12087
3. C. Cesarano, R. Natella. *KubeFence: Security Hardening of the Kubernetes Attack Surface.* DSN 2025. doi:10.1109/DSN64029.2025.00054 · arXiv:2504.11126
4. I. Mohammed, Q. Liu, N. K. Shashidhar. *Measuring Telemetry Retention and Stability for Post-Termination Forensics in a Single-Node Kubernetes Cluster.* Preprints, 2026. doi:10.20944/preprints202610.2335.v1
5. K. P. Mukkamala, S. Achar. *Silent Log Loss in Kubernetes: Mechanisms, Detection, and a Sequence-Marker Solution.* SSRN, 2026. doi:10.2139/ssrn.7525898
6. M. A. Malak, A. Mohamed. *Human Focused Behavioral Anomaly Detection in AWS CloudTrail Logs Using Two Stage Isolation Forest.* ITC-Egypt 2026. doi:10.1109/ITC-Egypt70422.2026.11765615
7. A. P. N. Pamungkas, J. Sutopo. *Contextual Anomaly Detection on AWS CloudTrail Logs Using an Unsupervised ML Approach.* Rabit, 2026. doi:10.36341/rabit.v11i2.8056
8. W. O. Ganiyu, J. A. Ayeni, O. S. Ojo. *A Unified XGBoost-Based Framework for Detecting Full-Lifecycle Attacks in Containerized Cluster Environments.* Zenodo, 2026. doi:10.5281/zenodo.20048163
9. M. S. I. Shamim, F. A. Bhuiyan, A. Rahman. *XI Commandments of Kubernetes Security: A Systematization of Knowledge Related to Kubernetes Security Practices.* IEEE SecDev 2020. doi:10.1109/SecDev45635.2020.00025
10. Datadog. *Stratus Red Team — Kubernetes techniques.* https://stratus-red-team.cloud/attack-techniques/kubernetes/ · mã nguồn: https://github.com/DataDog/stratus-red-team
11. Kubernetes Documentation. *Auditing*: https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/ · *kube-apiserver reference*: https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/
12. kind Documentation. *Auditing*: https://kind.sigs.k8s.io/docs/user/auditing/ · k3s Documentation: https://docs.k3s.io/
13. Microsoft. *Threat Matrix for Kubernetes*: https://microsoft.github.io/Threat-Matrix-for-Kubernetes/ · MITRE ATT&CK *Containers Matrix*: https://attack.mitre.org/matrices/enterprise/containers/
