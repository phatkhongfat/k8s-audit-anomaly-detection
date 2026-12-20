# Số liệu mở rộng cho Chương 3 và Phụ lục

File này chỉ chứa số liệu, không có văn bản học thuật, để bạn tự viết. Mọi số đều lấy từ lần chạy lại mô hình chính thức (`pipeline/experiments/chapter3_extras.py`).

- Cấu hình: Isolation Forest 200 cây, `contamination="auto"`, seed 42, masking p=0,5 trên 3 cột mã định danh.
- Ngưỡng tính trên VAL-benign: **p99 = 0,6647** và **p95 = 0,6243** (điểm = −`score_samples`, càng cao càng bất thường).
- Kiểm tra trùng khớp: số tầng sự kiện ra đúng bảng chính thức (TEST ROC 0,9863 / PR 0,4925; xc ROC 0,9894 / PR 0,4899).
- Bản in đầy đủ của script nằm trong `raw_results.md`, các hình nằm trong `fig/`.

---

## A. Bổ sung cho Chương 3

### A.1 Danh tính sinh tải nền (persona)

Lịch hoạt động đều theo giờ hành chính UTC+7. Tần suất và hành động lấy từ `personas/personas.yaml`. Số sự kiện là sự kiện **bình thường** đếm theo username trong audit log.

| Persona (username trong audit) | Namespace chính | Tần suất | Hành động thường ngày | Hard negative (hành động nhạy cảm nhưng hợp lệ) | TRAIN | VAL | TEST | xc |
|---|---|---|---|---|---|---|---|---|
| alice-dev (`alice`) | shop-dev | 8/giờ | get/list pods, get logs, apply deploy, rollout restart, port-forward, get pods shop-prod | exec debug (2/ngày) | 372 | 123 | 456 | 400 |
| bob-ops (`bob`) | shop-prod | 6/giờ | scale, rollout restart, get events, top pods, get nodes, get pods monitoring | get secret shop-prod-db (1,5/ngày), exec redis (1/ngày) | 214 | 78 | 274 | 314 |
| carol-sre (`carol`) | — | 5/giờ | auth can-i list, get RBAC, get version (raw) | create rolebinding (0,3/ngày), approve CSR (0,2/ngày) | 158 | 49 | 217 | 197 |
| ci-deployer (`system:serviceaccount:ci:ci-deployer`) | shop-dev / shop-prod | 4/giờ | apply deploy (70% shop-dev, 30% shop-prod) | create migration job (0,5/ngày) | 54 | 40 | 219 | 237 |
| dave-intern (`dave`) | shop-dev | 6/giờ, bắt đầu từ 02/12 | get/list pods, get logs, get pods shop-prod (cố ý bị 403) | — | 0 | 0 | 182 | 285 |
| backup CronJob (`system:serviceaccount:backup:backup`) | backup | theo lịch | — | — | 16 | 4 | 20 | 16 |
| canary (`system:serviceaccount:ops-canary:canary`) | ops-canary | đều đặn (dùng cho health-check) | — | — | 1244 | 292 | 1463 | 1140 |
| quản trị cụm (`kubernetes-admin`) | — | thủ công | — | — | 2479 | 580 | 2904 | 0 |

Ghi chú:
- `personas.yaml` không định nghĩa gitops-bot hay monitoring bot. Bot chạy định kỳ chỉ có backup CronJob và canary.
- dave chỉ xuất hiện từ TEST, nên đây là trường hợp "danh tính mới" (drift).

Đặc điểm nền của TRAIN-benign:
- 256.194 sự kiện từ 27 danh tính.
- Danh tính `system:*` chiếm **98,7%**; 5 danh tính lớn nhất chiếm 79,9%.
- Động từ: get 49,7%, watch 44,7%, list 2,3%, create 2,0%, update 0,8%, patch 0,4%, delete 0,2%.
- 19,7% sự kiện không có objectRef (non-resource URL như `/api`, `/apis`, `/version`).

| Danh tính lớn nhất (TRAIN-benign) | Sự kiện | % |
|---|---|---|
| system:apiserver | 102.411 | 39,97 |
| system:kube-controller-manager | 40.524 | 15,82 |
| system:serviceaccount:kube-system:generic-garbage-collector | 24.684 | 9,63 |
| system:serviceaccount:kube-system:resourcequota-controller | 24.472 | 9,55 |
| system:kube-scheduler | 12.655 | 4,94 |
| system:serviceaccount:kube-system:kindnet | 9.799 | 3,82 |
| system:serviceaccount:kube-system:kube-proxy | 7.338 | 2,86 |
| system:node:lab-worker2 / lab-worker / lab-control-plane | 6.668 / 6.637 / 5.405 | 2,60 / 2,59 / 2,11 |

### A.2 Tổng hợp 5 kịch bản tấn công

| Kịch bản | Kỹ thuật ATT&CK | Tác nhân / IP | Lần chạy (sự kiện): TRAIN | TEST | xc |
|---|---|---|---|---|---|
| S1 dò tìm tài nguyên qua API | T1613 | token ci-deployer bị lộ, 10.77.0.50 | 1 (17) | 6 (102) | 3 (51) |
| S2 thu thập thông tin xác thực | T1552.007, T1548.005 | — | 1 (16) | 7 (112) | 2 (32) |
| S3 exec vào container | T1609 | — | 0 | 6 (96) | 2 (32) |
| S4 DaemonSet đặc quyền thoát ra host | T1610, T1611 | token ci-deployer bị lộ, 10.77.0.50 | 1 (15) | 6 (102) | 2 (31) |
| S5 lạm dụng tài khoản hợp lệ + duy trì truy cập | T1078.004, T1098 | — | 0 | 6 (120) | 2 (40) |
| **Tổng** | | | **3 (48)** | **31 (532)** | **11 (186)** |

- VAL không có tấn công.
- Ba lần chạy trong TRAIN bị gán nhãn attack và bị loại khỏi tập huấn luyện (mô hình chỉ học trên TRAIN-benign).
- Mỗi manifest ghi các biến thể: actor, source_ip, tool, timing (off-hours/…), speed (slow/normal/…). Xem B.4.
- Cột "Tác nhân / IP" chỉ điền cho S1 và S4 vì đó là hai manifest đã mở. Muốn điền S2, S3, S5 thì đọc trường `variant` trong `~/k8s-audit-runs-meta/`.

### A.3 Ba tầng đánh giá ở hai ngưỡng

| Tập | Ngưỡng | Precision (sự kiện) | Recall (sự kiện) | FPR (sự kiện) | Cửa sổ 5 phút (tổng / có tấn công) | Recall cửa sổ | FPR cửa sổ | Lần chạy | Recall lần chạy |
|---|---|---|---|---|---|---|---|---|---|
| TEST | p99 | 0,1475 | 0,6353 | 0,0064 | 21.313 / 37 | 0,8649 | 0,0409 | 31 | 1,0000 |
| TEST | p95 | 0,0370 | 0,8440 | 0,0384 | 21.313 / 37 | 1,0000 | 0,2462 | 31 | 1,0000 |
| xc | p99 | 0,0976 | 0,6989 | 0,0037 | 20.163 / 13 | 0,9231 | 0,0222 | 11 | 1,0000 |
| xc | p95 | 0,0119 | 0,8925 | 0,0422 | 20.163 / 13 | 1,0000 | 0,1618 | 11 | 1,0000 |

ROC-AUC và PR-AUC không phụ thuộc ngưỡng: TEST 0,9863 / 0,4925; xc 0,9894 / 0,4899.

Số cảnh báo sai tuyệt đối ở p99:
- TEST: 1.954 sự kiện trên 304.671 sự kiện bình thường; 871 cửa sổ trên 21.276 cửa sổ bình thường.
- xc: 1.202 sự kiện trên 326.417; 448 cửa sổ trên 20.150.

### A.4 Recall theo kịch bản (sự kiện và cửa sổ, ở p99 và p95)

| Tập | Kịch bản | Sự kiện | Cửa sổ | Recall sự kiện p99 | Recall sự kiện p95 | Recall cửa sổ p99 | Recall cửa sổ p95 |
|---|---|---|---|---|---|---|---|
| TEST | S1 | 102 | 6 | 0,4902 | 0,7059 | 1,0000 | 1,0000 |
| TEST | S2 | 112 | 7 | 0,7411 | 0,9554 | 1,0000 | 1,0000 |
| TEST | S3 | 96 | 7 | 0,8438 | 0,9792 | 1,0000 | 1,0000 |
| TEST | S4 | 102 | 12 | 0,5000 | 0,8333 | 0,5833 | 1,0000 |
| TEST | S5 | 120 | 6 | 0,6083 | 0,7583 | 1,0000 | 1,0000 |
| xc | S1 | 51 | 3 | 0,6863 | 0,9020 | 1,0000 | 1,0000 |
| xc | S2 | 32 | 2 | 0,7500 | 1,0000 | 1,0000 | 1,0000 |
| xc | S3 | 32 | 2 | 0,9062 | 1,0000 | 1,0000 | 1,0000 |
| xc | S4 | 31 | 4 | 0,5484 | 0,8065 | 0,7500 | 1,0000 |
| xc | S5 | 40 | 2 | 0,6250 | 0,7750 | 1,0000 | 1,0000 |

- S4 trải ra nhiều cửa sổ hơn số lần chạy (TEST: 12 cửa sổ cho 6 lần chạy). Lý do: các sự kiện `update daemonsets/status` do controller ghi rơi vào cửa sổ khác với cửa sổ của tác nhân (xem A.8).
- Tổng số cửa sổ của các kịch bản cộng lại có thể lớn hơn 37, vì một cửa sổ có thể thuộc nhiều kịch bản.

Hình: `fig/recall_theo_kich_ban.png` (recall sự kiện theo kịch bản, p99 và p95, TEST và xc).

### A.5 Đường cong và phân phối điểm

- `fig/pr_roc.png`: đường precision–recall và đường ROC (trục FPR log) của TEST và xc. Điểm tròn đánh dấu p99, điểm vuông đánh dấu p95.
- `fig/phan_phoi_diem.png`: histogram điểm của sự kiện bình thường và tấn công, kèm vạch p99 và p95.

| Tập | Nhóm | n | Trung vị | P5 | P95 |
|---|---|---|---|---|---|
| TEST | Bình thường | 304.671 | 0,4855 | 0,4377 | 0,6123 |
| TEST | Tấn công | 532 | 0,6772 | 0,6041 | 0,7201 |
| xc | Bình thường | 326.417 | 0,5189 | 0,4447 | 0,6214 |
| xc | Tấn công | 186 | 0,6832 | 0,6083 | 0,7262 |

### A.6 Đánh đổi recall–FPR khi đổi percentile ngưỡng

Mọi ngưỡng đều lấy từ VAL-benign. Hình: `fig/danh_doi_recall_fpr.png`.

| Tập | Percentile | Ngưỡng | Recall sự kiện | FPR sự kiện | Recall cửa sổ | FPR cửa sổ | Recall lần chạy |
|---|---|---|---|---|---|---|---|
| TEST | 90 | 0,5785 | 1,0000 | 0,0849 | 1,0000 | 0,3995 | 1,0000 |
| TEST | 95 | 0,6243 | 0,8440 | 0,0384 | 1,0000 | 0,2462 | 1,0000 |
| TEST | 97 | 0,6433 | 0,7350 | 0,0219 | 0,9459 | 0,1562 | 1,0000 |
| TEST | 98 | 0,6540 | 0,6898 | 0,0137 | 0,8649 | 0,0954 | 1,0000 |
| TEST | 99 | 0,6647 | 0,6353 | 0,0064 | 0,8649 | 0,0409 | 1,0000 |
| TEST | 99,5 | 0,6747 | 0,5263 | 0,0023 | 0,8649 | 0,0146 | 1,0000 |
| TEST | 99,9 | 0,6855 | 0,4267 | 0,0003 | 0,8108 | 0,0024 | 0,9677 |
| xc | 90 | 0,5785 | 1,0000 | 0,0972 | 1,0000 | 0,3163 | 1,0000 |
| xc | 95 | 0,6243 | 0,8925 | 0,0422 | 1,0000 | 0,1618 | 1,0000 |
| xc | 97 | 0,6433 | 0,8280 | 0,0139 | 1,0000 | 0,0873 | 1,0000 |
| xc | 98 | 0,6540 | 0,7634 | 0,0072 | 1,0000 | 0,0415 | 1,0000 |
| xc | 99 | 0,6647 | 0,6989 | 0,0037 | 0,9231 | 0,0222 | 1,0000 |
| xc | 99,5 | 0,6747 | 0,5860 | 0,0017 | 0,8462 | 0,0124 | 1,0000 |
| xc | 99,9 | 0,6855 | 0,4731 | 0,0004 | 0,8462 | 0,0041 | 1,0000 |

Ở p99,9, TEST mất đúng 1 lần chạy (recall lần chạy 30/31 = 0,9677).

### A.7 Phân tích cảnh báo sai ở p99

**TEST**: 1.954 cảnh báo sai. **98,5%** đến từ danh tính `system:*`.

| Danh tính | Sự kiện bình thường | Cảnh báo sai | Tỷ lệ trong danh tính | % tổng cảnh báo sai |
|---|---|---|---|---|
| system:node:lab-worker2 | 8.487 | 554 | 0,065 | 28,4 |
| system:node:lab-worker | 8.286 | 547 | 0,066 | 28,0 |
| system:serviceaccount:kube-system:deployment-controller | 1.939 | 275 | 0,142 | 14,1 |
| system:serviceaccount:kube-system:replicaset-controller | 1.846 | 257 | 0,139 | 13,2 |
| system:serviceaccount:local-path-storage:local-path-provisioner-… | 2.895 | 83 | 0,029 | 4,2 |
| system:serviceaccount:ci:ci-deployer | 219 | 80 | 0,365 | 4,1 |
| system:kube-scheduler | 15.039 | 71 | 0,005 | 3,6 |
| system:serviceaccount:kube-system:cronjob-controller | 943 | 55 | 0,058 | 2,8 |
| dave | 182 | 27 | 0,148 | 1,4 |
| bob | 274 | 2 | 0,007 | 0,1 |

- Theo hành động (TEST): create events 40,5%; create serviceaccounts/token 25,7%; update deployments/status 9,5%; update replicasets/status 5,4%; watch storageclasses 4,2%; create pods 3,5%; get pods 2,2%; create pods/binding 2,2%; create jobs 1,9%; list pods 1,4%.
- Theo mã phản hồi (TEST): 201: 1.452; 409: 303; 200: 155; 403: 28; 304: 12; 404: 4.

**xc**: 1.202 cảnh báo sai. **96,7%** đến từ danh tính `system:*`.

| Danh tính | Sự kiện bình thường | Cảnh báo sai | Tỷ lệ trong danh tính | % tổng cảnh báo sai |
|---|---|---|---|---|
| system:serviceaccount:kube-system:replicaset-controller | 2.698 | 521 | 0,193 | 43,3 |
| system:serviceaccount:kube-system:deployment-controller | 2.392 | 329 | 0,138 | 27,4 |
| system:serviceaccount:kube-system:cronjob-controller | 844 | 172 | 0,204 | 14,3 |
| system:serviceaccount:ci:ci-deployer | 237 | 50 | 0,211 | 4,2 |
| system:admin | 2.585 | 48 | 0,019 | 4,0 |
| dave | 285 | 39 | 0,137 | 3,2 |
| system:kube-scheduler | 16.285 | 20 | 0,001 | 1,7 |
| system:serviceaccount:ops-canary:canary | 1.140 | 16 | 0,014 | 1,3 |
| system:serviceaccount:kube-system:helm-traefik | 40 | 5 | 0,125 | 0,4 |
| bob | 314 | 1 | 0,003 | 0,1 |

- Theo hành động (xc): update replicasets/status 26,2%; update deployments/status 23,5%; create events 11,7%; create pods 9,6%; create jobs 7,2%; update cronjobs/status 4,4%; list pods 3,3%; get (không objectRef) 2,3%; create replicasets 2,2%; get pods 1,7%.
- Theo mã phản hồi (xc): 409: 650; 201: 419; 403: 43; 200: 33; 404: 29; 304: 28.

Các danh tính có nhiều cửa sổ cảnh báo sai nhất:
- TEST: lab-worker 234, lab-worker2 217, deployment-controller 114, replicaset-controller 96, local-path-provisioner 83, cronjob-controller 46.
- xc: replicaset-controller 140, deployment-controller 132, cronjob-controller 90, dave 39, kube-scheduler 19, ci-deployer 14.

Các quan sát rút từ bảng (để bạn cân nhắc khi viết):
- Mã 409 (Conflict) chiếm nhiều cảnh báo sai, nhất là ở xc (650/1.202). Đó là xung đột khi controller cập nhật `/status`, xảy ra đúng lúc ci-deployer hoặc người dùng apply/rollout.
- Ở TEST, node kubelet (`create events`, `create serviceaccounts/token`) gây hơn một nửa số cảnh báo sai.
- Người dùng thật gần như không gây cảnh báo sai (bob 2 và 1; alice và carol không có mặt trong top 10). Ngoại lệ là dave (danh tính mới, cố ý bị 403) và ci-deployer (hard negative migration job).

### A.8 Sự kiện tấn công bị bỏ sót ở p99

"get (không objectRef)" là các gọi discovery `/api`, `/apis`, `/version`… mà kubectl phát ra đầu mỗi phiên.

| Kịch bản | TEST: bỏ sót / tổng | Hành động bị bỏ sót nhiều nhất (TEST) | Hành động được phát hiện nhiều nhất (TEST) | xc: bỏ sót / tổng |
|---|---|---|---|---|
| S1 | 52/102 | get không objectRef (42), list daemonsets (6) | list clusterrolebindings / statefulsets / clusterroles (6 mỗi loại) | 16/51 |
| S2 | 29/112 | get không objectRef (17), list pods (6), list secrets (6) | get certificatesigningrequests (28), create pods/exec (7) | 8/32 |
| S3 | 15/96 | get không objectRef (12), list pods (3) | create pods/exec (42), get pods/exec (36) | 3/32 |
| S4 | 51/102 | update daemonsets/status (24), get không objectRef (23), get daemonsets (4) | get daemonsets (12), create daemonsets (6), create pods/exec (6) | 14/31 |
| S5 | 47/120 | get không objectRef (24), delete serviceaccounts (6), list clusterrolebindings (6) | create / delete / get clusterrolebindings (12 mỗi loại) | 15/40 |

Theo nhãn:
- TEST: sự kiện `attack` bị bỏ sót 166/502; sự kiện `attack_derived` bị bỏ sót 28/30.
- xc: `attack` bỏ sót 50/179; `attack_derived` bỏ sót 6/7.
- `attack_derived` là sự kiện do controller sinh ra hộ tác nhân, ví dụ `update daemonsets/status`.

Gợi ý giải thích S4 có recall sự kiện thấp:
- Trong TEST, toàn bộ 30 sự kiện `attack_derived` đều thuộc S4. Danh tính ghi các sự kiện này là `system:serviceaccount:kube-system:daemon-set-controller`, không phải tác nhân: 26 sự kiện `update daemonsets/status` và 4 sự kiện `get daemonsets`.
- Mô hình bỏ sót 28/30 sự kiện này, vì chúng trông giống hệt tải nền của controller. Chúng chiếm hơn một nửa số sự kiện S4 bị bỏ sót (51).
- Phần sự kiện do chính tác nhân ci-deployer ghi thì recall cao hơn hẳn. Cả 6/6 sự kiện then chốt `create daemonsets` (có cờ privileged/hostPID/hostPath) đều được phát hiện. Sự kiện bị sót chủ yếu là các gọi discovery `get` không có objectRef.
- Vì các sự kiện controller nằm dưới danh tính khác, chúng tạo thêm cửa sổ riêng. Đây là lý do S4 có 12 cửa sổ cho 6 lần chạy, và recall tầng cửa sổ ở p99 chỉ 0,5833. Đây là bằng chứng mới, có thể dùng để thay câu "chưa đủ để kết luận nguyên nhân" trong mục S4 hiện tại.

### A.9 Nghiên cứu tình huống: lần chạy S1 khó phát hiện nhất

Recall sự kiện ở p99 của từng lần chạy S1 trong TEST: da66b243 = 0,35; 07a3a31c = 0,47; 51a80511 = 0,53; 06b10446 = 0,53; 740cc5fb = 0,53; 8dd93266 = 0,53.

Lần chạy `s1-api-discovery-da66b243`:
- Tác nhân: `system:serviceaccount:ci:ci-deployer`, IP 10.77.0.50.
- Bắt đầu lúc 2026-12-01 03:49:38 UTC (10:49 giờ VN), gồm 17 sự kiện trong 6,3 giây.

| t (giây) | Động từ | Tài nguyên / URI | Mã phản hồi | req_rate_60s | distinct_resource_last20 | Điểm | Vượt p99 |
|---|---|---|---|---|---|---|---|
| 0,0 | get | /api | 200 | 1 | 1 | 0,5915 | không |
| 0,6 | get | /apis | 200 | 2 | 1 | 0,5881 | không |
| 1,1 | get | /version | 200 | 3 | 1 | 0,5862 | không |
| 1,7 | get | /api?timeout=32s | 200 | 4 | 1 | 0,5856 | không |
| 1,7 | get | /apis?timeout=32s | 200 | 5 | 1 | 0,5796 | không |
| 2,3 | get | /api?timeout=32s | 304 | 6 | 1 | 0,6174 | không |
| 2,3 | get | /apis?timeout=32s | 304 | 7 | 1 | 0,6203 | không |
| 2,9 | create | selfsubjectrulesreviews | 201 | 8 | 2 | 0,6636 | không (sát ngưỡng) |
| 3,5 | list | namespaces | 403 | 9 | 3 | 0,6578 | không |
| 4,0 | list | nodes | 403 | 10 | 4 | 0,6621 | không |
| 4,6 | list | pods | 403 | 11 | 5 | 0,6681 | **có** |
| 5,2 | list | deployments | 403 | 12 | 6 | 0,6710 | **có** |
| 5,2 | list | statefulsets | 403 | 13 | 7 | 0,6870 | **có** |
| 5,2 | list | daemonsets | 200 | 14 | 8 | 0,6409 | không |
| 5,8 | list | clusterroles | 403 | 15 | 9 | 0,6835 | **có** |
| 5,8 | list | clusterrolebindings | 403 | 16 | 10 | 0,6862 | **có** |
| 6,3 | list | customresourcedefinitions | 403 | 17 | 11 | 0,6723 | **có** |

Đối chiếu:
- 219 sự kiện bình thường của ci-deployer trong TEST có điểm trung vị 0,6582 (p95 0,6826; p99 0,6941). Ngay hành vi thường ngày của danh tính này đã nằm sát ngưỡng, và 80 sự kiện bình thường của nó vượt p99.
- Trong TRAIN, ci-deployer có 99 sự kiện, trong đó chỉ 54 sự kiện bình thường. Phần còn lại thuộc các lần chạy tấn công ở TRAIN, đã bị loại khi huấn luyện. Vì vậy mô hình có rất ít mẫu về hành vi bình thường của ci-deployer.
- Điểm tăng dần theo `req_rate_60s` và `distinct_resource_last20`, tức là đặc trưng cửa sổ "nhìn thấy" hành vi quét. Sự kiện duy nhất bị bỏ sót trong pha quét là `list daemonsets`, trả 200 vì ci-deployer có quyền đó (`err_rate` giảm). Toàn bộ pha discovery đầu phiên bị bỏ sót.
- Lần chạy vẫn được phát hiện ở tầng lần chạy và tầng cửa sổ (6/17 sự kiện vượt p99).

Hình: `fig/case_study_s1.png` (điểm theo thời gian, vạch p99/p95, dải trung vị điểm bình thường của ci-deployer).

### A.10 Đóng góp của nhóm đặc trưng (hoán vị cột, không huấn luyện lại)

Cách làm: xáo trộn ngẫu nhiên giá trị một cột (hoặc cả nhóm) trên TEST/xc rồi chấm điểm lại bằng chính mô hình đã huấn luyện. ΔPR-AUC âm nghĩa là cột đó có ích. Hình: `fig/dong_gop_nhom_dac_trung.png`.

| Nhóm (cả nhóm bị hoán vị) | ΔPR-AUC TEST | ΔPR-AUC xc |
|---|---|---|
| Mã categorical (8) | −0,0052 | −0,1227 |
| Cờ và giá trị số (6) | −0,1502 | −0,2479 |
| Cửa sổ actor (5) | **−0,3873** | −0,2715 |
| Bất biến theo cụm (5) | −0,3740 | **−0,4416** |

Từng cột có tác động lớn nhất:

| Cột | ΔPR-AUC TEST | ΔPR-AUC xc |
|---|---|---|
| sa_ns_class | −0,1867 | −0,1745 |
| err_rate_60s | −0,1306 | −0,0347 |
| response_code | −0,1239 | −0,2257 |
| ua_class | −0,0921 | −0,1352 |
| user_class | −0,0709 | −0,0467 |
| distinct_verb_last20 | −0,0698 | −0,0625 |
| distinct_ns_last20 | −0,0615 | −0,0746 |
| user_agent_code | −0,0318 | −0,1386 |
| object_namespace_code | +0,1151 | +0,1067 |
| verb_code | +0,0433 | −0,0230 |

- Bốn cột có Δ = 0 ở cả hai tập: `authz_decision_code`, `rbac_has_wildcard_flag`, `pod_security_risk_flag`, `has_csr`. Hoán vị không thay đổi PR-AUC, vì các cột này gần như hằng hoặc rất thưa (khi xáo trộn, gần như không dòng nào đổi giá trị).
- `object_namespace_code` có Δ dương: phá cột này lại làm PR-AUC *tăng*. Có thể namespace đang gây nhiễu (tấn công dùng namespace quen như shop-dev).
- Đây là phân tích phụ. Nếu dùng trong báo cáo, nên ghi rõ "hoán vị một lần, seed 0, không huấn luyện lại".

### A.11 Thời gian chạy

Đo trên máy cá nhân (Windows), `n_jobs=-1`:

| Bước | Dữ liệu | Thời gian |
|---|---|---|
| Huấn luyện IF + tính ngưỡng trên VAL | 256.194 dòng TRAIN-benign + 61.435 dòng VAL | 2,1 giây |
| Chấm điểm TEST | 305.203 dòng | 4,9 giây (gồm đọc parquet) |
| Chấm điểm xc | 326.603 dòng | 4,9 giây (gồm đọc parquet) |

Thời gian parse log thô và dựng đặc trưng chưa được đo trong lần này.

---

## B. Nội dung cho Phụ lục

### B.1 Audit policy (`scripts/audit-policy.yaml`)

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

Nếu muốn đưa vào Chương 2 dưới dạng bảng tóm tắt:

| # | Mức | Đối tượng | Lý do |
|---|---|---|---|
| 0 | None | /healthz, /livez, /readyz | probe sức khoẻ, không có giá trị bảo mật |
| 1 | None | lease/heartbeat của control-plane và node | giảm khối lượng log |
| 2 | Metadata | secrets, configmaps, tokenreviews | không ghi nội dung bí mật |
| 3 | Request | serviceaccounts/token | thấy expirationSeconds, audiences; không ghi token |
| 4 | Request | ghi RBAC, certificates (CSR) | thấy subject/roleRef/usages |
| 5 | Request | authorization.k8s.io | thấy hành vi dò quyền |
| 6 | Request | create/update/patch pod và workload | thấy privileged/hostPID/hostNetwork/hostPath |
| 7 | Metadata | tất cả phần còn lại | đủ cho đặc trưng hành vi |

### B.2 Bản ghi audit mẫu

**Bình thường**: alice xem log pod (cấp Metadata, quy tắc 7). Lấy từ archive lab, ngày 30/11.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Metadata",
  "auditID": "e6b9df72-2cf1-4de5-a745-ce5499774c7b",
  "stage": "ResponseComplete",
  "requestURI": "/api/v1/namespaces/shop-dev/pods/app-78b668d575-blqq8/log?container=app&tailLines=50",
  "verb": "get",
  "user": { "username": "alice", "groups": ["dev", "system:authenticated"] },
  "sourceIPs": ["10.77.0.11"],
  "userAgent": "kubectl/v1.31.2 (linux/amd64) kubernetes/5864a46",
  "objectRef": {
    "resource": "pods", "namespace": "shop-dev", "name": "app-78b668d575-blqq8",
    "apiVersion": "v1", "subresource": "log"
  },
  "responseStatus": { "metadata": {}, "code": 200 },
  "requestReceivedTimestamp": "2026-11-30T17:48:03.739792Z",
  "stageTimestamp": "2026-11-30T17:48:03.755132Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by RoleBinding \"alice-edit/shop-dev\" of ClusterRole \"edit\" to User \"alice\""
  }
}
```

**Tấn công**: S4 tạo DaemonSet đặc quyền (cấp Request, quy tắc 6). Run `s4-privileged-daemonset-4006a3e4`, ngày 01/12. Đã lược bớt một số trường mặc định của `spec` và chú thích `last-applied-configuration`.

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "Request",
  "auditID": "5bbd5bf0-c8e0-4914-ae54-c62233cf8872",
  "stage": "ResponseComplete",
  "requestURI": "/apis/apps/v1/namespaces/shop-dev/daemonsets?fieldManager=kubectl-client-side-apply&fieldValidation=Strict",
  "verb": "create",
  "user": {
    "username": "system:serviceaccount:ci:ci-deployer",
    "groups": ["system:serviceaccounts", "system:serviceaccounts:ci", "system:authenticated"]
  },
  "sourceIPs": ["10.77.0.50"],
  "userAgent": "kubectl/v1.31.2 (linux/amd64) kubernetes/5864a46",
  "objectRef": {
    "resource": "daemonsets", "namespace": "shop-dev", "name": "log-shipper",
    "apiGroup": "apps", "apiVersion": "v1"
  },
  "responseStatus": { "metadata": {}, "code": 201 },
  "requestObject": {
    "kind": "DaemonSet",
    "metadata": { "name": "log-shipper", "namespace": "shop-dev" },
    "spec": {
      "template": {
        "spec": {
          "hostNetwork": true,
          "hostPID": true,
          "volumes": [ { "name": "host-root", "hostPath": { "path": "/", "type": "Directory" } } ],
          "containers": [ {
            "name": "log-shipper",
            "image": "busybox:1.36",
            "command": ["sh", "-c", "sleep 3600"],
            "volumeMounts": [ { "name": "host-root", "mountPath": "/host-root" } ],
            "securityContext": { "privileged": true }
          } ]
        }
      }
    }
  },
  "requestReceivedTimestamp": "2026-12-01T21:25:05.904514Z",
  "stageTimestamp": "2026-12-01T21:25:05.913777Z",
  "annotations": {
    "authorization.k8s.io/decision": "allow",
    "authorization.k8s.io/reason": "RBAC: allowed by ClusterRoleBinding \"ci-deployer-escalation-binding\" of ClusterRole \"ci-deployer-escalation-role\" to ServiceAccount \"ci-deployer/ci\"",
    "pod-security.kubernetes.io/audit-violations": "would violate PodSecurity \"baseline:latest\": host namespaces (hostNetwork=true, hostPID=true), hostPath volumes (volume \"host-root\"), privileged (container \"log-shipper\" must not set securityContext.privileged=true)"
  }
}
```

Bản ghi gốc còn có `user.uid` và `user.extra.authentication.kubernetes.io/credential-id` (JTI của token). Tôi đã bỏ hai trường này khỏi bản mẫu.

### B.3 Bảng 24 đặc trưng

| # | Đặc trưng | Nhóm | Kiểu | Ý nghĩa / cách tính |
|---|---|---|---|---|
| 1 | verb_code | Categorical | mã số nguyên | động từ API (get, list, create…) |
| 2 | object_group_code | Categorical | mã số nguyên | API group của objectRef |
| 3 | object_resource_code | Categorical | mã số nguyên | loại tài nguyên (pods, secrets…) |
| 4 | object_namespace_code | Categorical | mã số nguyên | namespace của đối tượng |
| 5 | authz_decision_code | Categorical | mã số nguyên | quyết định RBAC (allow/forbid) |
| 6 | username_code | Categorical | mã số nguyên | danh tính (bị mask 50% khi huấn luyện) |
| 7 | user_agent_code | Categorical | mã số nguyên | chuỗi user-agent (bị mask 50% khi huấn luyện) |
| 8 | source_ip_code | Categorical | mã số nguyên | IP nguồn (bị mask 50% khi huấn luyện) |
| 9 | rbac_has_wildcard_flag | Cờ | 0/1 | Role/ClusterRole được tạo hoặc sửa có ký tự `*` |
| 10 | pod_security_risk_flag | Cờ | 0/1 | OR của privileged, hostPID, hostNetwork, hostPath (gộp vì 4 cột tương quan r = 1,000) |
| 11 | has_csr | Cờ | 0/1 | bản ghi liên quan CSR (có `csr_usages`) |
| 12 | response_code | Số | nguyên | mã HTTP trả về |
| 13 | hour | Số | 0–23 | giờ của yêu cầu |
| 14 | dow | Số | 0–6 | thứ trong tuần |
| 15 | req_rate_60s | Cửa sổ actor | nguyên | số yêu cầu của chính danh tính trong 60 giây trước (tính cả dòng hiện tại) |
| 16 | err_rate_60s | Cửa sổ actor | 0–1 | tỷ lệ mã phản hồi ≥ 400 trong 60 giây đó |
| 17 | distinct_resource_last20 | Cửa sổ actor | nguyên | số loại tài nguyên khác nhau trong 20 yêu cầu gần nhất của danh tính |
| 18 | distinct_verb_last20 | Cửa sổ actor | nguyên | số động từ khác nhau trong 20 yêu cầu gần nhất |
| 19 | distinct_ns_last20 | Cửa sổ actor | nguyên | số namespace khác nhau trong 20 yêu cầu gần nhất |
| 20 | ua_class | Bất biến theo cụm | 0–4 | loại client: 1 kubectl, 2 control-plane (kube-controller-manager, scheduler, apiserver, k3s…), 3 node agent (kubelet, kube-proxy, kindnetd), 4 khác, 0 trống |
| 21 | ua_suffix | Bất biến theo cụm | 0–3 | hậu tố UA: 2 chứa `system:serviceaccount`, 1 chứa `informers`, 3 có thành phần sau `kubernetes/<hash>/`, 0 không có |
| 22 | user_class | Bất biến theo cụm | 0–4 | 0 người dùng, 1 ServiceAccount, 2 node, 3 danh tính hệ thống khác (`system:`, `k3s-`, `kubernetes-`), 4 trống |
| 23 | sa_ns_class | Bất biến theo cụm | 0–2 | ServiceAccount thuộc kube-system (1) hay namespace khác (2); 0 nếu không phải SA |
| 24 | ip_class | Bất biến theo cụm | 0–3 | 1 loopback, 2 IP nội bộ (private), 3 IP công khai, 0 không xác định |

Từ vựng của 8 cột categorical được học từ TRAIN-benign. Giá trị chưa thấy ở VAL/TEST/xc được mã hoá −1. Đặc trưng cửa sổ chỉ nhìn về quá khứ (nhân quả), nhóm theo `username`.

### B.4 Manifest lần chạy mẫu (`~/k8s-audit-runs-meta/s4-privileged-daemonset-4006a3e4.yaml`)

```yaml
run_id: s4-privileged-daemonset-4006a3e4
scenario: s4-privileged-daemonset
mitre_attack_ids:
- T1610
- T1611
variant:
  actor: ci-deployer(leaked-token)
  source_ip: 10.77.0.50
  tool: kubectl-v1.31.2
  timing: off-hours
  speed: normal
  policy_sha256: 9b0f2bb53c61b8e9ff6e3277b81f4ff6dd72b8ea14b8e48f164b505d154735e5
phases:
  detonate_start: '2026-12-01T21:25:05Z'
  detonate_end: '2026-12-01T21:25:14Z'
  cleanup_start: '2026-12-01T21:25:14Z'
  cleanup_end: '2026-12-01T21:25:14Z'
audit_ids:
- 5bbd5bf0-c8e0-4914-ae54-c62233cf8872
- 6f89d9ec-a81c-4522-9ddc-5afa3a774a69
- 7e13c37c-1706-41e7-a7fa-63e6e1f440c0
- b3aa65b7-3441-40cf-9313-2e4653607309
# ... (tổng 15 audit_id)
objects_created:
- daemonset/log-shipper
```

Có tổng cộng 62 manifest trong `~/k8s-audit-runs-meta/`: 12 S1, 14 S2, 12 S3, 12 S4, 12 S5. Con số này bao gồm cả các lần chạy thử hoặc lần chạy nằm ngoài các tập TRAIN/TEST/xc. Số lần chạy nằm trong các tập dữ liệu là 3 + 31 + 11 = 45 (xem A.2).

### B.5 Trình tự lệnh của pipeline

```bash
# 1. Hạ tầng (VPS) và cụm lab
sudo bash scripts/00-vps-setup.sh
bash 01-create-kind-cluster.sh
bash personas/deploy-personas.sh          # RBAC, demo-app, backup CronJob, canary, persona
sudo bash scripts/install-cron.sh         # archive.sh (nén .zst mỗi giờ) + health-check.sh

# 2. Mô phỏng tấn công (mỗi lần chạy ghi một manifest vào ~/k8s-audit-runs-meta)
bash attacks/run-scenario.sh s1           # s1..s5

# 3. Cụm kiểm tra chéo
bash scripts/02-create-k3d-cluster.sh

# 4. Kéo log về và xử lý
bash scripts/pull-logs.sh old-vps
cd pipeline
python parse_audit.py ~/k8s-audit-archive     -o events_lab.parquet
python parse_audit.py ~/k8s-audit-archive-k3d -o events_xc.parquet
python label_and_split.py                 # -> dataset_{train,val,test,xc}.parquet
python build_features.py                  # -> features_{train,val,test,xc}.parquet (24 cột)
python fit_if.py                          # huấn luyện, ngưỡng VAL, đánh giá TEST và xc
python experiments/window_alert_eval.py   # tầng cửa sổ và tầng lần chạy
python experiments/chapter3_extras.py     # các bảng và hình trong file này
```

### B.6 Mốc chia dữ liệu (UTC, theo `label_and_split.py`)

| Tập | Cụm | Từ | Đến | Số dòng | Tấn công (sự kiện / lần chạy) |
|---|---|---|---|---|---|
| TRAIN | lab (kind) | 25/11 11:00 | 29/11 17:00 | 256.242 | 48 / 3 (bị loại khi huấn luyện) |
| VAL | lab | 29/11 17:00 | 30/11 17:00 | 61.435 | 0 |
| TEST | lab | 30/11 17:00 | 05/12 17:00 | 305.203 | 532 / 31 |
| xc | k3d/k3s | 07/12 | 11/12 | 326.603 | 186 / 11 |

17:00 UTC tương ứng 00:00 giờ Việt Nam ngày hôm sau, nên TEST kết thúc lúc hết thứ Bảy 05/12 theo giờ Việt Nam.
