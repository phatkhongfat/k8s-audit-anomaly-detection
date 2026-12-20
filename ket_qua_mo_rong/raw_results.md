# Số liệu mở rộng Chương 3 (seed 42, mask p=0.5)

Ngưỡng VAL-benign: p99=0.6647, p95=0.6243. Thời gian fit (gồm tính ngưỡng trên VAL): 2.1 s
Chấm điểm test: 305203 dòng trong 4.9 s
Chấm điểm xc: 326603 dòng trong 4.9 s

## 1. Ba tầng đánh giá ở p99 và p95
| Tập | Ngưỡng | ROC_AUC | PR_AUC | Precision_event | Recall_event | FPR_event | Số_cửa_sổ | Cửa_sổ_dương | Recall_window | FPR_window | Số_lần_chạy | Recall_run |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| TEST | p99 | 0.9863 | 0.4925 | 0.1475 | 0.6353 | 0.0064 | 21313 | 37 | 0.8649 | 0.0409 | 31 | 1.0000 |
| TEST | p95 | 0.9863 | 0.4925 | 0.0370 | 0.8440 | 0.0384 | 21313 | 37 | 1.0000 | 0.2462 | 31 | 1.0000 |
| xc | p99 | 0.9894 | 0.4899 | 0.0976 | 0.6989 | 0.0037 | 20163 | 13 | 0.9231 | 0.0222 | 11 | 1.0000 |
| xc | p95 | 0.9894 | 0.4899 | 0.0119 | 0.8925 | 0.0422 | 20163 | 13 | 1.0000 | 0.1618 | 11 | 1.0000 |

## 2. Recall theo kịch bản (tầng sự kiện và tầng cửa sổ)
| Tập | Kịch_bản | Số_sự_kiện | Event_p99 | Window_p99 | Số_cửa_sổ | Event_p95 | Window_p95 |
|---|---|---|---|---|---|---|---|
| TEST | S1 dò tìm qua API | 102 | 0.4902 | 1.0000 | 6 | 0.7059 | 1.0000 |
| TEST | S2 thu thập xác thực | 112 | 0.7411 | 1.0000 | 7 | 0.9554 | 1.0000 |
| TEST | S3 exec trong container | 96 | 0.8438 | 1.0000 | 7 | 0.9792 | 1.0000 |
| TEST | S4 workload đặc quyền | 102 | 0.5000 | 0.5833 | 12 | 0.8333 | 1.0000 |
| TEST | S5 lạm dụng tài khoản | 120 | 0.6083 | 1.0000 | 6 | 0.7583 | 1.0000 |
| xc | S1 dò tìm qua API | 51 | 0.6863 | 1.0000 | 3 | 0.9020 | 1.0000 |
| xc | S2 thu thập xác thực | 32 | 0.7500 | 1.0000 | 2 | 1.0000 | 1.0000 |
| xc | S3 exec trong container | 32 | 0.9062 | 1.0000 | 2 | 1.0000 | 1.0000 |
| xc | S4 workload đặc quyền | 31 | 0.5484 | 0.7500 | 4 | 0.8065 | 1.0000 |
| xc | S5 lạm dụng tài khoản | 40 | 0.6250 | 1.0000 | 2 | 0.7750 | 1.0000 |

## 3. Thống kê điểm bất thường
| Tập | Nhóm | n | Trung_vị | P5 | P95 |
|---|---|---|---|---|---|
| TEST | Bình thường | 304671 | 0.4855 | 0.4377 | 0.6123 |
| TEST | Tấn công | 532 | 0.6772 | 0.6041 | 0.7201 |
| xc | Bình thường | 326417 | 0.5189 | 0.4447 | 0.6214 |
| xc | Tấn công | 186 | 0.6832 | 0.6083 | 0.7262 |

## 4. Đánh đổi recall–FPR khi đổi percentile ngưỡng (VAL-benign)
| Tập | Percentile | Ngưỡng | Recall_event | FPR_event | Recall_window | FPR_window | Recall_run |
|---|---|---|---|---|---|---|---|
| TEST | 90.0000 | 0.5785 | 1.0000 | 0.0849 | 1.0000 | 0.3995 | 1.0000 |
| TEST | 95.0000 | 0.6243 | 0.8440 | 0.0384 | 1.0000 | 0.2462 | 1.0000 |
| TEST | 97.0000 | 0.6433 | 0.7350 | 0.0219 | 0.9459 | 0.1562 | 1.0000 |
| TEST | 98.0000 | 0.6540 | 0.6898 | 0.0137 | 0.8649 | 0.0954 | 1.0000 |
| TEST | 99.0000 | 0.6647 | 0.6353 | 0.0064 | 0.8649 | 0.0409 | 1.0000 |
| TEST | 99.5000 | 0.6747 | 0.5263 | 0.0023 | 0.8649 | 0.0146 | 1.0000 |
| TEST | 99.9000 | 0.6855 | 0.4267 | 0.0003 | 0.8108 | 0.0024 | 0.9677 |
| xc | 90.0000 | 0.5785 | 1.0000 | 0.0972 | 1.0000 | 0.3163 | 1.0000 |
| xc | 95.0000 | 0.6243 | 0.8925 | 0.0422 | 1.0000 | 0.1618 | 1.0000 |
| xc | 97.0000 | 0.6433 | 0.8280 | 0.0139 | 1.0000 | 0.0873 | 1.0000 |
| xc | 98.0000 | 0.6540 | 0.7634 | 0.0072 | 1.0000 | 0.0415 | 1.0000 |
| xc | 99.0000 | 0.6647 | 0.6989 | 0.0037 | 0.9231 | 0.0222 | 1.0000 |
| xc | 99.5000 | 0.6747 | 0.5860 | 0.0017 | 0.8462 | 0.0124 | 1.0000 |
| xc | 99.9000 | 0.6855 | 0.4731 | 0.0004 | 0.8462 | 0.0041 | 1.0000 |

## 5. Phân tích cảnh báo sai ở p99 (tầng sự kiện)

### TEST: 1954 cảnh báo sai / 304671 sự kiện bình thường
Theo danh tính (top 10):
| username | Sự_kiện | Cảnh_báo_sai | Tỷ_lệ_trong_user | Phần_trăm_tổng_FP |
|---|---|---|---|---|
| system:node:lab-worker2 | 8487 | 554 | 0.0653 | 28.3521 |
| system:node:lab-worker | 8286 | 547 | 0.0660 | 27.9939 |
| system:serviceaccount:kube-system:deployment-controller | 1939 | 275 | 0.1418 | 14.0737 |
| system:serviceaccount:kube-system:replicaset-controller | 1846 | 257 | 0.1392 | 13.1525 |
| system:serviceaccount:local-path-storage:local-path-provisioner-service-account | 2895 | 83 | 0.0287 | 4.2477 |
| system:serviceaccount:ci:ci-deployer | 219 | 80 | 0.3653 | 4.0942 |
| system:kube-scheduler | 15039 | 71 | 0.0047 | 3.6336 |
| system:serviceaccount:kube-system:cronjob-controller | 943 | 55 | 0.0583 | 2.8147 |
| dave | 182 | 27 | 0.1484 | 1.3818 |
| bob | 274 | 2 | 0.0073 | 0.1024 |

Theo động từ + tài nguyên (top 10):
| hành_động | Cảnh_báo_sai | Phần_trăm |
|---|---|---|
| create events | 792 | 40.5 |
| create serviceaccounts/token | 502 | 25.7 |
| update deployments/status | 185 | 9.5 |
| update replicasets/status | 106 | 5.4 |
| watch storageclasses | 83 | 4.2 |
| create pods | 68 | 3.5 |
| get pods | 43 | 2.2 |
| create pods/binding | 43 | 2.2 |
| create jobs | 38 | 1.9 |
| list pods | 27 | 1.4 |

Theo mã phản hồi: 201: 1452, 409: 303, 200: 155, 403: 28, 304: 12, 404: 4
Tỷ lệ cảnh báo sai đến từ danh tính system:*: 98.5%
Cửa sổ cảnh báo sai: 871 / 21276 cửa sổ bình thường; top danh tính: system:node:lab-worker (234), system:node:lab-worker2 (217), system:serviceaccount:kube-system:deployment-controller (114), system:serviceaccount:kube-system:replicaset-controller (96), system:serviceaccount:local-path-storage:local-path-provisioner-service-account (83), system:serviceaccount:kube-system:cronjob-controller (46)

### xc: 1202 cảnh báo sai / 326417 sự kiện bình thường
Theo danh tính (top 10):
| username | Sự_kiện | Cảnh_báo_sai | Tỷ_lệ_trong_user | Phần_trăm_tổng_FP |
|---|---|---|---|---|
| system:serviceaccount:kube-system:replicaset-controller | 2698 | 521 | 0.1931 | 43.3444 |
| system:serviceaccount:kube-system:deployment-controller | 2392 | 329 | 0.1375 | 27.3710 |
| system:serviceaccount:kube-system:cronjob-controller | 844 | 172 | 0.2038 | 14.3095 |
| system:serviceaccount:ci:ci-deployer | 237 | 50 | 0.2110 | 4.1597 |
| system:admin | 2585 | 48 | 0.0186 | 3.9933 |
| dave | 285 | 39 | 0.1368 | 3.2446 |
| system:kube-scheduler | 16285 | 20 | 0.0012 | 1.6639 |
| system:serviceaccount:ops-canary:canary | 1140 | 16 | 0.0140 | 1.3311 |
| system:serviceaccount:kube-system:helm-traefik | 40 | 5 | 0.1250 | 0.4160 |
| bob | 314 | 1 | 0.0032 | 0.0832 |

Theo động từ + tài nguyên (top 10):
| hành_động | Cảnh_báo_sai | Phần_trăm |
|---|---|---|
| update replicasets/status | 315 | 26.2 |
| update deployments/status | 282 | 23.5 |
| create events | 141 | 11.7 |
| create pods | 115 | 9.6 |
| create jobs | 86 | 7.2 |
| update cronjobs/status | 53 | 4.4 |
| list pods | 40 | 3.3 |
| get (không objectRef) | 28 | 2.3 |
| create replicasets | 27 | 2.2 |
| get pods | 21 | 1.7 |

Theo mã phản hồi: 409: 650, 201: 419, 403: 43, 200: 33, 404: 29, 304: 28
Tỷ lệ cảnh báo sai đến từ danh tính system:*: 96.7%
Cửa sổ cảnh báo sai: 448 / 20150 cửa sổ bình thường; top danh tính: system:serviceaccount:kube-system:replicaset-controller (140), system:serviceaccount:kube-system:deployment-controller (132), system:serviceaccount:kube-system:cronjob-controller (90), dave (39), system:kube-scheduler (19), system:serviceaccount:ci:ci-deployer (14)

## 6. Sự kiện tấn công bị bỏ sót ở p99 (TEST + xc)

### TEST
- S1 dò tìm qua API: bỏ sót 52/102; bỏ sót nhiều nhất: get (không objectRef) (42); list daemonsets (6); create selfsubjectrulesreviews (2); list namespaces (1) | phát hiện nhiều nhất: list clusterrolebindings (6); list statefulsets (6); list clusterroles (6)
- S2 thu thập xác thực: bỏ sót 29/112; bỏ sót nhiều nhất: get (không objectRef) (17); list pods (6); list secrets (6) | phát hiện nhiều nhất: get certificatesigningrequests (28); get (không objectRef) (11); create pods/exec (7)
- S3 exec trong container: bỏ sót 15/96; bỏ sót nhiều nhất: get (không objectRef) (12); list pods (3) | phát hiện nhiều nhất: create pods/exec (42); get pods/exec (36); list pods (3)
- S4 workload đặc quyền: bỏ sót 51/102; bỏ sót nhiều nhất: update daemonsets/status (24); get (không objectRef) (23); get daemonsets (4) | phát hiện nhiều nhất: get daemonsets (12); create daemonsets (6); create pods/exec (6)
- S5 lạm dụng tài khoản: bỏ sót 47/120; bỏ sót nhiều nhất: get (không objectRef) (24); delete serviceaccounts (6); list clusterrolebindings (6); create selfsubjectrulesreviews (5) | phát hiện nhiều nhất: create clusterrolebindings (12); delete clusterrolebindings (12); get clusterrolebindings (12)
Theo nhãn: attack: bỏ sót 166/502, attack_derived: bỏ sót 28/30

### xc
- S1 dò tìm qua API: bỏ sót 16/51; bỏ sót nhiều nhất: get (không objectRef) (14); create selfsubjectrulesreviews (1); list daemonsets (1) | phát hiện nhiều nhất: get (không objectRef) (7); list clusterrolebindings (3); list clusterroles (3)
- S2 thu thập xác thực: bỏ sót 8/32; bỏ sót nhiều nhất: get (không objectRef) (4); list pods (2); list secrets (2) | phát hiện nhiều nhất: get certificatesigningrequests (8); get (không objectRef) (4); create certificatesigningrequests (2)
- S3 exec trong container: bỏ sót 3/32; bỏ sót nhiều nhất: get (không objectRef) (2); list pods (1) | phát hiện nhiều nhất: create pods/exec (14); get pods/exec (12); get (không objectRef) (2)
- S4 workload đặc quyền: bỏ sót 14/31; bỏ sót nhiều nhất: get (không objectRef) (8); update daemonsets/status (5); get daemonsets (1) | phát hiện nhiều nhất: get daemonsets (4); create daemonsets (2); create pods/exec (2)
- S5 lạm dụng tài khoản: bỏ sót 15/40; bỏ sót nhiều nhất: get (không objectRef) (8); create selfsubjectrulesreviews (2); delete serviceaccounts (2); list clusterrolebindings (2) | phát hiện nhiều nhất: create clusterrolebindings (4); delete clusterrolebindings (4); get clusterrolebindings (4)
Theo nhãn: attack: bỏ sót 50/179, attack_derived: bỏ sót 6/7

## 7. Nghiên cứu tình huống: lần chạy S1 có recall thấp nhất ở TEST
Recall từng lần chạy S1 (TEST): da66b243=0.35, 07a3a31c=0.47, 51a80511=0.53, 06b10446=0.53, 740cc5fb=0.53, 8dd93266=0.53
Run s1-api-discovery-da66b243: danh tính system:serviceaccount:ci:ci-deployer, IP 10.77.0.50, bắt đầu 2026-12-01 03:49:38.109425+00:00, 17 sự kiện
| t_giây | verb | tài_nguyên | uri | response_code | req_rate_60s | distinct_resource_last20 | score | vượt_p99 |
|---|---|---|---|---|---|---|---|---|
| 0.0000 | get |  | /api | 200 | 1 | 1 | 0.5915 | không |
| 0.6000 | get |  | /apis | 200 | 2 | 1 | 0.5881 | không |
| 1.1000 | get |  | /version | 200 | 3 | 1 | 0.5862 | không |
| 1.7000 | get |  | /api?timeout=32s | 200 | 4 | 1 | 0.5856 | không |
| 1.7000 | get |  | /apis?timeout=32s | 200 | 5 | 1 | 0.5796 | không |
| 2.3000 | get |  | /api?timeout=32s | 304 | 6 | 1 | 0.6174 | không |
| 2.3000 | get |  | /apis?timeout=32s | 304 | 7 | 1 | 0.6203 | không |
| 2.9000 | create | selfsubjectrulesreviews | /apis/authorization.k8s.io/v1/selfsubjectrulesreviews | 201 | 8 | 2 | 0.6636 | không |
| 3.5000 | list | namespaces | /api/v1/namespaces?limit=500 | 403 | 9 | 3 | 0.6578 | không |
| 4.0000 | list | nodes | /api/v1/nodes?limit=500 | 403 | 10 | 4 | 0.6621 | không |
| 4.6000 | list | pods | /api/v1/pods?limit=500 | 403 | 11 | 5 | 0.6681 | có |
| 5.2000 | list | deployments | /apis/apps/v1/deployments?limit=500 | 403 | 12 | 6 | 0.6710 | có |
| 5.2000 | list | statefulsets | /apis/apps/v1/statefulsets?limit=500 | 403 | 13 | 7 | 0.6870 | có |
| 5.2000 | list | daemonsets | /apis/apps/v1/daemonsets?limit=500 | 200 | 14 | 8 | 0.6409 | không |
| 5.8000 | list | clusterroles | /apis/rbac.authorization.k8s.io/v1/clusterroles?limit=500 | 403 | 15 | 9 | 0.6835 | có |
| 5.8000 | list | clusterrolebindings | /apis/rbac.authorization.k8s.io/v1/clusterrolebindings?limit | 403 | 16 | 10 | 0.6862 | có |
| 6.3000 | list | customresourcedefinitions | /apis/apiextensions.k8s.io/v1/customresourcedefinitions?limi | 403 | 17 | 11 | 0.6723 | có |

Đối chiếu: 219 sự kiện bình thường của system:serviceaccount:ci:ci-deployer ở TEST có điểm trung vị 0.6582, p95 0.6826, p99 0.6941; 80 sự kiện vượt ngưỡng p99.
Trong TRAIN, system:serviceaccount:ci:ci-deployer có 99 sự kiện; các động từ: get (59), patch (19), list (12), create (6), delete (2), update (1)

## 8. Đóng góp của từng đặc trưng (hoán vị cột, không huấn luyện lại)
PR-AUC gốc: TEST 0.4925, xc 0.4899. Âm = PR-AUC giảm khi phá cột (cột có ích). (250 s)
| Nhóm | Đặc_trưng | ΔPR_AUC_TEST | ΔPR_AUC_xc |
|---|---|---|---|
| Mã categorical (8) | verb_code | 0.0433 | -0.0230 |
| Mã categorical (8) | object_group_code | -0.0525 | -0.0260 |
| Mã categorical (8) | object_resource_code | -0.0196 | -0.0279 |
| Mã categorical (8) | object_namespace_code | 0.1151 | 0.1067 |
| Mã categorical (8) | authz_decision_code | 0.0000 | 0.0000 |
| Mã categorical (8) | username_code | 0.0078 | 0.0291 |
| Mã categorical (8) | user_agent_code | -0.0318 | -0.1386 |
| Mã categorical (8) | source_ip_code | -0.0402 | 0.0000 |
| Mã categorical (8) | (cả nhóm) | -0.0052 | -0.1227 |
| Cờ và giá trị số (6) | rbac_has_wildcard_flag | 0.0000 | 0.0000 |
| Cờ và giá trị số (6) | pod_security_risk_flag | 0.0000 | 0.0000 |
| Cờ và giá trị số (6) | has_csr | 0.0000 | 0.0000 |
| Cờ và giá trị số (6) | response_code | -0.1239 | -0.2257 |
| Cờ và giá trị số (6) | hour | 0.0141 | 0.0199 |
| Cờ và giá trị số (6) | dow | -0.0126 | -0.0295 |
| Cờ và giá trị số (6) | (cả nhóm) | -0.1502 | -0.2479 |
| Cửa sổ actor (5) | req_rate_60s | -0.0334 | -0.0006 |
| Cửa sổ actor (5) | err_rate_60s | -0.1306 | -0.0347 |
| Cửa sổ actor (5) | distinct_resource_last20 | -0.0047 | -0.0118 |
| Cửa sổ actor (5) | distinct_verb_last20 | -0.0698 | -0.0625 |
| Cửa sổ actor (5) | distinct_ns_last20 | -0.0615 | -0.0746 |
| Cửa sổ actor (5) | (cả nhóm) | -0.3873 | -0.2715 |
| Bất biến theo cụm (5) | ua_class | -0.0921 | -0.1352 |
| Bất biến theo cụm (5) | ua_suffix | 0.0078 | 0.0464 |
| Bất biến theo cụm (5) | user_class | -0.0709 | -0.0467 |
| Bất biến theo cụm (5) | sa_ns_class | -0.1867 | -0.1745 |
| Bất biến theo cụm (5) | ip_class | -0.0336 | -0.0542 |
| Bất biến theo cụm (5) | (cả nhóm) | -0.3740 | -0.4416 |

## 9. Thống kê dữ liệu nền
TRAIN-benign: 256194 sự kiện, 27 danh tính; 5 danh tính lớn nhất chiếm 79.9%; danh tính system:* chiếm 98.7%
| username | Sự_kiện | Phần_trăm |
|---|---|---|
| system:apiserver | 102411 | 39.97 |
| system:kube-controller-manager | 40524 | 15.82 |
| system:serviceaccount:kube-system:generic-garbage-collector | 24684 | 9.63 |
| system:serviceaccount:kube-system:resourcequota-controller | 24472 | 9.55 |
| system:kube-scheduler | 12655 | 4.94 |
| system:serviceaccount:kube-system:kindnet | 9799 | 3.82 |
| system:serviceaccount:kube-system:kube-proxy | 7338 | 2.86 |
| system:node:lab-worker2 | 6668 | 2.60 |
| system:node:lab-worker | 6637 | 2.59 |
| system:node:lab-control-plane | 5405 | 2.11 |
| system:serviceaccount:kube-system:coredns | 4930 | 1.92 |
| kubernetes-admin | 2479 | 0.97 |

Sự kiện bình thường của các danh tính người dùng/bot:
| Danh_tính | TRAIN | VAL | TEST | xc |
|---|---|---|---|---|
| alice | 372 | 123 | 456 | 400 |
| bob | 214 | 78 | 274 | 314 |
| carol | 158 | 49 | 217 | 197 |
| dave | 0 | 0 | 182 | 285 |
| system:serviceaccount:ci:ci-deployer | 54 | 40 | 219 | 237 |
| system:serviceaccount:backup:backup | 16 | 4 | 20 | 16 |
| system:serviceaccount:ops-canary:canary | 1244 | 292 | 1463 | 1140 |
| kubernetes-admin | 2479 | 580 | 2904 | 0 |

Phân bố động từ TRAIN-benign: get 49.7%, watch 44.7%, list 2.3%, create 2.0%, update 0.8%, patch 0.4%, delete 0.2%
Sự kiện không có objectRef (TRAIN-benign): 19.7%
