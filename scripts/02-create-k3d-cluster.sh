#!/usr/bin/env bash
# 02-create-k3d-cluster.sh — cụm k3d "xc" cho thử nghiệm cross-cluster (mục 3.4,
# tuần 07-08/12). Chỉ chạy SAU khi đã thu xong trên kind; dừng "lab" trước nếu
# RAM eo hẹp: `docker stop lab-control-plane lab-worker lab-worker2`.
set -euo pipefail
mkdir -p /srv/k8s-audit/logs-k3d

k3d cluster create xc --servers 1 --agents 1 \
  --volume /srv/k8s-audit/policy:/etc/k3s-audit@server:0 \
  --volume /srv/k8s-audit/logs-k3d:/var/log/k3s-audit@server:0 \
  --k3s-arg "--kube-apiserver-arg=audit-policy-file=/etc/k3s-audit/audit-policy.yaml@server:0" \
  --k3s-arg "--kube-apiserver-arg=audit-log-path=/var/log/k3s-audit/audit.log@server:0" \
  --k3s-arg "--kube-apiserver-arg=audit-log-maxsize=50@server:0"

echo "Kiểm tra: sudo tail -n1 /srv/k8s-audit/logs-k3d/audit.log | jq ."
echo "kubeconfig: k3d kubeconfig get xc > ~/.kube/xc.yaml  (dùng --kubeconfig ~/.kube/xc.yaml cho các lệnh sau)"
