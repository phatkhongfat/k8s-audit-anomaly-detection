#!/usr/bin/env bash
# 01-create-kind-cluster.sh — dựng cụm kind "lab" có audit, mạng persona/attacker.
# Chạy lại được an toàn (idempotent) để dùng khi cần dựng lại cluster <1 giờ (mục 11).
set -euo pipefail
cd "$(dirname "$0")"

CFG="${1:-kind-lab.yaml}"

echo "===== 1) Mạng Docker cho persona (lab-users) và tấn công từ ngoài (lab-ext) ====="
docker network inspect lab-users >/dev/null 2>&1 || docker network create --subnet 10.77.0.0/24 lab-users
docker network inspect lab-ext   >/dev/null 2>&1 || docker network create --subnet 10.88.0.0/24 lab-ext

echo
echo "===== 2) Tạo cụm kind \"lab\" (dùng $CFG) ====="
if kind get clusters 2>/dev/null | grep -qx lab; then
  echo "Cluster 'lab' đã tồn tại, bỏ qua tạo mới. Dùng 'kind delete cluster --name lab' nếu muốn dựng lại từ đầu."
else
  kind create cluster --config "$CFG"
fi

echo
echo "===== 3) Nối control-plane vào 2 mạng với IP cố định ====="
docker network connect --ip 10.77.0.2 lab-users lab-control-plane 2>/dev/null || echo "lab-control-plane đã nối lab-users"
docker network connect --ip 10.88.0.2 lab-ext   lab-control-plane 2>/dev/null || echo "lab-control-plane đã nối lab-ext"

echo
echo "===== 4) Kiểm tra extraArgs có lên đúng không ====="
docker exec lab-control-plane head -5 /kind/kubeadm.conf || true
echo "Nếu thấy lỗi liên quan 'extraArgs' ở bước tạo cluster, xoá cluster rồi chạy lại với:"
echo "  ./01-create-kind-cluster.sh kind-lab-listform.yaml"

echo
echo "===== 5) Kiểm tra audit đã ghi ====="
sleep 3
sudo test -f /srv/k8s-audit/logs/audit.log && sudo tail -n1 /srv/k8s-audit/logs/audit.log | jq . || echo "Chưa thấy audit.log, kiểm tra lại extraVolumes/extraMounts."
docker exec lab-control-plane sh -c "ps aux | grep audit-policy | grep -v grep" || true

echo
echo "===== 6) InternalIP của node (phải KHÔNG đổi sau khi nối mạng) ====="
kubectl get nodes -o wide

echo
echo "Xong. kubeconfig admin tại ~/.kube/config. Bước tiếp theo: deploy-personas.sh (trong thư mục personas/)."
