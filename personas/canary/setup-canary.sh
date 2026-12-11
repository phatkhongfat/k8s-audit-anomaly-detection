#!/usr/bin/env bash
# setup-canary.sh — tạo tài nguyên canary và kubeconfig riêng tại
# /srv/k8s-audit/kc/canary (dùng bởi scripts/health-check.sh).
set -euo pipefail
cd "$(dirname "$0")"

kubectl apply -f canary-resources.yaml

KC=/srv/k8s-audit/kc/canary
SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
CA=$(kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
# Token dài hạn (90 ngày), đủ cho lịch tới 10/12/2026. Gia hạn bằng cách chạy lại script này.
TOKEN=$(kubectl create token canary -n ops-canary --duration=2160h)

cat > "$KC" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: ${SERVER}
    certificate-authority-data: ${CA}
contexts:
- name: canary
  context: {cluster: lab, user: canary, namespace: ops-canary}
current-context: canary
users:
- name: canary
  user: {token: ${TOKEN}}
EOF
chmod 600 "$KC"
echo "Đã tạo $KC. Kiểm tra: kubectl --kubeconfig $KC get configmap canary -n ops-canary"
