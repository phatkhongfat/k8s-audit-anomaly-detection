#!/usr/bin/env bash
# gen-user-cert.sh <name> <org> — tạo chứng chỉ X.509 cho persona người dùng
# (alice/dev, bob/ops, carol/sre, dave/<rỗng>) ký bằng CA của cụm, và một
# kubeconfig riêng tại /srv/k8s-audit/kc/<name>.
#
# Ký trực tiếp bằng CA key lấy từ control-plane (cách chuẩn khi dựng "thêm
# user" cho kind/kubeadm hoặc k3d/k3s) — KHÔNG dùng CSR API, vì signer
# kubernetes.io/kube-apiserver-client không tự approve CSR của client thường;
# việc "duyệt CSR" trong kịch bản benign/attack mô phỏng ở lớp audit (persona
# carol gửi certificatesigningrequests/approval) chứ cluster không cần CSR
# thật này mới có user hoạt động được.
#
# Mặc định dùng CA kubeadm của cụm kind "lab" (ca.crt dùng chung để ký client
# cert VÀ để kubeconfig verify TLS của apiserver — kubeadm chỉ có 1 CA cho cả
# hai). Cho cụm k3d/k3s (ví dụ "xc" cross-cluster, mục 3.4), k3s tách RIÊNG
# client-ca (ký client cert) và server-ca (ký serving cert của apiserver) —
# phải override CẢ hai, không chỉ CA_CERT_PATH/CA_KEY_PATH, nếu không
# kubeconfig sẽ báo "x509: certificate signed by unknown authority" khi verify
# TLS của apiserver:
#   CP_CONTAINER=k3d-xc-server-0 \
#   CA_CERT_PATH=/var/lib/rancher/k3s/server/tls/client-ca.crt \
#   CA_KEY_PATH=/var/lib/rancher/k3s/server/tls/client-ca.key \
#   TLS_CA_CERT_PATH=/var/lib/rancher/k3s/server/tls/server-ca.crt \
#   APISERVER=https://<ip>:6443 \
#   gen-user-cert.sh <name> <org>
set -euo pipefail
NAME="${1:?dùng: gen-user-cert.sh <name> <org-or-empty>}"
ORG="${2:-}"
OUT=/srv/k8s-audit/kc
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

CP_CONTAINER="${CP_CONTAINER:-lab-control-plane}"
CA_CERT_PATH="${CA_CERT_PATH:-/etc/kubernetes/pki/ca.crt}"
CA_KEY_PATH="${CA_KEY_PATH:-/etc/kubernetes/pki/ca.key}"
# CA mà kubeconfig dùng để verify TLS serving cert của apiserver — mặc định
# giống CA_CERT_PATH (đúng cho kubeadm/kind), override riêng cho k3s.
TLS_CA_CERT_PATH="${TLS_CA_CERT_PATH:-$CA_CERT_PATH}"

echo "Lấy CA từ ${CP_CONTAINER} (ký: ${CA_CERT_PATH}, verify TLS: ${TLS_CA_CERT_PATH})..."
docker cp "${CP_CONTAINER}:${CA_CERT_PATH}" "$WORK/ca.crt"
docker cp "${CP_CONTAINER}:${CA_KEY_PATH}" "$WORK/ca.key"
if [ "$TLS_CA_CERT_PATH" = "$CA_CERT_PATH" ]; then
  cp "$WORK/ca.crt" "$WORK/tls-ca.crt"
else
  docker cp "${CP_CONTAINER}:${TLS_CA_CERT_PATH}" "$WORK/tls-ca.crt"
fi

SUBJ="/CN=${NAME}"
[ -n "$ORG" ] && SUBJ="/CN=${NAME}/O=${ORG}"

openssl genrsa -out "$WORK/${NAME}.key" 2048 2>/dev/null
openssl req -new -key "$WORK/${NAME}.key" -out "$WORK/${NAME}.csr" -subj "$SUBJ"
openssl x509 -req -in "$WORK/${NAME}.csr" \
  -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" -CAcreateserial \
  -out "$WORK/${NAME}.crt" -days 60 -sha256

# Kubeconfig này sẽ được MOUNT vào container persona trên mạng docker của
# cluster (xem deploy-personas.sh, biến PERSONA_NET), nên server phải là IP
# cố định của control-plane trên mạng đó, KHÔNG phải 127.0.0.1 của host
# (127.0.0.1 trong container trỏ vào chính container, không tới được API
# server). Cho phép override bằng biến môi trường APISERVER khi cần dùng từ
# mạng khác (ví dụ attacks/ dựng kịch bản S5 từ lab-ext, hoặc cụm xc).
SERVER="${APISERVER:-https://10.77.0.2:6443}"
mkdir -p "$OUT"
KC="$OUT/${NAME}"
cat > "$KC" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: ${SERVER}
    certificate-authority-data: $(base64 -w0 "$WORK/tls-ca.crt")
contexts:
- name: ${NAME}
  context: {cluster: lab, user: ${NAME}}
current-context: ${NAME}
users:
- name: ${NAME}
  user:
    client-certificate-data: $(base64 -w0 "$WORK/${NAME}.crt")
    client-key-data: $(base64 -w0 "$WORK/${NAME}.key")
EOF
chmod 600 "$KC"
echo "Đã tạo $KC (CN=${NAME}${ORG:+, O=$ORG}, hết hạn 60 ngày)."
echo "Kiểm tra: kubectl --kubeconfig $KC auth can-i get pods -n shop-dev"
