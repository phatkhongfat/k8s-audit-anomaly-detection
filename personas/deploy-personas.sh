#!/usr/bin/env bash
# deploy-personas.sh — dựng toàn bộ persona benign (mục 6, 10 của
# phuong_an_thu_log.md): apply RBAC/workloads, tạo kubeconfig cho từng
# persona, build image persona-runner, và chạy 5 container persona trên
# mạng Docker lab-users với IP cố định (để sourceIP trong audit log ổn định
# và thực tế).
#
# dave-intern CHƯA bật — kế hoạch onboard người dùng mới vào ngày 02/12 để
# có dữ liệu "người mới gặp 403" tại đúng mốc thời gian đó (mục 6.1). Script
# tự kiểm tra ngày UTC+7 hiện tại và chỉ khởi chạy container dave khi đã tới
# hoặc qua mốc này KHI CHẠY LẠI TOÀN BỘ SCRIPT (ví dụ sau rebuild cluster --
# lúc đó mọi persona đều bị tạo lại nên không có gì "gián đoạn thêm").
#
# SỬA (24/11): comment cũ ghi "chạy lại script này sau 02/12 để bật dave mà
# không ảnh hưởng các persona khác" là SAI -- run_persona_container() dưới
# đây "docker rm -f" + tạo lại CẢ BỐN persona hiện có (alice/bob/carol/
# ci-deployer) MỖI LẦN gọi, nên gọi lại nguyên file này giữa lúc đang thu dữ
# liệu sẽ làm gián đoạn benign traffic của cả 4 persona đó. Để onboard dave
# GIỮA giai đoạn test mà KHÔNG đụng tới persona khác, dùng onboard-dave.sh
# (cron tự gọi file đó vào 02/12, xem crontab -l).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

SRV=/srv/k8s-audit
KC=$SRV/kc
NET="${PERSONA_NET:-lab-users}"
IP_PREFIX="${PERSONA_IP_PREFIX:-10.77.0}"
IMAGE=persona-runner:latest
ONBOARD_DAVE_DATE="2026-12-02"   # UTC+7

echo "== 1/6: apply namespaces + demo workloads + backup cronjob =="
# demo-app/ nằm NGAY TRONG personas/ (personas/demo-app/*.yaml), không phải
# cấp ngoài — script đã cd vào personas/ ở trên nên dùng đường dẫn tương đối
# trực tiếp, không qua "..". 00-namespaces.yaml PHẢI apply trước
# rbac/service-accounts.yaml vì các RoleBinding trong đó trỏ vào namespace
# shop-dev/shop-prod do chính 00-namespaces.yaml tạo ra.
DEMO_DIR="$(pwd)/demo-app"
if [ -d "$DEMO_DIR" ]; then
  kubectl apply -f "$DEMO_DIR/00-namespaces.yaml"
else
  echo "CẢNH BÁO: không thấy $DEMO_DIR, bỏ qua demo-app (chạy tay nếu cần)." >&2
fi

kubectl apply -f rbac/service-accounts.yaml

if [ -d "$DEMO_DIR" ]; then
  kubectl apply -f "$DEMO_DIR/01-demo-workloads.yaml"
  kubectl apply -f "$DEMO_DIR/02-backup-cronjob.yaml"
fi

echo "== 2/6: apply RBAC cho alice/bob/carol (dave áp dụng riêng khi onboard) =="
kubectl apply -f rbac/alice-dev.yaml
kubectl apply -f rbac/bob-ops.yaml
kubectl apply -f rbac/carol-sre.yaml
kubectl apply -f rbac/ci-deployer-escalation.yaml

echo "== 3/6: apply canary =="
# canary/ nằm NGAY TRONG personas/ (personas/canary/*), giống demo-app/ ở trên.
CANARY_DIR="$(pwd)/canary"
kubectl apply -f "$CANARY_DIR/canary-resources.yaml"
bash "$CANARY_DIR/setup-canary.sh"

echo "== 4/6: tạo kubeconfig cho alice/bob/carol (X.509, ký bằng CA cụm) =="
bash certs/gen-user-cert.sh alice dev
bash certs/gen-user-cert.sh bob ops
bash certs/gen-user-cert.sh carol sre

echo "== 5/6: tạo kubeconfig token cho ci-deployer (ServiceAccount, 2160h) =="
# ci-deployer là ServiceAccount (không phải User X.509) nên dùng token như
# setup-canary.sh, không dùng gen-user-cert.sh. Kubeconfig này được mount vào
# container trên mạng lab-users nên server phải là IP cố định của
# lab-control-plane trên mạng đó (10.77.0.2), không phải 127.0.0.1 của host
# (xem ghi chú tương tự trong certs/gen-user-cert.sh).
SERVER="${APISERVER:-https://10.77.0.2:6443}"
CA_DATA=$(kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')
TOKEN=$(kubectl create token ci-deployer -n ci --duration=2160h)
mkdir -p "$KC"
cat > "$KC/ci-deployer" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: ${SERVER}
    certificate-authority-data: ${CA_DATA}
contexts:
- name: ci-deployer
  context: {cluster: lab, user: ci-deployer}
current-context: ci-deployer
users:
- name: ci-deployer
  user:
    token: ${TOKEN}
EOF
chmod 600 "$KC/ci-deployer"
echo "Đã tạo $KC/ci-deployer (token 90 ngày — nhớ xoay lại trước khi hết hạn)."

echo "== 6/6: build image persona-runner + chạy container =="
docker build -t "$IMAGE" .

mkdir -p "$SRV/runs/benign"

run_persona_container() {
  local name="$1" ip="$2"
  if docker ps -a --format '{{.Names}}' | grep -qx "persona-${name}"; then
    echo "persona-${name} đã tồn tại, xoá để chạy lại..."
    docker rm -f "persona-${name}" >/dev/null
  fi
  docker run -d --name "persona-${name}" \
    --network "$NET" --ip "$ip" \
    --restart unless-stopped \
    -v "$KC:/srv/k8s-audit/kc:ro" \
    -v "$SRV/runs/benign:/srv/k8s-audit/runs/benign" \
    "$IMAGE" --name "$name" --config /app/personas.yaml
  echo "  persona-${name} -> $ip"
}

run_persona_container alice-dev   "${IP_PREFIX}.11"
run_persona_container bob-ops     "${IP_PREFIX}.12"
run_persona_container carol-sre   "${IP_PREFIX}.13"
run_persona_container ci-deployer "${IP_PREFIX}.14"

TODAY=$(TZ=Asia/Bangkok date +%Y-%m-%d)
if [[ "$TODAY" < "$ONBOARD_DAVE_DATE" ]]; then
  echo "Chưa tới mốc onboard dave-intern (${ONBOARD_DAVE_DATE}, hôm nay ${TODAY} UTC+7) — bỏ qua."
  echo "Chạy lại script này vào/sau ${ONBOARD_DAVE_DATE} để bật dave-intern."
else
  kubectl apply -f rbac/dave-intern.yaml
  bash certs/gen-user-cert.sh dave
  run_persona_container dave-intern "${IP_PREFIX}.15"
fi

echo
echo "Xong. Theo dõi log: docker logs -f persona-alice-dev"
echo "File JSONL: $SRV/runs/benign/<persona>.jsonl"
