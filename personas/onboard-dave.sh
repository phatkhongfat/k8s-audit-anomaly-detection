#!/usr/bin/env bash
# onboard-dave.sh — bật MỘT MÌNH dave-intern (mục 6.1, onboard 02/12), tách
# riêng khỏi deploy-personas.sh. LÝ DO tách: run_persona_container() trong
# deploy-personas.sh "docker rm -f" + tạo lại CẢ BỐN persona (alice/bob/
# carol/ci-deployer) MỖI LẦN script đó chạy -- gọi lại deploy-personas.sh
# giữa giai đoạn thu dữ liệu (để bật dave) sẽ làm gián đoạn benign traffic
# của cả 4 persona đang chạy, trái với comment cũ "không ảnh hưởng persona
# khác" ở đầu deploy-personas.sh (đã sửa comment đó). Script này CHỈ đụng
# tới dave-intern.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

SRV=/srv/k8s-audit
KC=$SRV/kc
NET=lab-users
IMAGE=persona-runner:latest

kubectl apply -f rbac/dave-intern.yaml
bash certs/gen-user-cert.sh dave

if docker ps -a --format '{{.Names}}' | grep -qx "persona-dave-intern"; then
  echo "persona-dave-intern đã tồn tại, xoá để chạy lại..."
  docker rm -f persona-dave-intern >/dev/null
fi
docker run -d --name persona-dave-intern \
  --network "$NET" --ip 10.77.0.15 \
  --restart unless-stopped \
  -v "$KC:/srv/k8s-audit/kc:ro" \
  -v "$SRV/runs/benign:/srv/k8s-audit/runs/benign" \
  "$IMAGE" --name dave-intern --config /app/personas.yaml

echo "Đã bật dave-intern (10.77.0.15) -- không đụng tới alice/bob/carol/ci-deployer."
