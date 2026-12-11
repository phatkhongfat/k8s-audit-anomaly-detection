#!/usr/bin/env bash
# run-scenario.sh — build image attack-runner (nếu cần) và "nổ" một kịch
# bản tấn công (mục 7-8) trong container tạm, gắn đúng mạng Docker để
# sourceIP trong audit log phản ánh đúng vị trí actor:
#   s1-s4: lab-users (actor dùng chỗ đứng chân nội bộ, IP 10.77.0.50)
#   s5   : lab-ext   (actor dùng chứng chỉ "đánh cắp" từ ngoài, IP 10.88.0.10)
#
# Override cho cross-cluster (xc, k3d/k3s — mạng/IP/log path khác lab):
#   ATTACK_NET / ATTACK_IP           : mạng+IP container cho s1-s4
#   ATTACK_NET_S5 / ATTACK_IP_S5     : mạng+IP container cho s5
#   ATTACK_EXT_APISERVER             : server URL s5 dùng để giả lập "external"
#                                       (rewrite_server trong s5_valid_account_abuse.py)
#   ATTACK_EXT_SOURCE_IP             : source_ip ghi vào manifest cho s5
#   AUDIT_LOG_PATH                   : đường dẫn audit.log mà common.py đọc để bù
#                                       audit_id cho exec/attach/portforward (S3) —
#                                       mặc định /srv/k8s-audit/logs/audit.log (lab),
#                                       set thành /srv/k8s-audit/logs-k3d/audit.log
#                                       khi chạy nhằm vào xc
# ATTACK_EXT_* và AUDIT_LOG_PATH PHẢI được forward vào container (-e) vì script
# Python đọc qua os.environ.get() BÊN TRONG container — set ở shell gọi script
# này không tự nhiên vào môi trường container.
#
# Dùng: ./run-scenario.sh <s1|s2|s3|s4|s5> [-- các argument khác cho script]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

ALIAS="${1:?dùng: run-scenario.sh <s1|s2|s3|s4|s5> [-- args...]}"
shift || true
if [ "${1:-}" = "--" ]; then shift; fi

declare -A SCRIPTS=(
  [s1]=s1_api_discovery.py
  [s2]=s2_credential_access.py
  [s3]=s3_exec_container.py
  [s4]=s4_privileged_pod.py
  [s5]=s5_valid_account_abuse.py
)
SCRIPT="${SCRIPTS[$ALIAS]:-}"
if [ -z "$SCRIPT" ]; then
  echo "Không nhận ra '$ALIAS'. Dùng một trong: ${!SCRIPTS[@]}" >&2
  exit 1
fi

IMAGE=attack-runner:latest
SRV=/srv/k8s-audit

docker build -t "$IMAGE" .

ENV_ARGS=()
[ -n "${AUDIT_LOG_PATH:-}" ] && ENV_ARGS+=(-e "AUDIT_LOG_PATH=$AUDIT_LOG_PATH")

if [ "$ALIAS" = "s5" ]; then
  NET="${ATTACK_NET_S5:-lab-ext}"; IP="${ATTACK_IP_S5:-10.88.0.10}"
  [ -n "${ATTACK_EXT_APISERVER:-}" ] && ENV_ARGS+=(-e "ATTACK_EXT_APISERVER=$ATTACK_EXT_APISERVER")
  [ -n "${ATTACK_EXT_SOURCE_IP:-}" ] && ENV_ARGS+=(-e "ATTACK_EXT_SOURCE_IP=$ATTACK_EXT_SOURCE_IP")
else
  NET="${ATTACK_NET:-lab-users}"; IP="${ATTACK_IP:-10.77.0.50}"
fi

docker run --rm --name "attack-sim-$ALIAS-$$" \
  --network "$NET" --ip "$IP" \
  "${ENV_ARGS[@]}" \
  -v "$SRV/kc:/srv/k8s-audit/kc:ro" \
  -v "$SRV/policy:/srv/k8s-audit/policy:ro" \
  -v "$SRV/runs/meta:/srv/k8s-audit/runs/meta" \
  -v "$SRV/logs:/srv/k8s-audit/logs:ro" \
  -v "$SRV/logs-k3d:/srv/k8s-audit/logs-k3d:ro" \
  "$IMAGE" "$SCRIPT" "$@"
