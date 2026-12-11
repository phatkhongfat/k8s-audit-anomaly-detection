#!/usr/bin/env bash
# fire-scheduled-xc.sh — ban sao cua fire-scheduled.sh rieng cho giai doan
# cross-cluster 07-08/12 (muc 3.4): doc health/xc-schedule.tsv (sinh boi
# generate-xc-schedule.py, ~10 lan, 2/kich ban s1-s5) va "no" cac dong da
# toi han, nham vao cum k3d "xc" thay vi "lab" bang cach export cac bien
# moi truong ATTACK_NET/ATTACK_IP/ATTACK_NET_S5/ATTACK_IP_S5/
# ATTACK_EXT_APISERVER/ATTACK_EXT_SOURCE_IP ma run-scenario.sh va
# s5_valid_account_abuse.py doc truoc khi goi run-scenario.sh (kc/ci-deployer
# va kc/bob da duoc tao lai cho xc o buoc deploy-personas.sh nen tu dong
# tro dung API server).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

export ATTACK_NET=k3d-xc
export ATTACK_IP=172.19.0.101
export ATTACK_NET_S5=k3d-xc
export ATTACK_IP_S5=172.19.0.100
export ATTACK_EXT_APISERVER=https://172.19.0.2:6443
export ATTACK_EXT_SOURCE_IP=172.19.0.100
export AUDIT_LOG_PATH=/srv/k8s-audit/logs-k3d/audit.log

SCHEDULE=/srv/k8s-audit/health/xc-schedule.tsv
LOG=/srv/k8s-audit/health/xc-attack-schedule.log

exec 201>/tmp/fire-scheduled-xc.lock
flock -n 201 || exit 0

[ -s "$SCHEDULE" ] || exit 0

NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
DUE=$(mktemp)
REMAIN=$(mktemp)
awk -F'\t' -v now="$NOW" '$1 <= now' "$SCHEDULE" > "$DUE"
awk -F'\t' -v now="$NOW" '$1 > now' "$SCHEDULE" > "$REMAIN"
mv "$REMAIN" "$SCHEDULE"

while IFS=$'\t' read -r ts scenario speed note; do
  [ -z "$ts" ] && continue
  echo "$(date -u -Is) due=$ts scenario=$scenario speed=$speed ($note) -- firing on xc" >> "$LOG"
  if [ "$speed" != "-" ] && [ -n "$speed" ]; then
    EXTRA=(-- --speed "$speed")
  else
    EXTRA=()
  fi
  if ./run-scenario.sh "$scenario" "${EXTRA[@]}" >> "$LOG" 2>&1; then
    echo "$(date -u -Is) $scenario OK (xc)" >> "$LOG"
  else
    echo "$(date -u -Is) $scenario FAILED rc=$? (xc)" >> "$LOG"
  fi
done < "$DUE"
rm -f "$DUE"
