#!/usr/bin/env bash
# health-check.sh — kiểm tra chất lượng thu log, chạy mỗi 5 phút (mục 5 của
# phuong_an_thu_log.md). Ghi một dòng CSV vào health/health.csv.
# Cài vào cron: */5 * * * * /srv/k8s-audit/scripts/health-check.sh
set -uo pipefail
export KUBECONFIG=/root/.kube/config
H=/srv/k8s-audit/health
CSV="$H/health.csv"
mkdir -p "$H"

ts=$(date -u +%FT%TZ)

metrics=$(kubectl get --raw /metrics 2>/dev/null)
audit_error=$(echo "$metrics" | awk '/^apiserver_audit_error_total/{s+=$2} END{print s+0}')
audit_event=$(echo "$metrics" | awk '/^apiserver_audit_event_total/{s+=$2} END{print s+0}')

canary_rc=1
if [ -r /srv/k8s-audit/kc/canary ]; then
  kubectl --kubeconfig /srv/k8s-audit/kc/canary get configmap canary -n ops-canary >/dev/null 2>&1
  canary_rc=$?
fi

mem_avail_mb=$(free -m | awk '/^Mem:/{print $7}')
disk_used_pct=$(df -P /srv | awk 'NR==2{gsub("%","",$5); print $5}')
docker_running=$(docker ps -q 2>/dev/null | wc -l)

nodes_not_ready=0
nr=$(kubectl get nodes --no-headers 2>/dev/null | grep -vc " Ready " || true)
nodes_not_ready=${nr:-0}

clock_sync=$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo "unknown")

if [ ! -f "$CSV" ]; then
  echo "ts_utc,audit_error_total,audit_event_total,canary_rc,mem_avail_mb,disk_used_pct,docker_running,nodes_not_ready,ntp_synced" > "$CSV"
fi
echo "$ts,$audit_error,$audit_event,$canary_rc,$mem_avail_mb,$disk_used_pct,$docker_running,$nodes_not_ready,$clock_sync" >> "$CSV"

# Cảnh báo đơn giản ra stderr (cron sẽ ghi vào health/health-check.log)
[ "$audit_error" != "0" ] && echo "[CẢNH BÁO] apiserver_audit_error_total=$audit_error tại $ts" >&2
[ "$canary_rc" != "0" ] && echo "[CẢNH BÁO] canary lỗi (rc=$canary_rc) tại $ts" >&2
[ "${mem_avail_mb:-9999}" -lt 1024 ] && echo "[CẢNH BÁO] RAM khả dụng ${mem_avail_mb}MB < 1GB tại $ts" >&2
[ "${disk_used_pct:-0}" -gt 80 ] && echo "[CẢNH BÁO] Disk /srv đã dùng ${disk_used_pct}% tại $ts" >&2
[ "$nodes_not_ready" != "0" ] && echo "[CẢNH BÁO] $nodes_not_ready node NotReady tại $ts" >&2

exit 0
