#!/usr/bin/env bash
# fire-scheduled.sh — chạy mỗi 5 phút qua cron (như health-check.sh), đọc
# health/test-schedule.tsv (sinh bởi generate-test-schedule.py, mục 7.2:
# 6-8 lần/kịch bản, ~30-40 lần tổng, thời điểm ngẫu nhiên trong 01-05/12) và
# "nổ" MỌI dòng đã tới hạn (cột 1 <= giờ hiện tại, UTC). Dòng đã nổ bị XOÁ
# khỏi file (ghi lại phần còn lại) nên không nổ lại nếu cron tick nhiều lần.
# Ngoài 01-05/12, file này trống -> script no-op, chạy quanh năm không hại.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

SCHEDULE=/srv/k8s-audit/health/test-schedule.tsv
LOG=/srv/k8s-audit/health/attack-schedule.log

exec 200>/tmp/fire-scheduled.lock
flock -n 200 || exit 0

[ -s "$SCHEDULE" ] || exit 0

NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
DUE=$(mktemp)
REMAIN=$(mktemp)
awk -F'\t' -v now="$NOW" '$1 <= now' "$SCHEDULE" > "$DUE"
awk -F'\t' -v now="$NOW" '$1 > now' "$SCHEDULE" > "$REMAIN"
mv "$REMAIN" "$SCHEDULE"

while IFS=$'\t' read -r ts scenario speed note; do
  [ -z "$ts" ] && continue
  echo "$(date -u -Is) due=$ts scenario=$scenario speed=$speed ($note) -- firing" >> "$LOG"
  if [ "$speed" != "-" ] && [ -n "$speed" ]; then
    EXTRA=(-- --speed "$speed")
  else
    EXTRA=()
  fi
  if ./run-scenario.sh "$scenario" "${EXTRA[@]}" >> "$LOG" 2>&1; then
    echo "$(date -u -Is) $scenario OK" >> "$LOG"
  else
    echo "$(date -u -Is) $scenario FAILED rc=$?" >> "$LOG"
  fi
done < "$DUE"
rm -f "$DUE"
