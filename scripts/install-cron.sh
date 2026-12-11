#!/usr/bin/env bash
# install-cron.sh — cài cron cho root: nén log (mỗi giờ), health+canary (5 phút).
set -euo pipefail
CRON_MARKER="# k8s-audit-cron"

tmp=$(mktemp)
crontab -l 2>/dev/null | grep -v "$CRON_MARKER" > "$tmp" || true
{
  cat "$tmp"
  echo "7 * * * * /srv/k8s-audit/scripts/archive.sh >> /srv/k8s-audit/health/archive.log 2>&1 $CRON_MARKER"
  echo "*/5 * * * * /srv/k8s-audit/scripts/health-check.sh >> /srv/k8s-audit/health/health-check.log 2>&1 $CRON_MARKER"
} | crontab -
rm -f "$tmp"

echo "Đã cài cron:"
crontab -l | grep "$CRON_MARKER"
