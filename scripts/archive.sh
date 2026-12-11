#!/usr/bin/env bash
# archive.sh — nén các file audit đã xoay (không chạm audit.log đang ghi).
# Quét cả logs/ (cluster lab, kind) và logs-k3d/ (cluster xc, k3d/k3s) —
# archive riêng theo thư mục con để tránh đụng tên file xoay giữa 2 cluster.
# Cài vào cron: 7 * * * *  /srv/k8s-audit/scripts/archive.sh >> /srv/k8s-audit/health/archive.log 2>&1
set -euo pipefail
BASE=/srv/k8s-audit

archive_dir() {
  local L="$1" A="$2"
  mkdir -p "$A"
  for f in "$L"/audit-*.log; do            # chỉ file ĐÃ xoay, không chạm audit.log
    [ -e "$f" ] || continue
    b=$(basename "$f")
    zstd -q -T0 -10 "$f" -o "$A/$b.zst"
    zstd -q -t "$A/$b.zst"
    (cd "$A" && sha256sum "$b.zst" >> SHA256SUMS)
    rm -f "$f"
    echo "$(date -u +%FT%TZ) archived [$(basename "$L")] $b"
  done
}

archive_dir "$BASE/logs" "$BASE/archive"
archive_dir "$BASE/logs-k3d" "$BASE/archive-k3d"
