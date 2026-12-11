#!/usr/bin/env bash
# pull-logs.sh — chạy TRÊN LAPTOP (không phải trên VPS) để kéo log đã nén
# về máy local hàng ngày (mục 4.3 của phuong_an_thu_log.md). Dùng rsync qua
# SSH, chỉ đồng bộ phần tăng thêm trong archive/, rồi xác minh SHA256SUMS
# sau khi kéo. KHÔNG xoá gì ở phía VPS — archive.sh đã tự xoá file gốc sau
# khi nén+verify xong, pull-logs.sh chỉ đọc.
#
# Dùng: ./pull-logs.sh [ssh-host-alias]
#   ssh-host-alias mặc định "old-vps" (alias trong ~/.ssh/config của bạn).
set -euo pipefail

HOST="${1:-old-vps}"
REMOTE_DIR="${REMOTE_DIR:-/srv/k8s-audit/archive}"
LOCAL_DIR="${LOCAL_DIR:-$HOME/k8s-audit-archive}"
REMOTE_META_DIR="${REMOTE_META_DIR:-/srv/k8s-audit/runs/meta}"
LOCAL_META_DIR="${LOCAL_META_DIR:-$HOME/k8s-audit-runs-meta}"

# Trên laptop Windows (Git Bash) thường KHÔNG có rsync sẵn (đã xác nhận
# bằng thực nghiệm mục 12 checklist) -> rơi về scp -r, kéo lại toàn bộ
# archive/ mỗi lần (ổn vì dữ liệu cả baseline chỉ vài trăm MB, không có gì
# bị xoá ở phía VPS nên không mất đồng bộ).
pull_dir() {
  local remote="$1" local_="$2"
  if command -v rsync >/dev/null 2>&1; then
    rsync -az --progress "${HOST}:${remote}/" "${local_}/"
  else
    echo "Không thấy rsync, dùng scp -r (kéo lại toàn bộ, chậm hơn nhưng vẫn đúng)." >&2
    scp -rq "${HOST}:${remote}/." "${local_}/"
  fi
}

mkdir -p "$LOCAL_DIR"
echo "Kéo log đã nén từ ${HOST}:${REMOTE_DIR} -> ${LOCAL_DIR} ..."
pull_dir "$REMOTE_DIR" "$LOCAL_DIR"

echo "Xác minh SHA256SUMS..."
if ! ( cd "$LOCAL_DIR" && sha256sum -c SHA256SUMS --ignore-missing ); then
  echo "LỖI: có file lệch checksum sau khi kéo về — kiểm tra lại trước khi dùng cho parser." >&2
  exit 1
fi

# run-manifest (runs/meta/*.yaml) là cơ sở DUY NHẤT để label_events.py gán
# nhãn attack/attack_derived (xem attacks/common.py) — không nằm trong
# archive/ nên cần rsync riêng; không có checksum vì archive.sh không xoá
# hay nén các file này.
mkdir -p "$LOCAL_META_DIR"
echo "Kéo run-manifest từ ${HOST}:${REMOTE_META_DIR} -> ${LOCAL_META_DIR} ..."
pull_dir "$REMOTE_META_DIR" "$LOCAL_META_DIR" 2>/dev/null || \
  echo "CẢNH BÁO: không kéo được runs/meta/ (chưa chạy kịch bản tấn công nào?) — label_events.py sẽ gán toàn bộ 'benign'." >&2

COUNT=$(ls "$LOCAL_DIR"/*.zst 2>/dev/null | wc -l)
echo "Xong. $COUNT file .zst tại $LOCAL_DIR (đã xác minh checksum)."
echo "Bước tiếp theo: parser/parse_audit.py $LOCAL_DIR -o events.parquet"
echo "        rồi:    parser/label_events.py events.parquet --meta-dir $LOCAL_META_DIR --out-dir ./dataset"
