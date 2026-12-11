#!/usr/bin/env bash
# 00-vps-setup.sh — chuẩn bị VPS Ubuntu 8GB trước khi dựng kind.
# Chạy với quyền root: sudo bash 00-vps-setup.sh
#
# LƯU Ý: script này KHÔNG đụng tới ufw/firewall — đã chốt giữ nguyên
# firewall hiện trạng (VPS chia sẻ với các dịch vụ khác của bạn). Nếu sau
# này muốn tự bật ufw, nhớ thêm rule ufw-docker vì Docker tự chèn rule vào
# chain DOCKER-USER có thể bỏ qua ufw thường:
#   https://github.com/chaifeng/ufw-docker
set -euo pipefail

echo "===== 1) Swapfile 4GB + swappiness =====
"
if ! swapon --show | grep -q '/swapfile'; then
  fallocate -l 4G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
else
  echo "swapfile đã tồn tại, bỏ qua."
fi
sysctl -w vm.swappiness=10
grep -q '^vm.swappiness' /etc/sysctl.conf \
  && sed -i 's/^vm.swappiness.*/vm.swappiness=10/' /etc/sysctl.conf \
  || echo 'vm.swappiness=10' >> /etc/sysctl.conf

echo
echo "===== 2) Giới hạn log của Docker daemon ====="
mkdir -p /etc/docker
cat > /etc/docker/daemon.json <<'JSON'
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "20m", "max-file": "3" }
}
JSON
systemctl restart docker

echo
echo "===== 3) Giới hạn journald ====="
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/size-limit.conf <<'CONF'
[Journal]
SystemMaxUse=500M
CONF
systemctl restart systemd-journald

echo
echo "===== 4) Tắt tự khởi động lại máy khi cập nhật ====="
mkdir -p /etc/apt/apt.conf.d
cat > /etc/apt/apt.conf.d/52unattended-upgrades-no-reboot <<'CONF'
Unattended-Upgrade::Automatic-Reboot "false";
CONF

echo
echo "===== 5) NTP (đồng hồ) ====="
timedatectl set-timezone UTC
timedatectl set-ntp true
timedatectl status | grep -E "Time zone|NTP service|System clock synchronized"

echo
echo "===== 6) Kiểm tra Docker, cài kubectl/kind/k3d nếu thiếu ====="
command -v docker >/dev/null || { echo "Docker chưa cài, cài trước: https://get.docker.com"; exit 1; }

if ! command -v kubectl >/dev/null; then
  echo "Cài kubectl..."
  KVER="v1.31.2"
  curl -fsSLo /usr/local/bin/kubectl "https://dl.k8s.io/release/${KVER}/bin/linux/amd64/kubectl"
  chmod +x /usr/local/bin/kubectl
fi

if ! command -v kind >/dev/null; then
  echo "Cài kind..."
  curl -fsSLo /usr/local/bin/kind "https://kind.sigs.k8s.io/dl/v0.25.0/kind-linux-amd64"
  chmod +x /usr/local/bin/kind
fi

if ! command -v k3d >/dev/null; then
  echo "Cài k3d (dùng cho cross-cluster ở tuần 3)..."
  curl -fsSL https://raw.githubusercontent.com/k3d-io/k3d/main/install.sh | bash
fi

if ! command -v jq >/dev/null || ! command -v zstd >/dev/null; then
  apt-get update -y
  apt-get install -y jq zstd
fi

echo
echo "===== 7) Tạo cấu trúc thư mục /srv/k8s-audit ====="
mkdir -p /srv/k8s-audit/{policy,logs,archive,runs/benign,runs/attack,runs/meta,health,kc,scripts}
chmod 700 /srv/k8s-audit/kc
cp -n "$(dirname "$0")/audit-policy.yaml" /srv/k8s-audit/policy/audit-policy.yaml || true
echo "audit-policy.yaml v1.0 -> $(sha256sum /srv/k8s-audit/policy/audit-policy.yaml)" >> /srv/k8s-audit/policy/CHANGELOG
cp "$(dirname "$0")/archive.sh" /srv/k8s-audit/scripts/
cp "$(dirname "$0")/health-check.sh" /srv/k8s-audit/scripts/
chmod +x /srv/k8s-audit/scripts/*.sh

echo
free -h
df -h /
echo
echo "Xong. Nếu cần bật lại swap/sysctl sau reboot mà không reboot ngay, dùng: sysctl -p"
echo "Bước tiếp theo: 01-create-kind-cluster.sh"
