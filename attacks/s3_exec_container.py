#!/usr/bin/env python3
"""S3 — Exec vào container để trinh sát / di chuyển ngang (mục 7, kịch bản 3).

Actor tiếp tục dùng chỗ đứng chân ci-deployer, exec vào một pod khác
(shop-dev) và chạy một loạt lệnh trinh sát điển hình sau khi chiếm được một
container: xem danh tính, biến môi trường (có thể chứa secret rò rỉ qua
env), tiến trình đang chạy, cấu hình mạng/DNS nội bộ, tìm binary SUID để dò
đường leo quyền trên node.

MITRE ATT&CK for Containers: T1609 (Container Administration Command).

Chạy: python3 s3_exec_container.py [--kubeconfig PATH] [--speed fast|slow]
"""
import argparse
import os
import time

from common import RunManifest, run_kubectl

KUBECONFIG_DEFAULT = "/srv/k8s-audit/kc/ci-deployer"
SOURCE_IP = "10.77.0.50"

RECON_CMDS = [
    "whoami; id",
    "cat /etc/passwd",
    "ps aux",
    "env",
    "hostname -i 2>/dev/null; cat /etc/resolv.conf",
    "ls -la /",
    "find / -xdev -perm -4000 -type f 2>/dev/null | head -20",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kubeconfig", default=KUBECONFIG_DEFAULT)
    ap.add_argument("--namespace", default="shop-dev")
    ap.add_argument("--deployment", default="app")
    ap.add_argument("--speed", choices=["fast", "slow"], default="fast")
    args = ap.parse_args()

    m = RunManifest(
        "s3-exec-container", ["T1609"],
        actor="ci-deployer(leaked-token)", source_ip=SOURCE_IP, speed=args.speed,
    )
    delay = 0.5 if args.speed == "fast" else 4.0
    m.mark("detonate_start")

    rc, out, err, audit_ids = run_kubectl(
        args.kubeconfig,
        ["get", "pods", "-n", args.namespace, "-l", f"app={args.deployment}",
         "-o", "jsonpath={.items[0].metadata.name}"],
    )
    m.record(audit_ids)
    target_pod = out.strip()
    if not target_pod:
        rc, out, err, audit_ids = run_kubectl(
            args.kubeconfig, ["get", "pods", "-n", args.namespace, "-o", "jsonpath={.items[0].metadata.name}"]
        )
        m.record(audit_ids)
        target_pod = out.strip()

    if target_pod:
        for i, cmd in enumerate(RECON_CMDS):
            # Lệnh exec đầu tiên: ép giao thức SPDY cũ (thay vì WebSocket mặc
            # định của kubectl v1.31) để audit log ghi verb=create cho
            # pods/exec, bên cạnh verb=get của các lệnh sau — mục 12 checklist
            # yêu cầu thấy cả hai verb.
            if i == 0:
                os.environ["KUBECTL_REMOTE_COMMAND_WEBSOCKETS"] = "false"
            else:
                os.environ.pop("KUBECTL_REMOTE_COMMAND_WEBSOCKETS", None)
            m.run_streaming(
                args.kubeconfig, ["exec", target_pod, "-n", args.namespace, "--", "sh", "-c", cmd],
                subresource="exec", namespace=args.namespace, name=target_pod,
            )
            time.sleep(delay)
    else:
        print("Không tìm thấy pod đích, bỏ qua S3.")

    m.mark("detonate_end")
    m.mark("cleanup_start")
    m.mark("cleanup_end")
    m.save()


if __name__ == "__main__":
    main()
