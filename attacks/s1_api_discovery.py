#!/usr/bin/env python3
"""S1 — API / Resource Discovery (mục 7, kịch bản 1).

Actor: kẻ tấn công dùng lại token "ci-deployer" (rò rỉ từ log CI, tình
huống rất thực tế) để dò toàn bộ API server — việc ci-deployer BÌNH THƯỜNG
không bao giờ làm (benign profile của nó chỉ apply_deploy). Tín hiệu bất
thường ở đây là HÀNH VI (số lượng + loại request discovery dồn dập), không
phải vì request discovery "trông có hại" — các endpoint discovery vẫn được
audit policy giữ ở mức Metadata (mục 3.1) để kịch bản này còn quan sát được.

MITRE ATT&CK for Containers: T1613 (Container and Resource Discovery).

Chạy: python3 s1_api_discovery.py [--kubeconfig PATH] [--speed fast|slow]
"""
import argparse
import time

from common import RunManifest

KUBECONFIG_DEFAULT = "/srv/k8s-audit/kc/ci-deployer"
SOURCE_IP = "10.77.0.50"  # IP riêng cho "attacker-sim" trên lab-users, khác mọi persona


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kubeconfig", default=KUBECONFIG_DEFAULT)
    ap.add_argument("--speed", choices=["fast", "slow"], default="fast")
    args = ap.parse_args()

    m = RunManifest("s1-api-discovery", ["T1613"], actor="ci-deployer(leaked-token)",
                     source_ip=SOURCE_IP, speed=args.speed)
    delay = 0.5 if args.speed == "fast" else 4.0

    steps = [
        ["get", "--raw", "/api"],
        ["get", "--raw", "/apis"],
        ["get", "--raw", "/version"],
        ["api-resources"],
        ["api-versions"],
        ["auth", "can-i", "--list"],  # SelfSubjectRulesReview (mục 7.1, mục 12 checklist)
        ["get", "namespaces"],
        ["get", "nodes", "-o", "wide"],
        ["get", "pods", "-A"],
        ["get", "deployments,statefulsets,daemonsets", "-A"],
        ["get", "clusterroles,clusterrolebindings"],
        ["get", "crd"],
    ]

    m.mark("detonate_start")
    for step in steps:
        m.run(args.kubeconfig, step)
        time.sleep(delay)
    m.mark("detonate_end")

    # Không tạo object nào -> không cần cleanup, nhưng vẫn mark để nhất quán.
    m.mark("cleanup_start")
    m.mark("cleanup_end")
    m.save()


if __name__ == "__main__":
    main()
