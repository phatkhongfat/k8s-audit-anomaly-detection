#!/usr/bin/env python3
"""run_persona.py — driver chung cho mọi container persona (mục 6.1).

Đọc personas.yaml, chạy một quá trình Poisson với cường độ λ(t) theo giờ
UTC+7 (giờ hành chính / giữa ngày / đêm & cuối tuần), chọn một hành động theo
trọng số, thực thi bằng kubectl -v=8 để lấy Audit-Id từ header phản hồi, và
ghi mỗi hành động vào JSONL tại /srv/k8s-audit/runs/benign/<persona>.jsonl
(thời gian UTC, persona, hành động, lệnh, mã trả về, audit_id) — đúng mục
6.1: "Mọi hành động benign đều được log".

Dùng CÙNG kubectl/thư viện Python với attacks/ để userAgent không lộ nhãn
(mục 6.2).
"""
import argparse
import json
import os
import random
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone, timedelta

import yaml

TZ_VN = timezone(timedelta(hours=7))
AUDIT_ID_RE = re.compile(r"Audit-Id:\s*([0-9a-fA-F-]+)", re.IGNORECASE)

RUNNING = True


def _sigterm(_signum, _frame):
    global RUNNING
    RUNNING = False


signal.signal(signal.SIGTERM, _sigterm)
signal.signal(signal.SIGINT, _sigterm)


def now_utc():
    return datetime.now(timezone.utc)


def lambda_per_hour(cfg, t_utc):
    """λ(t) theo mục 6.1: giờ hành chính UTC+7 cao, giữa trưa/tối thấp, đêm & cuối tuần rất thấp."""
    local = t_utc.astimezone(TZ_VN)
    base = cfg["base_per_hour"]
    is_weekend = local.weekday() >= 5
    hm = local.hour + local.minute / 60.0
    office = (8.5 <= hm < 12.0) or (13.5 <= hm < 18.0)
    if is_weekend:
        return base * cfg["night_factor"]
    if office:
        return base
    if 0.0 <= hm < 8.5 or hm >= 18.0:
        return base * cfg["night_factor"]
    return base * cfg["midday_factor"]


def next_interarrival_seconds(cfg, t_utc):
    lam_h = max(lambda_per_hour(cfg, t_utc), 1e-6)  # events/hour
    lam_s = lam_h / 3600.0
    return random.expovariate(lam_s)


def weighted_choice(items):
    total = sum(i["weight"] for i in items)
    r = random.uniform(0, total)
    acc = 0.0
    for i in items:
        acc += i["weight"]
        if r <= acc:
            return i
    return items[-1]


def run_kubectl(kubeconfig, args, timeout=20, input_text=None):
    """Chạy kubectl -v=8, trả về (rc, stdout, stderr, audit_ids[])."""
    cmd = ["kubectl", f"--kubeconfig={kubeconfig}", "-v=8"] + args
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, input=input_text
        )
        rc, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:
        rc, out, err = 124, "", str(e)
    audit_ids = sorted(set(AUDIT_ID_RE.findall(err)))
    return rc, out, err, audit_ids


def log_event(log_path, persona, action, cmd_desc, rc, audit_ids, extra=None):
    rec = {
        "ts_utc": now_utc().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "persona": persona,
        "action": action,
        "cmd": cmd_desc,
        "rc": rc,
        "audit_ids": audit_ids,
    }
    if extra:
        rec.update(extra)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# Hành động — mỗi hàm trả về list[(cmd_desc, args_list)] để thực thi tuần tự.
# ---------------------------------------------------------------------------

def act_get_pods(a):
    return [("get_pods", ["get", "pods", "-n", a["ns"]])]


def act_list_pods(a):
    return [("list_pods", ["get", "pods", "-n", a["ns"], "-o", "wide"])]


def act_get_logs(a):
    return [("get_logs", ["logs", f"deployment/{a['deployment']}", "-n", a["ns"], "--tail=50"])]


def act_apply_deploy(a):
    return [("rollout_restart_as_apply", ["rollout", "restart", f"deployment/{a['deployment']}", "-n", a["ns"]])]


def act_rollout_restart(a):
    return [("rollout_restart", ["rollout", "restart", f"deployment/{a['deployment']}", "-n", a["ns"]])]


def act_port_forward(a):
    return [(
        "port_forward",
        ["port-forward", f"deployment/{a['deployment']}", a["port"], "-n", a["ns"], "--request-timeout=3s"],
    )]


def act_scale(a):
    n = random.choice(a["replicas_choice"])
    return [("scale", ["scale", f"deployment/{a['deployment']}", f"--replicas={n}", "-n", a["ns"]])]


def act_get_events(a):
    return [("get_events", ["get", "events", "-n", a["ns"], "--sort-by=.lastTimestamp"])]


def act_top_pods(a):
    return [("top_pods", ["top", "pods", "-n", a["ns"]])]


def act_get_nodes(a):
    return [("get_nodes", ["get", "nodes"])]


def act_get_secret(a):
    return [("get_secret", ["get", "secret", a["secret"], "-n", a["ns"]])]


def act_exec_redis(a):
    return [("exec_redis", ["exec", f"deployment/{a['deployment']}", "-n", a["ns"], "--", "sh", "-c", a["cmd"]])]


def act_exec_debug(a):
    return [("exec_debug", ["exec", f"deployment/{a['deployment']}", "-n", a["ns"], "--", "sh", "-c", a["cmd"]])]


def act_auth_can_i_list(a):
    return [("auth_can_i_list", ["auth", "can-i", "--list", "-n", a["ns"]])]


def act_get_rbac(a):
    return [("get_rbac", ["get", "roles,rolebindings", "-n", a["ns"]])]


def act_get_version_raw(a):
    return [("get_version_raw", ["get", "--raw", "/version"])]


def act_create_rolebinding(a):
    name = f"tmp-{a['user']}-{random.randint(1000,9999)}"
    return [(
        "create_rolebinding",
        ["create", "rolebinding", name, f"--clusterrole={a['role']}", f"--user={a['user']}", "-n", a["ns"]],
    )]


def act_approve_csr(a):
    # Duyệt CSR đang chờ gần nhất, nếu có (benign hard negative "duyệt CSR cho người mới").
    return [("approve_csr_list", ["get", "csr", "-o", "name"])]


def act_create_migration_job(a):
    name = f"db-migrate-{random.randint(1000,9999)}"
    return [(
        "create_migration_job",
        ["create", "job", name, "--image=python:3.12-slim", "-n", a["ns"], "--", "python3", "-c", "print('migrate ok')"],
    )]


ACTIONS = {k[4:]: v for k, v in list(globals().items()) if k.startswith("act_")}


def execute_action(kubeconfig, name, args):
    builder = ACTIONS.get(name)
    if builder is None:
        return [("unknown_action:" + name, 1, [])]
    results = []
    for cmd_desc, kubectl_args in builder(args):
        rc, out, err, audit_ids = run_kubectl(kubeconfig, kubectl_args)
        results.append((cmd_desc, rc, audit_ids))
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="tên persona trong personas.yaml")
    ap.add_argument("--config", default="personas.yaml")
    ap.add_argument("--log-dir", default="/srv/k8s-audit/runs/benign")
    ap.add_argument("--jitter-max-s", type=float, default=20.0, help="jitter ngẫu nhiên thêm vào mỗi lần chờ")
    args = ap.parse_args()

    with open(args.config, encoding="utf-8") as fh:
        all_cfg = yaml.safe_load(fh)
    cfg = all_cfg["personas"][args.name]
    kubeconfig = cfg["kubeconfig"]
    log_path = os.path.join(args.log_dir, f"{args.name}.jsonl")

    print(f"[run_persona] {args.name} bắt đầu, kubeconfig={kubeconfig}", flush=True)
    last_hard_negative_day = {}

    while RUNNING:
        t = now_utc()
        wait_s = next_interarrival_seconds(cfg, t) + random.uniform(0, args.jitter_max_s)
        slept = 0.0
        while slept < wait_s and RUNNING:
            step = min(5.0, wait_s - slept)
            time.sleep(step)
            slept += step
        if not RUNNING:
            break

        today = now_utc().date().isoformat()
        fired_hard_negative = False
        for hn in cfg.get("hard_negatives", []):
            key = (hn["name"], today)
            prob_per_day = hn["probability_per_day"]
            # xấp xỉ: kiểm tra mỗi lần "tick" với xác suất prob_per_day / số tick kỳ vọng/ngày
            if last_hard_negative_day.get(key) is None and random.random() < (prob_per_day / 200.0):
                last_hard_negative_day[key] = today
                for cmd_desc, rc, audit_ids in execute_action(kubeconfig, hn["name"], hn["args"]):
                    log_event(log_path, args.name, hn["name"], cmd_desc, rc, audit_ids, {"hard_negative": True})
                fired_hard_negative = True
                break

        if fired_hard_negative:
            continue

        action = weighted_choice(cfg["actions"])
        for cmd_desc, rc, audit_ids in execute_action(kubeconfig, action["name"], action["args"]):
            log_event(log_path, args.name, action["name"], cmd_desc, rc, audit_ids)

    print(f"[run_persona] {args.name} dừng.", flush=True)


if __name__ == "__main__":
    main()
