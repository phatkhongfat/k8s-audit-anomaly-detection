#!/usr/bin/env python3
# parse_audit.py — đọc audit.log (JSON Lines, có thể nén .zst) đã pull về từ
# archive/ qua pull-logs.sh, dedup theo auditID (ưu tiên ResponseComplete >
# Panic > ResponseStarted — audit-policy.yaml chỉ omit RequestReceived nên
# request dạng watch/exec có thể ghi 2 dòng cho cùng một auditID), rồi
# flatten thành bảng phẳng ghi ra một file events.parquet DUY NHẤT.
# KHÔNG gán nhãn và KHÔNG chia train/val/test ở đây — xem label_events.py.
import argparse
import glob
import json
import os
import sys

import pandas as pd
import zstandard as zstd

# stdout/stderr mặc định trên Windows dùng codepage (cp1252), không encode
# được tiếng Việt có dấu trong các print() dưới đây -> UnicodeEncodeError
# SAU KHI đã ghi xong events.parquet (dữ liệu vẫn đúng, chỉ script "crash"
# nhìn như lỗi). reconfigure ép UTF-8 để chạy được trên laptop Windows
# (pull-logs.sh mục đích chạy TRÊN LAPTOP).
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8")

STAGE_PRIORITY = {"ResponseComplete": 3, "Panic": 2, "ResponseStarted": 1}

RBAC_RESOURCES = {"roles", "clusterroles", "rolebindings", "clusterrolebindings"}
WORKLOAD_TEMPLATE_RESOURCES = {"daemonsets", "deployments", "statefulsets", "replicasets"}


def open_lines(path):
    if path.endswith(".zst"):
        with open(path, "rb") as fh:
            dctx = zstd.ZstdDecompressor()
            with dctx.stream_reader(fh) as reader:
                buf = b""
                while True:
                    chunk = reader.read(1 << 20)
                    if not chunk:
                        break
                    buf += chunk
                    *lines, buf = buf.split(b"\n")
                    for line in lines:
                        if line.strip():
                            yield line.decode("utf-8")
                if buf.strip():
                    yield buf.decode("utf-8")
    else:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield line


def has_wildcard(rules):
    for r in rules or []:
        for field in ("verbs", "resources", "apiGroups", "nonResourceURLs"):
            if "*" in (r.get(field) or []):
                return True
    return False


def pod_spec_flags(pod_spec):
    spec = pod_spec or {}
    containers = spec.get("containers") or []
    privileged = any((c.get("securityContext") or {}).get("privileged") for c in containers)
    host_path = any(v.get("hostPath") is not None for v in (spec.get("volumes") or []))
    return {
        "privileged": privileged,
        "host_pid": bool(spec.get("hostPID")),
        "host_network": bool(spec.get("hostNetwork")),
        "host_path_volume": host_path,
        "service_account": spec.get("serviceAccountName"),
    }


def flatten(event):
    user = event.get("user") or {}
    obj = event.get("objectRef") or {}
    ann = event.get("annotations") or {}
    req = event.get("requestObject")
    resp_status = event.get("responseStatus") or {}
    resource = obj.get("resource")

    row = {
        "audit_id": event.get("auditID"),
        "stage": event.get("stage"),
        "level": event.get("level"),
        "verb": event.get("verb"),
        "request_uri": event.get("requestURI"),
        "user_agent": event.get("userAgent"),
        "source_ip": (event.get("sourceIPs") or [None])[0],
        "username": user.get("username"),
        "user_groups": ",".join(user.get("groups") or []),
        "object_group": obj.get("apiGroup") or "",
        "object_resource": resource,
        "object_subresource": obj.get("subresource"),
        "object_namespace": obj.get("namespace"),
        "object_name": obj.get("name"),
        "response_code": resp_status.get("code"),
        "request_received_ts": event.get("requestReceivedTimestamp"),
        "stage_ts": event.get("stageTimestamp"),
        "authz_decision": ann.get("authorization.k8s.io/decision"),
        "authz_reason": ann.get("authorization.k8s.io/reason"),
    }

    if resource in RBAC_RESOURCES and req:
        rules = req.get("rules")
        row["rbac_has_wildcard"] = has_wildcard(rules) if rules is not None else None
        subjects = req.get("subjects") or []
        row["rbac_subjects"] = ",".join(f"{s.get('kind')}:{s.get('name')}" for s in subjects)
        row["rbac_role_ref"] = (req.get("roleRef") or {}).get("name")

    if resource == "serviceaccounts" and obj.get("subresource") == "token" and req:
        spec = req.get("spec") or {}
        row["token_expiration_s"] = spec.get("expirationSeconds")
        row["token_audiences"] = ",".join(spec.get("audiences") or [])

    if resource == "certificatesigningrequests" and req:
        spec = req.get("spec") or {}
        row["csr_usages"] = ",".join(spec.get("usages") or [])
        row["csr_signer"] = spec.get("signerName")

    if resource == "pods" and req:
        row.update({f"pod_{k}": v for k, v in pod_spec_flags(req.get("spec")).items()})

    if resource in WORKLOAD_TEMPLATE_RESOURCES and req:
        template_spec = (((req.get("spec") or {}).get("template") or {}).get("spec"))
        row.update({f"pod_{k}": v for k, v in pod_spec_flags(template_spec).items()})

    if req is not None:
        row["request_object_json"] = json.dumps(req, separators=(",", ":"))

    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "input_dir",
        help="thư mục chứa audit*.log/.jsonl hoặc audit*.log.zst/.jsonl.zst (đã pull về bằng pull-logs.sh)",
    )
    ap.add_argument("-o", "--output", default="events.parquet")
    args = ap.parse_args()

    # audit-log-path của kube-apiserver là audit.log (xem kind-lab.yaml) nên
    # file xoay thật do archive.sh nén ra có tên audit-<timestamp>.log.zst,
    # không phải .jsonl.zst — glob phải khớp cả hai để không âm thầm ra
    # events.parquet rỗng khi chạy trên dữ liệu thật.
    patterns = ["*.jsonl", "*.jsonl.zst", "*.log", "*.log.zst"]
    files = sorted(set(
        f
        for pat in patterns
        for f in glob.glob(os.path.join(args.input_dir, "**", pat), recursive=True)
    ))
    if not files:
        print(f"Không tìm thấy file .jsonl/.log (hoặc .zst) nào trong {args.input_dir}", file=sys.stderr)
        sys.exit(1)

    best = {}  # audit_id -> (priority, row)
    total_lines = 0
    bad_lines = 0
    for path in files:
        for line in open_lines(path):
            total_lines += 1
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                bad_lines += 1
                continue
            audit_id = event.get("auditID")
            prio = STAGE_PRIORITY.get(event.get("stage"), 0)
            if audit_id in best and best[audit_id][0] >= prio:
                continue
            best[audit_id] = (prio, flatten(event))

    df = pd.DataFrame([r for _, r in best.values()])
    for col in ("request_received_ts", "stage_ts"):
        if col in df.columns:
            df[col] = pd.to_datetime(df[col], utc=True, errors="coerce")
    df = df.sort_values("stage_ts", kind="stable").reset_index(drop=True)

    df.to_parquet(args.output, index=False)
    print(f"Đọc {total_lines} dòng ({bad_lines} lỗi JSON) từ {len(files)} file.")
    print(f"Sau dedup theo auditID: {len(df)} event duy nhất -> {args.output}")
    if len(df):
        print(f"Khoảng thời gian: {df['stage_ts'].min()} .. {df['stage_ts'].max()}")


if __name__ == "__main__":
    main()
