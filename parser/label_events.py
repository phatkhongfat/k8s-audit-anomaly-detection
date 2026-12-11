#!/usr/bin/env python3
# label_events.py — gán nhãn attack / attack_derived / benign cho
# events.parquet (đầu ra của parse_audit.py) DỰA DUY NHẤT vào run-manifest
# YAML do attacks/common.py ghi lại khi "nổ" từng kịch bản (mục 9 của
# phuong_an_thu_log.md): audit_ids ghi trực tiếp trong manifest -> "attack";
# event chạm (resource, name) nằm trong objects_created, trong khung thời
# gian detonate_start..cleanup_end của đúng run đó, nhưng chưa được gán
# "attack" -> "attack_derived" (traffic hệ quả — watch/list/status update do
# chính request tấn công kéo theo). KHÔNG suy luận nhãn từ nội dung hành vi
# (verb/resource...). Sau đó chia train/val/test THEO THỜI GIAN (không xáo
# trộn) và ghi 3 file parquet riêng.
import argparse
import glob
import os
import sys

import pandas as pd
import yaml

# Xem parse_audit.py: ép UTF-8 cho stdout/stderr để các print() tiếng Việt
# không crash trên Windows (laptop).
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8")

# objects_created trong manifest là string "<kind-viết-tắt>/<name>" (xem
# attacks/common.py RunManifest.run() + cách gọi trong s1..s5), KHÔNG kèm
# namespace. Ánh xạ sang object_resource (tên số nhiều) mà objectRef trong
# audit log dùng, để so khớp theo (resource, name) — namespace bỏ qua vì
# manifest không ghi lại nó.
KIND_TO_RESOURCE = {
    "daemonset": "daemonsets",
    "deployment": "deployments",
    "statefulset": "statefulsets",
    "replicaset": "replicasets",
    "csr": "certificatesigningrequests",
    "clusterrole": "clusterroles",
    "clusterrolebinding": "clusterrolebindings",
    "role": "roles",
    "rolebinding": "rolebindings",
    "serviceaccount": "serviceaccounts",
    "pod": "pods",
}


def load_manifests(meta_dir):
    manifests = []
    for path in sorted(glob.glob(os.path.join(meta_dir, "*.yaml"))):
        with open(path, "r", encoding="utf-8") as fh:
            manifests.append(yaml.safe_load(fh))
    return manifests


def build_label_maps(manifests):
    audit_id_to_run = {}
    derived_windows = []  # (resource, name, start, end, run_id, scenario)
    for m in manifests:
        run_id = m.get("run_id")
        scenario = m.get("scenario")
        for aid in m.get("audit_ids") or []:
            audit_id_to_run[aid] = (run_id, scenario)

        phases = m.get("phases") or {}
        start = phases.get("detonate_start")
        end = phases.get("cleanup_end") or phases.get("detonate_end")
        if not start or not end:
            continue
        start, end = pd.Timestamp(start), pd.Timestamp(end)
        for obj in m.get("objects_created") or []:
            kind, _, name = obj.partition("/")
            resource = KIND_TO_RESOURCE.get(kind, kind + "s")
            derived_windows.append((resource, name, start, end, run_id, scenario))
    return audit_id_to_run, derived_windows


def label_row(audit_id, resource, name, ts, audit_id_to_run, derived_windows):
    hit = audit_id_to_run.get(audit_id)
    if hit:
        return "attack", hit[0], hit[1]
    if pd.notna(ts):
        for res, obj_name, start, end, run_id, scenario in derived_windows:
            if resource == res and name == obj_name and start <= ts <= end:
                return "attack_derived", run_id, scenario
    return "benign", None, None


def time_split(df, train, val):
    n = len(df)
    i1 = int(n * train)
    i2 = int(n * (train + val))
    return df.iloc[:i1], df.iloc[i1:i2], df.iloc[i2:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("events_parquet", help="file ra từ parse_audit.py")
    ap.add_argument("--meta-dir", default="/srv/k8s-audit/runs/meta", help="thư mục run-manifest YAML")
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--train", type=float, default=0.7)
    ap.add_argument("--val", type=float, default=0.15)
    args = ap.parse_args()

    df = pd.read_parquet(args.events_parquet)
    df["stage_ts"] = pd.to_datetime(df["stage_ts"], utc=True)
    df = df.sort_values("stage_ts", kind="stable").reset_index(drop=True)

    manifests = load_manifests(args.meta_dir)
    audit_id_to_run, derived_windows = build_label_maps(manifests)

    labels, run_ids, scenarios = [], [], []
    for audit_id, resource, name, ts in zip(df["audit_id"], df["object_resource"], df["object_name"], df["stage_ts"]):
        label, run_id, scenario = label_row(audit_id, resource, name, ts, audit_id_to_run, derived_windows)
        labels.append(label)
        run_ids.append(run_id)
        scenarios.append(scenario)
    df["label"] = labels
    df["attack_run_id"] = run_ids
    df["attack_scenario"] = scenarios

    print("Phân bố nhãn toàn bộ:")
    print(df["label"].value_counts())

    os.makedirs(args.out_dir, exist_ok=True)
    train_df, val_df, test_df = time_split(df, args.train, args.val)
    for name, part in (("train", train_df), ("val", val_df), ("test", test_df)):
        out_path = os.path.join(args.out_dir, f"dataset_{name}.parquet")
        part.to_parquet(out_path, index=False)
        print(f"{name}: {len(part)} dòng, nhãn = {part['label'].value_counts().to_dict()} -> {out_path}")


if __name__ == "__main__":
    main()
