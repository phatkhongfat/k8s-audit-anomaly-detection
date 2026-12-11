#!/usr/bin/env python3
# label_and_split.py — pipeline CHINH THUC (khac scratch-if/*, feasibility-only).
# Gan nhan cho events_lab.parquet/events_xc.parquet (ra tu parser/parse_audit.py)
# bang dung logic cua parser/label_events.py (import lai, khong copy-paste), roi
# chia theo DUNG moc lich cua phuong_an_thu_log.md muc 11 (gio UTC+7, bo 6h
# burn-in dau TRAIN) thay cho chia ti le 70/15/15 cua label_events.py.
#
# lab (kind)  -> dataset_train/val/test.parquet (TRAIN/VAL benign, TEST hon hop)
# xc  (k3d)   -> dataset_xc.parquet nguyen ven, KHONG chia — dung rieng de do
#                generalization cross-cluster, khong tron vao train/val/test.
import os
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "parser"))
from label_events import load_manifests, build_label_maps, label_row  # noqa: E402

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8")

HERE = os.path.dirname(__file__)
META_DIR = os.environ.get("META_DIR", os.path.expanduser("~/k8s-audit-runs-meta"))

# Moc lich tu phuong_an_thu_log.md muc 11, gio dia phuong UTC+7 -> UTC = local - 7h.
# TRAIN bat dau sau 6h burn-in (25/11 12:00->18:00 ICT bi loai).
TRAIN_START = pd.Timestamp("2026-11-25T11:00:00Z")
TRAIN_END = pd.Timestamp("2026-11-29T17:00:00Z")   # = VAL_START
VAL_START = TRAIN_END
VAL_END = pd.Timestamp("2026-11-30T17:00:00Z")      # = TEST_START
TEST_START = VAL_END
TEST_END = pd.Timestamp("2026-12-05T17:00:00Z")     # het T7 05/12 ICT

# 3 lan "no" debug/off-schedule khi dung cum xc (truoc due dau tien
# 2026-12-07T16:50:35Z cua xc-schedule.tsv, dung de verify fix bug
# S5/S3 — xem ops-journal.md 2026-12-07). KHONG thuoc "~10 luot" chinh
# thuc cua muc 3.4/11 -> loai khoi dataset_xc truoc khi tinh metric.
XC_DEBUG_RUN_IDS = {
    "s5-valid-account-abuse-23ad1088",
    "s5-valid-account-abuse-19a6fe4d",
    "s3-exec-container-37fdddce",
}


def label_df(df, manifests):
    audit_id_to_run, derived_windows = build_label_maps(manifests)
    labels, run_ids, scenarios = [], [], []
    for audit_id, resource, name, ts in zip(
        df["audit_id"], df["object_resource"], df["object_name"], df["stage_ts"]
    ):
        label, run_id, scenario = label_row(
            audit_id, resource, name, ts, audit_id_to_run, derived_windows
        )
        labels.append(label)
        run_ids.append(run_id)
        scenarios.append(scenario)
    df["label"] = labels
    df["attack_run_id"] = run_ids
    df["attack_scenario"] = scenarios
    return df


def report(name, part):
    if len(part) == 0:
        print(f"{name}: 0 dong (RONG)")
        return
    print(
        f"{name}: {len(part)} dong, nhan={part['label'].value_counts().to_dict()}, "
        f"{part['stage_ts'].min()} .. {part['stage_ts'].max()}"
    )


def main():
    print(f"Doc manifest tu {META_DIR} ...")
    manifests = load_manifests(META_DIR)
    print(f"-> {len(manifests)} manifest")

    # --- lab (kind): gan nhan + chia theo lich ---
    lab = pd.read_parquet(os.path.join(HERE, "events_lab.parquet"))
    lab["stage_ts"] = pd.to_datetime(lab["stage_ts"], utc=True)
    lab = label_df(lab, manifests)

    pre_train = lab[lab["stage_ts"] < TRAIN_START]
    train = lab[(lab["stage_ts"] >= TRAIN_START) & (lab["stage_ts"] < TRAIN_END)]
    val = lab[(lab["stage_ts"] >= VAL_START) & (lab["stage_ts"] < VAL_END)]
    test = lab[(lab["stage_ts"] >= TEST_START) & (lab["stage_ts"] < TEST_END)]
    after_test = lab[lab["stage_ts"] >= TEST_END]

    print("\n=== lab (kind): phan bo theo giai doan ===")
    report("Pilot/pre-TRAIN (24/11, loai)", pre_train)
    report("TRAIN 25-29/11 (benign)", train)
    report("VAL 30/11 (benign)", val)
    report("TEST 01-05/12 (hon hop)", test)
    report("Sau TEST (buffer 06/12 + duoi stop lab 07/12, loai)", after_test)

    non_benign_val = val[val["label"] != "benign"]
    if len(non_benign_val):
        print(
            f"\nCANH BAO: VAL co {len(non_benign_val)} dong khong phai benign "
            f"(scenario={non_benign_val['attack_scenario'].value_counts().to_dict()}) "
            "-> se lam lech nguong chon tu percentile VAL. Kiem tra lai truoc khi dung."
        )

    train.to_parquet(os.path.join(HERE, "dataset_train.parquet"), index=False)
    val.to_parquet(os.path.join(HERE, "dataset_val.parquet"), index=False)
    test.to_parquet(os.path.join(HERE, "dataset_test.parquet"), index=False)

    # --- xc (k3d): gan nhan, KHONG chia, giu nguyen (gom ca phan benign du 08-11/12) ---
    xc = pd.read_parquet(os.path.join(HERE, "events_xc.parquet"))
    xc["stage_ts"] = pd.to_datetime(xc["stage_ts"], utc=True)
    xc = label_df(xc, manifests)

    n_before = len(xc)
    debug_mask = xc["attack_run_id"].isin(XC_DEBUG_RUN_IDS)
    n_debug = int(debug_mask.sum())
    xc = xc[~debug_mask].reset_index(drop=True)
    print(
        f"\nLoai {n_debug} dong thuoc {len(XC_DEBUG_RUN_IDS)} lan debug/off-schedule "
        f"truoc due dau tien cua xc-schedule.tsv (khong thuoc ~10 luot chinh thuc): "
        f"{n_before} -> {len(xc)} dong"
    )

    print("\n=== xc (k3d): toan bo (da loai debug-fire), dung rieng cho cross-cluster eval ===")
    report("xc (chinh thuc)", xc)

    xc.to_parquet(os.path.join(HERE, "dataset_xc.parquet"), index=False)

    print(f"\nDa luu: {HERE}/dataset_{{train,val,test,xc}}.parquet")


if __name__ == "__main__":
    main()
