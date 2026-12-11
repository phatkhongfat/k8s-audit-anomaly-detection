#!/usr/bin/env python3
# fit_if.py — pipeline CHINH THUC (khac scratch-if/*, feasibility-only).
# Fit IsolationForest tren TRAIN-benign (lab), chon nguong tu percentile
# VAL-benign, bao cao ket qua tren TEST (lab) VA tren xc (cross-cluster,
# generalization sang cluster khac).
import os

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

HERE = os.path.dirname(__file__)

SEED = 42
MASK_P = 0.5
MASK_COLS = ["source_ip_code", "user_agent_code", "username_code"]


def load(split):
    return pd.read_parquet(os.path.join(HERE, f"features_{split}.parquet"))


def feature_cols(df):
    return [c for c in df.columns if c not in ("label", "attack_scenario")]


def eval_split(name, model, df, cols, threshold):
    scores = -model.score_samples(df[cols])  # cao hon = bat thuong hon
    y_true = (df["label"] != "benign").astype(int)
    y_pred = (scores >= threshold).astype(int)

    n_pos = int(y_true.sum())
    print(f"\n--- {name} ({len(df)} dong, {n_pos} attack/attack_derived) ---")
    if n_pos == 0 or n_pos == len(df):
        print("  (bo qua AUC/AP vi chi co 1 class)")
    else:
        auc = roc_auc_score(y_true, scores)
        ap = average_precision_score(y_true, scores)
        precision = precision_score(y_true, y_pred, zero_division=0)
        recall = recall_score(y_true, y_pred, zero_division=0)
        f1 = f1_score(y_true, y_pred, zero_division=0)
        fpr = y_pred[y_true == 0].mean() if (y_true == 0).any() else float("nan")
        print(f"  ROC-AUC={auc:.4f}  PR-AUC={ap:.4f}  precision={precision:.4f} "
              f"recall={recall:.4f}  F1={f1:.4f}  FPR={fpr:.4f}")

    flagged = df.assign(score=scores, pred=y_pred)
    flagged = flagged[flagged["label"] != "benign"]
    if len(flagged):
        breakdown = flagged.groupby("attack_scenario").agg(
            n=("label", "size"), flagged=("pred", "sum"), mean_score=("score", "mean")
        )
        breakdown["recall"] = breakdown["flagged"] / breakdown["n"]
        print(breakdown.to_string())


def main():
    train = load("train")
    val = load("val")
    test = load("test")
    xc = load("xc")

    cols = feature_cols(train)
    train_benign = train[train["label"] == "benign"]
    val_benign = val[val["label"] == "benign"]
    if len(val_benign) != len(val):
        print(f"CANH BAO: VAL co {len(val) - len(val_benign)} dong khong phai benign, loai khoi chon nguong.")

    # Feature masking: khi train, dat dong thoi 3 cot ma dinh danh (ip/ua/username)
    # ve -1 ("unseen") o MASK_P so dong benign, de gia tri la khong con tu dong bi coi
    # la bat thuong khi sang cluster khac. Chi co ich khi di cung dac trung bat bien
    # (ops-journal.md 2026-12-11 tiep 4). Val/test/xc KHONG bi che.
    X_train = train_benign[cols].copy()
    rng = np.random.default_rng(SEED)
    masked = rng.random(len(X_train)) < MASK_P
    for c in MASK_COLS:
        X_train.loc[masked, c] = -1
    print(f"Masking {MASK_P:.0%} dong train ({int(masked.sum())}/{len(X_train)}) tren {MASK_COLS}")

    model = IsolationForest(n_estimators=200, contamination="auto", random_state=SEED, n_jobs=-1)
    model.fit(X_train)

    val_scores = -model.score_samples(val_benign[cols])
    p1 = np.percentile(val_scores, 99)
    p5 = np.percentile(val_scores, 95)
    print(f"Nguong tu VAL-benign ({len(val_benign)} dong): p99={p1:.4f} (FPR~1%)  p95={p5:.4f} (FPR~5%)")

    for label, threshold in (("p99 (FPR~1%)", p1), ("p95 (FPR~5%)", p5)):
        print(f"\n========== Nguong = {label} ==========")
        eval_split("TEST (lab, 01-05/12)", model, test, cols, threshold)
        eval_split("xc (cross-cluster, 07-11/12)", model, xc, cols, threshold)


if __name__ == "__main__":
    main()
