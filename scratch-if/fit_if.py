#!/usr/bin/env python3
# Fit + danh gia IsolationForest tren feature da build o build_features.py.
# Feasibility-only, KHONG phai pipeline chinh thuc cua khoa luan.
import sys

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score, average_precision_score, precision_recall_fscore_support

DATASET_DIR = sys.argv[1] if len(sys.argv) > 1 else "scratch-if/dataset"

def load(split):
    return pd.read_parquet(f"{DATASET_DIR}/features_{split}.parquet")

def main():
    train = load("train")
    val = load("val")
    test = load("test")

    feature_cols = [c for c in train.columns if c not in ("label", "attack_scenario")]
    train_benign = train[train["label"] == "benign"]
    print(f"Fit tren {len(train_benign)} dong benign (train), bo qua "
          f"{len(train) - len(train_benign)} dong attack/attack_derived.")

    clf = IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=-1)
    clf.fit(train_benign[feature_cols])

    val_scores = clf.score_samples(val[feature_cols])
    print(f"\nVal (benign-only, n={len(val)}) anomaly score: "
          f"mean={val_scores.mean():.4f} std={val_scores.std():.4f} "
          f"p1={np.percentile(val_scores,1):.4f} p5={np.percentile(val_scores,5):.4f}")

    test_scores = clf.score_samples(test[feature_cols])
    y_test = (test["label"] != "benign").astype(int).to_numpy()
    anomaly_score = -test_scores

    auc = roc_auc_score(y_test, anomaly_score)
    ap = average_precision_score(y_test, anomaly_score)
    print(f"\nTest (n={len(test)}, attack={y_test.sum()}): ROC-AUC={auc:.4f}  PR-AUC={ap:.4f}")

    threshold = np.percentile(val_scores, 1)
    pred = (test_scores < threshold).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y_test, pred, average="binary", zero_division=0)
    n_flagged = pred.sum()
    print(f"Threshold = p1 cua val benign score ({threshold:.4f}) -> "
          f"{n_flagged} dong bi flag ({n_flagged/len(test)*100:.3f}%) | "
          f"precision={p:.3f} recall={r:.3f} f1={f1:.3f}")

    print("\nPhan tich theo attack_scenario (trong test set):")
    sub = test.copy()
    sub["pred"] = pred
    sub["score"] = test_scores
    print(sub[sub["label"] != "benign"].groupby("attack_scenario").agg(
        n=("label", "size"), flagged=("pred", "sum"), mean_score=("score", "mean")))

if __name__ == "__main__":
    main()
