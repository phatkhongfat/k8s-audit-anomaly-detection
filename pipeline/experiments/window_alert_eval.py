#!/usr/bin/env python3
# window_alert_eval.py — khong thuoc pipeline chinh thuc (fit_if.py khong doi).
# Lay so lieu THAT cho muc 2.4.2 "Tong hop canh bao theo cua so actor":
# thiet ke da co trong phuong_an_thu_log.md muc 8.3 nhung chua co code.
#
# Refit IsolationForest DUNG tham so chinh thuc cua fit_if.py (200 cay, seed=42,
# masking 50% tren 3 cot ma dinh danh), roi gan diem/du doan tu features_*.parquet
# vao dataset_*.parquet (cung index) de co username/source_ip/timestamp/
# attack_run_id can cho viec gop theo cua so va theo lan chay.
import os

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score

PIPE = os.path.join(os.path.dirname(__file__), "..")

SEED = 42
MASK_P = 0.5
MASK_COLS = ["source_ip_code", "user_agent_code", "username_code"]
WINDOW_MINUTES = 5


def load(kind, split):
    return pd.read_parquet(os.path.join(PIPE, f"{kind}_{split}.parquet"))


def feature_cols(df):
    return [c for c in df.columns if c not in ("label", "attack_scenario")]


def fit_official_model():
    """Lap lai dung logic fit_if.py::main() de co model + nguong p99/p95."""
    train = load("features", "train")
    val = load("features", "val")
    cols = feature_cols(train)
    train_benign = train[train["label"] == "benign"]
    val_benign = val[val["label"] == "benign"]

    X_train = train_benign[cols].copy()
    rng = np.random.default_rng(SEED)
    masked = rng.random(len(X_train)) < MASK_P
    for c in MASK_COLS:
        X_train.loc[masked, c] = -1

    model = IsolationForest(n_estimators=200, contamination="auto", random_state=SEED, n_jobs=-1)
    model.fit(X_train)

    val_scores = -model.score_samples(val_benign[cols])
    p99 = np.percentile(val_scores, 99)
    p95 = np.percentile(val_scores, 95)
    return model, cols, p99, p95


def scored_dataset(split, model, cols):
    """dataset_{split}.parquet + cot score (gan theo index, cung nguon voi features_*)."""
    feat = load("features", split)
    data = load("dataset", split)
    scores = -model.score_samples(feat[cols])
    out = data.copy()
    out["score"] = scores
    out["is_attack"] = (out["label"] != "benign").astype(int)
    out["username"] = out["username"].fillna("ANONYMOUS")
    return out


def event_level(df, threshold):
    y_true = df["is_attack"].to_numpy()
    y_pred = (df["score"].to_numpy() >= threshold).astype(int)
    scores = df["score"].to_numpy()
    recall = y_pred[y_true == 1].mean() if (y_true == 1).any() else float("nan")
    fpr = y_pred[y_true == 0].mean() if (y_true == 0).any() else float("nan")
    auc = roc_auc_score(y_true, scores)
    ap = average_precision_score(y_true, scores)
    return dict(n=len(df), n_pos=int(y_true.sum()), roc=auc, pr=ap, recall=recall, fpr=fpr)


def window_level(df, threshold):
    """Cua so co dinh WINDOW_MINUTES phut, khong chong lan, theo tung username."""
    d = df.copy()
    d["pred"] = (d["score"] >= threshold).astype(int)
    bin_ns = WINDOW_MINUTES * 60 * 1_000_000_000
    d["window_id"] = d["username"].astype(str) + "|" + (
        d["request_received_ts"].astype("int64") // bin_ns
    ).astype(str)

    g = d.groupby("window_id").agg(
        has_attack=("is_attack", "max"),
        flagged=("pred", "max"),
    )
    y_true = g["has_attack"].to_numpy()
    y_pred = g["flagged"].to_numpy()
    recall = y_pred[y_true == 1].mean() if (y_true == 1).any() else float("nan")
    fpr = y_pred[y_true == 0].mean() if (y_true == 0).any() else float("nan")
    return dict(n_windows=len(g), n_pos_windows=int(y_true.sum()), recall=recall, fpr=fpr)


def run_level(df, threshold):
    """Mot lan chay (attack_run_id) duoc tinh la phat hien neu >=1 dong cua no
    co pred==1 (tuong duong >=1 event/cua so vuot nguong, theo thiet ke 8.3)."""
    d = df[df["is_attack"] == 1].copy()
    d["pred"] = (d["score"] >= threshold).astype(int)
    g = d.groupby(["attack_run_id", "attack_scenario"]).agg(detected=("pred", "max"))
    overall = g["detected"].mean()
    by_scenario = g.groupby("attack_scenario")["detected"].agg(["size", "sum", "mean"])
    by_scenario.columns = ["n_runs", "n_detected", "recall"]
    return overall, by_scenario, len(g)


def event_level_by_scenario(df, threshold):
    """Recall theo tung event (khong gop cua so/lan chay), tach theo attack_scenario."""
    d = df[df["is_attack"] == 1].copy()
    d["pred"] = (d["score"] >= threshold).astype(int)
    g = d.groupby("attack_scenario").agg(n_events=("pred", "size"), n_detected=("pred", "sum"))
    g["recall"] = g["n_detected"] / g["n_events"]
    return g


def report(name, df, threshold):
    ev = event_level(df, threshold)
    win = window_level(df, threshold)
    run_recall, run_by_scenario, n_runs = run_level(df, threshold)
    ev_by_scenario = event_level_by_scenario(df, threshold)

    print(f"\n--- {name} ---")
    print(f"  [event]  n={ev['n']} attack={ev['n_pos']}  ROC-AUC={ev['roc']:.4f} "
          f"PR-AUC={ev['pr']:.4f}  recall={ev['recall']:.4f}  FPR={ev['fpr']:.4f}")
    print(f"  [event, theo kich ban]")
    print(ev_by_scenario.to_string())
    print(f"  [window, {WINDOW_MINUTES} phut/actor]  n_windows={win['n_windows']} "
          f"positive_windows={win['n_pos_windows']}  recall={win['recall']:.4f}  FPR={win['fpr']:.4f}")
    print(f"  [run]  n_runs={n_runs}  recall={run_recall:.4f}")
    print(run_by_scenario.to_string())


def main():
    model, cols, p99, p95 = fit_official_model()
    print(f"Refit xong (seed={SEED}, mask_p={MASK_P}). Nguong VAL-benign: p99={p99:.4f}  p95={p95:.4f}")

    for split, label in (("test", "TEST (lab, 01-05/12)"), ("xc", "xc (cross-cluster, 07-11/12)")):
        df = scored_dataset(split, model, cols)
        for thr_label, thr in (("p99 (FPR~1%)", p99), ("p95 (FPR~5%)", p95)):
            report(f"{label} @ {thr_label}", df, thr)


if __name__ == "__main__":
    main()
