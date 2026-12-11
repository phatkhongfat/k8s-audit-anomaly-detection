#!/usr/bin/env python3
# Feature engineering — buoc rieng, chay TRUOC khi fit model, de xem va
# kiem tra feature truoc khi dua vao IsolationForest. Feasibility-only,
# KHONG phai feature set chinh thuc cua khoa luan.
import sys

import pandas as pd
import numpy as np

pd.set_option("future.no_silent_downcasting", True)

DATASET_DIR = sys.argv[1] if len(sys.argv) > 1 else "scratch-if/dataset"

CAT_COLS = ["verb", "object_group", "object_resource", "object_namespace",
            "authz_decision", "username", "user_agent", "source_ip"]
BOOL_COLS = ["rbac_has_wildcard", "pod_privileged", "pod_host_pid",
             "pod_host_network", "pod_host_path_volume"]

def load(split):
    return pd.read_parquet(f"{DATASET_DIR}/dataset_{split}.parquet")

def build_features(df, cat_categories):
    feats = {}
    for col in CAT_COLS:
        cats = cat_categories[col]
        filled = df[col].fillna("NA").infer_objects(copy=False)
        feats[col + "_code"] = pd.Categorical(filled, categories=cats).codes
    for col in BOOL_COLS:
        filled = df[col].fillna(False).infer_objects(copy=False)
        feats[col + "_flag"] = filled.astype(bool).astype(int)
    feats["has_csr"] = df["csr_usages"].notna().astype(int)
    feats["response_code"] = df["response_code"].astype(int)
    feats["hour"] = df["request_received_ts"].dt.hour
    feats["dow"] = df["request_received_ts"].dt.dayofweek
    out = pd.DataFrame(feats, index=df.index)
    out["label"] = df["label"].to_numpy()
    out["attack_scenario"] = df["attack_scenario"].to_numpy()
    return out

def main():
    train = load("train")
    val = load("val")
    test = load("test")
    train_benign = train[train["label"] == "benign"]

    # Vocab cho categorical encode chi lay tu phan benign cua train — tranh
    # ro ri dac diem rieng cua cac lan attack feasibility ngoai lich vao
    # "tap tu vung binh thuong".
    cat_categories = {col: sorted(train_benign[col].fillna("NA").unique()) for col in CAT_COLS}

    feat_train = build_features(train, cat_categories)
    feat_val = build_features(val, cat_categories)
    feat_test = build_features(test, cat_categories)

    feat_train.to_parquet(f"{DATASET_DIR}/features_train.parquet")
    feat_val.to_parquet(f"{DATASET_DIR}/features_val.parquet")
    feat_test.to_parquet(f"{DATASET_DIR}/features_test.parquet")

    feature_cols = [c for c in feat_train.columns if c not in ("label", "attack_scenario")]
    cat_feature_cols = {col + "_code" for col in CAT_COLS}
    print(f"Feature set ({len(feature_cols)} cot), fit tren {len(train_benign)} dong benign/train:\n")
    for col in feature_cols:
        s = feat_train[col]
        if col in cat_feature_cols:
            base = col[:-5]
            n_cats = len(cat_categories[base])
            unseen_val = (feat_val[col] == -1).mean() * 100
            unseen_test = (feat_test[col] == -1).mean() * 100
            print(f"  {col:28s} categorical, {n_cats:4d} gia tri (tu benign/train) | "
                  f"unseen trong val={unseen_val:.2f}% test={unseen_test:.2f}%")
        elif col.endswith("_flag") or col == "has_csr":
            rate = s.mean() * 100
            print(f"  {col:28s} binary flag          | ty le =1 trong train: {rate:.3f}%")
        else:
            print(f"  {col:28s} numeric               | min={s.min()} max={s.max()} mean={s.mean():.2f}")

    print(f"\nDa luu: {DATASET_DIR}/features_{{train,val,test}}.parquet")

if __name__ == "__main__":
    main()
