#!/usr/bin/env python3
# build_features.py — pipeline CHINH THUC (khac scratch-if/*, feasibility-only).
# Giong scratch-if/build_features.py nhung ap dung them cho dataset_xc.parquet
# (cross-cluster) voi DUNG vocab categorical hoc tu TRAIN-benign (lab) — ty le
# "unseen" tren xc chinh la so do generalization sang cluster khac.
#
# Thu nghiem: them feature HANH VI theo window (per-identity, nhan-qua —
# chi dung du lieu TRUOC/toi thoi diem hien tai, khong nhin tuong lai) de
# bat cac mau "quet" lien tuc (vi du s1 api-discovery) ma tung request rieng
# le nhin giong binh thuong. Da bo feature n_unseen_cat (ket luan truoc: do
# "ha tang la" chu khong phai hanh vi, lam loang signal tren lab) — xem
# ops-journal.md 2026-12-11.
import ipaddress
import os

import pandas as pd
import numpy as np

pd.set_option("future.no_silent_downcasting", True)

HERE = os.path.dirname(__file__)

CAT_COLS = ["verb", "object_group", "object_resource", "object_namespace",
            "authz_decision", "username", "user_agent", "source_ip"]
BOOL_COLS = ["rbac_has_wildcard"]
# 4 co nay tuong quan Pearson = 1.000 voi nhau tren toan bo du lieu (benign
# VA attack deu giong het nhau tung dong) — hop nhat thanh 1 flag OR de
# tranh loang tin hieu khi IsolationForest random-subsample feature.
POD_RISK_COLS = ["pod_privileged", "pod_host_pid", "pod_host_network",
                 "pod_host_path_volume"]

WINDOW_SECONDS = 60      # cua so thoi gian cho req_rate/err_rate
POSITIONAL_WINDOW = 20   # cua so "20 request gan nhat cua chinh identity nay"


def load(split):
    return pd.read_parquet(os.path.join(HERE, f"dataset_{split}.parquet"))


# ---- Dac trung BAT BIEN theo cluster (vocab dong, khong phu thuoc gia tri cu the) ----
# source_ip/user_agent/username ma hoa theo vocab cua lab lech hoan toan sang cluster
# khac (KS 1.00/0.98/0.27) nen benign xc bi cham "la". Cac nhom duoi day giu y nghia
# (kubectl hay control-plane? SA hay user? IP noi bo?) ma khong dinh gia tri cu the.
# Xem ops-journal.md 2026-12-11 (tiep 4).
INVARIANT_COLS = ["ua_class", "ua_suffix", "user_class", "sa_ns_class", "ip_class"]


def _ua_class(ua):
    if not isinstance(ua, str):
        return 0
    client = ua.split("/")[0]
    if client == "kubectl":
        return 1
    if client in ("kube-controller-manager", "kube-scheduler", "kube-apiserver", "k3s",
                  "cloud-controller-manager", "k3s-cloud-controller-manager"):
        return 2
    if client in ("kubelet", "kube-proxy", "kindnetd"):
        return 3
    return 4


def _ua_suffix(ua):
    if not isinstance(ua, str):
        return 0
    if "system:serviceaccount" in ua:
        return 2
    if "informers" in ua:
        return 1
    parts = ua.split(" kubernetes/")
    tail = parts[1].split("/", 1)[1] if len(parts) > 1 and "/" in parts[1] else ""
    return 3 if tail else 0


def _user_class(u):
    if not isinstance(u, str):
        return 4
    if u.startswith("system:serviceaccount:"):
        return 1
    if u.startswith("system:node:"):
        return 2
    if u.startswith(("system:", "k3s-", "kubernetes-")):
        return 3
    return 0


def _sa_ns_class(u):
    if not isinstance(u, str) or not u.startswith("system:serviceaccount:"):
        return 0
    return 1 if u.split(":")[2] == "kube-system" else 2


def _ip_class(ip):
    if not isinstance(ip, str):
        return 0
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return 0
    return 1 if addr.is_loopback else (2 if addr.is_private else 3)


def invariant_features(df):
    return pd.DataFrame({
        "ua_class": df["user_agent"].map(_ua_class).to_numpy(),
        "ua_suffix": df["user_agent"].map(_ua_suffix).to_numpy(),
        "user_class": df["username"].map(_user_class).to_numpy(),
        "sa_ns_class": df["username"].map(_sa_ns_class).to_numpy(),
        "ip_class": df["source_ip"].map(_ip_class).to_numpy(),
    }, index=df.index)


def _distinct_last_k(values, k):
    n = len(values)
    out = np.empty(n, dtype=np.int32)
    window = []
    counts = {}
    for i in range(n):
        v = values[i]
        window.append(v)
        counts[v] = counts.get(v, 0) + 1
        if len(window) > k:
            old = window.pop(0)
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]
        out[i] = len(counts)
    return out


def _group_window_features(g):
    g = g.sort_values("request_received_ts")
    ts_sec = g["request_received_ts"].to_numpy().astype("datetime64[ns]").astype("int64") // 10**9
    n = len(g)
    idx = np.arange(n)

    # req_rate_60s: so request cua CHINH identity nay trong 60s truoc, gom
    # ca dong hien tai (nhan-qua — khop voi 1 detector chay real-time).
    left = np.searchsorted(ts_sec, ts_sec - WINDOW_SECONDS, side="left")
    req_rate = idx - left + 1

    is_err = (g["response_code"].to_numpy() >= 400).astype(float)
    cum_err = np.concatenate([[0.0], np.cumsum(is_err)])
    err_count = cum_err[idx + 1] - cum_err[left]
    err_rate = np.divide(err_count, req_rate, out=np.zeros(n), where=req_rate > 0)

    resource = g["object_resource"].fillna("NA").to_numpy()
    verb = g["verb"].fillna("NA").to_numpy()
    namespace = g["object_namespace"].fillna("NA").to_numpy()

    return pd.DataFrame({
        "req_rate_60s": req_rate,
        "err_rate_60s": err_rate,
        "distinct_resource_last20": _distinct_last_k(resource, POSITIONAL_WINDOW),
        "distinct_verb_last20": _distinct_last_k(verb, POSITIONAL_WINDOW),
        "distinct_ns_last20": _distinct_last_k(namespace, POSITIONAL_WINDOW),
    }, index=g.index)


def compute_window_features(df):
    # Nhom theo username (identity bi mao danh/lam dung trong tat ca scenario
    # — xem ops-journal: s1-s4 dung ci-deployer, s5 dung bob). Tinh rieng
    # trong TUNG split (train/val/test/xc doc lap, khop ranh gioi lich).
    # fillna truoc khi group: pandas groupby bo qua key NaN, se lam cac dong
    # request an danh (username=None, gap trong xc) bi NaN window feature.
    group_key = df["username"].fillna("ANONYMOUS")
    parts = [_group_window_features(g) for _, g in df.groupby(group_key, sort=False)]
    return pd.concat(parts).reindex(df.index)


def build_features(df, cat_categories):
    feats = {}
    for col in CAT_COLS:
        cats = cat_categories[col]
        filled = df[col].fillna("NA").infer_objects(copy=False)
        feats[col + "_code"] = pd.Categorical(filled, categories=cats).codes
    for col in BOOL_COLS:
        filled = df[col].fillna(False).infer_objects(copy=False)
        feats[col + "_flag"] = filled.astype(bool).astype(int)
    pod_risk = np.zeros(len(df), dtype=bool)
    for col in POD_RISK_COLS:
        filled = df[col].fillna(False).infer_objects(copy=False).astype(bool)
        pod_risk |= filled.to_numpy()
    feats["pod_security_risk_flag"] = pod_risk.astype(int)
    feats["has_csr"] = df["csr_usages"].notna().astype(int)
    feats["response_code"] = df["response_code"].astype(int)
    feats["hour"] = df["request_received_ts"].dt.hour
    feats["dow"] = df["request_received_ts"].dt.dayofweek
    out = pd.DataFrame(feats, index=df.index)
    window_feats = compute_window_features(df)
    for col in window_feats.columns:
        out[col] = window_feats[col].to_numpy()
    inv = invariant_features(df)
    for col in INVARIANT_COLS:
        out[col] = inv[col].to_numpy()
    out["label"] = df["label"].to_numpy()
    out["attack_scenario"] = df["attack_scenario"].to_numpy()
    return out


def main():
    train = load("train")
    val = load("val")
    test = load("test")
    xc = load("xc")
    train_benign = train[train["label"] == "benign"]

    # Vocab categorical CHI lay tu TRAIN-benign (lab) — dung chung cho
    # val/test/xc de do dung ty le "unseen" (ro ri nhan neu lay tu noi khac).
    cat_categories = {col: sorted(train_benign[col].fillna("NA").unique()) for col in CAT_COLS}

    feat_train = build_features(train, cat_categories)
    feat_val = build_features(val, cat_categories)
    feat_test = build_features(test, cat_categories)
    feat_xc = build_features(xc, cat_categories)

    feat_train.to_parquet(os.path.join(HERE, "features_train.parquet"))
    feat_val.to_parquet(os.path.join(HERE, "features_val.parquet"))
    feat_test.to_parquet(os.path.join(HERE, "features_test.parquet"))
    feat_xc.to_parquet(os.path.join(HERE, "features_xc.parquet"))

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
            unseen_xc = (feat_xc[col] == -1).mean() * 100
            print(f"  {col:28s} categorical, {n_cats:4d} gia tri (tu benign/train) | "
                  f"unseen val={unseen_val:.2f}% test={unseen_test:.2f}% xc={unseen_xc:.2f}%")
        elif col.endswith("_flag") or col == "has_csr":
            rate = s.mean() * 100
            print(f"  {col:28s} binary flag          | ty le =1 trong train: {rate:.3f}%")
        elif col in INVARIANT_COLS:
            print(f"  {col:28s} invariant class      | {s.nunique()} lop trong train")
        else:
            print(f"  {col:28s} numeric               | min={s.min()} max={s.max()} mean={s.mean():.2f}")

    print(f"\nDa luu: {HERE}/features_{{train,val,test,xc}}.parquet")

if __name__ == "__main__":
    main()
