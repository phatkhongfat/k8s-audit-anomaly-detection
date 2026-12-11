import sys, time, ipaddress
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score, average_precision_score

sys.path.insert(0, "pipeline")
from build_features import CAT_COLS  # noqa

SEEDS = [42, 43, 44]
ID_CODES = ["source_ip_code", "user_agent_code", "username_code"]


def L(kind, s):
    return pd.read_parquet(f"pipeline/{kind}_{s}.parquet")


feat = {s: L("features", s) for s in ("train", "val", "test", "xc")}
data = {s: L("dataset", s) for s in ("train", "val", "test", "xc")}
FCOLS = [c for c in feat["train"].columns if c not in ("label", "attack_scenario")]


# ---------- invariant (cluster-agnostic) identity features, closed vocab ----------
def ua_class(ua):
    if not isinstance(ua, str):
        return 0
    cl = ua.split("/")[0]
    if cl == "kubectl":
        return 1
    if cl in ("kube-controller-manager", "kube-scheduler", "kube-apiserver", "k3s",
              "cloud-controller-manager", "k3s-cloud-controller-manager"):
        return 2
    if cl in ("kubelet", "kube-proxy", "kindnetd"):
        return 3
    return 4


def ua_suffix(ua):
    if not isinstance(ua, str):
        return 0
    if "system:serviceaccount" in ua:
        return 2
    if "informers" in ua:
        return 1
    parts = ua.split(" kubernetes/")
    tail = parts[1].split("/", 1)[1] if len(parts) > 1 and "/" in parts[1] else ""
    return 3 if tail else 0


def user_class(u):
    if not isinstance(u, str):
        return 4
    if u.startswith("system:serviceaccount:"):
        return 1
    if u.startswith("system:node:"):
        return 2
    if u.startswith("system:") or u.startswith("k3s-") or u.startswith("kubernetes-"):
        return 3
    return 0


def sa_ns_class(u):
    if not isinstance(u, str) or not u.startswith("system:serviceaccount:"):
        return 0
    return 1 if u.split(":")[2] == "kube-system" else 2


def ip_class(ip):
    if not isinstance(ip, str):
        return 0
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return 0
    return 1 if a.is_loopback else (2 if a.is_private else 3)


def invariant(df):
    return pd.DataFrame({
        "ua_class": df["user_agent"].map(ua_class).to_numpy(),
        "ua_suffix": df["user_agent"].map(ua_suffix).to_numpy(),
        "user_class": df["username"].map(user_class).to_numpy(),
        "sa_ns_class": df["username"].map(sa_ns_class).to_numpy(),
        "ip_class": df["source_ip"].map(ip_class).to_numpy(),
    }, index=df.index)


INV = ["ua_class", "ua_suffix", "user_class", "sa_ns_class", "ip_class"]
for s in feat:
    inv = invariant(data[s])
    for c in INV:
        feat[s][c] = inv[c].to_numpy()

print("attack UA/user class in xc:", feat["xc"][feat["xc"].label != "benign"][INV].value_counts().head(5).to_dict())
print("benign UA/user class lab-train:\n", feat["train"][INV].drop_duplicates().shape[0], "distinct combos")


def evaluate(model, cols, thr, dfs, rows=None):
    out = {}
    for name, df in dfs.items():
        d = df if rows is None or name != "xc" else df[rows]
        s = -model.score_samples(d[cols])
        y = (d.label != "benign").astype(int).to_numpy()
        out[name] = dict(roc=roc_auc_score(y, s), pr=average_precision_score(y, s),
                         fpr=(s[y == 0] >= thr).mean(), rec=(s[y == 1] >= thr).mean(),
                         prev=y.mean())
    return out


def run(name, cols, mask_p=0.0, mask_cols=ID_CODES, train_df=None, val_df=None,
        eval_dfs=None, xc_rows=None, seeds=SEEDS):
    tr = (train_df if train_df is not None else feat["train"])
    tr = tr[tr.label == "benign"]
    vb = (val_df if val_df is not None else feat["val"])
    vb = vb[vb.label == "benign"]
    dfs = eval_dfs if eval_dfs is not None else {"test": feat["test"], "xc": feat["xc"]}
    agg = []
    for sd in seeds:
        X = tr[cols].copy()
        if mask_p > 0:
            rng = np.random.default_rng(sd)
            m = rng.random(len(X)) < mask_p
            for c in mask_cols:
                if c in X.columns:
                    X.loc[m, c] = -1
        mdl = IsolationForest(n_estimators=200, random_state=sd, n_jobs=-1).fit(X)
        thr = np.percentile(-mdl.score_samples(vb[cols]), 99)
        agg.append(evaluate(mdl, cols, thr, dfs, xc_rows))
    r = {k: {m: np.mean([a[k][m] for a in agg]) for m in agg[0][k]} for k in agg[0]}
    sd_pr = {k: np.std([a[k]["pr"] for a in agg]) for k in agg[0]}
    line = f"{name:44s} |"
    for k in r:
        line += (f" {k}: roc={r[k]['roc']:.4f} pr={r[k]['pr']:.4f}±{sd_pr[k]:.3f} "
                 f"lift={r[k]['pr']/r[k]['prev']:6.0f}x fpr={r[k]['fpr']:.4f} rec={r[k]['rec']:.3f} |")
    print(line, flush=True)
    return r


BASE = FCOLS
NO_ID = [c for c in BASE if c not in ID_CODES]
INV_ONLY = NO_ID + INV
INV_PLUS_ID = BASE + INV

t0 = time.time()
print("\n=== A. feature masking / invariant features (full TEST + xc, mean of 3 seeds) ===")
run("V0 base19", BASE)
run("V1 invariant (drop ip/ua/user codes, +5 inv)", INV_ONLY)
for p in (0.3, 0.5, 0.8):
    run(f"V2 mask codes p={p}", BASE, mask_p=p)
for p in (0.5,):
    run(f"V3 invariant + codes masked p={p}", INV_PLUS_ID, mask_p=p)
run("V4 base19 + 5 invariant (no mask)", INV_PLUS_ID)
print(f"[{time.time()-t0:.0f}s]")

# ---------- warm-up on target cluster (benign-only baseline from first hours of xc) ----------
print("\n=== B. warm-up: fit adds xc-benign before cut, eval on xc AFTER cut (3 seeds) ===")
xcd = data["xc"]
ts = xcd["request_received_ts"]
print("xc span:", ts.min(), "->", ts.max())
for cut_s in ("2026-12-08 00:00", "2026-12-08 12:00"):
    cut = pd.Timestamp(cut_s, tz="UTC")
    pre = (ts < cut).to_numpy()
    post = ~pre
    ben_pre = pre & (xcd.label == "benign").to_numpy()
    n_att_post = int(((xcd.label != "benign").to_numpy() & post).sum())
    print(f"-- cut={cut_s}: warm-up benign rows={ben_pre.sum()}, eval rows={post.sum()}, attacks in eval={n_att_post}")
    # extend vocab with warm-up benign values, recode all splits
    tb = data["train"][data["train"].label == "benign"]
    wb = xcd[ben_pre]
    cats = {c: sorted(set(tb[c].fillna("NA").unique()) | set(wb[c].fillna("NA").unique())) for c in CAT_COLS}
    f2 = {s: feat[s].copy() for s in feat}
    for s in f2:
        for c in CAT_COLS:
            filled = data[s][c].fillna("NA")
            f2[s][c + "_code"] = pd.Categorical(filled, categories=cats[c]).codes
    warm = f2["xc"][ben_pre]
    train_w = pd.concat([f2["train"], warm])
    ev = {"test": f2["test"], "xc": f2["xc"]}
    ev_noadd = {"xc": feat["xc"]}
    # reference: no warm-up, same post-cut subset
    r0 = run("  ref base19 (no warm-up)", BASE, eval_dfs={"xc": feat["xc"]}, xc_rows=post)
    r1 = run("  ref invariant (no warm-up)", INV_ONLY, eval_dfs={"xc": feat["xc"]}, xc_rows=post)
    run("  W0 base19 + warm-up", BASE, train_df=train_w, val_df=f2["val"], eval_dfs={"xc": f2["xc"]}, xc_rows=post)
    run("  W1 invariant + warm-up", INV_ONLY, train_df=train_w, val_df=f2["val"], eval_dfs={"xc": f2["xc"]}, xc_rows=post)
    run("  W2 base19+inv + warm-up", INV_PLUS_ID, train_df=train_w, val_df=f2["val"], eval_dfs={"xc": f2["xc"]}, xc_rows=post)
    print(f"[{time.time()-t0:.0f}s]", flush=True)
print("DONE")
