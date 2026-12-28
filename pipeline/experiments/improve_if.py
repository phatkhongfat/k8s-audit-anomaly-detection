#!/usr/bin/env python3
# improve_if.py — 3 huong nang Isolation Forest + doi chieu voi bo luat.
#  A) nguong o tang cua so (diem cua so = max diem su kien; p99 tren cua so benign cua VAL)
#  B) them dac trung: subresource (ma + co nhay cam) va co "bo ba chua tung thay trong TRAIN"
#  C) doi chieu su kien tan cong: IF bat / luat bat
import json, os, sys
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
sys.path.insert(0, os.path.dirname(__file__))
import window_alert_eval as W
from baselines import rule_score

OUT = os.path.join(os.path.dirname(__file__), "improve_results.json")
SENS = ["exec", "attach", "portforward", "token", "approval", "ephemeralcontainers", "proxy"]
BIN = W.WINDOW_MINUTES * 60 * 10**9


def wid(d):
    return d["username"].astype(str) + "|" + (d["request_received_ts"].astype("int64") // BIN).astype(str)


def win_table(d, score, thr=None):
    t = pd.DataFrame({"w": wid(d).values, "s": score, "a": d["is_attack"].values}).groupby("w").agg(s=("s", "max"), a=("a", "max"))
    return t


def win_eval(d, score, thr):
    t = win_table(d, score); f = t["s"] >= thr
    return dict(recall=float(f[t.a == 1].mean()), fpr=float(f[t.a == 0].mean()), n_pos=int((t.a == 1).sum()), n=len(t))


def run_eval(d, score, thr):
    x = d[d["attack_run_id"].notna() & (d["is_attack"] == 1)].copy(); x["f"] = score[x.index.map(d.index.get_loc)] >= thr if False else (pd.Series(score, index=d.index).loc[x.index] >= thr)
    g = x.groupby("attack_run_id")["f"].max()
    return float(g.mean())


def ev_eval(d, score, thr):
    y = d["is_attack"].values; f = score >= thr
    from sklearn.metrics import roc_auc_score, average_precision_score
    return dict(roc=float(roc_auc_score(y, score)), pr=float(average_precision_score(y, score)),
                recall=float(f[y == 1].mean()), fpr=float(f[y == 0].mean()))


def prep(split):
    f, d = W.load("features", split), W.load("dataset", split)
    d = d.copy(); d["is_attack"] = (d["label"] != "benign").astype(int); d["username"] = d["username"].fillna("ANONYMOUS")
    return f, d


def extra(f, d, seen, subcats):
    e = pd.DataFrame(index=f.index)
    sub = d["object_subresource"].fillna("")
    e["subres_code"] = sub.map({c: i for i, c in enumerate(subcats)}).fillna(-1).astype(int)
    e["subres_sensitive"] = sub.isin(SENS).astype(int)
    key = pd.Series(list(zip(f["user_class"], d["verb"], d["object_resource"].fillna(""), sub)), index=f.index)
    e["unseen_triple"] = (~key.isin(seen)).astype(int)
    return pd.concat([f, e], axis=1)


def fit(Xtr, cols):
    X = Xtr[cols].copy(); rng = np.random.default_rng(W.SEED); m = rng.random(len(X)) < W.MASK_P
    for c in W.MASK_COLS: X.loc[m, c] = -1
    return IsolationForest(n_estimators=200, contamination="auto", random_state=W.SEED, n_jobs=-1).fit(X)


def main():
    res = {}
    ftr, dtr = prep("train"); fva, dva = prep("val")
    cols0 = W.feature_cols(ftr)
    btr = (dtr["label"] == "benign").values; bva = (dva["label"] == "benign").values
    # ---- IF goc ----
    m0 = fit(ftr[btr], cols0)
    sv0 = -m0.score_samples(fva[cols0])
    # ---- dac trung bo sung ----
    subcats = sorted(dtr.loc[btr, "object_subresource"].dropna().unique())
    sub = dtr.loc[btr, "object_subresource"].fillna("")
    seen = set(zip(ftr.loc[btr, "user_class"], dtr.loc[btr, "verb"], dtr.loc[btr, "object_resource"].fillna(""), sub))
    ftr2, fva2 = extra(ftr, dtr, seen, subcats), extra(fva, dva, seen, subcats)
    cols1 = cols0 + ["subres_code", "subres_sensitive", "unseen_triple"]
    m1 = fit(ftr2[btr], cols1)
    sv1 = -m1.score_samples(fva2[cols1])
    models = {"IF goc": (m0, cols0, False, sv0), "IF + dac trung": (m1, cols1, True, sv1)}
    vb = {k: (v[3][bva]) for k, v in models.items()}
    for split in ("test", "xc"):
        f, d = prep(split); f2 = extra(f, d, seen, subcats)
        rs, rules = rule_score(W.load("dataset", split)); rule_f = rs >= 1
        for name, (m, cols, ex, _) in models.items():
            s = -m.score_samples((f2 if ex else f)[cols])
            for pct in (99, 95):
                te = np.percentile(vb[name], pct)                                  # nguong su kien
                # nguong cua so: p tren cua so benign cua VAL
                tv = win_table(dva, models[name][3]); tw = np.percentile(tv.loc[tv.a == 0, "s"], pct)
                res[f"{split}|{name}|p{pct}"] = dict(
                    event=ev_eval(d, s, te), win_event_thr=win_eval(d, s, te), run_event_thr=run_eval(d, s, te),
                    win_win_thr=win_eval(d, s, tw), run_win_thr=run_eval(d, s, tw), thr_event=float(te), thr_win=float(tw))
            if name == "IF goc" and split in ("test", "xc"):
                a = d["is_attack"].values == 1; f1 = s >= np.percentile(vb[name], 99)
                tab = pd.crosstab(d.loc[a, "attack_scenario"], [f1[a], rule_f[a]])
                res[f"{split}|overlap"] = {"both": int((f1 & rule_f & a).sum()), "if_only": int((f1 & ~rule_f & a).sum()),
                                           "rule_only": int((~f1 & rule_f & a).sum()), "neither": int((~f1 & ~rule_f & a).sum()),
                                           "by_scn": {sc: dict(if_only=int((f1 & ~rule_f & (d.attack_scenario == sc)).sum()), rule_only=int((~f1 & rule_f & (d.attack_scenario == sc)).sum()),
                                                                both=int((f1 & rule_f & (d.attack_scenario == sc)).sum()), neither=int((~f1 & ~rule_f & (d.attack_scenario == sc)).sum()))
                                                      for sc in sorted(d.loc[a, "attack_scenario"].dropna().unique())}}
        # IF + luat ket hop (chi o cap cua so/su kien)
        s1 = -m1.score_samples(f2[cols1]); te = np.percentile(vb["IF + dac trung"], 99)
        comb = (s1 >= te) | rule_f
        t = pd.DataFrame({"w": wid(d).values, "c": comb, "a": d["is_attack"].values}).groupby("w").agg(c=("c", "max"), a=("a", "max"))
        res[f"{split}|IF+dac trung OR luat"] = dict(event_recall=float(comb[d.is_attack.values == 1].mean()), event_fpr=float(comb[d.is_attack.values == 0].mean()),
                                                   win_recall=float(t.c[t.a == 1].mean()), win_fpr=float(t.c[t.a == 0].mean()))
    json.dump(res, open(OUT, "w"), indent=1, default=float)
    for k, v in res.items():
        print(k, json.dumps(v, default=float)[:400])

if __name__ == "__main__":
    main()
