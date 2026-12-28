#!/usr/bin/env python3
# baselines.py — so sanh Isolation Forest voi 3 baseline cung giao thuc danh gia
# (nguong p99 cua VAL-benign; tang su kien / cua so actor 5 phut / lan chay).
# Baseline: luat co dinh (chuyen gia, KHONG hieu chinh theo du lieu tan cong).
import json, os, sys, time
import numpy as np, pandas as pd

sys.path.insert(0, os.path.dirname(__file__))
import window_alert_eval as W

OUT = os.path.join(os.path.dirname(__file__), "baseline_results.json")


def rule_score(d):
    """So luat kich hoat tren moi su kien (>=1 => canh bao)."""
    sysu = d["username"].fillna("ANONYMOUS").str.startswith("system:")
    sub = d["object_subresource"].fillna("")
    res = d["object_resource"].fillna("")
    r = pd.DataFrame(index=d.index)
    r["exec_attach"] = sub.isin(["exec", "attach", "portforward"])
    r["priv_pod"] = (d["pod_privileged"].fillna(False).astype(bool) | d["pod_host_pid"].fillna(False).astype(bool)
                     | d["pod_host_network"].fillna(False).astype(bool) | d["pod_host_path_volume"].fillna(False).astype(bool))
    r["rbac_wild"] = d["rbac_has_wildcard"].fillna(False).astype(bool)
    r["csr"] = d["csr_usages"].notna() & d["csr_usages"].astype(str).ne("") | sub.eq("approval")
    r["token"] = sub.eq("token") & d["verb"].eq("create") & ~sysu
    r["secret_read"] = res.eq("secrets") & d["verb"].isin(["get", "list"]) & ~sysu
    r["discovery"] = res.isin(["selfsubjectrulesreviews", "selfsubjectaccessreviews"]) & ~sysu
    r["forbid"] = d["authz_decision"].eq("forbid")
    return r.astype(int).sum(axis=1).to_numpy(), r


def metrics(df, thr):
    ev = W.event_level(df, thr); win = W.window_level(df, thr)
    rr, rs, n = W.run_level(df, thr)
    return dict(event=ev, window=win, run=dict(recall=float(rr), n=n, by_scenario=rs["recall"].to_dict()),
                ev_by_scn=W.event_level_by_scenario(df, thr)["recall"].to_dict())


def main():
    model, cols, p99, p95 = W.fit_official_model()
    res = {}
    for split in ("test", "xc"):
        feat, data = W.load("features", split), W.load("dataset", split)
        base = data.copy(); base["is_attack"] = (base["label"] != "benign").astype(int)
        base["username"] = base["username"].fillna("ANONYMOUS")
        s, rules = rule_score(data)
        d = base.copy(); d["score"] = s
        res[f"{split}|RULE|fixed"] = metrics(d, 1)
        res[f"{split}|RULE|fire"] = {c: [float(rules.loc[base.is_attack == 1, c].mean()), float(rules.loc[base.is_attack == 0, c].mean())] for c in rules}
        d = base.copy(); d["score"] = -model.score_samples(feat[cols])
        for tl, thr in (("p99", p99), ("p95", p95)):
            res[f"{split}|IF|{tl}"] = metrics(d, thr); res[f"{split}|IF|{tl}"]["thr"] = float(thr)
    json.dump(res, open(OUT, "w"), default=float, indent=1)
    print("saved", OUT)


if __name__ == "__main__":
    main()
