#!/usr/bin/env python3
# Hinh: IF (duong cong theo percentile) so voi luat co dinh (diem don) tren cung truc Recall-FPR.
import os, sys
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
sys.path.insert(0, os.path.dirname(__file__))
import window_alert_eval as W
from baselines import rule_score
plt.rcParams["font.family"] = "Times New Roman"; plt.rcParams["font.size"] = 12
FIG = os.path.join(os.path.dirname(__file__), "..", "..", "ket_qua_mo_rong", "fig")
PCT = [90, 95, 97, 98, 99, 99.5, 99.9]
B, O = "#2b6cb0", "#c05621"

model, cols, _, _ = W.fit_official_model()
val = W.load("features", "val"); vb = val[val["label"] == "benign"]
vs = -model.score_samples(vb[cols])
fig, axes = plt.subplots(1, 2, figsize=(11, 4.2), sharey=True)
for ax, sp, name in zip(axes, ("test", "xc"), ("Tập TEST", "Tập xc")):
    d = W.scored_dataset(sp, model, cols)
    ev, wi = [], []
    for p in PCT:
        thr = np.percentile(vs, p); e = W.event_level(d, thr); w = W.window_level(d, thr)
        ev.append((e["fpr"], e["recall"])); wi.append((w["fpr"], w["recall"]))
    ev, wi = np.array(ev), np.array(wi)
    ax.plot(ev[:, 0], ev[:, 1], "o-", color=B, label="Isolation Forest, tầng sự kiện")
    ax.plot(wi[:, 0], wi[:, 1], "s-", color=O, label="Isolation Forest, tầng cửa sổ 5 phút")
    r = d.copy(); r["score"] = rule_score(W.load("dataset", sp))[0]
    e = W.event_level(r, 1); w = W.window_level(r, 1)
    ax.plot(e["fpr"], e["recall"], "D", ms=11, mfc="white", mec=B, mew=2, label="Luật cố định, tầng sự kiện")
    ax.plot(w["fpr"], w["recall"], "D", ms=11, mfc="white", mec=O, mew=2, label="Luật cố định, tầng cửa sổ 5 phút")
    ax.set_xscale("log"); ax.set_title(name); ax.set_xlabel("FPR"); ax.grid(alpha=0.3, which="both")
    print(sp, "luat su kien", round(e["fpr"], 5), round(e["recall"], 3), "| cua so", round(w["fpr"], 5), round(w["recall"], 3))
axes[0].set_ylabel("Recall"); axes[0].legend(loc="lower right", fontsize=9.5)
fig.tight_layout(); out = os.path.join(FIG, "so_sanh_luat_co_dinh.png"); fig.savefig(out, dpi=200); print(out)
