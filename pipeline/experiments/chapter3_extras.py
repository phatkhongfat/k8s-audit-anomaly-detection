#!/usr/bin/env python3
# chapter3_extras.py — khong thuoc pipeline chinh thuc.
# Xuat them bang + hinh cho Chuong 3 (va so lieu phu luc) tu cung cau hinh
# chinh thuc (refit giong window_alert_eval.py). Ket qua ghi vao
# ket_qua_mo_rong/raw_results.md va ket_qua_mo_rong/fig/*.png.
import os
import sys
import time

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

sys.path.insert(0, os.path.dirname(__file__))
import window_alert_eval as W  # noqa: E402

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

plt.rcParams["font.family"] = "Times New Roman"
plt.rcParams["font.size"] = 12

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OUT = os.path.join(ROOT, "ket_qua_mo_rong")
FIG = os.path.join(OUT, "fig")
os.makedirs(FIG, exist_ok=True)

SC_NAME = {
    "s1-api-discovery": "S1 dò tìm qua API",
    "s2-credential-access": "S2 thu thập xác thực",
    "s3-exec-container": "S3 exec trong container",
    "s4-privileged-daemonset": "S4 workload đặc quyền",
    "s5-valid-account-abuse": "S5 lạm dụng tài khoản",
}
GROUPS = {
    "Mã categorical (8)": ["verb_code", "object_group_code", "object_resource_code", "object_namespace_code",
                           "authz_decision_code", "username_code", "user_agent_code", "source_ip_code"],
    "Cờ và giá trị số (6)": ["rbac_has_wildcard_flag", "pod_security_risk_flag", "has_csr", "response_code",
                             "hour", "dow"],
    "Cửa sổ actor (5)": ["req_rate_60s", "err_rate_60s", "distinct_resource_last20", "distinct_verb_last20",
                         "distinct_ns_last20"],
    "Bất biến theo cụm (5)": ["ua_class", "ua_suffix", "user_class", "sa_ns_class", "ip_class"],
}

lines = []


def out(s=""):
    print(s)
    lines.append(s)


def md(df, floatfmt=4):
    df = df.copy()
    for c in df.columns:
        if df[c].dtype.kind == "f":
            df[c] = df[c].map(lambda v: "" if pd.isna(v) else f"{v:.{floatfmt}f}")
    cols = [str(c) for c in df.columns]
    rows = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        rows.append("| " + " | ".join(str(v) for v in r.tolist()) + " |")
    return "\n".join(rows)


def window_frame(df, thr):
    d = df.copy()
    d["pred"] = (d["score"] >= thr).astype(int)
    bin_ns = W.WINDOW_MINUTES * 60 * 1_000_000_000
    d["window_id"] = d["username"].astype(str) + "|" + (d["request_received_ts"].astype("int64") // bin_ns).astype(str)
    return d


def main():
    t0 = time.perf_counter()
    model, cols, p99, p95 = W.fit_official_model()
    t_fit = time.perf_counter() - t0
    out(f"# Số liệu mở rộng Chương 3 (seed {W.SEED}, mask p={W.MASK_P})")
    out()
    out(f"Ngưỡng VAL-benign: p99={p99:.4f}, p95={p95:.4f}. Thời gian fit (gồm tính ngưỡng trên VAL): {t_fit:.1f} s")

    data = {}
    for split in ("test", "xc"):
        t1 = time.perf_counter()
        data[split] = W.scored_dataset(split, model, cols)
        out(f"Chấm điểm {split}: {len(data[split])} dòng trong {time.perf_counter() - t1:.1f} s")
    feats = {s: W.load("features", s) for s in ("test", "xc")}
    NAMES = {"test": "TEST", "xc": "xc"}

    # ---------------- 1. Sanity + bang 3 tang
    out("\n## 1. Ba tầng đánh giá ở p99 và p95")
    rows = []
    for s, df in data.items():
        for tl, thr in (("p99", p99), ("p95", p95)):
            ev = W.event_level(df, thr)
            y = df["is_attack"].to_numpy()
            pred = (df["score"].to_numpy() >= thr).astype(int)
            prec = (y[pred == 1].mean()) if pred.sum() else float("nan")
            win = W.window_level(df, thr)
            rr, _, nr = W.run_level(df, thr)
            rows.append(dict(Tập=NAMES[s], Ngưỡng=tl, ROC_AUC=ev["roc"], PR_AUC=ev["pr"], Precision_event=prec,
                             Recall_event=ev["recall"], FPR_event=ev["fpr"], Số_cửa_sổ=win["n_windows"],
                             Cửa_sổ_dương=win["n_pos_windows"], Recall_window=win["recall"], FPR_window=win["fpr"],
                             Số_lần_chạy=nr, Recall_run=rr))
    out(md(pd.DataFrame(rows)))

    # ---------------- 2. recall theo kich ban: event p99/p95 + window
    out("\n## 2. Recall theo kịch bản (tầng sự kiện và tầng cửa sổ)")
    rows = []
    for s, df in data.items():
        for sc in SC_NAME:
            a = df[df["attack_scenario"] == sc]
            r = dict(Tập=NAMES[s], Kịch_bản=SC_NAME[sc], Số_sự_kiện=len(a))
            for tl, thr in (("p99", p99), ("p95", p95)):
                r[f"Event_{tl}"] = (a["score"] >= thr).mean()
                d = window_frame(df, thr)
                wins = d[d["attack_scenario"] == sc]["window_id"].unique()
                g = d[d["window_id"].isin(wins)].groupby("window_id")["pred"].max()
                r[f"Window_{tl}"] = g.mean()
                r[f"Số_cửa_sổ"] = len(wins)
            rows.append(r)
    sc_tbl = pd.DataFrame(rows)
    out(md(sc_tbl))

    # hinh: recall theo kich ban
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2), sharey=True)
    for ax, s in zip(axes, ("test", "xc")):
        t = sc_tbl[sc_tbl["Tập"] == NAMES[s]]
        x = np.arange(len(t))
        ax.bar(x - 0.2, t["Event_p99"], 0.4, label="Ngưỡng p99", color="#2b6cb0")
        ax.bar(x + 0.2, t["Event_p95"], 0.4, label="Ngưỡng p95", color="#90cdf4")
        ax.set_xticks(x, [n.split(" ")[0] for n in t["Kịch_bản"]])
        ax.set_title(f"Tập {NAMES[s]}")
        ax.set_ylim(0, 1.05)
        ax.grid(axis="y", alpha=0.3)
    axes[0].set_ylabel("Recall tầng sự kiện")
    axes[0].legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "recall_theo_kich_ban.png"), dpi=200)
    plt.close(fig)

    # ---------------- 3. duong cong PR / ROC + phan phoi diem
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2))
    for s, color in (("test", "#2b6cb0"), ("xc", "#c05621")):
        df = data[s]
        p, r, _ = precision_recall_curve(df["is_attack"], df["score"])
        axes[0].plot(r, p, color=color, label=f"{NAMES[s]} (PR-AUC={average_precision_score(df['is_attack'], df['score']):.3f})")
        fpr, tpr, _ = roc_curve(df["is_attack"], df["score"])
        axes[1].plot(fpr, tpr, color=color, label=f"{NAMES[s]} (ROC-AUC={roc_auc_score(df['is_attack'], df['score']):.3f})")
        for tl, thr, mk in (("p99", p99, "o"), ("p95", p95, "s")):
            pred = df["score"] >= thr
            rec = pred[df["is_attack"] == 1].mean()
            prec = df["is_attack"][pred].mean()
            fp = pred[df["is_attack"] == 0].mean()
            axes[0].plot(rec, prec, mk, color=color, ms=7)
            axes[1].plot(fp, rec, mk, color=color, ms=7)
    axes[0].set_xlabel("Recall"); axes[0].set_ylabel("Precision"); axes[0].set_title("Đường cong precision–recall")
    axes[1].set_xlabel("FPR"); axes[1].set_ylabel("TPR (recall)"); axes[1].set_title("Đường cong ROC")
    axes[1].set_xscale("log"); axes[1].set_xlim(1e-4, 1)
    for ax in axes:
        ax.grid(alpha=0.3); ax.legend(loc="lower left" if ax is axes[0] else "lower right", fontsize=10)
    fig.text(0.5, -0.01, "Chấm tròn: ngưỡng p99; chấm vuông: ngưỡng p95", ha="center", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "pr_roc.png"), dpi=200, bbox_inches="tight")
    plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2), sharey=False)
    for ax, s in zip(axes, ("test", "xc")):
        df = data[s]
        bins = np.linspace(df["score"].min(), df["score"].max(), 80)
        ax.hist(df.loc[df.is_attack == 0, "score"], bins=bins, density=True, alpha=0.6, color="#718096", label="Bình thường")
        ax.hist(df.loc[df.is_attack == 1, "score"], bins=bins, density=True, alpha=0.6, color="#e53e3e", label="Tấn công")
        ax.axvline(p99, color="k", ls="--", lw=1); ax.axvline(p95, color="k", ls=":", lw=1)
        ax.text(p99, ax.get_ylim()[1] * 0.92, " p99", fontsize=10); ax.text(p95, ax.get_ylim()[1] * 0.80, " p95", fontsize=10)
        ax.set_title(f"Tập {NAMES[s]}"); ax.set_xlabel("Điểm bất thường (−score_samples)")
        ax.grid(alpha=0.3)
    axes[0].set_ylabel("Mật độ"); axes[0].legend()
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "phan_phoi_diem.png"), dpi=200)
    plt.close(fig)

    out("\n## 3. Thống kê điểm bất thường")
    rows = []
    for s, df in data.items():
        for lab, sub in (("Bình thường", df[df.is_attack == 0]), ("Tấn công", df[df.is_attack == 1])):
            q = sub["score"].quantile([0.05, 0.5, 0.95])
            rows.append(dict(Tập=NAMES[s], Nhóm=lab, n=len(sub), Trung_vị=q[0.5], P5=q[0.05], P95=q[0.95]))
    out(md(pd.DataFrame(rows)))

    # ---------------- 4. duong danh doi theo percentile
    out("\n## 4. Đánh đổi recall–FPR khi đổi percentile ngưỡng (VAL-benign)")
    val = W.load("features", "val")
    vs = -model.score_samples(val[val.label == "benign"][cols])
    pcts = [90, 95, 97, 98, 99, 99.5, 99.9]
    rows = []
    for s, df in data.items():
        for pc in pcts:
            thr = np.percentile(vs, pc)
            ev = W.event_level(df, thr)
            win = W.window_level(df, thr)
            rr, _, _ = W.run_level(df, thr)
            rows.append(dict(Tập=NAMES[s], Percentile=pc, Ngưỡng=thr, Recall_event=ev["recall"], FPR_event=ev["fpr"],
                             Recall_window=win["recall"], FPR_window=win["fpr"], Recall_run=rr))
    tr = pd.DataFrame(rows)
    out(md(tr))
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.2), sharey=True)
    for ax, s in zip(axes, ("TEST", "xc")):
        t = tr[tr["Tập"] == s]
        ax.plot(t["FPR_event"], t["Recall_event"], "o-", label="Tầng sự kiện", color="#2b6cb0")
        ax.plot(t["FPR_window"], t["Recall_window"], "s-", label="Tầng cửa sổ 5 phút", color="#c05621")
        for _, r in t.iterrows():
            if r["Percentile"] in (90, 95, 99, 99.9):
                ax.annotate(f"p{r['Percentile']:g}", (r["FPR_event"], r["Recall_event"]), fontsize=9,
                            xytext=(4, -10), textcoords="offset points")
        ax.set_xscale("log"); ax.set_xlabel("FPR"); ax.set_title(f"Tập {s}"); ax.grid(alpha=0.3)
    axes[0].set_ylabel("Recall"); axes[0].legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "danh_doi_recall_fpr.png"), dpi=200)
    plt.close(fig)

    # ---------------- 5. phan tich canh bao sai
    out("\n## 5. Phân tích cảnh báo sai ở p99 (tầng sự kiện)")
    for s, df in data.items():
        b = df[df.is_attack == 0].copy()
        b["fp"] = (b["score"] >= p99).astype(int)
        nfp = b["fp"].sum()
        out(f"\n### {NAMES[s]}: {nfp} cảnh báo sai / {len(b)} sự kiện bình thường")
        g = b.groupby("username").agg(Sự_kiện=("fp", "size"), Cảnh_báo_sai=("fp", "sum"))
        g["Tỷ_lệ_trong_user"] = g["Cảnh_báo_sai"] / g["Sự_kiện"]
        g["Phần_trăm_tổng_FP"] = g["Cảnh_báo_sai"] / nfp * 100
        g = g.sort_values("Cảnh_báo_sai", ascending=False).head(10).reset_index()
        out("Theo danh tính (top 10):")
        out(md(g, 4))
        b["hành_động"] = b["verb"].fillna("") + " " + b["object_resource"].fillna("(không objectRef)") + \
            b["object_subresource"].fillna("").map(lambda x: f"/{x}" if x else "")
        g2 = b[b.fp == 1].groupby("hành_động").size().sort_values(ascending=False).head(10)
        g2 = (g2.rename("Cảnh_báo_sai").to_frame().assign(Phần_trăm=lambda x: x["Cảnh_báo_sai"] / nfp * 100)
              .reset_index())
        out("\nTheo động từ + tài nguyên (top 10):")
        out(md(g2, 1))
        g3 = b[b.fp == 1].groupby("response_code").size().sort_values(ascending=False).head(6)
        out("\nTheo mã phản hồi: " + ", ".join(f"{k}: {v}" for k, v in g3.items()))
        sys_mask = b["username"].str.startswith("system:")
        out(f"Tỷ lệ cảnh báo sai đến từ danh tính system:*: {b.loc[sys_mask, 'fp'].sum() / nfp * 100:.1f}%")
        # cua so canh bao sai
        d = window_frame(df, p99)
        gw = d.groupby("window_id").agg(has_attack=("is_attack", "max"), flagged=("pred", "max"), user=("username", "first"))
        fpw = gw[(gw.has_attack == 0) & (gw.flagged == 1)]
        out(f"Cửa sổ cảnh báo sai: {len(fpw)} / {int((gw.has_attack == 0).sum())} cửa sổ bình thường; "
            f"top danh tính: " + ", ".join(f"{k} ({v})" for k, v in fpw["user"].value_counts().head(6).items()))

    # ---------------- 6. su kien tan cong bi bo sot
    out("\n## 6. Sự kiện tấn công bị bỏ sót ở p99 (TEST + xc)")
    for s, df in data.items():
        a = df[df.is_attack == 1].copy()
        a["miss"] = a["score"] < p99
        a["hành_động"] = a["verb"].fillna("") + " " + a["object_resource"].fillna("(không objectRef)") + \
            a["object_subresource"].fillna("").map(lambda x: f"/{x}" if x else "")
        out(f"\n### {NAMES[s]}")
        for sc in SC_NAME:
            x = a[(a.attack_scenario == sc)]
            m = x[x.miss]
            top = m.groupby("hành_động").size().sort_values(ascending=False).head(4)
            det = x[~x.miss].groupby("hành_động").size().sort_values(ascending=False).head(3)
            out(f"- {SC_NAME[sc]}: bỏ sót {len(m)}/{len(x)}; bỏ sót nhiều nhất: "
                + "; ".join(f"{k} ({v})" for k, v in top.items())
                + " | phát hiện nhiều nhất: " + "; ".join(f"{k} ({v})" for k, v in det.items()))
        lab = a.groupby("label")["miss"].agg(["size", "sum"])
        out("Theo nhãn: " + ", ".join(f"{k}: bỏ sót {int(r['sum'])}/{int(r['size'])}" for k, r in lab.iterrows()))

    # ---------------- 7. case study S1 kho nhat
    out("\n## 7. Nghiên cứu tình huống: lần chạy S1 có recall thấp nhất ở TEST")
    df = data["test"]
    a = df[(df.attack_scenario == "s1-api-discovery")]
    per_run = a.groupby("attack_run_id")["score"].apply(lambda x: (x >= p99).mean()).sort_values()
    out("Recall từng lần chạy S1 (TEST): " + ", ".join(f"{k[-8:]}={v:.2f}" for k, v in per_run.items()))
    rid = per_run.index[0]
    run = a[a.attack_run_id == rid].sort_values("request_received_ts").copy()
    t0r = run["request_received_ts"].iloc[0]
    run["t_giây"] = (run["request_received_ts"] - t0r).dt.total_seconds().round(1)
    run["tài_nguyên"] = run["object_resource"].fillna("") + run["object_subresource"].fillna("").map(lambda x: f"/{x}" if x else "")
    run["uri"] = run["request_uri"].str.slice(0, 60)
    run["vượt_p99"] = np.where(run["score"] >= p99, "có", "không")
    user = run["username"].iloc[0]
    out(f"Run {rid}: danh tính {user}, IP {run['source_ip'].iloc[0]}, bắt đầu {t0r}, {len(run)} sự kiện")
    fr = feats["test"].loc[run.index]
    run = run.join(fr[["req_rate_60s", "distinct_resource_last20", "user_class", "ip_class"]])
    out(md(run[["t_giây", "verb", "tài_nguyên", "uri", "response_code", "req_rate_60s",
                "distinct_resource_last20", "score", "vượt_p99"]], 4))
    ub = df[(df.username == user) & (df.is_attack == 0)]
    q = ub["score"].quantile([0.5, 0.95, 0.99])
    out(f"\nĐối chiếu: {len(ub)} sự kiện bình thường của {user} ở TEST có điểm trung vị {q[0.5]:.4f}, "
        f"p95 {q[0.95]:.4f}, p99 {q[0.99]:.4f}; {int((ub['score'] >= p99).sum())} sự kiện vượt ngưỡng p99.")
    trn = W.load("dataset", "train")
    tb = trn[(trn.username == user)]
    out(f"Trong TRAIN, {user} có {len(tb)} sự kiện; các động từ: " +
        ", ".join(f"{k} ({v})" for k, v in tb["verb"].value_counts().head(6).items()))
    fig, ax = plt.subplots(figsize=(10, 3.8))
    sc = ax.scatter(run["t_giây"], run["score"], c=np.where(run["score"] >= p99, "#e53e3e", "#2b6cb0"), s=30, zorder=3)
    for _, r in run.iterrows():
        ax.annotate(f"{r['verb']} {r['tài_nguyên'] or r['uri'][:18]}", (r["t_giây"], r["score"]), fontsize=7,
                    rotation=35, xytext=(2, 4), textcoords="offset points")
    ax.axhline(p99, color="k", ls="--", lw=1, label="Ngưỡng p99")
    ax.axhline(p95, color="k", ls=":", lw=1, label="Ngưỡng p95")
    ax.axhspan(q[0.5] - 0.002, q[0.5] + 0.002, color="#a0aec0", alpha=0.4, label=f"Trung vị điểm bình thường của {user}")
    ax.set_xlabel("Thời gian từ đầu lần chạy (giây)"); ax.set_ylabel("Điểm bất thường")
    ax.legend(fontsize=9, loc="lower right"); ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "case_study_s1.png"), dpi=200)
    plt.close(fig)

    # ---------------- 8. dong gop dac trung (permutation, khong refit)
    out("\n## 8. Đóng góp của từng đặc trưng (hoán vị cột, không huấn luyện lại)")
    rng = np.random.default_rng(0)
    base = {s: average_precision_score(data[s]["is_attack"], data[s]["score"]) for s in data}
    rows = []
    t2 = time.perf_counter()
    for gname, gcols in GROUPS.items():
        for c in gcols + [None]:
            use = gcols if c is None else [c]
            r = dict(Nhóm=gname, Đặc_trưng=("(cả nhóm)" if c is None else c))
            for s in ("test", "xc"):
                X = feats[s][cols].copy()
                perm = rng.permutation(len(X))
                for u in use:
                    X[u] = X[u].to_numpy()[perm]
                sc_ = -model.score_samples(X)
                r[f"ΔPR_AUC_{NAMES[s]}"] = average_precision_score(data[s]["is_attack"], sc_) - base[s]
            rows.append(r)
    imp = pd.DataFrame(rows)
    out(f"PR-AUC gốc: TEST {base['test']:.4f}, xc {base['xc']:.4f}. Âm = PR-AUC giảm khi phá cột (cột có ích). "
        f"({time.perf_counter() - t2:.0f} s)")
    out(md(imp, 4))
    gi = imp[imp["Đặc_trưng"] == "(cả nhóm)"]
    fig, ax = plt.subplots(figsize=(8, 3.6))
    y = np.arange(len(gi))
    ax.barh(y - 0.2, gi["ΔPR_AUC_TEST"], 0.4, label="TEST", color="#2b6cb0")
    ax.barh(y + 0.2, gi["ΔPR_AUC_xc"], 0.4, label="xc", color="#c05621")
    ax.set_yticks(y, gi["Nhóm"]); ax.axvline(0, color="k", lw=0.8)
    ax.set_xlabel("Thay đổi PR-AUC khi hoán vị cả nhóm"); ax.grid(axis="x", alpha=0.3); ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "dong_gop_nhom_dac_trung.png"), dpi=200)
    plt.close(fig)

    # ---------------- 9. thong ke du lieu nen
    out("\n## 9. Thống kê dữ liệu nền")
    trb = trn[trn.label == "benign"].copy()
    trb["username"] = trb["username"].fillna("ANONYMOUS")
    vc = trb["username"].value_counts()
    out(f"TRAIN-benign: {len(trb)} sự kiện, {trb['username'].nunique()} danh tính; "
        f"5 danh tính lớn nhất chiếm {vc.head(5).sum() / len(trb) * 100:.1f}%; "
        f"danh tính system:* chiếm {trb['username'].str.startswith('system:').mean() * 100:.1f}%")
    t = vc.head(12).rename("Sự_kiện").to_frame()
    t["Phần_trăm"] = t["Sự_kiện"] / len(trb) * 100
    out(md(t.reset_index(), 2))
    # username thuc te cua persona (personas.yaml dung ten alice-dev..., audit ghi CN cua cert)
    personas = ["alice", "bob", "carol", "dave", "system:serviceaccount:ci:ci-deployer",
                "system:serviceaccount:backup:backup", "system:serviceaccount:ops-canary:canary", "kubernetes-admin"]
    rows = []
    for split, d in (("TRAIN", trn), ("VAL", W.load("dataset", "val")), ("TEST", data["test"]),
                     ("xc", data["xc"])):
        u = d.loc[d.label == "benign", "username"].fillna("")
        for p in personas:
            rows.append(dict(Tập=split, Danh_tính=p, Sự_kiện=int((u == p).sum())))
    pt = pd.DataFrame(rows).pivot(index="Danh_tính", columns="Tập", values="Sự_kiện")[["TRAIN", "VAL", "TEST", "xc"]]
    out("\nSự kiện bình thường của các danh tính người dùng/bot:")
    out(md(pt.reset_index()))
    out("\nPhân bố động từ TRAIN-benign: " + ", ".join(f"{k} {v / len(trb) * 100:.1f}%" for k, v in trb["verb"].value_counts().head(8).items()))
    out(f"Sự kiện không có objectRef (TRAIN-benign): {trb['object_resource'].isna().mean() * 100:.1f}%")

    open(os.path.join(OUT, "raw_results.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\nĐã ghi", OUT)


if __name__ == "__main__":
    main()
