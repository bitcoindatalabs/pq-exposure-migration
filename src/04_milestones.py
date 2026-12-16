#!/usr/bin/env python3
"""Stage 04 (RQ2): did protective outflows of dormant exposed coins change around the 2024-2026 post-quantum
milestones? Pre-registered in SPECIFICATION §4.

Outcome (primary, fixed before estimation; DECISIONS 2026-12-09): daily BTC of dormant (>= 365 d) treated outputs
spent, weighted by the value share of their transaction's outputs that are hash-type and not revealed by the end
of the spend day ("protective BTC"). Secondary: the same for input counts with all outputs fresh, and the
end-of-sample variant (not revealed through block 978,255).
Treated classes (never pooled): dormant P2PK (1), dormant P2TR (2), dormant hash-type outputs whose key or script
was on chain before the spend (3). Control: dormant hash-type outputs not exposed before the spend (4),
coarsened-exact-matched to each treated class on creation year x value band, using the dormant stock at the
month end before the pre-window (stage 03).
Windows: [-28, -1] vs [0, +28] days (and [0, +7]); joint Babbush+BIP-361 window 2026-03-02..03-29 vs 03-30..05-12.
Estimators: PPML DiD with the daily log fee-rate (treated- and control-specific slopes), moving-block bootstrap
(B = 399, block 7, seed 42); OLS on the daily log ratio with Newey-West HAC (L = 7); MDE at 80% power; placebo
dates in quiet periods; Holm across 4 milestones x 3 classes. Robustness for every positive result (Holm-significant primary increase, or a joint/exploratory cell with ratio > 1 and p < 0.05):
fixed cohort (outputs already dormant at the pre-window start), top-transaction drops, BTC/USD return control.
Writes data/stage04_milestones.json (aggregates only).
"""
import csv
import json
import math
import sys
import time
from datetime import date, timedelta
from pathlib import Path

import numpy as np
from scipy import stats as sst

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config
import common
import p4lib as L

EXP = config.WORK_DIR / "exposure"
CLASSES = {1: "p2pk", 2: "p2tr", 3: "reused_hash"}
CONTROL = 4
Z_A, Z_B = 1.959964, 0.841621
N_PLACEBO_MAX = 40
PLACEBO_GAP = 35
# reporting rule (DECISIONS 2026-12-09, set after the first run; changes no estimate): a cell whose treated series is
# positive on fewer than this many days in the pre or the post window is reported as too sparse to estimate
SPARSE_MIN_DAYS = 5


def dix(d: date) -> int:
    return (d - L.EPOCH).days


def ppml_ext(t_pre, t_post, c_pre, c_post, covs_pre, covs_post, n_boot, block, seed):
    """PPML DiD with any number of covariates, each with treated- and control-specific slopes (generalises
    common.ppml_did, which takes the fee covariate only). Returns beta, ratio, bootstrap se/p/CI."""
    t_pre, t_post, c_pre, c_post = (np.asarray(x, float) for x in (t_pre, t_post, c_pre, c_post))
    nan = {"beta": float("nan"), "ratio": float("nan"), "se": float("nan"), "p": float("nan"),
           "ci_lo": float("nan"), "ci_hi": float("nan"), "n_boot_ok": 0}
    if t_pre.sum() <= 0 or c_pre.sum() <= 0 or t_post.sum() + c_post.sum() <= 0:
        return nan

    def design(tp, tq, cp, cq, kp, kq):
        n0, n1 = len(tp), len(tq)
        y = np.concatenate([tp, tq, cp, cq])
        tr = np.concatenate([np.ones(n0 + n1), np.zeros(n0 + n1)])
        po = np.concatenate([np.zeros(n0), np.ones(n1), np.zeros(n0), np.ones(n1)])
        cols = [np.ones_like(y), tr, po, tr * po]
        for a, b in zip(kp, kq):
            v = np.concatenate([a, b, a, b]).astype(float)
            v = v - float(np.mean(a))
            cols += [v * tr, v * (1 - tr)]
        return np.column_stack(cols), y

    covs_pre = [np.asarray(c, float) for c in covs_pre]
    covs_post = [np.asarray(c, float) for c in covs_post]
    try:
        X, y = design(t_pre, t_post, c_pre, c_post, covs_pre, covs_post)
        beta = float(common._poisson_irls(X, y)[3])
    except np.linalg.LinAlgError:
        return nan
    rng = np.random.default_rng(seed)
    boots = []
    for _ in range(n_boot):
        ip = common._block_idx(rng, len(t_pre), block)
        iq = common._block_idx(rng, len(t_post), block)
        try:
            Xb, yb = design(t_pre[ip], t_post[iq], c_pre[ip], c_post[iq], [c[ip] for c in covs_pre], [c[iq] for c in covs_post])
            b = float(common._poisson_irls(Xb, yb)[3])
            if math.isfinite(b):
                boots.append(b)
        except np.linalg.LinAlgError:
            continue
    boots = np.array(boots)
    if len(boots) < 50 or not math.isfinite(beta):
        return {**nan, "beta": beta, "ratio": math.exp(beta) if math.isfinite(beta) else float("nan"), "n_boot_ok": len(boots)}
    se = float(np.std(boots, ddof=1))
    p = float(2 * sst.norm.sf(abs(beta / se))) if se > 0 else float("nan")
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return {"beta": beta, "ratio": math.exp(beta), "se": se, "p": p, "ci_lo": math.exp(float(lo)),
            "ci_hi": math.exp(float(hi)), "n_boot_ok": int(len(boots))}


def main() -> None:
    t0 = time.time()
    cal = L.load_calendar()
    months = cal["months"]
    ev = json.loads((config.DATA_DIR / "events.json").read_text())
    assert ev["pre_registered_milestones"]["chaincode_pq"]["t0_utc_day"] == "2025-05-28" and \
        ev["pre_registered_milestones"]["chaincode_pq"]["verified"], "rerun stage 00 with the verified Chaincode day"
    s03 = json.loads((config.DATA_DIR / "stage03_exposure_series.json").read_text())
    cem = s03["cem_dormant_stock_sats"]

    con = L.make_con(mem_gb=8, threads=8)
    D = con.execute(f"SELECT * FROM read_parquet('{EXP}/rq2_daily.parquet')").fetchnumpy()
    TX = con.execute(f"SELECT sday, cls, prot_v_share FROM read_parquet('{EXP}/rq2_treated_tx.parquet')").fetchnumpy()
    con.close()
    year_of_mc = np.array([int(m[:4]) for m in months])
    D["yc"] = year_of_mc[D["mc"]]

    d_first, d_last = dix(date(2024, 1, 1)), dix(date(2026, 11, 30))
    ndays = d_last - d_first + 1
    fee = {}
    for r in csv.DictReader(open(config.FROZEN_DIR / "daily_chain_controls.csv")):
        fee[dix(date.fromisoformat(r["utc_day"]))] = math.log1p(float(r["median_block_avgfeerate_sat_vb"]))
    px = {}
    for r in csv.DictReader(open(config.EXTERNAL_DIR / "btc_usd_daily.csv")):
        if r.get("log_return") not in (None, "", "nan"):
            px[dix(date.fromisoformat(r["utc_day"]))] = float(r["log_return"])
    lfee = np.array([fee[d] for d in range(d_first, d_last + 1)])
    ret = np.array([abs(px.get(d, 0.0)) for d in range(d_first, d_last + 1)])

    def series(outcome: str, cls: int, weights: dict | None = None, mc_max: int | None = None,
               drop_top: np.ndarray | None = None) -> np.ndarray:
        m = (D["cls"] == cls) & (D["sday"] >= d_first) & (D["sday"] <= d_last)
        if mc_max is not None:
            m &= D["mc"] <= mc_max
        v = D[outcome][m].astype(float)
        if weights is not None:
            keys = [f"{y}|{b}" for y, b in zip(D["yc"][m], D["band"][m])]
            v = v * np.array([weights.get(k, 0.0) for k in keys])
        out = np.bincount(D["sday"][m] - d_first, weights=v, minlength=ndays)
        if drop_top is not None:
            out = out - drop_top
        return out / (1e8 if outcome.startswith("prot_v") or outcome == "v_in" else 1.0)

    def cem_weights(cls_name: str, pre_start: int) -> tuple[dict, float]:
        """CEM weights on creation year x band, from dormant stock at the month end before the pre-window."""
        h = cal["first_h_by_day"].get(L.day_str(pre_start))
        m_star = int(cal["month"][h]) - 1
        T = {k: v[m_star] for k, v in cem[cls_name].items()}
        Call = {k: v[m_star] for k, v in cem["hash_all"].items()}
        Rh = {k: v[m_star] for k, v in cem["reused_hash"].items()}
        C = {k: Call.get(k, 0) - Rh.get(k, 0) for k in Call}
        matched = [k for k in T if T[k] > 0 and C.get(k, 0) > 0]
        tT = sum(T[k] for k in matched)
        tC = sum(C[k] for k in matched)
        unmatched_share = 1 - tT / sum(T.values()) if sum(T.values()) else float("nan")
        return {k: (T[k] / tT) / (C[k] / tC) for k in matched}, unmatched_share

    def estimate(cls: int, pre: tuple[int, int], post: tuple[int, int], outcome="prot_v_share", mc_max=None,
                 drop_top=None, with_price=False) -> dict:
        w, unm = cem_weights(CLASSES[cls], pre[0])
        tr = series(outcome, cls, mc_max=mc_max, drop_top=drop_top)
        ct = series(outcome, CONTROL, weights=w, mc_max=mc_max)
        a0, a1, b0, b1 = pre[0] - d_first, pre[1] - d_first + 1, post[0] - d_first, post[1] - d_first + 1
        covp, covq = [lfee[a0:a1]], [lfee[b0:b1]]
        if with_price:
            covp.append(ret[a0:a1]); covq.append(ret[b0:b1])
        pp = ppml_ext(tr[a0:a1], tr[b0:b1], ct[a0:a1], ct[b0:b1], covp, covq,
                      config.BOOTSTRAP_REPS, config.BOOTSTRAP_BLOCK_LEN, config.BOOTSTRAP_SEED)
        lr_pre = common.log_ratio_series(tr[a0:a1], ct[a0:a1])
        lr_post = common.log_ratio_series(tr[b0:b1], ct[b0:b1])
        b_h, se_h, t_h, p_h = common.ols_hac_did(lr_pre, lr_post, max_lag=config.HAC_LAGS)
        mde_ppml = math.exp((Z_A + Z_B) * pp["se"]) - 1 if math.isfinite(pp.get("se", float("nan"))) else None
        return {
            "pre_days": a1 - a0, "post_days": b1 - b0, "cem_unmatched_treated_share": round(unm, 6),
            "treated_nonzero_days": [int((tr[a0:a1] > 0).sum()), int((tr[b0:b1] > 0).sum())],
            "treated_total": [round(float(tr[a0:a1].sum()), 8), round(float(tr[b0:b1].sum()), 8)],
            "estimable": bool(min((tr[a0:a1] > 0).sum(), (tr[b0:b1] > 0).sum()) >= SPARSE_MIN_DAYS),
            "treated_pre_mean": round(float(tr[a0:a1].mean()), 8), "treated_post_mean": round(float(tr[b0:b1].mean()), 8),
            "control_pre_mean": round(float(ct[a0:a1].mean()), 8), "control_post_mean": round(float(ct[b0:b1].mean()), 8),
            "ppml_fee": {k: (round(v, 6) if isinstance(v, float) and math.isfinite(v) else v) for k, v in pp.items()},
            "hac_logratio": {"beta": round(b_h, 6), "ratio": round(math.exp(b_h), 6), "se": round(se_h, 6),
                             "p": round(p_h, 6), "lags": config.HAC_LAGS},
            "mde_ratio_increase_80pct_power": round(mde_ppml, 6) if mde_ppml is not None else None,
        }

    def windows(t0d: int) -> dict:
        return {"main": ((t0d - 28, t0d - 1), (t0d, t0d + 28)), "week1": ((t0d - 28, t0d - 1), (t0d, t0d + 7))}

    prim = {k: dix(date.fromisoformat(v["t0_utc_day"])) for k, v in ev["pre_registered_milestones"].items()}
    expl = {k: dix(date.fromisoformat(v["t0_utc_day"])) for k, v in ev["exploratory_milestones"].items()}
    jw = ev["joint_window_babbush_bip361"]
    joint = ((dix(date.fromisoformat(jw["pre_start"])), dix(date.fromisoformat(jw["pre_end"]))),
             (dix(date.fromisoformat(jw["post_start"])), dix(date.fromisoformat(jw["post_end"]))))
    order = ["nist_fips", "chaincode_pq", "babbush_2026", "bip_361_merge"]
    assert sorted(prim) == sorted(order)

    results = {"primary": {}, "exploratory": {}, "joint_babbush_bip361": {}, "secondary_outcomes": {}}
    for ms in order:
        results["primary"][ms] = {}
        for cls, name in CLASSES.items():
            wv = windows(prim[ms])
            results["primary"][ms][name] = {"main": estimate(cls, *wv["main"]), "week1": estimate(cls, *wv["week1"])}
            results["secondary_outcomes"].setdefault(ms, {})[name] = {
                o: estimate(cls, *wv["main"], outcome=o)["ppml_fee"] for o in ("prot_n_all", "prot_v_share_cut", "v_in")}
        print(f"  [04] {ms} done ({time.time() - t0:.0f}s)", flush=True)
    for ms, d0 in expl.items():
        results["exploratory"][ms] = {name: estimate(cls, *windows(d0)["main"]) for cls, name in CLASSES.items()}
    results["joint_babbush_bip361"] = {name: estimate(cls, *joint) for cls, name in CLASSES.items()}

    # Holm-Bonferroni over the 12 primary tests (PPML+fee bootstrap p-values, main window)
    tests = [(ms, name, results["primary"][ms][name]["main"]["ppml_fee"]["p"]) for ms in order for name in CLASSES.values()]
    valid = sorted([t for t in tests if isinstance(t[2], float) and math.isfinite(t[2])], key=lambda t: t[2])
    m = len(tests)
    running = 0.0
    holm = {}
    for i, (ms, name, p) in enumerate(valid):
        running = max(running, min(1.0, (m - i) * p))
        holm[(ms, name)] = running
    for ms, name, p in tests:
        cell = results["primary"][ms][name]["main"]
        cell["holm_p"] = round(holm[(ms, name)], 6) if (ms, name) in holm else None
        cell["holm_reject_5pct"] = bool(cell["holm_p"] is not None and cell["holm_p"] < 0.05)

    # placebo dates: non-overlapping windows in quiet periods (> 35 days from every dated event), seed 42
    # every dated event: milestones, the joint window's ends, and SPEC 4.1's dates excluded from the DiD (StarkWare QSB
    # 2026-08-26, Fireblocks PQB 2026-12-01, Espresso PQSB 2026-12-02) plus the first on-chain QSB lock (2026-07-16,
    # stage 05). DECISIONS 2026-12-09: the first run left out 2026-08-26 and put a placebo window three days from it.
    events = list(prim.values()) + list(expl.values()) + [joint[0][0], joint[1][1]] + \
        [dix(date(2026, 7, 16)), dix(date(2026, 8, 26)), dix(date(2026, 12, 1)), dix(date(2026, 12, 2))]
    cand = [d for d in range(d_first + 28, d_last - 28 + 1) if all(abs(d - e) > PLACEBO_GAP for e in events)]
    rng = np.random.default_rng(config.BOOTSTRAP_SEED)
    rng.shuffle(cand)
    placebos = []
    for d in cand:
        if all(abs(d - q) > 57 for q in placebos):
            placebos.append(d)
        if len(placebos) >= N_PLACEBO_MAX:
            break
    placebos.sort()
    results["placebo"] = {"dates": [L.day_str(d) for d in placebos], "by_class": {}}
    for cls, name in CLASSES.items():
        betas = []
        for d in placebos:
            r = estimate(cls, *windows(d)["main"])["ppml_fee"]
            if isinstance(r.get("beta"), float) and math.isfinite(r["beta"]):
                betas.append(r["beta"])
        betas = np.array(betas)
        results["placebo"]["by_class"][name] = {
            "n": int(len(betas)), "beta_mean": round(float(betas.mean()), 6) if len(betas) else None,
            "beta_sd": round(float(betas.std(ddof=1)), 6) if len(betas) > 1 else None,
            "share_abs_beta_ge_each_milestone": {
                ms: (round(float((np.abs(betas) >= abs(results["primary"][ms][name]["main"]["ppml_fee"]["beta"])).mean()), 6)
                     if len(betas) and math.isfinite(results["primary"][ms][name]["main"]["ppml_fee"].get("beta", float("nan"))) else None)
                for ms in order},
        }

    # joint-window placebo: each placebo date with the joint window's lengths, where it fits the panel
    jl_pre, jl_post = joint[0][1] - joint[0][0] + 1, joint[1][1] - joint[1][0] + 1
    results["placebo"]["joint_length"] = {"pre_days": jl_pre, "post_days": jl_post, "by_class": {}}
    for cls, name in CLASSES.items():
        betas = []
        for d in placebos:
            if d + jl_post - 1 > d_last:
                continue
            r = estimate(cls, (d - jl_pre, d - 1), (d, d + jl_post - 1))
            if r["estimable"] and isinstance(r["ppml_fee"].get("beta"), float) and math.isfinite(r["ppml_fee"]["beta"]):
                betas.append(r["ppml_fee"]["beta"])
        betas = np.array(betas)
        jb = results["joint_babbush_bip361"][name]["ppml_fee"].get("beta", float("nan"))
        results["placebo"]["joint_length"]["by_class"][name] = {
            "n": int(len(betas)),
            "n_abs_beta_ge_joint": int((np.abs(betas) >= abs(jb)).sum()) if len(betas) and math.isfinite(jb) else None,
            "beta_sd": round(float(betas.std(ddof=1)), 6) if len(betas) > 1 else None}

    # robustness for Holm-significant increases
    rob = {}
    def positive(cell, holm_only):
        f = cell["ppml_fee"]
        if not (isinstance(f.get("ratio"), float) and math.isfinite(f["ratio"]) and f["ratio"] > 1):
            return False
        if holm_only:
            return bool(cell.get("holm_reject_5pct"))
        return isinstance(f.get("p"), float) and math.isfinite(f["p"]) and f["p"] < 0.05
    todo = []
    for ms in order:
        for cls, name in CLASSES.items():
            if positive(results["primary"][ms][name]["main"], holm_only=True):
                todo.append((f"{ms}|{name}", cls, *windows(prim[ms])["main"]))
    for cls, name in CLASSES.items():
        if positive(results["joint_babbush_bip361"][name], holm_only=False):
            todo.append((f"joint_babbush_bip361|{name}", cls, *joint))
        for ms, d0 in expl.items():
            if positive(results["exploratory"][ms][name], holm_only=False):
                todo.append((f"{ms}|{name}", cls, *windows(d0)["main"]))
    for key, cls, pre, post in todo:
        name = CLASSES[cls]
        mc_fixed = int(cal["month"][cal["first_h_by_day"][L.day_str(pre[0])]]) - 13
        mtx = (TX["cls"] == cls) & (TX["sday"] >= post[0]) & (TX["sday"] <= post[1])
        order_tx = np.argsort(-TX["prot_v_share"][mtx])
        drops = {}
        for k in (1, 10):
            sel = np.zeros(ndays)
            idx = np.where(mtx)[0][order_tx[:k]]
            np.add.at(sel, TX["sday"][idx] - d_first, TX["prot_v_share"][idx].astype(float))
            drops[f"drop_top{k}_tx"] = estimate(cls, pre, post, drop_top=sel)["ppml_fee"]
        rob[key] = {"fixed_cohort": estimate(cls, pre, post, mc_max=mc_fixed)["ppml_fee"],
                               "btc_usd_return_control": estimate(cls, pre, post, with_price=True)["ppml_fee"],
                               **drops}
    results["robustness_on_positive_results"] = rob
    results["settings"] = {"window_days": [-28, 28], "hac_lags": config.HAC_LAGS, "bootstrap": [config.BOOTSTRAP_REPS,
                           config.BOOTSTRAP_BLOCK_LEN, config.BOOTSTRAP_SEED], "holm_family": m,
                           "panel_days": [L.day_str(d_first), L.day_str(d_last)], "dormant_days": config.DORMANT_MIN_DAYS,
                           "sparse_min_days": SPARSE_MIN_DAYS, "placebo_max": N_PLACEBO_MAX, "placebo_gap_days": PLACEBO_GAP}
    results["stage"] = "04_milestones"
    results["elapsed_s"] = round(time.time() - t0, 1)
    dst = config.DATA_DIR / "stage04_milestones.json"
    dst.write_text(json.dumps(results, indent=1, sort_keys=True, default=float) + "\n")
    print(f"Wrote {dst} ({results['elapsed_s']}s)", flush=True)
    for ms, name, p in tests:
        c = results["primary"][ms][name]["main"]
        print(f"  {ms:14s} {name:12s} ratio={c['ppml_fee']['ratio']} p={c['ppml_fee']['p']} holm={c['holm_p']} "
              f"mde=+{c['mde_ratio_increase_80pct_power']}", flush=True)


if __name__ == "__main__":
    main()
