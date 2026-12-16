#!/usr/bin/env python3
"""Stage 08: Figures 1-6 from the committed aggregate JSONs (data/stage0*.json), in the series' house style
(the key-rotation study figure helper: serif 7.5 pt, fixed categorical palette, recessive grid, deterministic PDFs).
Writes paper/figures/fig*.pdf and data/figure_data.json (every plotted series, so the figures can be checked).
"""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config  # noqa: E402

DATA = config.DATA_DIR
FIG = config.PAPER_DIR / "figures"
C1, C2, C3, C4, C5 = "#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#6250d6"
C6, C7 = "#c2185b", "#8d6e63"
INK, INK2, GRID = "#0b0b0b", "#52514e", "#d9d8d4"
plt.rcParams.update({
    "font.family": "serif", "font.size": 7.5, "axes.titlesize": 8, "axes.labelsize": 7.5, "legend.fontsize": 6.8,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
    "ytick.color": INK2, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.5, "axes.spines.top": False,
    "axes.spines.right": False, "lines.linewidth": 1.4, "pdf.fonttype": 42, "legend.frameon": False,
    "savefig.bbox": "tight", "savefig.pad_inches": 0.02,
})
COL_W, PAGE_W = 3.5, 7.16
TYPE_COL = {"p2pk": C2, "p2tr": C5, "multisig": C7, "p2pkh": C1, "p2wpkh": C3, "p2sh": C4, "p2wsh": C6}
TYPE_LAB = {"p2pk": "P2PK", "p2tr": "P2TR", "multisig": "bare multisig", "p2pkh": "P2PKH", "p2wpkh": "P2WPKH",
            "p2sh": "P2SH", "p2wsh": "P2WSH"}
FIGDATA: dict = {"stage": "08_figures", "cut_height": config.PIN_TIP_NOV30, "figures": {}}


def load(name: str) -> dict:
    return json.loads((DATA / name).read_text())


def mdate(m: str) -> float:
    y, mo = int(m[:4]), int(m[5:7])
    return y + (mo - 0.5) / 12


def save(fig, name: str) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG / f"{name}.pdf", metadata={"CreationDate": None, "ModDate": None})
    plt.close(fig)


def fig1(s03: dict) -> None:
    """Exposed stock by output type (stacked, million BTC) and as a share of supply, month ends 2009-2026."""
    months = s03["months"]
    x = [mdate(m) for m in months]
    order = ["p2pk", "multisig", "p2tr", "p2pkh", "p2wpkh", "p2sh", "p2wsh"]
    ys = [np.array(s03["by_type_sats"][t]["exposed"], float) / 1e14 for t in order]
    supply = np.array(s03["levels_sats"]["supply"], float)
    S = np.array(s03["exposed_at_rest_sats"]["S"], float)
    Sd = np.array(s03["dormant_sats"]["S_dormant"], float)
    fig, (a, b) = plt.subplots(1, 2, figsize=(PAGE_W, 2.0), gridspec_kw={"width_ratios": [1.35, 1]})
    a.stackplot(x, ys, colors=[TYPE_COL[t] for t in order], labels=[TYPE_LAB[t] for t in order], lw=0)
    a.set_ylabel("exposed, million BTC")
    a.set_xlim(2009, 2027)
    a.legend(loc="upper left", ncol=2, handlelength=1.0)
    a.set_title("(a) exposed stock by output type", loc="left")
    share = np.where(supply > 0, 100 * S / np.maximum(supply, 1), np.nan)
    dshare = np.where(supply > 0, 100 * Sd / np.maximum(supply, 1), np.nan)
    b.plot(x, share, color=C1, label="exposed (BIP 362 at rest)")
    b.plot(x, dshare, color=C2, ls="--", label="exposed and dormant (1 year)")
    b.set_ylim(0, 105)
    b.set_xlim(2010, 2027)
    b.set_xticks([2010, 2014, 2018, 2022, 2026])
    b.set_ylabel("share of supply, %")
    b.legend(loc="upper right")
    b.set_title("(b) share of supply", loc="left")
    save(fig, "fig1_exposed_stock")
    FIGDATA["figures"]["fig1"] = {"months": months, "exposed_by_type_mbtc": {t: [round(v, 6) for v in y] for t, y in zip(order, ys)},
                                  "share_pct": [None if np.isnan(v) else round(float(v), 4) for v in share],
                                  "dormant_share_pct": [None if np.isnan(v) else round(float(v), 4) for v in dshare]}


def fig2(s03: dict) -> None:
    """Monthly flows into and out of the exposed stock, 2017-2026, thousand BTC."""
    months = s03["months"]
    i0 = months.index("2017-01")
    x = [mdate(m) for m in months[i0:]]
    e = s03["exposed_at_rest_sats"]
    C = np.array(e["C"][i0:], float) / 1e11
    R = np.array(e["R"][i0:], float) / 1e11
    X = np.array(e["X"][i0:], float) / 1e11
    Xd = np.array(s03["dormant_sats"]["X_dormant"][i0:], float) / 1e11
    fig, ax = plt.subplots(figsize=(COL_W, 2.4))
    ax.plot(x, C, color=C1, lw=1.0, label="$C$: exposed at creation")
    ax.plot(x, R, color=C3, lw=1.0, label="$R$: exposed after creation")
    ax.plot(x, -X, color=C2, lw=1.0, label="$-X$: exposed outputs spent")
    ax.plot(x, -Xd, color=C2, lw=0.9, ls="--", label="$-X$, dormant only")
    ax.axhline(0, color=INK2, lw=0.6)
    ax.set_ylabel("thousand BTC per month")
    ax.set_yscale("symlog", linthresh=10)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, handlelength=1.4)
    save(fig, "fig2_flows")
    FIGDATA["figures"]["fig2"] = {"months": months[i0:], "C_kbtc": C.round(6).tolist(), "R_kbtc": R.round(6).tolist(),
                                  "X_kbtc": X.round(6).tolist(), "X_dormant_kbtc": Xd.round(6).tolist()}


def fig3(s01: dict, s03: dict, ev: dict) -> None:
    """(a) value still unspent after t years, conditional on one dormant year, by output type;
    (b) SegWit share of transactions vs share of supply held in P2PK/P2PKH/P2SH outputs."""
    pa, pn = s01["pooled_all_outputs"], s01["pooled_non_coinbase"]
    fig, (a, b) = plt.subplots(1, 2, figsize=(PAGE_W, 2.0))
    curves = {}
    for t, pool, lab, ls in (("p2pk", pa, "P2PK", "-"), ("p2pk", pn, "P2PK, no coinbase", ":"), ("p2pkh", pa, "P2PKH", "-"),
                             ("p2sh", pa, "P2SH", "-"), ("p2wpkh", pa, "P2WPKH", "-"), ("p2wsh", pa, "P2WSH", "-"),
                             ("p2tr", pa, "P2TR", "-")):
        cq = pool[t]["conditional_1y_value_weighted"]["curve_quarterly"]
        xs, ys = [p[0] for p in cq], [100 * p[1] for p in cq]
        a.plot(xs, ys, color=TYPE_COL[t], ls=ls, lw=1.1, label=lab)
        curves[lab] = cq
    a.axhline(50, color=INK2, lw=0.5)
    a.set_xlabel("years after the first dormant year")
    a.set_ylabel("value still unspent, %")
    a.set_ylim(0, 102)
    a.legend(loc="upper right", ncol=2, handlelength=1.4)
    a.set_title("(a) dormant value left, by output type", loc="left")
    months = s03["months"]
    i0 = months.index("2015-01")
    x = [mdate(m) for m in months[i0:]]
    sup = np.array(s03["levels_sats"]["supply"][i0:], float)
    legacy = sum(np.array(s03["by_type_sats"][t]["unspent"][i0:], float) for t in ("p2pk", "p2pkh", "p2sh"))
    sw = [100 * ev["monthly_segwit_tx_share"][m]["segwit_tx_share"] for m in months[i0:]]
    b.plot(x, sw, color=C1, label="SegWit share of transactions")
    b.plot(x, 100 * legacy / sup, color=C2, label="supply in P2PK, P2PKH, P2SH outputs")
    b.axvline(2017 + 7.75 / 12, color=INK2, lw=0.6, ls=":")
    b.set_ylim(0, 102)
    b.set_ylabel("%")
    b.legend(loc="center left")
    b.set_title("(b) SegWit use and legacy-held supply", loc="left")
    save(fig, "fig3_survival")
    FIGDATA["figures"]["fig3"] = {"curves_conditional_1y": curves, "months": months[i0:], "segwit_tx_share_pct": sw,
                                  "legacy_supply_share_pct": (100 * legacy / sup).round(4).tolist()}


def fig4(s04: dict) -> None:
    """PPML+fee difference-in-differences ratios with bootstrap 95% intervals, per milestone and class, against
    placebo spread and the minimum detectable effect."""
    order = [("nist_fips", "NIST FIPS\n2024-08-13"), ("chaincode_pq", "Chaincode\n2025-05-28"),
             ("babbush_2026", "Babbush et al.\n2026-03-30"), ("bip_361_merge", "BIP 361\n2026-04-14"),
             ("joint", "joint window\n(not in Holm family)")]
    cls = [("p2pk", "dormant P2PK", C2, "o"), ("p2tr", "dormant P2TR", C5, "s"), ("reused_hash", "dormant reused hash", C1, "D")]
    fig, ax = plt.subplots(figsize=(PAGE_W, 2.0))
    data = {}
    plotted = set()
    for i, (ms, lab) in enumerate(order):
        for j, (c, cl, col, mk) in enumerate(cls):
            r = s04["joint_babbush_bip361"][c] if ms == "joint" else s04["primary"][ms][c]["main"]
            pp = r["ppml_fee"]
            xpos = i + (j - 1) * 0.22
            ratio, lo, hi = pp.get("ratio"), pp.get("ci_lo"), pp.get("ci_hi")
            data[f"{ms}|{c}"] = {"ratio": ratio, "ci": [lo, hi], "mde": r["mde_ratio_increase_80pct_power"],
                                 "holm_p": r.get("holm_p"), "estimable": r["estimable"]}
            if not r["estimable"] or ratio is None or not np.isfinite(ratio):
                continue   # too sparse to estimate (stage 04 reporting rule): not plotted
            ax.errorbar([xpos], [ratio], yerr=[[ratio - lo], [hi - ratio]] if lo and hi else None, fmt=mk, color=col,
                        ms=3.5, lw=0.9, capsize=1.5, label=cl if cl not in plotted else None)
            plotted.add(cl)
            if r["mde_ratio_increase_80pct_power"] is not None:
                ax.plot([xpos - 0.08, xpos + 0.08], [1 + r["mde_ratio_increase_80pct_power"]] * 2, color=col, lw=0.8, ls=":")
    ax.axhline(1, color=INK2, lw=0.6)
    ax.set_yscale("log")
    ax.set_xticks(range(len(order)))
    ax.set_xticklabels([lab for _, lab in order])
    ax.set_ylabel("DiD ratio (post / pre, treated / control)")
    ax.legend(loc="upper left", ncol=3)
    save(fig, "fig4_milestones")
    FIGDATA["figures"]["fig4"] = data


def fig5(s02: dict) -> None:
    """Dormant P2TR value spent per month, 2024-2026, by destination type, and the largest cluster's share."""
    months = sorted(s02["monthly"])
    x = np.arange(len(months))
    dest_types = ["p2tr", "p2wpkh", "p2pkh", "p2sh", "p2wsh", "p2pk", "multisig", "other"]
    fig, ax = plt.subplots(figsize=(COL_W, 2.5))
    bottom = np.zeros(len(months))
    stacks = {}
    for t in dest_types:
        v = np.array([s02["monthly"][m]["destination_btc_value_weighted"].get(t, 0.0) for m in months]) / 1e3
        if v.sum() == 0:
            continue
        ax.bar(x, v, bottom=bottom, color=TYPE_COL.get(t, INK2), width=0.8, lw=0, label=TYPE_LAB.get(t, t))
        bottom += v
        stacks[t] = v.round(6).tolist()
    ax.set_ylim(0, bottom.max() * 1.06)
    ax.set_ylabel("dormant P2TR spent, thousand BTC")
    ticks = [i for i, m in enumerate(months) if m[5:] in ("01", "07")]
    ax.set_xticks(ticks)
    ax.set_xticklabels([("Jan " if months[i][5:] == "01" else "Jul ") + months[i][2:4] for i in ticks])
    ax2 = ax.twinx()
    top1 = [s02["monthly"][m]["clusters_common_input"]["top1_share"] for m in months]
    ax2.plot(x, [100 * (t or 0) for t in top1], color=INK, lw=1.0, marker="o", ms=1.8, label="largest cluster, % of value")
    ax2.set_ylim(0, 105)
    ax2.set_ylabel("largest cluster, %")
    ax2.grid(False)
    ax2.spines["right"].set_visible(True)
    h1, l1 = ax.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=3, handlelength=1.0)
    save(fig, "fig5_p2tr_exits")
    FIGDATA["figures"]["fig5"] = {"months": months, "destination_kbtc": stacks, "top1_share": top1}


def fig6(s01: dict) -> None:
    """Value created in each year still unspent at the cut, by output type (value-weighted, all outputs)."""
    vint = s01["by_vintage_all_outputs"]
    types = ["p2pk", "p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr"]
    years = sorted({v["creation_year"] for v in vint.values()})
    M = np.full((len(types), len(years)), np.nan)
    for v in vint.values():
        if v["script_type"] in types:
            cv = v["conditional_1y_value_weighted"]
            if cv.get("total_btc"):
                M[types.index(v["script_type"]), years.index(v["creation_year"])] = 100 * cv["final_survival"]
    fig, ax = plt.subplots(figsize=(COL_W, 1.7))
    ax.set_facecolor("#efeeea")
    im = ax.imshow(np.ma.masked_invalid(M), aspect="auto", cmap="Blues", vmin=0, vmax=100, interpolation="nearest")
    ax.set_yticks(range(len(types)))
    ax.set_yticklabels([TYPE_LAB[t] for t in types])
    ax.set_xticks(range(0, len(years), 2))
    ax.set_xticklabels([str(y)[2:] for y in years[::2]])
    ax.grid(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02)
    cb.set_label("% of dormant value unspent")
    save(fig, "fig6_vintage")
    FIGDATA["figures"]["fig6"] = {"types": types, "years": years,
                                  "unspent_pct": [[None if np.isnan(c) else round(float(c), 4) for c in r] for r in M]}


def main() -> None:
    ev = load("events.json")
    s01, s02, s03, s04 = (load(f) for f in ("stage01_format_survival.json", "stage02_p2tr_exits.json",
                                             "stage03_exposure_series.json", "stage04_milestones.json"))
    fig1(s03)
    fig2(s03)
    fig3(s01, s03, ev)
    fig4(s04)
    fig5(s02)
    fig6(s01)
    (DATA / "figure_data.json").write_text(json.dumps(FIGDATA, indent=1, sort_keys=True, default=float) + "\n")
    print(f"wrote 6 figures to {FIG}")


if __name__ == "__main__":
    main()
