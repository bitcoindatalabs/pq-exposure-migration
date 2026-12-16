#!/usr/bin/env python3
"""Stage 07: every number the paper quotes, generated from the committed stage outputs (data/*.json).

Writes paper/numbers.tex (one \\newcommand per number) and data/supporting_numbers.json (each macro with its value,
the text it renders to, and its source file and key). Never reads the lake or data/work/.
Formatting happens only here: BTC with thousands separators at the stated decimals, shares as percentages at the
stated decimals, ratios to three decimals, p-values to two significant figures (scientific below 0.001).
Cited values (from other papers or posts) live in CITED with their source; they are numbers we quote, not measure.
"""
from __future__ import annotations

import json
import math
import re
import sys
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config

ROOT = config.PAPER_ROOT
D = config.DATA_DIR
MACROS: "OrderedDict[str, dict]" = OrderedDict()
TABLES: dict = {}

CITED = {
    # name: (value, decimals, source)
    "RefBabbushQubits": (1200, 0, "Babbush et al. 2026, abstract: <1200 logical qubits"),
    "RefBabbushToffoliM": (90, 0, "Babbush et al. 2026, abstract: <90 million Toffoli gates"),
    "RefBabbushPhysical": (500000, 0, "Babbush et al. 2026, abstract: fewer than half a million physical qubits"),
    "RefBipThreeSixOneBlocks": (160000, 0, "BIP-361 da7cc678d522, Phase A: 160,000 blocks after activation"),
    "RefDuncanDualFormKeys": (5011, 0, "duncan0k, Delving #3088 post 1: keys paid both compressed and uncompressed"),
    "RefBYearsBtc": (7174934, 0, "Bitcoin Years daily CSV, 2026-11-15 exposed_total_btc"),
    "RefBYearsShare": (35.674, 2, "Bitcoin Years daily CSV, 2026-11-15 exposed_share_pct"),
    "RefBYearsNovThirtyBtc": (7230708, 0, "Bitcoin Years daily CSV, 2026-11-30 exposed_total_btc"),
    "RefBYearsNovThirtyShare": (35.939, 2, "Bitcoin Years daily CSV, 2026-11-30 exposed_share_pct"),
    "RefBYearsNovThirtySupply": (20119320, 0, "Bitcoin Years daily CSV, 2026-11-30 circulating_supply_btc"),
    "RefUnspendableBtc": (150, 0, "genesis + two BIP30-overwritten coinbases, 50 BTC each (config)"),
    "RefSubsidyInitialBtc": (50, 0, "Bitcoin initial block subsidy (blocks 0..209,999): 50 BTC"),
}


def fmt_num(x: float, dec: int) -> str:
    s = f"{x:,.{dec}f}"
    neg = s.startswith("-")
    s = s.lstrip("-").replace(",", "{,}")
    return ("$-$" if neg else "") + s


def fmt_signed(x: float, dec: int) -> str:
    """Differences in tables: explicit + on positive values, true minus on negative, plain 0 at the stated decimals."""
    s = fmt_num(x, dec)
    return s if s.startswith("$-$") or float(f"{x:.{dec}f}") == 0 else "$+$" + s


def fmt_p(p: float) -> str:
    if p is None or not math.isfinite(p):
        return "n/a"
    if p < 0.001:
        m, e = f"{p:.1e}".split("e")
        return f"${m}\\times10^{{{int(e)}}}$"
    return f"{p:#.2g}".rstrip(".")   # two significant figures, keeping trailing zeros (0.30, 0.10)


def add(name: str, value, text: str, source: str) -> None:
    assert re.fullmatch(r"[A-Za-z]+", name), f"macro names are letters only: {name}"
    assert name not in MACROS, f"duplicate macro {name}"
    MACROS[name] = {"value": value, "text": text, "source": source}


def num(name: str, value: float, dec: int, source: str) -> None:
    add(name, value, fmt_num(value, dec), source)


def pct(name: str, share: float, dec: int, source: str) -> None:
    """share in [0, 1] rendered as a percentage number (the text adds the % sign)."""
    add(name, share, fmt_num(100.0 * share, dec), source)


def btc(name: str, sats: int, dec: int, source: str) -> None:
    add(name, sats, fmt_num(sats / 1e8, dec), source)


def mbtc(name: str, sats: int, dec: int, source: str) -> None:
    """Millions of BTC."""
    add(name, sats, fmt_num(sats / 1e14, dec), source)


def load(name: str) -> dict:
    return json.loads((D / name).read_text())


def build() -> None:
    for k, (v, dec, src) in CITED.items():
        num(k, v, dec, "cited: " + src)
    ev = load("events.json")
    s01 = load("stage01_format_survival.json")
    s05 = load("stage05_nofork_pq.json")
    s06 = load("stage06_crosscheck.json")
    s06b = load("stage06b_december_postcut.json")

    # pins and settings
    num("PinTip", config.PIN_TIP_NOV30, 0, "config.PIN_TIP_NOV30")
    add("PinDate", "30 November 2026", "30 November 2026", "events.json cut_heights.primary_nov30.utc")
    num("PinRqFive", config.PIN_TIP_RQ5, 0, "config.PIN_TIP_RQ5")
    num("RefRqFiveStart", config.RQ5_SCAN_START, 0, "config.RQ5_SCAN_START")
    num("RefRqFiveMinBytes", 1500, 0, "src/05_nofork_pq_audit.py bare scan threshold (SPEC 7)")
    num("RefRqFiveMinBytesWsh", 1000, 0, "src/05_nofork_pq_audit.py P2WSH completeness scan threshold")
    num("RefRqFiveMinSigs", 10, 0, "src/05_nofork_pq_audit.py P2WSH completeness scan: >= 10 ECDSA signatures")
    num("NMonths", ev["n_months"], 0, "events.json n_months")
    cph = {k: v["height"] for k, v in s06["checkpoints"].items()}
    num("PinDuncan", cph["duncan_975019"], 0, "stage06 checkpoints.duncan_975019.height")
    num("PinSec", cph["p07_sec_977301"], 0, "stage06 checkpoints.p07_sec_977301.height")
    num("PinShrid", cph["shridlock_978760"], 0, "stage06 checkpoints.shridlock_978760.height")
    assert cph["p04_nov30_978255"] == config.PIN_TIP_NOV30 and cph["tip_979092"] == 979_092
    assert s05["scan_range"]["end_height"] == config.PIN_TIP_RQ5
    assert s06b["window"]["postcut_end_height"] == config.PIN_TIP_POSTCUT
    num("RefBandLo", 1, 0, "p4lib.BAND_SQL: bands < 1 BTC, 1-100 BTC, >= 100 BTC")
    num("RefBandHi", 100, 0, "p4lib.BAND_SQL: bands < 1 BTC, 1-100 BTC, >= 100 BTC")
    num("RefDormantDays", config.DORMANT_MIN_DAYS, 0, "config.DORMANT_MIN_DAYS")
    num("RefBootReps", config.BOOTSTRAP_REPS, 0, "config.BOOTSTRAP_REPS")
    num("RefBootBlock", config.BOOTSTRAP_BLOCK_LEN, 0, "config.BOOTSTRAP_BLOCK_LEN")
    num("RefHacLags", config.HAC_LAGS, 0, "config.HAC_LAGS")
    num("RefPlaceboGap", 35, 0, "src/04_milestones.py PLACEBO_GAP (SPEC 4.3)")
    num("RefCjInputs", config.COINJOIN_MIN_INPUTS, 0, "config.COINJOIN_MIN_INPUTS")
    num("RefCjEqual", config.COINJOIN_MIN_EQUAL_OUTPUTS, 0, "config.COINJOIN_MIN_EQUAL_OUTPUTS")
    num("RefCjSats", config.COINJOIN_MIN_OUTPUT_SATS, 0, "config.COINJOIN_MIN_OUTPUT_SATS")

    # universe (stage 01)
    ua = s01["universe_audit"]
    btc("SupplyBtc", ua["total_unspent_sats_at_cut"], 2, "stage01 universe_audit.total_unspent_sats_at_cut")
    num("UtxoCount", ua["total_unspent_outputs_at_cut"], 0, "stage01 universe_audit.total_unspent_outputs_at_cut")
    num("OutputsCreated", ua["total_spendable_outputs_created"], 0, "stage01 universe_audit.total_spendable_outputs_created")

    validation(s06)
    survival(s01, ev)
    nofork(s05)
    s03 = load("stage03_exposure_series.json")
    series(s03, s01)
    milestones(load("stage04_milestones.json"))
    exits(load("stage02_p2tr_exits.json"), s03)
    postcut(s06b, s06)


MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December"]


def month_name(ym: str) -> str:
    return f"{MONTHS[int(ym[5:7]) - 1]} {ym[:4]}"


def validation(s06: dict) -> None:
    src = "stage06_crosscheck.json"
    cp = s06["checkpoints"]
    d975, s978, n30, p07 = cp["duncan_975019"], cp["shridlock_978760"], cp["p04_nov30_978255"], cp["p07_sec_977301"]
    dref = s06["comparisons"]["duncan_975019"]
    btc("XcDuncanOursBtc", d975["totals"]["primary_bip362"]["sats"], 2, f"{src} checkpoints.duncan_975019.totals.primary_bip362.sats")
    num("RefDuncanExposedBtc", dref["total"]["duncan_exposed_btc"], 2, f"cited via {src} comparisons.duncan_975019.total")
    num("RefDuncanUnspentBtc", dref["total"]["duncan_unspent_btc"], 2, f"cited via {src} comparisons.duncan_975019.total")
    pct("RefDuncanShare", dref["total"]["duncan_exposed_btc"] / dref["total"]["duncan_unspent_btc"], 1, "cited: duncan0k 35.6%")
    gap = dref["total"]["duncan_exposed_btc"] - d975["totals"]["primary_bip362"]["sats"] / 1e8
    num("XcDuncanGapBtc", gap, 2, f"{src}: duncan exposed - ours")
    short = -sum(min(0.0, round(d975["by_type"][st]["primary_bip362"]["sats"] / 1e8 - dref[st]["duncan_exposed_btc"], 2))
                 for st in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "multisig"))
    num("XcGrossShortBtc", short, 2, f"{src}: sum over types where ours < duncan0k (rounded to 0.01 BTC)")
    pct("XcDuncanGapPct", gap / dref["total"]["duncan_exposed_btc"], 3, f"{src}: gap / duncan exposed")
    sh_floor = s06["comparisons"]["shridlock_978760"]["total"]["shridlock_exposed_btc"]
    sg = s978["totals"]["own_spent_only"]["sats"] / 1e8 - sh_floor
    num("XcShridGapBtc", sg, 0, f"{src}: ours own_spent_only 978760 - shridlock total")
    pct("XcShridGapPct", sg / sh_floor, 2, f"{src}: gap / shridlock total")
    btc("XcNovAddrBtc", n30["totals"]["own_spent_only"]["sats"], 0, f"{src} checkpoints.p04_nov30_978255.totals.own_spent_only.sats")
    ab = d975["ablations"]
    btc("XcKeyUpliftBtc", -ab["delta_own_spent_only_minus_primary"]["sats"], 2, f"{src} duncan_975019 ablations own_spent_only")
    num("XcKeyUpliftOutputs", -ab["delta_own_spent_only_minus_primary"]["utxos"], 0, f"{src} duncan_975019 ablations own_spent_only")
    num("XcTapFilterOutputs", ab["delta_incl_unfilt_tap_keys_minus_primary"]["utxos"], 0, f"{src} ablations unfilt tap keys")
    btc("XcTapFilterBtc", ab["delta_incl_unfilt_tap_keys_minus_primary"]["sats"], 8, f"{src} ablations unfilt tap keys")
    add("XcTapCrossOutputs", ab["delta_incl_tap_cross_scripts_minus_primary"]["utxos"],
        ["zero", "one", "two", "three"][ab["delta_incl_tap_cross_scripts_minus_primary"]["utxos"]] if ab["delta_incl_tap_cross_scripts_minus_primary"]["utxos"] < 4 else str(ab["delta_incl_tap_cross_scripts_minus_primary"]["utxos"]),
        f"{src} ablations tap cross scripts")
    pct("XcWhaleShare", p07["by_value_band"]["ge_100btc"]["primary_bip362_share"], 2, f"{src} p07_sec_977301 ge_100btc primary share")
    pct("XcWhaleShareAddr", p07["by_value_band"]["ge_100btc"]["own_spent_only_share"], 2, f"{src} p07_sec_977301 ge_100btc own share")
    # Table: 975,019 by type, ours vs duncan0k
    rows = []
    for st, lab in (("p2pkh", "P2PKH"), ("p2wpkh", "P2WPKH"), ("p2sh", "P2SH"), ("p2wsh", "P2WSH"), ("p2tr", "P2TR"),
                    ("p2pk", "P2PK"), ("multisig", "bare multisig")):
        e = d975["by_type"][st]
        r = dref[st]
        cell = lab if " " in lab else f"\\texttt{{{lab}}}"
        rows.append(f"{cell} & {fmt_num(e['unspent_sats'] / 1e8, 2)} & {fmt_num(r['duncan_exposed_btc'], 2)} & "
                    f"{fmt_num(e['primary_bip362']['sats'] / 1e8, 2)} & {fmt_signed(e['primary_bip362']['sats'] / 1e8 - r['duncan_exposed_btc'], 2)} \\\\")
    oth = d975["by_type"]["other_combined"]["unspent_sats"]
    assert fmt_num(oth / 1e8, 2) == fmt_num(dref["other"]["duncan_unspent_btc"], 2)
    rows.append(f"other (\\texttt{{UNDETERMINED}}) & {fmt_num(oth / 1e8, 2)} & -- & -- & -- \\\\")
    rows.append(f"total & {fmt_num(d975['totals']['unspent_sats'] / 1e8, 2)} & {fmt_num(dref['total']['duncan_exposed_btc'], 2)} & "
                f"{fmt_num(d975['totals']['primary_bip362']['sats'] / 1e8, 2)} & {fmt_signed(-gap, 2)} \\\\")
    # caption facts from the data, not typed: the checkpoint height and the types whose unspent value differs at 2 dp
    labels = {"p2pkh": "P2PKH", "p2wpkh": "P2WPKH", "p2sh": "P2SH", "p2wsh": "P2WSH", "p2tr": "P2TR", "p2pk": "P2PK",
              "multisig": "bare multisignature"}
    off = [(labels[st], dref[st]["duncan_unspent_btc"]) for st in labels
           if fmt_num(d975["by_type"][st]["unspent_sats"] / 1e8, 2) != fmt_num(dref[st]["duncan_unspent_btc"], 2)]
    assert len(off) <= 2, off
    except_txt = (" except " + " and ".join(f"{lab} ({fmt_num(v, 2)})" for lab, v in off)) if off else ""
    TABLES["table_crosscheck"] = (
        "\\begin{table*}[t]\n\\centering\n\\caption{Exposed value at block "
        f"{fmt_num(d975['height'], 0)} by output type: this paper and "
        "duncan0k~\\cite{duncan2026delving}, BTC. Unspent value is ours; duncan0k's equals it to the cent"
        f"{except_txt}.}}\n\\label{{tab:crosscheck}}\n\\footnotesize\n\\setlength{{\\tabcolsep}}{{3pt}}\n"
        "\\begin{tabular}{lrrrr}\n\\toprule\ntype & unspent & duncan0k & ours & difference \\\\\n\\midrule\n"
        + "\n".join(rows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table*}\n")


def survival(s01: dict, ev: dict) -> None:
    src = "stage01_format_survival.json"
    ua, pa, pn, sw = s01["universe_audit"], s01["pooled_all_outputs"], s01["pooled_non_coinbase"], s01["chaincode_segwit_tx_proxy"]
    add("SwFiftyMonth", sw["first_month_ge_50pct"], month_name(sw["first_month_ge_50pct"]), f"{src} chaincode_segwit_tx_proxy")
    add("SwNinetyMonth", sw["first_month_ge_90pct"], month_name(sw["first_month_ge_90pct"]), f"{src} chaincode_segwit_tx_proxy")
    pct("SwLatestShare", sw["latest_2026_11_share"], 1, f"{src} chaincode_segwit_tx_proxy.latest_2026_11_share")
    mbtc("PreSegwitBtc", round(ua["pre_native_segwit_incl_p2sh_btc"] * 1e8), 2, f"{src} universe_audit.pre_native_segwit_incl_p2sh_btc")
    pct("PreSegwitShare", ua["pre_native_segwit_incl_p2sh_share"], 2, f"{src} universe_audit.pre_native_segwit_incl_p2sh_share")
    pct("LegacyShare", ua["pre_segwit_legacy_p2pk_p2pkh_share"], 1, f"{src} universe_audit.pre_segwit_legacy_p2pk_p2pkh_share")
    c = lambda pool, st: pool[st]["conditional_1y_value_weighted"]  # noqa: E731
    for name, st in (("Pkh", "p2pkh"), ("Wpkh", "p2wpkh"), ("Wsh", "p2wsh"), ("Sh", "p2sh"), ("Tr", "p2tr")):
        num(f"CondHalf{name}", c(pa, st)["half_life_years"], 2, f"{src} pooled_all_outputs.{st}.conditional_1y_value_weighted.half_life_years")
    pct("CondFiveWpkh", c(pa, "p2wpkh")["survival"]["5y"], 1, f"{src} p2wpkh conditional 5y")
    pct("CondFivePkh", c(pa, "p2pkh")["survival"]["5y"], 1, f"{src} p2pkh conditional 5y")
    pct("CondTenPkh", c(pa, "p2pkh")["survival"]["10y"], 1, f"{src} p2pkh conditional 10y")
    pct("CondTenPk", c(pa, "p2pk")["survival"]["10y"], 1, f"{src} p2pk conditional 10y")
    assert c(pa, "p2pk")["half_life_censored"]
    num("CondPkMaxYears", c(pa, "p2pk")["max_obs_years"], 1, f"{src} p2pk conditional max_obs_years (half-life censored)")
    pct("CondPkCoinbasePct", 1 - c(pn, "p2pk")["total_btc"] / c(pa, "p2pk")["total_btc"], 0, f"{src} 1 - non-coinbase/all p2pk conditional total_btc")
    num("CondHalfPkNoCb", c(pn, "p2pk")["half_life_years"], 2, f"{src} pooled_non_coinbase.p2pk conditional half_life_years")
    num("TrUtxoM", pa["p2tr"]["unspent_at_cut_n"] / 1e6, 1, f"{src} pooled_all_outputs.p2tr.unspent_at_cut_n")
    pct("TrUtxoShare", pa["p2tr"]["unspent_at_cut_n"] / ua["total_unspent_outputs_at_cut"], 1, f"{src} p2tr n / total unspent n")
    btc("TrBtc", pa["p2tr"]["unspent_at_cut_sats"], 0, f"{src} pooled_all_outputs.p2tr.unspent_at_cut_sats")
    pct("TrSupplyShare", pa["p2tr"]["unspent_share_of_supply"], 2, f"{src} pooled_all_outputs.p2tr.unspent_share_of_supply")


def nofork(s05: dict) -> None:
    src = "stage05_nofork_pq.json"
    ht, fam, dest, lr = s05["headline_totals"], s05["p2wsh_pqsb_by_family"], s05["p2wsh_pqsb_destinations"], s05["lock_reuse_pqsb_segwit"]
    num("NfBareOutputs", ht["bare_pq_outputs"], 0, f"{src} headline_totals.bare_pq_outputs")
    num("NfSegwitSpends", ht["p2wsh_pqsb_spends"], 0, f"{src} headline_totals.p2wsh_pqsb_spends")
    num("NfAllCount", ht["combined_outputs_and_spends"], 0, f"{src} headline_totals.combined_outputs_and_spends")
    num("NfTotalBtc", ht["combined_btc"], 4, f"{src} headline_totals.combined_btc")
    num("NfFirstSegwitHeight", min(v["min_height"] for v in fam.values()), 0, f"{src} p2wsh_pqsb_by_family min_height")
    num("NfDecSixSpends", s05["p2wsh_pqsb_daily"]["2026-12-06"]["n_spends"], 0, f"{src} p2wsh_pqsb_daily.2026-12-06")
    num("NfSegwitVbytes", ht["p2wsh_pqsb_total_vbytes"], 0, f"{src} headline_totals.p2wsh_pqsb_total_vbytes")
    num("NfBlockEquiv", ht["p2wsh_pqsb_full_block_equivalents"], 2, f"{src} headline_totals.p2wsh_pqsb_full_block_equivalents")
    num("NfSegwitBtc", ht["p2wsh_pqsb_btc"], 4, f"{src} headline_totals.p2wsh_pqsb_btc")
    num("NfSegwitMedianSats", ht["p2wsh_pqsb_median_sats"], 0, f"{src} headline_totals.p2wsh_pqsb_median_sats")
    assert ht["pct_p2wsh_at_201_op_consensus_cap"] == 100.0 and ht["pct_using_ecc_opcodes"] == 100.0
    num("NfOpLimit", 201, 0, "consensus MAX_OPS_PER_SCRIPT; stage05 pct_p2wsh_at_201_op_consensus_cap = 100")
    word("NfReusedLocks", lr["locks_paid_more_than_once"], f"{src} lock_reuse_pqsb_segwit.locks_paid_more_than_once")
    num("NfReusePayments", lr["outputs_paying_spent_locks"] - lr["outputs_spent"], 0, f"{src} lock_reuse outputs - spent")
    num("NfReuseSats", lr["sats_unspent_at_end"], 0, f"{src} lock_reuse_pqsb_segwit.sats_unspent_at_end")
    num("NfReuseAfterSpend", lr["outputs_paid_after_lock_spend"], 0, f"{src} lock_reuse_pqsb_segwit.outputs_paid_after_lock_spend")
    num("NfDistinctLocks", lr["distinct_locks_spent"], 0, f"{src} lock_reuse_pqsb_segwit.distinct_locks_spent")
    word("NfDoubleSpentLocks", lr["distinct_locks_spent_more_than_once"], f"{src} lock_reuse_pqsb_segwit.distinct_locks_spent_more_than_once")
    word("NfRepeatSpends", lr["repeat_spends_of_spent_locks"], f"{src} lock_reuse_pqsb_segwit.repeat_spends_of_spent_locks")
    word("NfMaxSpendsLock", lr["max_spends_of_one_lock"], f"{src} lock_reuse_pqsb_segwit.max_spends_of_one_lock")
    num("NfDecEightSpends", s05["p2wsh_pqsb_daily"]["2026-12-08"]["n_spends"], 0, f"{src} p2wsh_pqsb_daily.2026-12-08")
    num("NfDecNineSpends", s05["p2wsh_pqsb_daily"]["2026-12-09"]["n_spends"], 0, f"{src} p2wsh_pqsb_daily.2026-12-09")
    num("NfDecEightNineSpends",
        s05["p2wsh_pqsb_daily"]["2026-12-08"]["n_spends"] + s05["p2wsh_pqsb_daily"]["2026-12-09"]["n_spends"], 0,
        f"{src} p2wsh_pqsb_daily 8+9 Dec combined")
    word("NfDistinctWshLengths", len(fam), f"{src} number of verified P2WSH PQSB witness-script lengths")
    # Table: one row per construction family (bare outputs, then PQSB-segwit by witness-script size)
    bare_lab = {"qsb_9923": "QSB", "pqb_proto_4887": "PQB prototype", "pqb_proto_4908": "PQB prototype",
                "pqb_v1_4696": "PQB", "qsb_variant_9kb": "QSB-like, incl.\\ PQSB-legacy"}
    assert set(bare_lab) == set(s05["bare_pq_by_family"]), sorted(s05["bare_pq_by_family"])
    def sizes(b):
        b = sorted(b)
        return fmt_num(b[0], 0) if len(b) == 1 else f"{fmt_num(b[0], 0)}--{fmt_num(b[-1], 0)}"
    trows = []
    for k, v in sorted(s05["bare_pq_by_family"].items(), key=lambda kv: kv[1]["min_height"]):
        trows.append(f"{bare_lab[k]} & bare & {sizes(v['script_bytes'])} & {v['n_outputs']} & {fmt_num(v['total_sats'], 0)} & "
                     f"{fmt_num(v['spend_vsize_median'], 0)} & {fmt_num(v['min_height'], 0)} \\\\")
    for k, v in sorted(fam.items(), key=lambda kv: kv[1]["min_height"]):
        trows.append(f"PQSB-segwit & \\texttt{{P2WSH}} & {fmt_num(int(k.rsplit('_', 1)[1]), 0)} & {fmt_num(v['n_spends'], 0)} & "
                     f"{fmt_num(v['total_sats'], 0)} & {fmt_num(v['spend_vsize_median'], 0)} & {fmt_num(v['min_height'], 0)} \\\\")
    TABLES["table_nofork"] = (
        "\\begin{table*}[t]\n\\centering\n\\caption{No-soft-fork constructions on mainnet, blocks "
        f"{fmt_num(s05['scan_range']['start_height'], 0)} to {fmt_num(s05['scan_range']['end_height'], 0)}. "
        "Bare rows count outputs; \\texttt{P2WSH} rows count spends. Script: bare locking script or witness script, "
        "bytes. Value in satoshi; spend: median spend size, vB.}\n\\label{tab:nofork}\n\\footnotesize\n"
        "\\setlength{\\tabcolsep}{2.5pt}\n\\begin{tabular}{llrrrrr}\n\\toprule\n"
        "construction & form & script & n & value & spend & first block \\\\\n\\midrule\n"
        + "\n".join(trows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table*}\n")
    non_or = sum(v["n_outputs"] for k, v in dest.items() if k != "op_return")
    num("NfDestNonOpret", non_or, 0, f"{src} p2wsh_pqsb_destinations (non-OP_RETURN outputs)")
    num("NfDestTr", dest["p2tr"]["n_outputs"], 0, f"{src} p2wsh_pqsb_destinations.p2tr.n_outputs")
    word("NfBareUnspent", ht["bare_pq_unspent"], f"{src} headline_totals.bare_pq_unspent")
    vtot = sum(v["total_sats"] for k, v in dest.items() if k != "op_return")
    pct("NfDestTrValShare", dest["p2tr"]["total_sats"] / vtot, 1, f"{src} p2tr sats / non-OP_RETURN sats")
    pct("NfDestWpkhValShare", dest["p2wpkh"]["total_sats"] / vtot, 1, f"{src} p2wpkh sats / non-OP_RETURN sats")
    pct("NfDestTrShare", dest["p2tr"]["n_outputs"] / non_or, 1, f"{src} p2tr / non-OP_RETURN outputs")


WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve"]


def word(name: str, n: int, source: str) -> None:
    add(name, n, WORDS[n] if 0 <= n < len(WORDS) else fmt_num(n, 0), source)


def series(s03: dict, s01: dict) -> None:
    src = "stage03_exposure_series.json"
    months = s03["months"]
    i_nov, i24 = months.index("2026-11"), months.index("2024-01")
    S = s03["exposed_at_rest_sats"]["S"]
    lv, dm = s03["levels_sats"], s03["dormant_sats"]
    sup = lv["supply"]
    assert sup[i_nov] == s01["universe_audit"]["total_unspent_sats_at_cut"]
    assert s03["identity"]["months_checked"] == len(months) and s03["identity"]["max_abs_residual_sats"] == 0
    num("IdentityMonths", len(months), 0, f"{src} identity.months_checked")
    btc("ExpBtc", S[i_nov], 0, f"{src} exposed_at_rest_sats.S[2026-11]")
    mbtc("ExpMBtc", S[i_nov], 2, f"{src} exposed_at_rest_sats.S[2026-11]")
    pct("ExpShare", S[i_nov] / sup[i_nov], 2, f"{src} S / supply at 2026-11")
    btc("UndetBtc", lv["UNDETERMINED"][i_nov], 0, f"{src} levels_sats.UNDETERMINED[2026-11]")
    pct("CeilShare", (S[i_nov] + lv["UNDETERMINED"][i_nov]) / sup[i_nov], 2, f"{src} (S + UNDETERMINED) / supply")
    pct("OnSpendShare", lv["EXPOSED_ON_SPEND"][i_nov] / sup[i_nov], 1, f"{src} EXPOSED_ON_SPEND / supply")
    names = {"p2pk": "Pk", "p2tr": "Tr", "p2pkh": "Pkh", "p2wpkh": "Wpkh", "p2sh": "Sh", "p2wsh": "Wsh", "multisig": "Ms"}
    for st, nm in names.items():
        bt = s03["by_type_sats"][st]
        btc(f"Exp{nm}Btc", bt["exposed"][i_nov], 0, f"{src} by_type_sats.{st}.exposed[2026-11]")
        mbtc(f"Exp{nm}MBtc", bt["exposed"][i_nov], 2, f"{src} by_type_sats.{st}.exposed[2026-11]")
        pct(f"Exp{nm}OfExp", bt["exposed"][i_nov] / S[i_nov], 1, f"{src} {st} exposed / S")
        if bt["unspent"][i_nov]:
            pct(f"Exp{nm}OfType", bt["exposed"][i_nov] / bt["unspent"][i_nov], 1, f"{src} {st} exposed / {st} unspent")
    hash_exp = sum(s03["by_type_sats"][st]["exposed"][i_nov] for st in ("p2pkh", "p2wpkh", "p2sh", "p2wsh"))
    mbtc("ExpHashMBtc", hash_exp, 2, f"{src} sum of hash-type exposed at 2026-11")
    pct("ExpHashOfExp", hash_exp / S[i_nov], 1, f"{src} hash-type exposed / S")
    # year-end shares
    for ym, nm in (("2010-12", "Ten"), ("2012-12", "Twelve"), ("2016-12", "Sixteen"), ("2020-12", "Twenty"),
                   ("2023-12", "TwentyThree")):
        i = months.index(ym)
        pct(f"ExpShareDec{nm}", S[i] / sup[i], 1, f"{src} S / supply at {ym}")
        mbtc(f"ExpMBtcDec{nm}", S[i], 2, f"{src} S at {ym}")
    i23 = months.index("2023-12")
    pct("ExpShareDecNine", S[months.index("2009-12")] / sup[months.index("2009-12")], 1, f"{src} S / supply at 2009-12")
    mbtc("ExpChgMBtc", S[i_nov] - S[i23], 2, f"{src} S[2026-11] - S[2023-12]")
    mbtc("SupplyChgMBtc", sup[i_nov] - sup[i23], 2, f"{src} supply[2026-11] - supply[2023-12]")
    for st, nm in names.items():
        bt = s03["by_type_sats"][st]
        mbtc(f"ExpChg{nm}MBtc", bt["exposed"][i_nov] - bt["exposed"][i23], 2, f"{src} {st} exposed 2026-11 minus 2023-12")
        mbtc(f"UnspChg{nm}MBtc", bt["unspent"][i_nov] - bt["unspent"][i23], 2, f"{src} {st} unspent 2026-11 minus 2023-12")
        for kind, ser in (("Exp", bt["exposed"]), ("Unsp", bt["unspent"])):
            if ser[i_nov] < ser[i23]:   # decreases as positive amounts, for "fell by"
                mbtc(f"{kind}Drop{nm}MBtc", ser[i23] - ser[i_nov], 2, f"{src} {st} {kind.lower()} 2023-12 minus 2026-11")
    i10 = months.index("2011-01")
    sh = [S[i] / sup[i] for i in range(len(months))]
    imin = min(range(i10, len(months)), key=lambda i: sh[i])
    pct("ExpShareMin", sh[imin], 1, f"{src} min S/supply from 2011-01")
    add("ExpShareMinMonth", months[imin], month_name(months[imin]), f"{src} month of min S/supply from 2011-01")
    imax = max(range(months.index("2013-01"), len(months)), key=lambda i: sh[i])
    pct("ExpShareMaxSinceThirteen", sh[imax], 1, f"{src} max S/supply from 2013-01")
    add("ExpShareMaxSinceThirteenMonth", months[imax], month_name(months[imax]), f"{src} month of that max")
    # 2024-01..2026-11 flows
    e = s03["exposed_at_rest_sats"]
    rng_ = range(i24, i_nov + 1)
    num("FlowMonths", len(rng_), 0, f"{src} months 2024-01..2026-11")
    fC, fR, fX = (sum(e[k][i] for i in rng_) for k in ("C", "R", "X"))
    btc("FlowCBtc", fC, 0, f"{src} sum C 2024-01..2026-11")
    btc("FlowRBtc", fR, 0, f"{src} sum R 2024-01..2026-11")
    btc("FlowXBtc", fX, 0, f"{src} sum X 2024-01..2026-11")
    btc("FlowNetBtc", fC + fR - fX, 0, f"{src} S[2026-11] - S[2023-12]")
    assert fC + fR - fX == S[i_nov] - S[i24 - 1]
    btc("FlowCHashBtc", sum(dm["C_hash_types"][i] for i in rng_), 0, f"{src} dormant_sats.C_hash_types 2024-01..2026-11")
    mbtc("FlowCMBtc", fC, 0, f"{src} sum C 2024-01..2026-11, million BTC")
    mbtc("FlowXMBtc", fX, 0, f"{src} sum X 2024-01..2026-11, million BTC")
    mbtc("FlowRMBtc", fR, 2, f"{src} sum R 2024-01..2026-11, million BTC")
    mbtc("FlowXMinusCMBtc", fX - fC, 2, f"{src} sum X - sum C 2024-01..2026-11, million BTC")
    pct("FlowCHashShare", sum(dm["C_hash_types"][i] for i in rng_) / fC, 0, f"{src} C_hash_types / C 2024-01..2026-11")
    mbtc("FlowXDormMBtc", sum(dm["X_dormant"][i] for i in rng_), 2, f"{src} X_dormant 2024-01..2026-11, million BTC")
    mbtc("FlowRDormMBtc", sum(dm["R_dormant"][i] for i in rng_), 2, f"{src} R_dormant 2024-01..2026-11, million BTC")
    btc("FlowXDormBtc", sum(dm["X_dormant"][i] for i in rng_), 0, f"{src} dormant_sats.X_dormant 2024-01..2026-11")
    btc("FlowRDormBtc", sum(dm["R_dormant"][i] for i in rng_), 0, f"{src} dormant_sats.R_dormant 2024-01..2026-11")
    pct("FlowXDormShare", sum(dm["X_dormant"][i] for i in rng_) / fX if fX else 0, 1, f"{src} X_dormant / X")
    sd = dm["S_dormant"]
    mbtc("ExpDormMBtc", sd[i_nov], 2, f"{src} dormant_sats.S_dormant[2026-11]")
    pct("ExpDormOfExp", sd[i_nov] / S[i_nov], 1, f"{src} S_dormant / S at 2026-11")
    bb = s03["by_band_sats"]
    for b, nm in (("lt_1btc", "LtOne"), ("1_to_100btc", "OneHundred"), ("ge_100btc", "GeHundred")):
        mbtc(f"Band{nm}ExpMBtc", bb[b]["exposed"][i_nov], 2, f"{src} by_band_sats.{b}.exposed[2026-11]")
        pct(f"Band{nm}OfExp", bb[b]["exposed"][i_nov] / S[i_nov], 1, f"{src} {b} exposed / S")
        pct(f"Band{nm}ExpOfBand", bb[b]["exposed"][i_nov] / bb[b]["unspent"][i_nov], 1, f"{src} {b} exposed / {b} unspent")
        pct(f"Band{nm}DormOfExp", bb[b]["exposed_dormant"][i_nov] / bb[b]["exposed"][i_nov], 1, f"{src} {b} dormant / exposed")


MS_NAMES = {"nist_fips": "Nist", "chaincode_pq": "Chaincode", "babbush_2026": "Babbush", "bip_361_merge": "Bip"}
MS_LABELS = {"nist_fips": "NIST", "chaincode_pq": "Chaincode", "babbush_2026": "Babbush",
             "bip_361_merge": "BIP~361", "bip_360_num": "BIP~360", "lopp_bdev": "sunset prop."}
CLS_NAMES = {"p2pk": "Pk", "p2tr": "Tr", "reused_hash": "Rh"}
CLS_LABELS = {"p2pk": "\\texttt{P2PK}", "p2tr": "\\texttt{P2TR}", "reused_hash": "reused"}


def mde_txt(c: dict) -> str:
    m = c.get("mde_ratio_increase_80pct_power")
    return "--" if m is None or not c.get("estimable", True) else fmt_num(100 * m, 0) + "\\%"


def fmt_ratio_ci(c: dict) -> str:
    if not c.get("estimable", True):
        nz = c["treated_nonzero_days"]
        return f"\\multicolumn{{3}}{{c}}{{too sparse ({nz[0]}/{nz[1]} days)}}"
    f = c["ppml_fee"]
    if not isinstance(f.get("ratio"), (int, float)) or not math.isfinite(f["ratio"]):
        return "n/a & & "
    ci = (f"[{f['ci_lo']:.2f}, {f['ci_hi']:.2f}]" if isinstance(f.get("ci_lo"), float) and math.isfinite(f["ci_lo"]) else "")
    return f"{f['ratio']:.2f} & {ci} & {fmt_p(f.get('p'))}"


def milestones(s04: dict) -> None:
    src = "stage04_milestones.json"
    P = s04["primary"]
    rej = 0
    mdes = []
    sparse, pk_days = 0, 0
    for ms, mn in MS_NAMES.items():
        for cl, cn in CLS_NAMES.items():
            c = P[ms][cl]["main"]
            f = c["ppml_fee"]
            key = f"{src} primary.{ms}.{cl}.main"
            if isinstance(f.get("ratio"), float) and math.isfinite(f["ratio"]):
                num(f"Ms{mn}{cn}Ratio", f["ratio"], 2, key + ".ppml_fee.ratio")
            add(f"Ms{mn}{cn}P", f.get("p"), fmt_p(f.get("p")), key + ".ppml_fee.p")
            add(f"Ms{mn}{cn}Holm", c.get("holm_p"), fmt_p(c.get("holm_p")), key + ".holm_p")
            if c.get("mde_ratio_increase_80pct_power") is not None and c["estimable"]:
                pct(f"Ms{mn}{cn}Mde", c["mde_ratio_increase_80pct_power"], 0, key + ".mde_ratio_increase_80pct_power")
                mdes.append(c["mde_ratio_increase_80pct_power"])
            sparse += int(not c["estimable"])
            if cl == "p2pk":
                pk_days = max(pk_days, *c["treated_nonzero_days"])
            rej += int(bool(c.get("holm_reject_5pct")))
    word("MsHolmRejections", rej, f"{src} count of primary holm_reject_5pct")
    num("MsTests", s04["settings"]["holm_family"], 0, f"{src} settings.holm_family")
    if mdes:
        pct("MsMdeMin", min(mdes), 0, f"{src} min MDE over the 12 primary tests")
        pct("MsMdeMax", max(mdes), 0, f"{src} max MDE over the 12 primary tests")
    num("NPlaceboDates", len(s04["placebo"]["dates"]), 0, f"{src} placebo.dates")
    word("MsSparseCells", sparse, f"{src} primary cells with estimable = false")
    num("MsSparseMinDays", s04["settings"]["sparse_min_days"], 0, f"{src} settings.sparse_min_days")
    num("MsPkMaxDays", pk_days, 0, f"{src} max treated_nonzero_days over the P2PK primary windows")
    for cl, cn in CLS_NAMES.items():
        c = s04["joint_babbush_bip361"][cl]
        f = c["ppml_fee"]
        k = f"{src} joint_babbush_bip361.{cl}"
        if c["estimable"] and isinstance(f.get("ratio"), float) and math.isfinite(f["ratio"]):
            num(f"MsJoint{cn}Ratio", f["ratio"], 2, k + ".ppml_fee.ratio")
            num(f"MsJoint{cn}Lo", f["ci_lo"], 2, k + ".ppml_fee.ci_lo")
            num(f"MsJoint{cn}Hi", f["ci_hi"], 2, k + ".ppml_fee.ci_hi")
            add(f"MsJoint{cn}P", f["p"], fmt_p(f["p"]), k + ".ppml_fee.p")
            num(f"MsJoint{cn}HacRatio", c["hac_logratio"]["ratio"], 2, k + ".hac_logratio.ratio")
            add(f"MsJoint{cn}HacP", c["hac_logratio"]["p"], fmt_p(c["hac_logratio"]["p"]), k + ".hac_logratio.p")
            num(f"MsJoint{cn}PreBtc", c["treated_pre_mean"], 1, k + ".treated_pre_mean (BTC/day)")
            num(f"MsJoint{cn}PostBtc", c["treated_post_mean"], 1, k + ".treated_post_mean (BTC/day)")
    for ms, cells in s04["exploratory"].items():
        stem = "Xp" + {"bip_360_num": "BipThreeSixty", "lopp_bdev": "Sunset"}[ms]
        for cl, cn in CLS_NAMES.items():
            c, f = cells[cl], cells[cl]["ppml_fee"]
            if c["estimable"] and isinstance(f.get("ratio"), float) and math.isfinite(f["ratio"]):
                num(f"{stem}{cn}Ratio", f["ratio"], 2, f"{src} exploratory.{ms}.{cl}.ppml_fee.ratio")
                add(f"{stem}{cn}P", f["p"], fmt_p(f["p"]), f"{src} exploratory.{ms}.{cl}.ppml_fee.p")
    jt = s04["joint_babbush_bip361"]["p2tr"]
    if jt["estimable"]:
        pct("MsJointTrMde", jt["mde_ratio_increase_80pct_power"], 0, f"{src} joint_babbush_bip361.p2tr MDE")
        ps = sorted([P[ms][cl]["main"]["ppml_fee"]["p"] for ms in MS_NAMES for cl in CLS_NAMES
                     if isinstance(P[ms][cl]["main"]["ppml_fee"].get("p"), float) and math.isfinite(P[ms][cl]["main"]["ppml_fee"]["p"])]
                    + [jt["ppml_fee"]["p"]])
        m13 = len([1 for ms in MS_NAMES for cl in CLS_NAMES]) + 1
        run, adj = 0.0, None
        for i, pv in enumerate(ps):
            run = max(run, min(1.0, (m13 - i) * pv))
            if pv == jt["ppml_fee"]["p"]:
                adj = run
                break
        add("MsJointTrHolmThirteen", adj, fmt_p(adj), f"{src}: Holm over the 12 primary tests plus the joint P2TR test")
    jl = s04["placebo"]["joint_length"]["by_class"]["p2tr"]
    word("PbJointTrN", jl["n"], f"{src} placebo.joint_length.by_class.p2tr.n")
    word("PbJointTrCount", jl["n_abs_beta_ge_joint"], f"{src} placebo.joint_length.by_class.p2tr.n_abs_beta_ge_joint")
    his = [P[ms][cl]["main"]["ppml_fee"]["ci_hi"] for ms in MS_NAMES for cl in CLS_NAMES if P[ms][cl]["main"]["estimable"]]
    num("MsCiHiMax", max(his), 2, f"{src} max ci_hi over estimable primary cells")
    nsig = nvin = 0
    srows = []
    so = s04["secondary_outcomes"]
    for ms, mn in MS_NAMES.items():
        for i, cl in enumerate(("p2tr", "reused_hash")):
            cn = CLS_NAMES[cl]
            w1 = P[ms][cl]["week1"]
            cells = [w1["ppml_fee"]] + [so[ms][cl][o] for o in ("v_in", "prot_n_all", "prot_v_share_cut")]
            txt = []
            for o, f in zip(("Wk", "Vin", "Nall", "Cut"), cells):
                ok = isinstance(f.get("ratio"), float) and math.isfinite(f["ratio"])
                txt.append(f"{f['ratio']:.2f} ({fmt_p(f.get('p'))})" if ok else "n/a")
                if ok and o != "Wk":
                    sig = isinstance(f.get("p"), float) and f["p"] < 0.05
                    nsig += int(sig)
                    nvin += int(sig and o == "Vin" and f["ratio"] > 1)
                if ok:
                    num(f"Sc{mn}{cn}{o}Ratio", f["ratio"], 2, f"{src} {ms}.{cl}.{o}")
                    add(f"Sc{mn}{cn}{o}P", f.get("p"), fmt_p(f.get("p")), f"{src} {ms}.{cl}.{o} p")
            srows.append(f"{MS_LABELS[ms] if i == 0 else ''} & {CLS_LABELS[cl]} & " + " & ".join(txt) + " \\\\")
        srows.append("\\addlinespace")
    word("ScSigCount", nsig, f"{src}: secondary-outcome cells (P2TR, reused; 3 outcomes x 4 milestones) with p < 0.05")
    word("ScCells", 4 * 2 * 3, f"{src}: number of secondary-outcome cells reported")
    word("ScVinSigCount", nvin, f"{src}: secondary v_in cells with ratio > 1 and p < 0.05")
    TABLES["table_secondary"] = (
        "\\begin{table}[t]\n\\centering\n\\caption{Week-one window and secondary outcomes, ratio ($p$), same estimator "
        "as Table~\\ref{tab:milestones}; not corrected for multiple testing. Week 1: protective value, first eight days. "
        "All spent: all dormant spent value of the class, protective or not. All fresh: number of spends whose every "
        "output is fresh. Fresh at cut: protective value with freshness judged at the cut. \\texttt{P2PK} cells are "
        "too sparse and omitted.}\n\\label{tab:secondary}\n\\footnotesize\n\\setlength{\\tabcolsep}{2pt}\n"
        "\\begin{tabular}{llrrrr}\n\\toprule\nmilestone & class & week 1 & all spent & all fresh & fresh at cut \\\\\n\\midrule\n"
        + "\n".join(srows[:-1]) + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")
    rob = s04["robustness_on_positive_results"]
    num("RbCells", len(rob), 0, f"{src} robustness_on_positive_results")
    for key, r in rob.items():
        ms, cl = key.split("|")
        stem = "Rb" + ("Joint" if ms.startswith("joint") else
                       {**MS_NAMES, "bip_360_num": "BipThreeSixty", "lopp_bdev": "Sunset"}[ms]) + CLS_NAMES[cl]
        for rk, rn in (("fixed_cohort", "Fixed"), ("btc_usd_return_control", "Price"), ("drop_top1_tx", "DropOne"),
                       ("drop_top10_tx", "DropTen")):
            f = r[rk]
            if isinstance(f.get("ratio"), float) and math.isfinite(f["ratio"]):
                num(f"{stem}{rn}Ratio", f["ratio"], 2, f"{src} robustness_on_positive_results.{key}.{rk}.ratio")
                add(f"{stem}{rn}P", f.get("p"), fmt_p(f.get("p")), f"{src} robustness_on_positive_results.{key}.{rk}.p")
    for cl, cn in CLS_NAMES.items():
        pb = s04["placebo"]["by_class"][cl]
        if pb.get("beta_sd") is not None:
            num(f"Pb{cn}Sd", pb["beta_sd"], 2, f"{src} placebo.by_class.{cl}.beta_sd")
        word(f"Pb{cn}N", pb["n"], f"{src} placebo.by_class.{cl}.n (windows with a finite estimate)")
        for ms, mn in MS_NAMES.items():
            sh = pb["share_abs_beta_ge_each_milestone"].get(ms)
            if sh is not None:
                k = round(sh * pb["n"])
                assert abs(k - sh * pb["n"]) < 1e-4   # shares are stored to 6 decimals
                word(f"Pb{cn}{mn}Count", k, f"{src} placebo.by_class.{cl}.share_abs_beta_ge_each_milestone.{ms} x n")
    rows = []
    for ms in MS_NAMES:
        for i, cl in enumerate(CLS_NAMES):
            c = P[ms][cl]["main"]
            mde = c.get("mde_ratio_increase_80pct_power") if c.get("estimable", True) else None
            rows.append(f"{MS_LABELS[ms] if i == 0 else ''} & {CLS_LABELS[cl]} & {fmt_ratio_ci(c)} & {fmt_p(c.get('holm_p')) if c['estimable'] else '--'} & "
                        f"{fmt_num(100 * mde, 0) + '\\%' if mde is not None else '--'} \\\\")
        rows.append("\\addlinespace")
    for i, cl in enumerate(CLS_NAMES):
        c = s04["joint_babbush_bip361"][cl]
        rows.append(f"{'joint' if i == 0 else ''} & {CLS_LABELS[cl]} & {fmt_ratio_ci(c)} & -- & "
                    f"{mde_txt(c)} \\\\")
    for ms in s04["exploratory"]:
        rows.append("\\addlinespace")
        for i, cl in enumerate(CLS_NAMES):
            c = s04["exploratory"][ms][cl]
            rows.append(f"{MS_LABELS[ms] + '$^*$' if i == 0 else ''} & {CLS_LABELS[cl]} & {fmt_ratio_ci(c)} & -- & "
                        f"{mde_txt(c)} \\\\")
    any_cell = P["nist_fips"]["p2tr"]["main"]
    pre_d, post_d = any_cell["pre_days"], any_cell["post_days"]
    win_hi = s04["settings"]["window_days"][1]
    assert post_d == win_hi + 1 and pre_d == -s04["settings"]["window_days"][0]
    m_tests, sparse_min = s04["settings"]["holm_family"], s04["settings"]["sparse_min_days"]
    TABLES["table_milestones"] = (
        "\\begin{table}[t]\n\\centering\n\\caption{Protective outflows of dormant exposed coins around each milestone: "
        f"PPML difference-in-differences ratio against reweighted unexposed dormant coins, {pre_d} days before versus {post_d} "
        f"days from the milestone, with the daily log fee rate as covariate. CI: moving-block bootstrap percentiles; $p$: from "
        f"the bootstrap standard error, so the two can disagree near the threshold. Holm: adjusted "
        f"over the {WORDS[m_tests]} primary tests. MDE: minimum detectable increase at 80\\% power. Too sparse: the treated "
        f"series is positive on fewer than {WORDS[sparse_min]} days of the pre or post window (days shown). Milestones: NIST "
        f"post-quantum standards, Chaincode report, Babbush et al., BIP~361 merge; joint: from {pre_d} days before Babbush "
        f"et al.\\ to {win_hi} days after the BIP~361 merge; reused: dormant hash-based outputs whose key or script was "
        "already public. $^*$Exploratory: BIP~360 number assignment, first public sunset proposal.}\n"
        "\\label{tab:milestones}\n\\footnotesize\n\\setlength{\\tabcolsep}{2.5pt}\n\\begin{tabular}{llrcrrr}\n\\toprule\n"
        "milestone & class & ratio & 95\\% CI & $p$ & Holm & MDE \\\\\n\\midrule\n"
        + "\n".join(rows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n")


def exits(s02: dict, s03: dict) -> None:
    src = "stage02_p2tr_exits.json"
    for key, nm in (("window_2024_01_2026_11", "All"), ("focus_2026_05_2026_11", "Focus"), ("baseline_2024_01_2026_04", "Base")):
        w = s02[key]
        num(f"Ex{nm}Btc", w["dormant_p2tr_btc"], 0, f"{src} {key}.dormant_p2tr_btc")
        num(f"Ex{nm}Txs", w["txs"], 0, f"{src} {key}.txs")
        num(f"Ex{nm}Inputs", w["dormant_p2tr_inputs"], 0, f"{src} {key}.dormant_p2tr_inputs")
        ds = w["destination_share_value_weighted"]
        for st, sn in (("p2tr", "Tr"), ("p2wpkh", "Wpkh"), ("p2wsh", "Wsh"), ("p2sh", "Sh"), ("p2pkh", "Pkh")):
            if ds.get(st) is not None:
                pct(f"Ex{nm}Dest{sn}", ds[st], 1, f"{src} {key}.destination_share_value_weighted.{st}")
        for var, vn in (("clusters_common_input", "A"), ("clusters_common_input_and_funding", "B")):
            c = w[var]
            num(f"Ex{nm}Clusters{vn}", c["clusters"], 0, f"{src} {key}.{var}.clusters")
            if c["top1_share"] is not None:
                pct(f"Ex{nm}TopOne{vn}", c["top1_share"], 1, f"{src} {key}.{var}.top1_share")
                pct(f"Ex{nm}TopFive{vn}", c["top5_share"], 1, f"{src} {key}.{var}.top5_share")
                num(f"Ex{nm}Hhi{vn}", c["hhi"], 3, f"{src} {key}.{var}.hhi")
        cj = w["coinjoin_like_excluded"]
        num(f"Ex{nm}CjTxs", cj["txs"], 0, f"{src} {key}.coinjoin_like_excluded.txs")
        num(f"Ex{nm}CjBtc", cj["btc"], 0, f"{src} {key}.coinjoin_like_excluded.btc")
        fk = w["fresh_key_test"]
        if w["dormant_p2tr_btc"]:
            pct(f"Ex{nm}ToHashShare", fk["to_hash_type_btc"] / w["dormant_p2tr_btc"], 1, f"{src} {key} to_hash / dormant")
        if fk["fresh_as_of_spend_day_share_of_hash"] is not None:
            pct(f"Ex{nm}FreshDay", fk["fresh_as_of_spend_day_share_of_hash"], 1, f"{src} {key}.fresh_key_test day share")
            pct(f"Ex{nm}FreshCut", fk["fresh_through_cut_share_of_hash"], 1, f"{src} {key}.fresh_key_test cut share")
    nf = len([m for m in s02["monthly"] if "2026-05" <= m <= "2026-11"])
    nb = len([m for m in s02["monthly"] if "2024-01" <= m <= "2026-04"])
    num("ExFocusMonths", nf, 0, f"{src} monthly 2026-05..2026-11")
    num("ExBaseMonths", nb, 0, f"{src} monthly 2024-01..2026-04")
    num("ExFocusPerMonthBtc", s02["focus_2026_05_2026_11"]["dormant_p2tr_btc"] / nf, 0, f"{src} focus btc / months")
    num("ExBasePerMonthBtc", s02["baseline_2024_01_2026_04"]["dormant_p2tr_btc"] / nb, 0, f"{src} baseline btc / months")
    mon = s02["monthly"]
    months3 = s03["months"]
    cemtr = s03["cem_dormant_stock_sats"]["p2tr"]
    stock = [sum(v[i] for v in cemtr.values()) for i in range(len(months3))]
    def rate(ms):
        sp = sum(mon[x]["dormant_p2tr_btc"] for x in ms) * 1e8
        st = sum(stock[months3.index(x) - 1] for x in ms)
        return sp / st, st / len(ms)
    base_m = [x for x in mon if "2024-01" <= x <= "2026-04"]
    foc_m = [x for x in mon if "2026-05" <= x <= "2026-11"]
    ja_m = [x for x in mon if "2026-01" <= x <= "2026-04"]
    (rb, sb), (rf, sf), (rj, sj) = rate(base_m), rate(foc_m), rate(ja_m)
    pct("ExBaseRatePct", rb, 1, f"{src}+stage03: dormant P2TR spent / prior month-end dormant P2TR stock, 2024-01..2026-04")
    pct("ExFocusRatePct", rf, 1, f"{src}+stage03: same, 2026-05..2026-11")
    pct("ExJanAprRatePct", rj, 1, f"{src}+stage03: same, 2026-01..2026-04")
    num("ExRateStockRatio", rf / rb, 1, f"{src}+stage03: focus rate / baseline rate")
    btc("ExBaseStockAvgBtc", round(sb), 0, "stage03 cem_dormant_stock_sats.p2tr, mean prior month-end stock 2024-01..2026-04")
    btc("ExFocusStockAvgBtc", round(sf), 0, "stage03 cem_dormant_stock_sats.p2tr, mean prior month-end stock 2026-05..2026-11")
    num("ExJanAprPerMonthBtc", sum(mon[x]["dormant_p2tr_btc"] for x in ja_m) / len(ja_m), 0, f"{src} monthly 2026-01..2026-04 mean")
    pct("ExJulShareOfFocus", mon["2026-07"]["dormant_p2tr_btc"] / s02["focus_2026_05_2026_11"]["dormant_p2tr_btc"], 0,
        f"{src} monthly.2026-07 / focus window")
    pct("ExFocusTopThreeA", s02["focus_2026_05_2026_11"]["clusters_common_input"]["top3_share"], 1, f"{src} focus top3")
    pct("ExBaseTopThreeA", s02["baseline_2024_01_2026_04"]["clusters_common_input"]["top3_share"], 1, f"{src} baseline top3")
    pk = max(mon, key=lambda m: mon[m]["dormant_p2tr_btc"])
    add("ExPeakMonth", pk, month_name(pk), f"{src} monthly argmax dormant_p2tr_btc")
    num("ExPeakBtc", mon[pk]["dormant_p2tr_btc"], 0, f"{src} monthly.{pk}.dormant_p2tr_btc")
    pct("ExPeakDestWpkh", mon[pk]["destination_share_value_weighted"].get("p2wpkh") or 0, 0, f"{src} monthly.{pk} p2wpkh share")
    pct("ExPeakFreshDay", mon[pk]["fresh_key_test"]["fresh_as_of_spend_day_share_of_hash"], 0, f"{src} monthly.{pk} fresh day share")
    if mon[pk]["clusters_common_input"]["top1_share"] is not None:
        pct("ExPeakTopOneA", mon[pk]["clusters_common_input"]["top1_share"], 0, f"{src} monthly.{pk} top1 cluster share")
    num("ExAprTwentySixBtc", mon["2026-04"]["dormant_p2tr_btc"], 0, f"{src} monthly.2026-04.dormant_p2tr_btc")
    pct("ExAprTopOneA", mon["2026-04"]["clusters_common_input"]["top1_share"], 0, f"{src} monthly.2026-04 top1 cluster share")
    num("ExRateRatio", (s02["focus_2026_05_2026_11"]["dormant_p2tr_btc"] / nf) / (s02["baseline_2024_01_2026_04"]["dormant_p2tr_btc"] / nb),
        1, f"{src} focus per-month BTC / baseline per-month BTC")
    pct("ExFocusNotFreshDay", 1 - s02["focus_2026_05_2026_11"]["fresh_key_test"]["fresh_as_of_spend_day_share_of_hash"], 1,
        f"{src} 1 - focus fresh_as_of_spend_day_share_of_hash")
    i_nov = s03["months"].index("2026-11")
    btc("TrExpBtcNov", s03["by_type_sats"]["p2tr"]["exposed"][i_nov], 0, "stage03 by_type_sats.p2tr.exposed[2026-11]")



def postcut(s06b: dict, s06: dict) -> None:
    src = "stage06b_december_postcut.json"
    w = s06b["window"]
    cp = s06b["daily_checkpoints"]
    dl = s06b["deltas"]
    wa = s06b["window_activity"]
    nov, d01, d09, d13 = cp["2026-11-30"], cp["2026-12-01"], cp["2026-12-09"], cp["2026-12-13"]
    # Parity guard against stage 06
    assert nov["totals"]["exposed_sats"] == s06["checkpoints"]["p04_nov30_978255"]["totals"]["primary_bip362"]["sats"]
    assert s06b["supply_identity_979092_to_980056"]["exact_match"] is True

    num("PcTip", w["postcut_end_height"], 0, f"{src} window.postcut_end_height")
    add("PcDate", "13 December 2026", "13 December 2026", f"{src} window.postcut_end_date")
    num("PcDecNineTip", d09["height"], 0, f"{src} daily_checkpoints.2026-12-09.height")
    num("PcDays", w["full_utc_days"], 0, f"{src} window.full_utc_days")

    pct("PcDecOneExpShare", d01["totals"]["exposed_share"], 2, f"{src} 2026-12-01 exposed_share")
    btc("PcDecNineExpBtc", d09["totals"]["exposed_sats"], 0, f"{src} 2026-12-09 exposed_sats")
    mbtc("PcDecNineExpMBtc", d09["totals"]["exposed_sats"], 2, f"{src} 2026-12-09 exposed_sats")
    pct("PcDecNineExpShare", d09["totals"]["exposed_share"], 2, f"{src} 2026-12-09 exposed_share")
    btc("PcDecNineDropBtc", -dl["nov30_to_dec09"]["exposed_change_sats"], 0, f"{src} -deltas.nov30_to_dec09.exposed_change_sats")

    btc("PcExpBtc", d13["totals"]["exposed_sats"], 0, f"{src} 2026-12-13 exposed_sats")
    mbtc("PcExpMBtc", d13["totals"]["exposed_sats"], 2, f"{src} 2026-12-13 exposed_sats")
    pct("PcExpShare", d13["totals"]["exposed_share"], 2, f"{src} 2026-12-13 exposed_share")
    drop_tot = -dl["nov30_to_dec13"]["exposed_change_sats"]
    btc("PcDropBtc", drop_tot, 0, f"{src} -deltas.nov30_to_dec13.exposed_change_sats")
    num("PcDropPp", -dl["nov30_to_dec13"]["exposed_share_pp"], 2, f"{src} -deltas.nov30_to_dec13.exposed_share_pp")
    btc("PcLateDropBtc", -dl["dec09_to_dec13"]["exposed_change_sats"], 0, f"{src} -deltas.dec09_to_dec13.exposed_change_sats")

    mbtc("PcDormMBtc", d13["totals"]["dormant_exposed_sats"], 2, f"{src} 2026-12-13 dormant_exposed_sats")
    pct("PcDormOfExp", d13["totals"]["dormant_share_of_exposed"], 1, f"{src} 2026-12-13 dormant_share_of_exposed")
    btc("PcDormDropBtc", -dl["nov30_to_dec13"]["dormant_exposed_change_sats"], 0, f"{src} -deltas.nov30_to_dec13.dormant_exposed_change_sats")

    vb13 = dl["nov30_to_dec13"]["by_value_band_exposed_change_sats"]
    btc("PcGeHundredDropBtc", -vb13["ge_100btc"], 0, f"{src} -nov30_to_dec13 ge_100btc exposed change")
    pct("PcGeHundredShareOfDrop", (-vb13["ge_100btc"]) / drop_tot, 1, f"{src} ge_100btc share of total exposed drop")
    pct("PcGeHundredExpOfBand", d13["by_value_band"]["ge_100btc"]["exposed_share"], 1, f"{src} 2026-12-13 ge_100btc exposed_share")
    btc("PcLtOneDropBtc", -vb13["lt_1btc"], 0, f"{src} -nov30_to_dec13 lt_1btc exposed change")
    pct("PcLtOneShareOfDrop", (-vb13["lt_1btc"]) / drop_tot, 1, f"{src} lt_1btc share of total exposed drop")

    bt13 = dl["nov30_to_dec13"]["by_type_exposed_change_sats"]
    bt09 = dl["nov30_to_dec09"]["by_type_exposed_change_sats"]
    bt913 = dl["dec09_to_dec13"]["by_type_exposed_change_sats"]
    hash_drop = sum(-bt13[st] for st in ("p2pkh", "p2wpkh", "p2sh", "p2wsh"))
    btc("PcHashDropBtc", hash_drop, 0, f"{src} sum of hash-type exposed drops Nov 30 -> Dec 13")
    pct("PcHashShareOfDrop", hash_drop / drop_tot, 1, f"{src} hash-type share of total exposed drop")
    btc("PcShDropBtc", -bt13["p2sh"], 0, f"{src} -nov30_to_dec13 p2sh exposed change")
    btc("PcPkhDropBtc", -bt13["p2pkh"], 0, f"{src} -nov30_to_dec13 p2pkh exposed change")
    btc("PcWpkhDropBtc", -bt13["p2wpkh"], 0, f"{src} -nov30_to_dec13 p2wpkh exposed change")
    btc("PcWshDropBtc", -bt13["p2wsh"], 0, f"{src} -nov30_to_dec13 p2wsh exposed change")

    btc("PcTrBtc", d13["by_type"]["p2tr"]["exposed_sats"], 0, f"{src} 2026-12-13 p2tr exposed_sats")
    btc("PcTrDropBtc", -bt13["p2tr"], 0, f"{src} -nov30_to_dec13 p2tr exposed change")
    pct("PcTrDropPct", (-bt13["p2tr"]) / nov["by_type"]["p2tr"]["exposed_sats"], 1, f"{src} p2tr drop / Nov 30 p2tr")
    btc("PcTrPreLedgerDropBtc", -bt09["p2tr"], 0, f"{src} -nov30_to_dec09 p2tr exposed change")
    btc("PcTrPostLedgerDropBtc", -bt913["p2tr"], 0, f"{src} -dec09_to_dec13 p2tr exposed change")

    btc("PcPkBtc", d13["by_type"]["p2pk"]["exposed_sats"], 0, f"{src} 2026-12-13 p2pk exposed_sats")
    mbtc("PcPkMBtc", d13["by_type"]["p2pk"]["exposed_sats"], 2, f"{src} 2026-12-13 p2pk exposed_sats")
    btc("PcPkDropBtc", -bt13["p2pk"], 0, f"{src} -nov30_to_dec13 p2pk exposed change")
    pct("PcPkDropPct", (-bt13["p2pk"]) / nov["by_type"]["p2pk"]["exposed_sats"], 1, f"{src} p2pk drop / Nov 30 p2pk")
    pct("PcPkRemPct", d13["by_type"]["p2pk"]["exposed_sats"] / nov["by_type"]["p2pk"]["exposed_sats"], 1, f"{src} Dec 13 p2pk / Nov 30 p2pk")

    cb = wa["dec02_13_all_shock"]["p2pk_coinbase_2009_2010_50btc"]
    num("PcPkCbOutputs", cb["outputs"], 0, f"{src} dec02_13 p2pk 2009-2010 50-BTC coinbase outputs")
    btc("PcPkCbBtc", cb["sats"], 0, f"{src} dec02_13 p2pk 2009-2010 50-BTC coinbase sats")
    pct("PcPkCbFreshPct", cb["fresh_hash_share"], 1, f"{src} dec02_13 p2pk coinbase fresh_hash_share")
    pct("PcPkCbWshPct", cb["to_p2wsh_share"], 1, f"{src} dec02_13 p2pk coinbase to_p2wsh_share")
    pct("PcPkCbWpkhPct", cb["to_p2wpkh_share"], 1, f"{src} dec02_13 p2pk coinbase to_p2wpkh_share")

    trows = []
    for st, lab in (("p2pk", "\\texttt{P2PK}"), ("p2tr", "\\texttt{P2TR}"), ("p2pkh", "\\texttt{P2PKH}"),
                    ("p2wpkh", "\\texttt{P2WPKH}"), ("p2sh", "\\texttt{P2SH}"), ("p2wsh", "\\texttt{P2WSH}")):
        v0 = nov["by_type"][st]["exposed_sats"] / 1e8
        v9 = d09["by_type"][st]["exposed_sats"] / 1e8
        v13 = d13["by_type"][st]["exposed_sats"] / 1e8
        trows.append(f"{lab} & {fmt_num(v0, 0)} & {fmt_num(v9, 0)} & {fmt_num(v13, 0)} & {fmt_signed(v13 - v0, 0)} \\\\")
    trows.append("\\midrule")
    e0, e9, e13 = nov["totals"]["exposed_sats"] / 1e8, d09["totals"]["exposed_sats"] / 1e8, d13["totals"]["exposed_sats"] / 1e8
    trows.append(f"total exposed & {fmt_num(e0, 0)} & {fmt_num(e9, 0)} & {fmt_num(e13, 0)} & {fmt_signed(e13 - e0, 0)} \\\\")
    s0, s9, s13 = nov["totals"]["exposed_share"] * 100, d09["totals"]["exposed_share"] * 100, d13["totals"]["exposed_share"] * 100
    trows.append(f"share of supply (\\%) & {fmt_num(s0, 2)} & {fmt_num(s9, 2)} & {fmt_num(s13, 2)} & {fmt_signed(s13 - s0, 2)} \\\\")
    g0, g9, g13 = nov["by_value_band"]["ge_100btc"]["exposed_sats"] / 1e8, d09["by_value_band"]["ge_100btc"]["exposed_sats"] / 1e8, d13["by_value_band"]["ge_100btc"]["exposed_sats"] / 1e8
    trows.append(f"outputs $\\ge$ 100~BTC & {fmt_num(g0, 0)} & {fmt_num(g9, 0)} & {fmt_num(g13, 0)} & {fmt_signed(g13 - g0, 0)} \\\\")
    dm0, dm9, dm13 = nov["totals"]["dormant_exposed_sats"] / 1e8, d09["totals"]["dormant_exposed_sats"] / 1e8, d13["totals"]["dormant_exposed_sats"] / 1e8
    trows.append(f"dormant ($\\ge$ 1~yr) & {fmt_num(dm0, 0)} & {fmt_num(dm9, 0)} & {fmt_num(dm13, 0)} & {fmt_signed(dm13 - dm0, 0)} \\\\")
    TABLES["table_postcut"] = (
        "\\begin{table}[t]\n\\centering\n"
        "\\caption{Post-cut key-level exposed stock (\\texttt{EXPOSED\\_AT\\_REST}, BTC) at the 30~November cut "
        f"(block {fmt_num(nov['height'], 0)}), 9~December (block {fmt_num(d09['height'], 0)}, before the 10~December "
        f"hardware-wallet Taproot alert~\\cite{{ledger2026taproot}}) and 13~December (block {fmt_num(d13['height'], 0)}). "
        "Bare multisignature ($<$70~BTC) is included in the total. Descriptive only; outside the pre-registered tests.}\n"
        "\\label{tab:postcut}\n\\footnotesize\n\\setlength{\\tabcolsep}{2.5pt}\n"
        "\\begin{tabular}{lrrrr}\n\\toprule\n"
        "subset & 30~Nov & 9~Dec & 13~Dec & change \\\\\n\\midrule\n"
        + "\n".join(trows) + "\n\\bottomrule\n\\end{tabular}\n\\end{table}\n"
    )

def main() -> None:
    build()
    lines = ["% numbers.tex: generated by src/07_numbers.py from data/*.json. Do not edit by hand.",
             f"% data cut: block {config.PIN_TIP_NOV30:,} (2026-11-30); {len(MACROS)} macros; sources in data/supporting_numbers.json"]
    for k, v in MACROS.items():
        lines.append(f"\\newcommand{{\\{k}}}{{{v['text']}}}")
    (config.PAPER_DIR / "numbers.tex").write_text("\n".join(lines) + "\n")
    (config.PAPER_DIR / "tables").mkdir(exist_ok=True)
    for name, body in TABLES.items():
        (config.PAPER_DIR / "tables" / f"{name}.tex").write_text(body)
    (D / "supporting_numbers.json").write_text(json.dumps({"data_cut_height": config.PIN_TIP_NOV30, "macros": MACROS},
                                                          indent=1, default=str) + "\n")
    print(f"wrote {len(MACROS)} macros")


if __name__ == "__main__":
    main()
