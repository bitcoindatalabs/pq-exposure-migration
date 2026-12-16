#!/usr/bin/env python3
"""
Stage 01 (RQ4): Exact value-weighted and count-weighted Kaplan-Meier output-format
survival curves and half-lives across all spendable Bitcoin outputs (blocks 0..978,255,
2009-01..2026-11), excluding OP_RETURN and the three consensus-unspendable / BIP30-overwritten
coinbases (blocks 0, 91,722, 91,812 = 150.00 BTC), by creation year and script type, with and
without coinbase outputs, both unconditional and conditional on >= 1 year dormancy.

Reads chain lake read-only chunk-by-chunk (1,000 blocks per step, <2 GB RAM) pairing
parts/outputs_* with linked/outputs_link_* and linked_inc/spends_*.
Use --from-bins to re-aggregate from an existing data/frozen/format_survival_bins.csv.

Writes:
  - data/frozen/format_survival_bins.csv   (git-ignored full 1,460-block bin table for plotting)
  - data/stage01_format_survival.json      (committed deterministic aggregate summary)
"""

import argparse
import csv
import datetime
import glob
import hashlib
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as cm
import config

BIN_BLOCKS = 1460          # exact 1/36 of a 52,560-block year (~10.14 days)
BLOCKS_PER_YEAR = 52_560   # 36 * 1460
HORIZONS_BINS = {"1y": 36, "3y": 108, "5y": 180, "10y": 360}
MAIN_TYPES = ["p2pk", "p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr", "multisig", "nonstandard"]


def compute_km(bin_map: dict[int, list[int]], weight_idx: int, min_bin: int = 0) -> dict:
    """
    Compute exact Kaplan-Meier survival from {age_bin: [spent_n, spent_sats, cens_n, cens_sats]}.
    weight_idx=0 for count-weighted, weight_idx=1 for value-weighted (sats).
    When min_bin > 0, computes conditional survival given survived to at least min_bin * BIN_BLOCKS.
    """
    if not bin_map:
        return {"total_weight": 0, "max_obs_years": 0.0, "half_life_years": None, "half_life_censored": True, "survival": {}}

    s_idx = 0 if weight_idx == 0 else 1
    c_idx = 2 if weight_idx == 0 else 3

    max_bin = max(bin_map.keys())
    if max_bin < min_bin:
        return {"total_weight": 0, "max_obs_years": 0.0, "half_life_years": None, "half_life_censored": True, "survival": {}}

    total_w = sum(v[s_idx] + v[c_idx] for k, v in bin_map.items() if k >= min_bin)
    if total_w == 0:
        return {"total_weight": 0, "max_obs_years": 0.0, "half_life_years": None, "half_life_censored": True, "survival": {}}

    risk = float(total_w)
    surv = 1.0
    s_at_elapsed = {0: 1.0}
    half_life_years = None
    half_life_censored = False
    max_el = 0

    for k in range(min_bin, max_bin + 1):
        if risk <= 0:
            break
        v = bin_map.get(k)
        spent_w = float(v[s_idx]) if v else 0.0
        cens_w = float(v[c_idx]) if v else 0.0
        prev_surv = surv
        if spent_w > 0:
            surv = surv * max(0.0, 1.0 - spent_w / risk)
        el = (k - min_bin) + 1
        s_at_elapsed[el] = surv
        max_el = el
        if half_life_years is None and surv <= 0.5:
            frac = (prev_surv - 0.5) / (prev_surv - surv) if prev_surv > surv else 0.0
            half_life_years = round(((el - 1 + frac) * BIN_BLOCKS) / BLOCKS_PER_YEAR, 4)
        risk -= (spent_w + cens_w)

    max_obs_years = round((max_el * BIN_BLOCKS) / BLOCKS_PER_YEAR, 4)
    if half_life_years is None:
        half_life_censored = True

    horizons = {}
    for label, b_target in HORIZONS_BINS.items():
        horizons[label] = round(s_at_elapsed[b_target], 6) if b_target in s_at_elapsed else None

    curve = []
    for b in range(0, max_el + 1, 9):
        if b in s_at_elapsed:
            curve.append([round(b / 36.0, 4), round(s_at_elapsed[b], 6)])
    if max_el % 9 != 0 and max_el in s_at_elapsed:
        curve.append([round(max_el / 36.0, 4), round(s_at_elapsed[max_el], 6)])

    return {
        "total_weight": int(total_w),
        "total_btc": round(total_w / 1e8, 4) if weight_idx == 1 else None,
        "max_obs_years": max_obs_years,
        "final_survival": round(surv, 6),
        "half_life_years": half_life_years,
        "half_life_censored": half_life_censored,
        "half_life_lower_bound_years": max_obs_years if half_life_censored else None,
        "survival": horizons,
        "curve_quarterly": curve,
    }


def scan_chain_to_bins(bins_csv: Path) -> dict:
    t0 = time.time()
    hi_h = config.PIN_TIP_NOV30
    max_spend_tk = ((hi_h + 1) << 15) - 1
    excl_sql = ",".join(str(x) for x in config.CONSENSUS_UNSPENDABLE_TX_KEYS)

    con = duckdb.connect()
    con.execute("SET memory_limit='12GB'; SET threads=6; SET preserve_insertion_order=false; SET temp_directory='/tmp/duckdb_spill';")
    con.execute(f"ATTACH '{config.CATALOG_DB}' AS chain (READ_ONLY)")

    blk_rows = con.execute(f"SELECT height, time FROM chain.blocks WHERE height <= {hi_h} ORDER BY height").fetchall()
    assert len(blk_rows) == hi_h + 1
    con.execute("CREATE TEMP TABLE _blk_year (height INTEGER, cyear SMALLINT)")
    con.executemany(
        "INSERT INTO _blk_year VALUES (?, ?)",
        [(int(h), int(datetime.datetime.fromtimestamp(int(tm), datetime.timezone.utc).year)) for h, tm in blk_rows],
    )

    inc_dir = config.CHAIN_LAKE_DIR / "linked_inc"
    inc_files = sorted(glob.glob(str(inc_dir / "spends_*.parquet")))
    con.execute(f"""
        CREATE TEMP TABLE _inc_spends AS
        SELECT prev_tx_key, prev_vout, spend_tx_key
        FROM read_parquet({inc_files!r})
        WHERE spend_tx_key <= {max_spend_tk}
    """)

    linked_by_start = {
        int(Path(p).stem.split("_")[-2]): p
        for p in sorted(glob.glob(str(config.CHAIN_LAKE_DIR / "linked/outputs_link_*.parquet")))
    }
    out_by_start = {
        int(Path(p).stem.split("_")[-2]): p
        for p in sorted(glob.glob(str(config.PARTS_DIR / "outputs_*.parquet")))
        if int(Path(p).stem.split("_")[-2]) <= (hi_h // 1000) * 1000
    }

    acc = defaultdict(lambda: [0, 0, 0, 0])
    starts = sorted(out_by_start.keys())
    for idx, sh in enumerate(starts):
        of = out_by_start[sh]
        lf = linked_by_start.get(sh)
        lo_tk = sh << 15
        hi_tk = ((min(sh + 999, hi_h) + 1) << 15) - 1
        base_filter = (
            f"WHERE height <= {hi_h} AND value > 0 AND script_type != 'op_return' "
            f"AND tx_key NOT IN ({excl_sql})"
        )
        if lf is not None:
            q = f"""
                WITH o AS (SELECT tx_key, height, vout, value, script_type FROM read_parquet('{of}') {base_filter}),
                l AS (SELECT tx_key, vout, spend_tx_key FROM read_parquet('{lf}')),
                s AS (SELECT prev_tx_key, prev_vout, spend_tx_key FROM _inc_spends WHERE prev_tx_key BETWEEN {lo_tk} AND {hi_tk}),
                j AS (
                    SELECT o.height, o.script_type, ((o.tx_key & 32767) = 0) AS is_cb, o.value,
                           COALESCE(l.spend_tx_key, s.spend_tx_key) AS stk
                    FROM o
                    LEFT JOIN l ON l.tx_key = o.tx_key AND l.vout = o.vout
                    LEFT JOIN s ON s.prev_tx_key = o.tx_key AND s.prev_vout = o.vout
                )
                SELECT b.cyear, j.script_type, j.is_cb,
                       (j.stk IS NOT NULL AND j.stk <= {max_spend_tk}) AS is_spent,
                       CAST(CASE WHEN j.stk IS NOT NULL AND j.stk <= {max_spend_tk}
                                 THEN greatest(0, CAST(j.stk >> 15 AS INTEGER) - j.height)
                                 ELSE ({hi_h} - j.height) END // {BIN_BLOCKS} AS INTEGER) AS age_bin,
                       count(*), sum(j.value)
                FROM j JOIN _blk_year b ON b.height = j.height
                GROUP BY 1, 2, 3, 4, 5
            """
        else:
            q = f"""
                WITH o AS (SELECT tx_key, height, vout, value, script_type FROM read_parquet('{of}') {base_filter}),
                s AS (SELECT prev_tx_key, prev_vout, spend_tx_key FROM _inc_spends WHERE prev_tx_key BETWEEN {lo_tk} AND {hi_tk}),
                j AS (
                    SELECT o.height, o.script_type, ((o.tx_key & 32767) = 0) AS is_cb, o.value,
                           s.spend_tx_key AS stk
                    FROM o LEFT JOIN s ON s.prev_tx_key = o.tx_key AND s.prev_vout = o.vout
                )
                SELECT b.cyear, j.script_type, j.is_cb,
                       (j.stk IS NOT NULL AND j.stk <= {max_spend_tk}) AS is_spent,
                       CAST(CASE WHEN j.stk IS NOT NULL AND j.stk <= {max_spend_tk}
                                 THEN greatest(0, CAST(j.stk >> 15 AS INTEGER) - j.height)
                                 ELSE ({hi_h} - j.height) END // {BIN_BLOCKS} AS INTEGER) AS age_bin,
                       count(*), sum(j.value)
                FROM j JOIN _blk_year b ON b.height = j.height
                GROUP BY 1, 2, 3, 4, 5
            """
        for cyear, stype, is_cb, is_spent, abin, n, sats in con.execute(q).fetchall():
            rec = acc[(int(cyear), str(stype), bool(is_cb), int(abin))]
            if is_spent:
                rec[0] += int(n); rec[1] += int(sats)
            else:
                rec[2] += int(n); rec[3] += int(sats)
        if (idx + 1) % 100 == 0 or idx + 1 == len(starts):
            print(f"  chunk {idx+1}/{len(starts)} (h={sh:,}), elapsed={time.time()-t0:.1f}s", flush=True)

    config.FROZEN_DIR.mkdir(parents=True, exist_ok=True)
    with bins_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["creation_year", "script_type", "is_coinbase", "age_bin", "spent_n", "spent_sats", "censored_n", "censored_sats"])
        for (cy, st, cb, ab), vals in sorted(acc.items()):
            w.writerow([cy, st, int(cb), ab, vals[0], vals[1], vals[2], vals[3]])
    return acc


def load_bins(bins_csv: Path) -> dict:
    acc = defaultdict(lambda: [0, 0, 0, 0])
    with bins_csv.open() as f:
        for r in csv.DictReader(f):
            key = (int(r["creation_year"]), r["script_type"], bool(int(r["is_coinbase"])), int(r["age_bin"]))
            acc[key] = [int(r["spent_n"]), int(r["spent_sats"]), int(r["censored_n"]), int(r["censored_sats"])]
    return acc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-bins", action="store_true", help="Re-aggregate from existing format_survival_bins.csv")
    args = ap.parse_args()

    cm.init_runtime()
    hi_h = config.PIN_TIP_NOV30
    bins_csv = config.FROZEN_DIR / "format_survival_bins.csv"
    acc = load_bins(bins_csv) if args.from_bins else scan_chain_to_bins(bins_csv)

    total_outs = sum(v[0] + v[2] for v in acc.values())
    total_unspent_n = sum(v[2] for v in acc.values())
    total_unspent_sats = sum(v[3] for v in acc.values())
    unspent_btc = total_unspent_sats / 1e8
    assert 20_050_000 < unspent_btc < 20_160_000, f"Unexpected unspent BTC at {hi_h}: {unspent_btc}"

    def aggregate_bins(filter_cb_excl: bool):
        by_type = defaultdict(lambda: defaultdict(lambda: [0, 0, 0, 0]))
        by_yr_type = defaultdict(lambda: defaultdict(lambda: [0, 0, 0, 0]))
        unspent_by_type = defaultdict(lambda: [0, 0])
        for (cy, st, cb, ab), vals in acc.items():
            if filter_cb_excl and cb:
                continue
            for target in (by_type[st][ab], by_yr_type[(cy, st)][ab]):
                for i in range(4):
                    target[i] += vals[i]
            unspent_by_type[st][0] += vals[2]
            unspent_by_type[st][1] += vals[3]

        tot_unsp_sats_scope = sum(v[1] for v in unspent_by_type.values())
        pooled_out = {}
        for st in MAIN_TYPES:
            if st in by_type:
                u_sats = unspent_by_type[st][1]
                pooled_out[st] = {
                    "value_weighted": compute_km(by_type[st], 1, min_bin=0),
                    "count_weighted": compute_km(by_type[st], 0, min_bin=0),
                    "conditional_1y_value_weighted": compute_km(by_type[st], 1, min_bin=36),
                    "conditional_1y_count_weighted": compute_km(by_type[st], 0, min_bin=36),
                    "unspent_at_cut_n": unspent_by_type[st][0],
                    "unspent_at_cut_sats": u_sats,
                    "unspent_at_cut_btc": round(u_sats / 1e8, 4),
                    "unspent_share_of_supply": round(u_sats / tot_unsp_sats_scope, 6) if tot_unsp_sats_scope else 0.0,
                }

        vintage_out = {}
        for (cy, st) in sorted(by_yr_type.keys()):
            if st not in MAIN_TYPES:
                continue
            bm = by_yr_type[(cy, st)]
            tot_sats = sum(v[1] + v[3] for v in bm.values())
            if tot_sats < 10_000_000_000:
                continue
            vw = compute_km(bm, 1, min_bin=0)
            cw = compute_km(bm, 0, min_bin=0)
            c1y = compute_km(bm, 1, min_bin=36)
            for d in (vw, cw, c1y):
                d.pop("curve_quarterly", None)
            vintage_out[f"{cy}_{st}"] = {
                "creation_year": cy,
                "script_type": st,
                "value_weighted": vw,
                "count_weighted": cw,
                "conditional_1y_value_weighted": c1y,
            }
        return pooled_out, vintage_out

    pooled_all, vintage_all = aggregate_bins(filter_cb_excl=False)
    pooled_nocb, vintage_nocb = aggregate_bins(filter_cb_excl=True)

    # Exact P2PK parity assertion vs utxo_h977301 + 977302..978255 net change (1,714,468.79160540 BTC)
    assert pooled_all["p2pk"]["unspent_at_cut_sats"] == 171_446_879_160_540, (
        f"P2PK satoshi parity mismatch: {pooled_all['p2pk']['unspent_at_cut_sats']}"
    )

    # Compute legacy-share headline (pre-SegWit & pre-native-SegWit at 978,255)
    legacy_p2pk_p2pkh_sats = pooled_all["p2pk"]["unspent_at_cut_sats"] + pooled_all["p2pkh"]["unspent_at_cut_sats"]
    pre_native_sw_sats = legacy_p2pk_p2pkh_sats + pooled_all["p2sh"]["unspent_at_cut_sats"]

    ev = json.loads((config.DATA_DIR / "events.json").read_text())
    sw_m = ev["monthly_segwit_tx_share"]
    sw_milestones = {
        f"first_month_ge_{int(th*100)}pct": next(
            (m for m, v in sorted(sw_m.items()) if m >= "2017-08" and v["segwit_tx_share"] >= th), None
        )
        for th in (0.10, 0.25, 0.50, 0.75, 0.90)
    }
    sw_milestones["latest_2026_11_share"] = sw_m["2026-11"]["segwit_tx_share"]

    result = {
        "stage": "01_format_survival",
        "cut_height": hi_h,
        "consensus_unspendable_excluded_tx_keys": list(config.CONSENSUS_UNSPENDABLE_TX_KEYS),
        "bin_blocks": BIN_BLOCKS,
        "blocks_per_year": BLOCKS_PER_YEAR,
        "universe_audit": {
            "total_spendable_outputs_created": total_outs,
            "total_unspent_outputs_at_cut": total_unspent_n,
            "total_unspent_sats_at_cut": total_unspent_sats,
            "total_unspent_btc_at_cut": round(unspent_btc, 6),
            "p2pk_exact_parity_pass": True,
            "pre_segwit_legacy_p2pk_p2pkh_btc": round(legacy_p2pk_p2pkh_sats / 1e8, 4),
            "pre_segwit_legacy_p2pk_p2pkh_share": round(legacy_p2pk_p2pkh_sats / total_unspent_sats, 6),
            "pre_native_segwit_incl_p2sh_btc": round(pre_native_sw_sats / 1e8, 4),
            "pre_native_segwit_incl_p2sh_share": round(pre_native_sw_sats / total_unspent_sats, 6),
        },
        "bins_csv_sha256": hashlib.sha256(bins_csv.read_bytes()).hexdigest(),
        "chaincode_segwit_tx_proxy": sw_milestones,
        "pooled_all_outputs": pooled_all,
        "pooled_non_coinbase": pooled_nocb,
        "by_vintage_all_outputs": vintage_all,
        "by_vintage_non_coinbase": vintage_nocb,
    }

    out_path = config.DATA_DIR / "stage01_format_survival.json"
    out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"Wrote {out_path} (sha256={hashlib.sha256(out_path.read_bytes()).hexdigest()[:16]})")
    print(json.dumps(result["universe_audit"], indent=2))


if __name__ == "__main__":
    main()
