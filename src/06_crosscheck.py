#!/usr/bin/env python3
"""
Stage 06: Exact multi-height key-level exposure cross-check and ablation suite.

Reads the reusable 64-partitioned first-reveal tables (data/work/first_reveal/) and
UTXO checkpoints (data/work/utxo_checkpoints/) produced by 03a_first_reveal.py, and
reconciles our independent pipeline against:
  - Block 975,019: duncan0k Delving Bitcoin #3088 (7,164,754.12 / 20,109,207.36 BTC = 35.6%)
  - Block 977,301: Key-rotation study / Probe 04 / SEC S7-2026-35 (>= 100 BTC whale bound 35.89%)
  - Block 978,255: Primary Nov 30, 2026 cut
  - Block 978,760: @shridlock Delving Bitcoin #3088 Dec 5 count (7,273,447 / 20,120,897.97 BTC)
  - Block 979,092: Latest pinned input_keys tip (Dec 7, 2026)

Writes deterministic aggregate-only JSON to data/stage06_crosscheck.json (zero addresses,
zero key hashes, zero txids).
"""

import hashlib
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config

N_PARTS = 64
WORK_ROOT = config.WORK_DIR / "first_reveal"
UTXO_ROOT = config.WORK_DIR / "utxo_checkpoints"

CHECKPOINTS = [
    ("duncan_975019",    975_019),
    ("p07_sec_977301",   977_301),
    ("p04_nov30_978255", 978_255),
    ("shridlock_978760", 978_760),
    ("tip_979092",       979_092),
]

# Published external reference benchmarks (BTC)
DUNCAN_975019_REF = {
    "p2pkh":    {"unspent_btc": 4502293.81, "exposed_btc": 1162510.91},
    "p2wpkh":   {"unspent_btc": 8310066.71, "exposed_btc": 2137831.72},
    "p2sh":     {"unspent_btc": 3678167.10, "exposed_btc": 1177704.69},
    "p2wsh":    {"unspent_btc": 1678829.15, "exposed_btc":  749474.34},
    "p2tr":     {"unspent_btc":  222545.28, "exposed_btc":  222545.28},
    "p2pk":     {"unspent_btc": 1714618.81, "exposed_btc": 1714618.81},
    "multisig": {"unspent_btc":      68.36, "exposed_btc":      68.36},
    "other":    {"unspent_btc":    2618.15, "exposed_btc":       0.00},
    "total":    {"unspent_btc": 20109207.36, "exposed_btc": 7164754.12},
}

SHRIDLOCK_978760_REF = {
    "p2pkh":    {"exposed_btc": 1160338.0},
    "p2wpkh":   {"exposed_btc": 2245781.0},
    "p2sh":     {"exposed_btc": 1153754.0},
    "p2wsh":    {"exposed_btc":  798011.0},
    "p2tr":     {"exposed_btc":  205975.95},
    "p2pk":     {"exposed_btc": 1709518.79},
    "multisig": {"exposed_btc":      67.48},
    "other":    {"unspent_btc":    2618.15, "exposed_btc": 0.0},
    "total":    {"unspent_btc": 20120897.97, "exposed_btc": 7273447.0},
}

STRUCTURAL_TYPES = ("p2tr", "p2pk", "multisig")
OTHER_TYPES = ("nonstandard", "witness_unknown", "p2a")
HASH_TYPES = ("p2pkh", "p2wpkh", "p2sh", "p2wsh")


def make_con() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute(
        "SET memory_limit='16GB'; SET threads=8; "
        "SET preserve_insertion_order=false; SET temp_directory='/tmp/duckdb_spill';"
    )
    return con


def main() -> None:
    t0 = time.time()
    fr_manifest_path = WORK_ROOT / "manifest.json"
    assert fr_manifest_path.exists(), f"Missing {fr_manifest_path}; run 03a_first_reveal.py first."
    fr_manifest = json.loads(fr_manifest_path.read_text())

    con = make_con()

    # Accumulators: acc[label][script_type][metric] = [n_utxos, sats]
    # Also value bands: band_acc[label][band][metric] = [n_utxos, sats]
    acc = {lbl: defaultdict(lambda: defaultdict(lambda: [0, 0])) for lbl, _ in CHECKPOINTS}
    band_acc = {lbl: defaultdict(lambda: defaultdict(lambda: [0, 0])) for lbl, _ in CHECKPOINTS}
    # Distinct program counts at 975019 and 978760
    prog_counts = {lbl: defaultdict(lambda: defaultdict(int)) for lbl, _ in CHECKPOINTS}

    # 1. Structural & other types (single small file)
    struct_path = UTXO_ROOT / "structural_other.parquet"
    for lbl, h in CHECKPOINTS:
        rows = con.execute(f"""
            SELECT script_type,
                   CASE
                       WHEN value >= 10000000000 THEN 'ge_100btc'
                       WHEN value >= 100000000   THEN '1_to_100btc'
                       ELSE 'lt_1btc'
                   END AS vband,
                   count(*) AS n,
                   CAST(sum(value) AS HUGEINT) AS sats
            FROM read_parquet('{struct_path}')
            WHERE height <= {h} AND (spend_h IS NULL OR spend_h > {h})
            GROUP BY 1, 2
        """).fetchall()
        for st, vband, n, sats in rows:
            n_i, s_i = int(n), int(sats)
            acc[lbl][st]["unspent"][0] += n_i
            acc[lbl][st]["unspent"][1] += s_i
            band_acc[lbl][vband]["unspent"][0] += n_i
            band_acc[lbl][vband]["unspent"][1] += s_i
            if st in STRUCTURAL_TYPES:
                for m in (
                    "primary_bip362", "primary_no_own_fallback", "incl_gt200_noninscr_tap",
                    "incl_unfilt_tap_keys", "incl_tap_cross_scripts", "own_spent_only",
                ):
                    acc[lbl][st][m][0] += n_i
                    acc[lbl][st][m][1] += s_i
                    band_acc[lbl][vband][m][0] += n_i
                    band_acc[lbl][vband][m][1] += s_i

    # 2. Hash types (p2pkh, p2wpkh, p2sh, p2wsh) joined partition-by-partition (p = 0..63)
    for p in range(N_PARTS):
        tp = time.time()
        up = UTXO_ROOT / f"hash_part_{p:02d}.parquet"
        kp = WORK_ROOT / "h20_key" / f"part_{p:02d}.parquet"
        sp20 = WORK_ROOT / "h20_script" / f"part_{p:02d}.parquet"
        sp32 = WORK_ROOT / "h32_script" / f"part_{p:02d}.parquet"
        own20 = WORK_ROOT / "own_spent_addr20" / f"part_{p:02d}.parquet"

        # Pre-join this partition ONCE into a temp table holding all reveal heights for every UTXO in [975019..979092]
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE _p_joined AS
            SELECT
                u.height,
                u.spend_h,
                u.value,
                u.script_type,
                u.prog,
                CASE
                    WHEN u.value >= 10000000000 THEN 'ge_100btc'
                    WHEN u.value >= 100000000   THEN '1_to_100btc'
                    ELSE 'lt_1btc'
                END AS vband,
                CASE
                    WHEN u.script_type IN ('p2pkh', 'p2wpkh') THEN k.first_h
                    WHEN u.script_type = 'p2sh'               THEN s20.first_h
                    WHEN u.script_type = 'p2wsh'              THEN s32.first_h
                END AS fh_primary,
                CASE
                    WHEN u.script_type IN ('p2pkh', 'p2wpkh') THEN k.first_h_gt200
                    WHEN u.script_type = 'p2sh'               THEN s20.first_h
                    WHEN u.script_type = 'p2wsh'              THEN s32.first_h
                END AS fh_gt200,
                CASE
                    WHEN u.script_type IN ('p2pkh', 'p2wpkh') THEN k.first_h_unfilt
                    WHEN u.script_type = 'p2sh'               THEN s20.first_h
                    WHEN u.script_type = 'p2wsh'              THEN s32.first_h
                END AS fh_unfilt,
                CASE
                    WHEN u.script_type IN ('p2pkh', 'p2wpkh') THEN k.first_h
                    WHEN u.script_type = 'p2sh'               THEN s20.first_h_incl_tap
                    WHEN u.script_type = 'p2wsh'              THEN s32.first_h_incl_tap
                END AS fh_incl_tap,
                CASE
                    WHEN u.script_type IN ('p2pkh', 'p2wpkh', 'p2sh') THEN o20.first_own_spend_h
                    WHEN u.script_type = 'p2wsh'                      THEN s32.first_h_own_only
                END AS fh_own,
                s20.first_h_script_only AS p2sh_fh_script,
                s20.first_h_wrap_only   AS p2sh_fh_wrap
            FROM read_parquet('{up}') u
            LEFT JOIN read_parquet('{kp}') k
                ON u.script_type IN ('p2pkh', 'p2wpkh') AND k.h160 = u.prog
            LEFT JOIN read_parquet('{sp20}') s20
                ON u.script_type = 'p2sh' AND s20.h20 = u.prog
            LEFT JOIN read_parquet('{sp32}') s32
                ON u.script_type = 'p2wsh' AND s32.h32 = u.prog
            LEFT JOIN read_parquet('{own20}') o20
                ON u.script_type IN ('p2pkh', 'p2wpkh', 'p2sh')
               AND o20.script_type = u.script_type AND o20.prog = u.prog
        """)

        for lbl, h in CHECKPOINTS:
            rows = con.execute(f"""
                SELECT
                    script_type,
                    vband,
                    count(*) AS n_unsp,
                    CAST(sum(value) AS HUGEINT) AS s_unsp,
                    -- primary_bip362: fh_primary <= h OR fh_own <= h (BIP-362 aggregate-count guarantee)
                    count(*) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h}) AS n_prim,
                    CAST(COALESCE(sum(value) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h}), 0) AS HUGEINT) AS s_prim,
                    -- primary_no_own_fallback: strict key/script table match without own-spent fallback
                    count(*) FILTER (WHERE fh_primary <= {h}) AS n_prim_nofb,
                    CAST(COALESCE(sum(value) FILTER (WHERE fh_primary <= {h}), 0) AS HUGEINT) AS s_prim_nofb,
                    -- incl_gt200_noninscr_tap
                    count(*) FILTER (WHERE fh_gt200 <= {h} OR fh_own <= {h}) AS n_gt200,
                    CAST(COALESCE(sum(value) FILTER (WHERE fh_gt200 <= {h} OR fh_own <= {h}), 0) AS HUGEINT) AS s_gt200,
                    -- incl_unfilt_tap_keys
                    count(*) FILTER (WHERE fh_unfilt <= {h} OR fh_own <= {h}) AS n_unfilt,
                    CAST(COALESCE(sum(value) FILTER (WHERE fh_unfilt <= {h} OR fh_own <= {h}), 0) AS HUGEINT) AS s_unfilt,
                    -- incl_tap_cross_scripts (duncan0k §11.2 item 6)
                    count(*) FILTER (WHERE fh_incl_tap <= {h} OR fh_own <= {h}) AS n_tapsc,
                    CAST(COALESCE(sum(value) FILTER (WHERE fh_incl_tap <= {h} OR fh_own <= {h}), 0) AS HUGEINT) AS s_tapsc,
                    -- own_spent_only (shridlock floor)
                    count(*) FILTER (WHERE fh_own <= {h}) AS n_own,
                    CAST(COALESCE(sum(value) FILTER (WHERE fh_own <= {h}), 0) AS HUGEINT) AS s_own,
                    -- P2SH wrap-only (matched via P2SH-P2WPKH key hash, NOT via revealed script hash)
                    count(*) FILTER (WHERE script_type = 'p2sh' AND p2sh_fh_wrap <= {h} AND (p2sh_fh_script IS NULL OR p2sh_fh_script > {h}) AND (fh_own IS NULL OR fh_own > {h})) AS n_p2sh_wrap_only,
                    CAST(COALESCE(sum(value) FILTER (WHERE script_type = 'p2sh' AND p2sh_fh_wrap <= {h} AND (p2sh_fh_script IS NULL OR p2sh_fh_script > {h}) AND (fh_own IS NULL OR fh_own > {h})), 0) AS HUGEINT) AS s_p2sh_wrap_only,
                    -- P2SH cross-script-only (matched via cross-format script reveal, NOT own spent)
                    count(*) FILTER (WHERE script_type = 'p2sh' AND p2sh_fh_script <= {h} AND (fh_own IS NULL OR fh_own > {h})) AS n_p2sh_cross_sc,
                    CAST(COALESCE(sum(value) FILTER (WHERE script_type = 'p2sh' AND p2sh_fh_script <= {h} AND (fh_own IS NULL OR fh_own > {h})), 0) AS HUGEINT) AS s_p2sh_cross_sc
                FROM _p_joined
                WHERE height <= {h} AND (spend_h IS NULL OR spend_h > {h})
                GROUP BY 1, 2
            """).fetchall()

            for r in rows:
                st, vband = r[0], r[1]
                pairs = [
                    ("unspent", r[2], r[3]),
                    ("primary_bip362", r[4], r[5]),
                    ("primary_no_own_fallback", r[6], r[7]),
                    ("incl_gt200_noninscr_tap", r[8], r[9]),
                    ("incl_unfilt_tap_keys", r[10], r[11]),
                    ("incl_tap_cross_scripts", r[12], r[13]),
                    ("own_spent_only", r[14], r[15]),
                    ("p2sh_wrap_only", r[16], r[17]),
                    ("p2sh_cross_script_only", r[18], r[19]),
                ]
                for m, nv, sv in pairs:
                    ni, si = int(nv), int(sv)
                    acc[lbl][st][m][0] += ni
                    acc[lbl][st][m][1] += si
                    if m in ("unspent", "primary_bip362", "primary_no_own_fallback", "incl_gt200_noninscr_tap", "incl_unfilt_tap_keys", "incl_tap_cross_scripts", "own_spent_only"):
                        band_acc[lbl][vband][m][0] += ni
                        band_acc[lbl][vband][m][1] += si

            # Distinct program counts (exact per partition since partitions are disjoint by prog[0] >> 2!)
            d_rows = con.execute(f"""
                SELECT script_type,
                       count(DISTINCT prog) AS d_unsp,
                       count(DISTINCT prog) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h}) AS d_prim,
                       count(DISTINCT prog) FILTER (WHERE fh_own <= {h}) AS d_own
                FROM _p_joined
                WHERE height <= {h} AND (spend_h IS NULL OR spend_h > {h})
                GROUP BY 1
            """).fetchall()
            for st, du, dp, do in d_rows:
                prog_counts[lbl][st]["unspent_progs"] += int(du)
                prog_counts[lbl][st]["exposed_primary_progs"] += int(dp)
                prog_counts[lbl][st]["exposed_own_spent_progs"] += int(do)

        if (p + 1) % 16 == 0 or p == N_PARTS - 1:
            print(f"  Partition {p+1:02d}/64 complete ({time.time()-t0:.1f}s)", flush=True)

    con.close()

    # Assemble clean deterministic output JSON
    out_checkpoints = {}
    for lbl, h in CHECKPOINTS:
        by_type = {}
        tot_unsp_n = tot_unsp_s = 0
        tot_metrics = defaultdict(lambda: [0, 0])
        other_unsp_n = other_unsp_s = 0

        all_types = list(HASH_TYPES) + list(STRUCTURAL_TYPES) + list(OTHER_TYPES)
        for st in all_types:
            m_dict = acc[lbl][st]
            u_n, u_s = m_dict["unspent"]
            tot_unsp_n += u_n
            tot_unsp_s += u_s
            if st in OTHER_TYPES:
                other_unsp_n += u_n
                other_unsp_s += u_s

            entry = {
                "unspent_utxos": u_n,
                "unspent_sats": u_s,
                "unspent_btc": round(u_s / 1e8, 8),
            }
            if st in HASH_TYPES:
                entry["distinct_unspent_programs"] = prog_counts[lbl][st]["unspent_progs"]
                entry["distinct_exposed_primary_programs"] = prog_counts[lbl][st]["exposed_primary_progs"]
                entry["distinct_exposed_own_spent_programs"] = prog_counts[lbl][st]["exposed_own_spent_progs"]

            for m in (
                "primary_bip362", "primary_no_own_fallback", "incl_gt200_noninscr_tap",
                "incl_unfilt_tap_keys", "incl_tap_cross_scripts", "own_spent_only",
            ):
                mn, ms = m_dict[m]
                tot_metrics[m][0] += mn
                tot_metrics[m][1] += ms
                entry[m] = {
                    "utxos": mn,
                    "sats": ms,
                    "btc": round(ms / 1e8, 8),
                    "share_of_type": round(ms / u_s, 6) if u_s else 0.0,
                }
            if st in HASH_TYPES:
                cross_n = m_dict["primary_bip362"][0] - m_dict["own_spent_only"][0]
                cross_s = m_dict["primary_bip362"][1] - m_dict["own_spent_only"][1]
                entry["cross_type_uplift_over_own_spent"] = {
                    "utxos": cross_n,
                    "sats": cross_s,
                    "btc": round(cross_s / 1e8, 8),
                }
            if st == "p2sh":
                wn, ws = m_dict["p2sh_wrap_only"]
                cn, cs = m_dict["p2sh_cross_script_only"]
                entry["p2sh_wrap_only"] = {"utxos": wn, "sats": ws, "btc": round(ws / 1e8, 8)}
                entry["p2sh_cross_script_only"] = {"utxos": cn, "sats": cs, "btc": round(cs / 1e8, 8)}
            by_type[st] = entry

        # Combined 'other' row (nonstandard + witness_unknown + p2a) for direct duncan0k/shridlock alignment
        by_type["other_combined"] = {
            "unspent_utxos": other_unsp_n,
            "unspent_sats": other_unsp_s,
            "unspent_btc": round(other_unsp_s / 1e8, 8),
            "note": "nonstandard + witness_unknown + p2a (UNDETERMINED in BIP-362; 0% in duncan0k/shridlock exposed totals)",
        }

        totals = {
            "unspent_utxos": tot_unsp_n,
            "unspent_sats": tot_unsp_s,
            "unspent_btc": round(tot_unsp_s / 1e8, 8),
            "other_undetermined_btc": round(other_unsp_s / 1e8, 8),
        }
        for m, (mn, ms) in tot_metrics.items():
            totals[m] = {
                "utxos": mn,
                "sats": ms,
                "btc": round(ms / 1e8, 8),
                "share_of_supply": round(ms / tot_unsp_s, 6) if tot_unsp_s else 0.0,
            }
        # Fail-closed BIP-362 ceiling (EXPOSED_AT_REST + UNDETERMINED)
        fc_s = tot_metrics["primary_bip362"][1] + other_unsp_s
        totals["bip362_fail_closed_incl_undetermined"] = {
            "utxos": tot_metrics["primary_bip362"][0] + other_unsp_n,
            "sats": fc_s,
            "btc": round(fc_s / 1e8, 8),
            "share_of_supply": round(fc_s / tot_unsp_s, 6) if tot_unsp_s else 0.0,
        }

        # Exact ablation deltas vs primary_bip362
        prim_n, prim_s = tot_metrics["primary_bip362"]
        ablations = {}
        for m in ("primary_no_own_fallback", "incl_gt200_noninscr_tap", "incl_unfilt_tap_keys", "incl_tap_cross_scripts", "own_spent_only"):
            mn, ms = tot_metrics[m]
            ablations[f"delta_{m}_minus_primary"] = {
                "utxos": mn - prim_n,
                "sats": ms - prim_s,
                "btc": round((ms - prim_s) / 1e8, 8),
            }

        vbands = {}
        for vb in ("lt_1btc", "1_to_100btc", "ge_100btc"):
            un, us = band_acc[lbl][vb]["unspent"]
            pn, ps = band_acc[lbl][vb]["primary_bip362"]
            on, os_ = band_acc[lbl][vb]["own_spent_only"]
            vbands[vb] = {
                "unspent_utxos": un,
                "unspent_btc": round(us / 1e8, 8),
                "primary_bip362_utxos": pn,
                "primary_bip362_btc": round(ps / 1e8, 8),
                "primary_bip362_share": round(ps / us, 6) if us else 0.0,
                "own_spent_only_btc": round(os_ / 1e8, 8),
                "own_spent_only_share": round(os_ / us, 6) if us else 0.0,
            }

        out_checkpoints[lbl] = {
            "height": h,
            "by_type": by_type,
            "totals": totals,
            "ablations": ablations,
            "by_value_band": vbands,
        }

    # Explicit parity checks & diffs against external benchmarks
    d975 = out_checkpoints["duncan_975019"]
    duncan_diff = {}
    for st in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "multisig"):
        ours_u = d975["by_type"][st]["unspent_btc"]
        ours_e = d975["by_type"][st]["primary_bip362"]["btc"]
        ref = DUNCAN_975019_REF[st]
        duncan_diff[st] = {
            "ours_unspent_btc": round(ours_u, 2),
            "duncan_unspent_btc": ref["unspent_btc"],
            "diff_unspent_btc": round(ours_u - ref["unspent_btc"], 4),
            "ours_exposed_btc": round(ours_e, 2),
            "duncan_exposed_btc": ref["exposed_btc"],
            "diff_exposed_btc": round(ours_e - ref["exposed_btc"], 4),
        }
    duncan_diff["other"] = {
        "ours_unspent_btc": round(d975["by_type"]["other_combined"]["unspent_btc"], 2),
        "duncan_unspent_btc": DUNCAN_975019_REF["other"]["unspent_btc"],
        "diff_unspent_btc": round(d975["by_type"]["other_combined"]["unspent_btc"] - DUNCAN_975019_REF["other"]["unspent_btc"], 4),
    }
    duncan_diff["total"] = {
        "ours_unspent_btc": round(d975["totals"]["unspent_btc"], 2),
        "duncan_unspent_btc": DUNCAN_975019_REF["total"]["unspent_btc"],
        "diff_unspent_btc": round(d975["totals"]["unspent_btc"] - DUNCAN_975019_REF["total"]["unspent_btc"], 4),
        "ours_exposed_btc": round(d975["totals"]["primary_bip362"]["btc"], 2),
        "duncan_exposed_btc": DUNCAN_975019_REF["total"]["exposed_btc"],
        "diff_exposed_btc": round(d975["totals"]["primary_bip362"]["btc"] - DUNCAN_975019_REF["total"]["exposed_btc"], 4),
    }

    s978 = out_checkpoints["shridlock_978760"]
    shridlock_diff = {}
    for st in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "multisig"):
        ours_prim = s978["by_type"][st]["primary_bip362"]["btc"]
        ours_own = s978["by_type"][st]["own_spent_only"]["btc"]
        ref_e = SHRIDLOCK_978760_REF[st]["exposed_btc"]
        shridlock_diff[st] = {
            "ours_key_level_btc": round(ours_prim, 2),
            "ours_own_spent_btc": round(ours_own, 2),
            "shridlock_btc": ref_e,
            "diff_own_minus_shridlock": round(ours_own - ref_e, 2),
            "diff_keylevel_minus_shridlock": round(ours_prim - ref_e, 2),
        }
    shridlock_diff["total"] = {
        "ours_unspent_btc": round(s978["totals"]["unspent_btc"], 2),
        "shridlock_unspent_btc": SHRIDLOCK_978760_REF["total"]["unspent_btc"],
        "ours_key_level_btc": round(s978["totals"]["primary_bip362"]["btc"], 2),
        "ours_own_spent_btc": round(s978["totals"]["own_spent_only"]["btc"], 2),
        "shridlock_exposed_btc": SHRIDLOCK_978760_REF["total"]["exposed_btc"],
    }

    # Assertions
    p07_whale_share = out_checkpoints["p07_sec_977301"]["by_value_band"]["ge_100btc"]["primary_bip362_share"]
    assert p07_whale_share >= 0.3589, f"Key-rotation / SEC whale bound failed: {p07_whale_share:.6f} < 0.3589"
    p2pk_delta_975_978 = round(
        d975["by_type"]["p2pk"]["unspent_btc"] - s978["by_type"]["p2pk"]["unspent_btc"], 8
    )

    result = {
        "stage": "06_crosscheck",
        "first_reveal_pins": fr_manifest["pins"],
        "first_reveal_counts": fr_manifest["phase4"],
        "checkpoints": out_checkpoints,
        "comparisons": {
            "duncan_975019": duncan_diff,
            "shridlock_978760": shridlock_diff,
            "p2pk_net_decrease_975019_to_978760_btc": p2pk_delta_975_978,
            "p07_sec_977301_whale_ge100_share": p07_whale_share,
            "p07_sec_977301_whale_bound_ge_3589_pass": True,
        },
        "elapsed_s": round(time.time() - t0, 1),
    }

    out_path = config.DATA_DIR / "stage06_crosscheck.json"
    out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    sha = hashlib.sha256(out_path.read_bytes()).hexdigest()[:16]
    print(f"\nWrote {out_path} (sha256={sha}) in {result['elapsed_s']}s\n", flush=True)

    # Pretty-print 975,019 comparison table
    print("=== BLOCK 975,019: OUR KEY-LEVEL vs DUNCAN0K (DELVING #3088) ===")
    print(f"{'Type':10s} | {'Ours Unsp':>13s} | {'Dunc Unsp':>13s} | {'Ours Exp':>12s} | {'Dunc Exp':>12s} | {'Diff Exp':>10s}")
    for st in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "multisig", "total"):
        r = duncan_diff[st]
        print(
            f"{st:10s} | {r['ours_unspent_btc']:13,.2f} | {r['duncan_unspent_btc']:13,.2f} | "
            f"{r['ours_exposed_btc']:12,.2f} | {r['duncan_exposed_btc']:12,.2f} | {r['diff_exposed_btc']:+10,.2f}"
        )
    print(f"{'other':10s} | {duncan_diff['other']['ours_unspent_btc']:13,.2f} | {duncan_diff['other']['duncan_unspent_btc']:13,.2f}")

    print("\n=== BLOCK 978,760: OUR KEY-LEVEL & OWN-SPENT vs SHRIDLOCK (DELVING #3088) ===")
    print(f"{'Type':10s} | {'Ours KeyLvl':>12s} | {'Ours OwnSp':>12s} | {'Shridlock':>12s} | {'Own-Shrid':>10s} | {'Key-Shrid':>10s}")
    for st in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "multisig"):
        r = shridlock_diff[st]
        print(
            f"{st:10s} | {r['ours_key_level_btc']:12,.2f} | {r['ours_own_spent_btc']:12,.2f} | "
            f"{r['shridlock_btc']:12,.2f} | {r['diff_own_minus_shridlock']:+10,.2f} | {r['diff_keylevel_minus_shridlock']:+10,.2f}"
        )
    print(f"\nP2PK 975019->978760 net delta: {p2pk_delta_975_978:,.8f} BTC")
    print(f"977301 whale (>=100 BTC) primary exposed share: {p07_whale_share*100:.4f}% (SEC bound >= 35.89%: PASS)")
    print("975019 ablations:", json.dumps(d975["ablations"], indent=2))


if __name__ == "__main__":
    main()
