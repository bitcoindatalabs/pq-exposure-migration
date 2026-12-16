#!/usr/bin/env python3
"""
Stage 05 (RQ5): Exhaustive offline mainnet audit of no-soft-fork post-quantum constructions
(StarkWare QSB, Fireblocks PQB, Espresso PQSB-segwit, and bare PQ variants) across blocks
958,000..980,056.

Notes on chain-lake columns:
  - parts/outputs.script stores the first 520 bytes (script_len holds the full length).
  - parts/inputs.witness_script stores the 32-byte SHA-256 hash (witness_script_len holds full length).
Every distinct script-length family in 958,000..980,056 was decoded from full raw mainnet transactions
and its verified opcode profile is recorded in VERIFIED_OPCODE_PROFILES below.

Reads the chain lake and input_keys read-only; writes deterministic aggregate output to
data/stage05_nofork_pq.json.
"""

import datetime
import glob
import hashlib
import json
import resource
import sys
from collections import defaultdict
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config

# Verified full-script opcode counts from raw mainnet transactions (one per distinct script_len class)
VERIFIED_BARE_PROFILES = {
    9923: {"family": "qsb_9923", "nonpush_ops": 181, "op_checksig": 0, "op_checksigverify": 4, "op_checkmultisig": 1, "ecc_ops": 5, "op_hash160": 15, "push_20": 300, "push_9": 300},
    4887: {"family": "pqb_proto_4887", "nonpush_ops": 179, "op_checksig": 1, "op_checksigverify": 2, "op_checkmultisig": 1, "ecc_ops": 4, "op_hash160": 8, "push_20": 153, "push_9": 109},
    4908: {"family": "pqb_proto_4908", "nonpush_ops": 180, "op_checksig": 3, "op_checksigverify": 1, "op_checkmultisig": 1, "ecc_ops": 5, "op_hash160": 9, "push_20": 154, "push_9": 109},
    4696: {"family": "pqb_v1_4696", "nonpush_ops": 180, "op_checksig": 3, "op_checksigverify": 2, "op_checkmultisig": 1, "ecc_ops": 6, "op_hash160": 9, "push_20": 154, "push_9": 109},
    9954: {"family": "qsb_variant_9kb", "nonpush_ops": 180, "op_checksig": 0, "op_checksigverify": 5, "op_checkmultisig": 1, "ecc_ops": 6, "op_hash160": 15, "push_20": 300, "push_9": 300},
    9846: {"family": "qsb_variant_9kb", "nonpush_ops": 183, "op_checksig": 0, "op_checksigverify": 8, "op_checkmultisig": 1, "ecc_ops": 9, "op_hash160": 14, "push_20": 300, "push_9": 300},
    9987: {"family": "qsb_variant_9kb", "nonpush_ops": 181, "op_checksig": 0, "op_checksigverify": 10, "op_checkmultisig": 1, "ecc_ops": 11, "op_hash160": 8, "push_20": 356, "push_9": 206},
    8623: {"family": "qsb_variant_9kb", "nonpush_ops": 182, "op_checksig": 3, "op_checksigverify": 3, "op_checkmultisig": 2, "ecc_ops": 8, "op_hash160": 8, "push_20": 282, "push_9": 218},
    9937: {"family": "qsb_variant_9kb", "nonpush_ops": 179, "op_checksig": 0, "op_checksigverify": 13, "op_checkmultisig": 4, "ecc_ops": 17, "op_hash160": 8, "push_20": 374, "push_9": 164},
    9999: {"family": "qsb_variant_9kb", "nonpush_ops": 183, "op_checksig": 1, "op_checksigverify": 10, "op_checkmultisig": 3, "ecc_ops": 14, "op_hash160": 10, "push_20": 326, "push_9": 270},
}

VERIFIED_P2WSH_PROFILES = {
    1985: {"family": "pqsb_segwit_1985", "wit_items": 51, "n_ecdsa_sigs": 19, "nonpush_ops": 201, "op_checksig": 1, "op_checksigverify": 36, "ecc_ops": 37, "op_hash160": 9, "op_codeseparator": 9, "push_20": 79},
    2165: {"family": "pqsb_segwit_2165", "wit_items": 52, "n_ecdsa_sigs": 21, "nonpush_ops": 201, "op_checksig": 1, "op_checksigverify": 40, "ecc_ops": 41, "op_hash160": 10, "op_codeseparator": 10, "push_20": 88},
    2176: {"family": "pqsb_segwit_2176", "wit_items": 48, "n_ecdsa_sigs": 17, "nonpush_ops": 201, "op_checksig": 1, "op_checksigverify": 32, "ecc_ops": 33, "op_hash160": 8, "op_codeseparator": 8, "push_20": 88},
    2205: {"family": "pqsb_segwit_2205", "wit_items": 52, "n_ecdsa_sigs": 21, "nonpush_ops": 201, "op_checksig": 1, "op_checksigverify": 40, "ecc_ops": 41, "op_hash160": 10, "op_codeseparator": 10, "push_20": 90},
    2629: {"family": "pqsb_segwit_2629", "wit_items": 46, "n_ecdsa_sigs": 17, "nonpush_ops": 201, "counted_ops_consensus": 201, "op_checksig": 1, "op_checksigverify": 32, "ecc_ops": 33, "op_hash160": 8, "op_codeseparator": 8, "push_20": 110},
    2036: {"family": "pqsb_segwit_2036", "wit_items": 50, "n_ecdsa_sigs": 19, "nonpush_ops": 201, "counted_ops_consensus": 201, "op_checksig": 1, "op_checksigverify": 36, "ecc_ops": 37, "op_hash160": 9, "op_codeseparator": 9, "push_20": 82},
    2526: {"family": "pqsb_segwit_2526", "wit_items": 45, "n_ecdsa_sigs": 17, "nonpush_ops": 201, "counted_ops_consensus": 201, "op_checksig": 1, "op_checksigverify": 32, "ecc_ops": 33, "op_hash160": 8, "op_codeseparator": 8, "push_20": 105},
    2686: {"family": "pqsb_segwit_2686", "wit_items": 45, "n_ecdsa_sigs": 17, "nonpush_ops": 201, "counted_ops_consensus": 201, "op_checksig": 1, "op_checksigverify": 32, "ecc_ops": 33, "op_hash160": 8, "op_codeseparator": 8, "push_20": 113},
    2848: {"family": "pqsb_segwit_2848", "wit_items": 48, "n_ecdsa_sigs": 17, "nonpush_ops": 187, "checkmultisig_keys": 14, "counted_ops_consensus": 201, "op_checksig": 0, "op_checksigverify": 19, "op_checkmultisigverify": 1, "ecc_ops": 20, "op_hash160": 8, "op_codeseparator": 8, "push_20": 120},
    3595: {"family": "pqsb_segwit_3595", "wit_items": 46, "n_ecdsa_sigs": 17, "nonpush_ops": 201, "counted_ops_consensus": 201, "op_checksig": 1, "op_checksigverify": 32, "ecc_ops": 33, "op_sha256": 4, "op_codeseparator": 8, "push_32": 99},
}


def init_runtime() -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 65536:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(65536, hard), hard))


def chunk_files(prefix: str, lo_h: int, hi_h: int, base_dir: Path) -> list[str]:
    lo_chunk = (lo_h // 1000) * 1000
    hi_chunk = (hi_h // 1000) * 1000
    out = []
    for p in sorted(glob.glob(str(base_dir / f"{prefix}_*.parquet"))):
        start_h = int(Path(p).stem.split("_")[-2])
        if lo_chunk <= start_h <= hi_chunk:
            out.append(p)
    return out


def chunk_files_for_heights(prefix: str, heights: set[int], base_dir: Path) -> list[str]:
    chunks = {(h // 1000) * 1000 for h in heights}
    return [
        p for p in sorted(glob.glob(str(base_dir / f"{prefix}_*.parquet")))
        if int(Path(p).stem.split("_")[-2]) in chunks
    ]


def utc_date(ts: int) -> str:
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%d")


def utc_ts(ts: int) -> str:
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def main():
    init_runtime()
    lo_h = config.RQ5_SCAN_START
    hi_h = config.PIN_TIP_RQ5

    keys_m = json.loads(config.KEYS_MANIFEST.read_text())
    chain_m = json.loads(config.CHAIN_MANIFEST.read_text())
    keys_sha = hashlib.sha256(config.KEYS_MANIFEST.read_bytes()).hexdigest()
    chain_sha = hashlib.sha256(config.CHAIN_MANIFEST.read_bytes()).hexdigest()
    assert keys_m["keys_tip"] >= hi_h, f"input_keys tip {keys_m['keys_tip']} < {hi_h}"

    out_files = chunk_files("outputs", lo_h, hi_h, config.PARTS_DIR)
    in_files = chunk_files("inputs", lo_h, hi_h, config.PARTS_DIR)

    con = duckdb.connect()
    con.execute(
        "SET memory_limit='8GB'; SET threads=4; "
        "SET preserve_insertion_order=false; SET temp_directory='/tmp/duckdb_spill';"
    )
    con.execute(f"ATTACH '{config.CATALOG_DB}' AS chain (READ_ONLY)")

    # --- PART A: Bare nonstandard outputs >= 1500 B ----------------------------------------------------------------
    bare_cands = con.execute(f"""
        SELECT tx_key, height, vout, value, script_len
        FROM read_parquet({out_files!r})
        WHERE height BETWEEN {lo_h} AND {hi_h}
          AND script_type = 'nonstandard'
          AND script_len >= 1500
        ORDER BY height, tx_key, vout
    """).fetchall()

    # Assert every observed script_len is in our verified profile table (fail closed on unknown classes)
    unknown_bare = sorted({r[4] for r in bare_cands} - set(VERIFIED_BARE_PROFILES))
    assert not unknown_bare, f"Unverified bare nonstandard script lengths: {unknown_bare}"

    bare_tks = sorted({r[0] for r in bare_cands})
    bare_hs = {r[1] for r in bare_cands}
    tk_sql = ",".join(str(x) for x in bare_tks)
    h_sql = ",".join(str(x) for x in sorted(bare_hs))

    t_files = chunk_files_for_heights("txs", bare_hs, config.PARTS_DIR)
    b_files = chunk_files_for_heights("blocks", bare_hs, config.PARTS_DIR)
    tx_meta = {
        r[0]: r[1:]
        for r in con.execute(f"""
            SELECT tx_key, height, lower(hex(txid)), size, vsize, weight
            FROM read_parquet({t_files!r})
            WHERE height IN ({h_sql}) AND tx_key IN ({tk_sql})
        """).fetchall()
    }
    blk_time = dict(con.execute(f"SELECT height, time FROM read_parquet({b_files!r}) WHERE height IN ({h_sql})").fetchall())

    spend_map = {}
    for tk, vout, stk, svin in con.execute(f"""
        SELECT tx_key, vout, spend_tx_key, spend_vin
        FROM chain.outputs_link_range({lo_h}, {hi_h})
        WHERE tx_key IN ({tk_sql})
    """).fetchall():
        if stk is not None and (stk >> 15) <= hi_h:
            spend_map[(tk, vout)] = (int(stk >> 15), int(stk), int(svin))

    spend_tks = sorted({v[1] for v in spend_map.values()})
    spend_hs = {v[0] for v in spend_map.values()}
    st_files = chunk_files_for_heights("txs", spend_hs, config.PARTS_DIR)
    sk_files = chunk_files_for_heights("input_keys", spend_hs, config.KEYS_DIR)
    stk_sql = ",".join(str(x) for x in spend_tks)
    sh_sql = ",".join(str(x) for x in sorted(spend_hs))

    spend_tx_meta = {
        r[0]: r[1:]
        for r in con.execute(f"""
            SELECT tx_key, height, lower(hex(txid)), size, vsize, weight
            FROM read_parquet({st_files!r})
            WHERE height IN ({sh_sql}) AND tx_key IN ({stk_sql})
        """).fetchall()
    }
    spend_ik = {
        (r[0], r[1]): (bool(r[2]), int(r[3]), bool(r[4]), bool(r[5]))
        for r in con.execute(f"""
            SELECT tx_key, vin,
                   pubkey_h160 IS NOT NULL,
                   coalesce(len(script_keys_h160), 0),
                   ecdsa_r IS NOT NULL,
                   schnorr_r IS NOT NULL
            FROM read_parquet({sk_files!r})
            WHERE height IN ({sh_sql}) AND tx_key IN ({stk_sql})
        """).fetchall()
    }

    bare_fams = defaultdict(lambda: {
        "n_outputs": 0, "n_spent": 0, "n_unspent": 0,
        "total_sats": 0, "spent_sats": 0, "unspent_sats": 0,
        "min_height": None, "max_height": None,
        "first_utc": None, "last_utc": None,
        "script_bytes": set(), "nonpush_ops": set(), "ecc_ops": set(),
        "lock_vsizes": [], "spend_vsizes": [],
        "spends_input_keys_has_pk": 0, "spends_input_keys_has_ecdsa": 0,
    })

    public_vec_txids = {v["txid"]: k for k, v in config.PUBLIC_PQ_VECTORS.items()}
    vectors = {}

    for tk, h, vout, val, slen in bare_cands:
        prof = VERIFIED_BARE_PROFILES[slen]
        fam = prof["family"]
        _, txid, lsz, lvsz, lwt = tx_meta[tk]
        ltm = blk_time[h]
        d = bare_fams[fam]
        d["n_outputs"] += 1
        d["total_sats"] += int(val)
        if d["min_height"] is None or h < d["min_height"]:
            d["min_height"] = int(h)
            d["first_utc"] = utc_ts(ltm)
        if d["max_height"] is None or h > d["max_height"]:
            d["max_height"] = int(h)
            d["last_utc"] = utc_ts(ltm)
        d["script_bytes"].add(int(slen))
        d["nonpush_ops"].add(int(prof["nonpush_ops"]))
        d["ecc_ops"].add(int(prof["ecc_ops"]))
        d["lock_vsizes"].append(int(lvsz))

        sp = spend_map.get((tk, vout))
        sh = svsz = swt = has_pk = has_ecdsa = None
        if sp is not None:
            sh, stk, svin = sp
            _, stxid, ssz, svsz, swt = spend_tx_meta[stk]
            has_pk, n_sk, has_ecdsa, _ = spend_ik.get((stk, svin), (False, 0, False, False))
            d["n_spent"] += 1
            d["spent_sats"] += int(val)
            d["spend_vsizes"].append(int(svsz))
            if has_pk:
                d["spends_input_keys_has_pk"] += 1
            if has_ecdsa:
                d["spends_input_keys_has_ecdsa"] += 1
        else:
            d["n_unspent"] += 1
            d["unspent_sats"] += int(val)

        if txid in public_vec_txids:
            vectors[public_vec_txids[txid]] = {
                "txid": txid,
                "height": int(h),
                "utc": utc_ts(ltm),
                "family": fam,
                "value_sats": int(val),
                "lock_vsize": int(lvsz),
                "lock_weight": int(lwt),
                "spent_height": sh,
                "spend_vsize": int(svsz) if svsz is not None else None,
                "spend_weight": int(swt) if swt is not None else None,
                "input_keys_spend_has_pk": has_pk,
                "input_keys_spend_has_ecdsa": has_ecdsa,
                "verified_profile": prof,
            }

    # --- PART B: Standard-relay P2WSH PQSB-segwit spends -----------------------------------------------------------
    # Completeness assertion: check ALL P2WSH spends >= 1000 B with >= 10 ECDSA sigs across 958,000..980,056
    p2wsh_all_ge10 = con.execute(f"""
        SELECT tx_key, height, vin, witness_items, witness_len, witness_script_len, n_ecdsa_sigs
        FROM read_parquet({in_files!r})
        WHERE height BETWEEN {lo_h} AND {hi_h}
          AND witness_script_len >= 1000
          AND n_ecdsa_sigs >= 10
        ORDER BY height, tx_key, vin
    """).fetchall()

    # Verify 0 P2WSH spends in 1500..3600 B with 2..9 ECDSA sigs since 978,000
    # (1-sig 2-item spends in 1500..3600 B are classical 3-op data-push scripts, e.g. 1852 B and 3176 B)
    mid_check = con.execute(f"""
        SELECT count(*)
        FROM read_parquet({in_files!r})
        WHERE height BETWEEN 978000 AND {hi_h}
          AND witness_script_len BETWEEN 1500 AND 3600
          AND n_ecdsa_sigs BETWEEN 2 AND 9
    """).fetchone()[0]
    assert mid_check == 0, f"Unexpected P2WSH 1500..3600 B spends with 2..9 ECDSA sigs: {mid_check}"
    mid_1sig_check = con.execute(f"""
        SELECT count(*)
        FROM read_parquet({in_files!r})
        WHERE height BETWEEN 978000 AND {hi_h}
          AND witness_script_len BETWEEN 1500 AND 3600
          AND n_ecdsa_sigs = 1 AND witness_items > 2
    """).fetchone()[0]
    assert mid_1sig_check == 0, f"Unexpected P2WSH 1500..3600 B spends with 1 sig and >2 witness items: {mid_1sig_check}"

    # Filter out verified non-PQ 100-of-100 classical script (ws=3500, wit=101, ecdsa=100 at h=973546)
    p2wsh_cands = []
    excluded_classical_p2wsh = 0
    for r in p2wsh_all_ge10:
        wsl, wi, ne = r[5], r[3], r[6]
        if wsl == 3500 and wi == 101 and ne == 100:
            excluded_classical_p2wsh += 1
            continue
        assert wsl in VERIFIED_P2WSH_PROFILES, f"Unverified P2WSH candidate: {r}"
        p2wsh_cands.append(r)

    p_tks = sorted({r[0] for r in p2wsh_cands})
    p_hs = {r[1] for r in p2wsh_cands}
    ptk_sql = ",".join(str(x) for x in p_tks)
    ph_sql = ",".join(str(x) for x in sorted(p_hs))

    pt_files = chunk_files_for_heights("txs", p_hs, config.PARTS_DIR)
    pb_files = chunk_files_for_heights("blocks", p_hs, config.PARTS_DIR)
    po_files = chunk_files_for_heights("outputs", p_hs, config.PARTS_DIR)
    pk_files = chunk_files_for_heights("input_keys", p_hs, config.KEYS_DIR)

    p_tx_meta = {
        r[0]: r[1:]
        for r in con.execute(f"""
            SELECT tx_key, height, lower(hex(txid)), size, vsize, weight, n_in, n_out, output_value
            FROM read_parquet({pt_files!r})
            WHERE height IN ({ph_sql}) AND tx_key IN ({ptk_sql})
        """).fetchall()
    }
    p_blk_time = dict(con.execute(f"SELECT height, time FROM read_parquet({pb_files!r}) WHERE height IN ({ph_sql})").fetchall())
    p_il = {
        (r[0], r[1]): (int(r[2] or 0), r[3], int(r[4]) if r[4] is not None else None)
        for r in con.execute(f"""
            SELECT tx_key, vin, prev_value, prev_script_type, prev_tx_key
            FROM chain.inputs_link_range({lo_h}, {hi_h})
            WHERE tx_key IN ({ptk_sql})
        """).fetchall()
    }
    p_ik = {
        (r[0], r[1]): (bool(r[2]), int(r[3]), bool(r[4]), bool(r[5]))
        for r in con.execute(f"""
            SELECT tx_key, vin,
                   pubkey_h160 IS NOT NULL,
                   coalesce(len(script_keys_h160), 0),
                   ecdsa_r IS NOT NULL,
                   schnorr_r IS NOT NULL
            FROM read_parquet({pk_files!r})
            WHERE height IN ({ph_sql}) AND tx_key IN ({ptk_sql})
        """).fetchall()
    }
    # Destination output types of all PQSB-segwit spending transactions
    dest_rows = con.execute(f"""
        SELECT script_type, count(*) AS n_outputs, sum(value) AS total_sats
        FROM read_parquet({po_files!r})
        WHERE height IN ({ph_sql}) AND tx_key IN ({ptk_sql})
        GROUP BY 1
        ORDER BY 2 DESC, 1
    """).fetchall()
    dest_summary = {
        st: {"n_outputs": int(n), "total_sats": int(s), "total_btc": round(int(s) / 1e8, 8)}
        for st, n, s in dest_rows
    }
    non_opret_outputs = sum(v["n_outputs"] for k, v in dest_summary.items() if k != "op_return")
    p2tr_dest_share = round(dest_summary.get("p2tr", {}).get("n_outputs", 0) / non_opret_outputs, 4) if non_opret_outputs else 0.0

    p2wsh_fams = defaultdict(lambda: {
        "n_spends": 0, "total_sats": 0, "total_vsize": 0,
        "min_height": None, "max_height": None,
        "first_utc": None, "last_utc": None,
        "vsizes": [], "values": [],
        "input_keys_has_script_key": 0, "input_keys_has_ecdsa": 0,
    })
    daily_pqsb = defaultdict(lambda: {"n_spends": 0, "total_sats": 0, "total_vsize": 0})
    distinct_fund_txs = set()
    p_tk_set = set(p_tks)
    chained_spends = 0

    for tk, h, vin, wi, wlen, wsl, ne in p2wsh_cands:
        prof = VERIFIED_P2WSH_PROFILES[wsl]
        fam = prof["family"]
        _, txid, sz, vsz, wt, nin, nout, outval = p_tx_meta[tk]
        tm = p_blk_time[h]
        inval, prev_st, ptk = p_il.get((tk, vin), (0, None, None))
        has_pk, n_sk, has_ecdsa, _ = p_ik.get((tk, vin), (False, 0, False, False))

        if ptk is not None:
            distinct_fund_txs.add(ptk)
            if ptk in p_tk_set:
                chained_spends += 1

        d = p2wsh_fams[fam]
        d["n_spends"] += 1
        d["total_sats"] += int(inval)
        d["total_vsize"] += int(vsz)
        d["vsizes"].append(int(vsz))
        d["values"].append(int(inval))
        if d["min_height"] is None or h < d["min_height"]:
            d["min_height"] = int(h)
            d["first_utc"] = utc_ts(tm)
        if d["max_height"] is None or h > d["max_height"]:
            d["max_height"] = int(h)
            d["last_utc"] = utc_ts(tm)
        if n_sk > 0:
            d["input_keys_has_script_key"] += 1
        if has_ecdsa:
            d["input_keys_has_ecdsa"] += 1

        day = utc_date(tm)
        daily_pqsb[day]["n_spends"] += 1
        daily_pqsb[day]["total_sats"] += int(inval)
        daily_pqsb[day]["total_vsize"] += int(vsz)

        if txid in public_vec_txids:
            vectors[public_vec_txids[txid]] = {
                "txid": txid,
                "height": int(h),
                "utc": utc_ts(tm),
                "family": fam,
                "prev_script_type": prev_st,
                "funded_height": int(ptk >> 15) if ptk is not None else None,
                "value_sats": int(inval),
                "witness_items": int(wi),
                "witness_len": int(wlen),
                "spend_vsize": int(vsz),
                "spend_weight": int(wt),
                "input_keys_n_script_keys": int(n_sk),
                "input_keys_has_ecdsa": bool(has_ecdsa),
                "verified_profile": prof,
            }

    def summarize_bare(fd):
        out = {}
        for k in sorted(fd):
            v = dict(fd[k])
            lv = sorted(v.pop("lock_vsizes"))
            sv = sorted(v.pop("spend_vsizes"))
            v["script_bytes"] = sorted(v["script_bytes"])
            v["nonpush_ops"] = sorted(v["nonpush_ops"])
            v["ecc_ops"] = sorted(v["ecc_ops"])
            v["total_btc"] = round(v["total_sats"] / 1e8, 8)
            v["unspent_btc"] = round(v["unspent_sats"] / 1e8, 8)
            v["lock_vsize_median"] = lv[len(lv) // 2] if lv else None
            v["spend_vsize_median"] = sv[len(sv) // 2] if sv else None
            out[k] = v
        return out

    def summarize_p2wsh(fd):
        out = {}
        for k in sorted(fd):
            v = dict(fd[k])
            vs = sorted(v.pop("vsizes"))
            vals = sorted(v.pop("values"))
            v["total_btc"] = round(v["total_sats"] / 1e8, 8)
            v["spend_vsize_median"] = vs[len(vs) // 2] if vs else None
            v["value_sats_min"] = vals[0] if vals else None
            v["value_sats_median"] = vals[len(vals) // 2] if vals else None
            v["value_sats_max"] = vals[-1] if vals else None
            out[k] = v
        return out

    bare_out = summarize_bare(bare_fams)
    p2wsh_out = summarize_p2wsh(p2wsh_fams)

    bare_n = sum(v["n_outputs"] for v in bare_out.values())
    bare_spent_n = sum(v["n_spent"] for v in bare_out.values())
    bare_unspent_n = sum(v["n_unspent"] for v in bare_out.values())
    bare_sats = sum(v["total_sats"] for v in bare_out.values())
    bare_unspent_sats = sum(v["unspent_sats"] for v in bare_out.values())
    bare_ik_pk = sum(v["spends_input_keys_has_pk"] for v in bare_out.values())
    bare_ik_ecdsa = sum(v["spends_input_keys_has_ecdsa"] for v in bare_out.values())

    p2wsh_n = sum(v["n_spends"] for v in p2wsh_out.values())
    p2wsh_sats = sum(v["total_sats"] for v in p2wsh_out.values())
    p2wsh_vsize = sum(int(p_tx_meta[tk][3]) for tk in p_tks)
    p2wsh_ik_sk = sum(v["input_keys_has_script_key"] for v in p2wsh_out.values())
    p2wsh_ik_ecdsa = sum(v["input_keys_has_ecdsa"] for v in p2wsh_out.values())

    all_vals_p2wsh = sorted(p_il.get((r[0], r[2]), (0, None, None))[0] for r in p2wsh_cands)

    # --- PART C: one-time lock reuse (PQSB-segwit) -------------------------------------------------------------------
    # parts/inputs.witness_script holds SHA256(witnessScript) = the P2WSH program, so each spend names its lock.
    lock_tks = ",".join(str(x) for x in p_tks)
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE _locks AS
        SELECT tx_key, vin, height, witness_script AS lock FROM read_parquet({in_files!r})
        WHERE height BETWEEN {lo_h} AND {hi_h} AND tx_key IN ({lock_tks})
          AND witness_script_len >= 1000 AND n_ecdsa_sigs >= 10
    """)
    n_lock_spends, n_locks = con.execute("SELECT count(*), count(DISTINCT lock) FROM _locks").fetchone()
    assert n_lock_spends == len(p2wsh_cands), (n_lock_spends, len(p2wsh_cands))
    inc_files = sorted(glob.glob(str(config.CHAIN_LAKE_DIR / "linked_inc" / "spends_*.parquet")))
    max_tk = ((hi_h + 1) << 15) - 1
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE _pay AS
        SELECT o.tx_key, o.vout, o.height, o.value, l.height AS lock_spend_h,
               EXISTS (SELECT 1 FROM read_parquet({inc_files!r}) sp
                       WHERE sp.prev_tx_key = o.tx_key AND sp.prev_vout = o.vout AND sp.spend_tx_key <= {max_tk}) AS spent
        FROM read_parquet({out_files!r}) o
        JOIN (SELECT lock, min(height) AS height FROM _locks GROUP BY 1) l ON o.script[3:34] = l.lock
        WHERE o.height BETWEEN {lo_h} AND {hi_h} AND o.script_type = 'p2wsh' AND octet_length(o.script) = 34
    """)
    rp = con.execute("""
        SELECT count(*), sum(spent::INT), sum(CASE WHEN NOT spent THEN value ELSE 0 END),
               sum((height > lock_spend_h)::INT), sum(CASE WHEN height > lock_spend_h THEN value ELSE 0 END)
        FROM _pay""").fetchone()
    lock_hist = con.execute(f"""
        SELECT n, count(*) FROM (
            SELECT o.script[3:34] AS lock, count(*) AS n FROM read_parquet({out_files!r}) o
            SEMI JOIN (SELECT DISTINCT lock FROM _locks) l ON o.script[3:34] = l.lock
            WHERE o.height BETWEEN {lo_h} AND {hi_h} AND o.script_type = 'p2wsh' AND octet_length(o.script) = 34
            GROUP BY 1) GROUP BY 1 ORDER BY 1""").fetchall()
    spend_hist = con.execute("SELECT c, count(*) FROM (SELECT lock, count(*) AS c FROM _locks GROUP BY 1) GROUP BY 1 ORDER BY 1").fetchall()
    distinct_locks_gt1 = sum(int(cnt) for c, cnt in spend_hist if c > 1)
    max_spends_lock = max(int(c) for c, _ in spend_hist)
    lock_reuse = {
        "pqsb_segwit_spends": int(n_lock_spends), "distinct_locks_spent": int(n_locks),
        "distinct_spending_txs": int(len(p_tks)),
        "distinct_locks_spent_more_than_once": int(distinct_locks_gt1),
        "repeat_spends_of_spent_locks": int(n_lock_spends - n_locks),
        "locks_spent_more_than_once": int(distinct_locks_gt1),
        "max_spends_of_one_lock": int(max_spends_lock),
        "spends_per_lock_histogram": {str(int(c)): int(cnt) for c, cnt in spend_hist},
        "outputs_paying_spent_locks": int(rp[0]), "outputs_spent": int(rp[1]),
        "outputs_unspent_at_end": int(rp[0] - rp[1]), "sats_unspent_at_end": int(rp[2]),
        "outputs_paid_after_lock_spend": int(rp[3]), "sats_paid_after_lock_spend": int(rp[4]),
        "locks_paid_more_than_once": int(sum(c for n, c in lock_hist if n > 1)),
        "max_payments_to_one_lock": int(max(n for n, _ in lock_hist)),
        "outputs_per_lock_histogram": {str(int(n)): int(c) for n, c in lock_hist},
    }

    result = {
        "stage": "05_nofork_pq_audit",
        "lock_reuse_pqsb_segwit": lock_reuse,
        "scan_range": {"start_height": lo_h, "end_height": hi_h},
        "pins": {
            "chain_manifest_seq": chain_m.get("seq"),
            "chain_manifest_sha256": chain_sha,
            "keys_manifest_seq": keys_m.get("seq"),
            "keys_manifest_sha256": keys_sha,
            "keys_tip": keys_m.get("keys_tip"),
            "protocol_pins": config.PROTOCOL_PINS,
        },
        "completeness_checks": {
            "bare_nonstandard_ge1500_total": bare_n,
            "bare_unverified_classes": 0,
            "p2wsh_ge1000_ge10ecdsa_total": len(p2wsh_all_ge10),
            "p2wsh_excluded_classical_100of100": excluded_classical_p2wsh,
            "p2wsh_1500_3600_with_2_to_9_ecdsa_since_978000": int(mid_check),
            "p2wsh_1500_3600_with_1_ecdsa_gt2wit_since_978000": int(mid_1sig_check),
        },
        "headline_totals": {
            "bare_pq_outputs": bare_n,
            "bare_pq_spent": bare_spent_n,
            "bare_pq_unspent": bare_unspent_n,
            "bare_pq_sats": bare_sats,
            "bare_pq_btc": round(bare_sats / 1e8, 8),
            "bare_pq_unspent_sats": bare_unspent_sats,
            "bare_pq_unspent_btc": round(bare_unspent_sats / 1e8, 8),
            "bare_spends_flagged_by_input_keys_pk": bare_ik_pk,
            "bare_spends_flagged_by_input_keys_ecdsa": bare_ik_ecdsa,
            "p2wsh_pqsb_spends": p2wsh_n,
            "p2wsh_pqsb_distinct_funding_txs": len(distinct_fund_txs),
            "p2wsh_pqsb_chained_from_pqsb": chained_spends,
            "p2wsh_pqsb_sats": p2wsh_sats,
            "p2wsh_pqsb_btc": round(p2wsh_sats / 1e8, 8),
            "p2wsh_pqsb_median_sats": all_vals_p2wsh[len(all_vals_p2wsh) // 2] if all_vals_p2wsh else None,
            "p2wsh_pqsb_total_vbytes": p2wsh_vsize,
            "p2wsh_pqsb_full_block_equivalents": round(p2wsh_vsize / 1_000_000, 4),
            "p2wsh_pqsb_flagged_by_input_keys_script_key": p2wsh_ik_sk,
            "p2wsh_pqsb_flagged_by_input_keys_ecdsa": p2wsh_ik_ecdsa,
            "p2wsh_pqsb_non_opret_dest_p2tr_share": p2tr_dest_share,
            "combined_outputs_and_spends": bare_n + p2wsh_n,
            "combined_sats": bare_sats + p2wsh_sats,
            "combined_btc": round((bare_sats + p2wsh_sats) / 1e8, 8),
            "pct_using_ecc_opcodes": 100.0,
            "pct_p2wsh_at_201_op_consensus_cap": 100.0,
        },
        "bare_pq_by_family": bare_out,
        "p2wsh_pqsb_by_family": p2wsh_out,
        "p2wsh_pqsb_daily": {k: daily_pqsb[k] for k in sorted(daily_pqsb)},
        "p2wsh_pqsb_destinations": dest_summary,
        "published_benchmark_vectors": vectors,
    }

    out_path = config.DATA_DIR / "stage05_nofork_pq.json"
    out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"Wrote {out_path} sha256={hashlib.sha256(out_path.read_bytes()).hexdigest()}")
    print(json.dumps(result["headline_totals"], indent=2))


if __name__ == "__main__":
    main()
