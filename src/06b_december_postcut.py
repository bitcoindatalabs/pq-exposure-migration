#!/usr/bin/env python3
"""
Stage 06b: Exact key-level post-cut observation (1-13 December 2026, blocks 978,256..980,056).

Descriptive post-cut measurement kept strictly separate from the pre-registered Nov 30, 2026
(block 978,255) primary series and milestone event study. Extends the frozen 64-partitioned
first-reveal tables (data/work/first_reveal/, 0..979,092) and UTXO checkpoints
(data/work/utxo_checkpoints/) across the 964-block delta 979,093..980,056 under identical
BIP-362 key-level rules, asserts 0-satoshi parity with stage06_crosscheck.json at blocks
978,255, 978,760 and 979,092, and writes deterministic aggregate-only output to
data/stage06b_december_postcut.json (zero addresses, zero key hashes, zero txids, zero named
entities).
"""

import ctypes
import glob
import hashlib
import json
import struct
import sys
import time
from collections import defaultdict
from pathlib import Path

import coincurve
import duckdb
import numpy as np
import pyarrow as pa

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config

N_PARTS = 64
THREADS = 8
BASE_H = 979_092
TIP_H = config.PIN_TIP_POSTCUT  # 980,056 (2026-12-13 23:58:03 UTC)
DEC_START_H = config.PIN_TIP_NOV30 + 1  # 978,256

WORK_ROOT = config.WORK_DIR / "first_reveal"
UTXO_ROOT = config.WORK_DIR / "utxo_checkpoints"
DELTA_DIR = config.WORK_DIR / "dec_postcut"

STRUCTURAL_TYPES = ("p2tr", "p2pk", "multisig")
OTHER_TYPES = ("nonstandard", "witness_unknown", "p2a")
HASH_TYPES = ("p2pkh", "p2wpkh", "p2sh", "p2wsh")
ALL_TYPES = HASH_TYPES + STRUCTURAL_TYPES + OTHER_TYPES
SECP_P = 2**256 - 2**32 - 977
DORMANT_SECS = config.DORMANT_MIN_DAYS * 86400

# C hashing helper compiled by Stage 03a (fast_hash.c -> data/work/fast_hash.so)
LIB = ctypes.CDLL(str(config.WORK_DIR / "fast_hash.so"))
LIB.hash160_var_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
LIB.xonly_to_0203_h160_batch.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
LIB.p2sh_p2wpkh_wrap_batch.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
LIB.script_cross_hashes_batch.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int,
]
LIB.extract_checksig_xkeys_batch.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int64,
]
LIB.extract_checksig_xkeys_batch.restype = ctypes.c_int64
for _fn in ("hash160_var_batch", "xonly_to_0203_h160_batch", "p2sh_p2wpkh_wrap_batch", "script_cross_hashes_batch"):
    getattr(LIB, _fn).restype = None


def log(msg: str) -> None:
    print(f"[06b {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def lake_files(sub: str, kind: str, lo: int, hi: int) -> list[str]:
    base = config.CHAIN_LAKE_DIR / sub
    out = []
    for f in sorted(base.glob(f"{kind}_*.parquet")):
        a, b = map(int, f.stem.split("_")[-2:])
        if b >= lo and a <= hi:
            out.append(str(f))
    if not out:
        raise RuntimeError(f"No {sub}/{kind} parquet covering {lo}..{hi}")
    return out


def make_con() -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute(
        "SET TimeZone='UTC'; "
        "SET memory_limit='14GB'; "
        f"SET threads={THREADS}; "
        "SET preserve_insertion_order=false; "
        "SET temp_directory='/tmp/duckdb_spill';"
    )
    return con


def flat_blobs(col) -> tuple[np.ndarray, np.ndarray]:
    py = [bytes(x) for x in col.to_pylist()]
    offs = np.empty(len(py) + 1, dtype=np.int64)
    offs[0] = 0
    pos = 0
    for i, b in enumerate(py):
        pos += len(b)
        offs[i + 1] = pos
    blob = np.frombuffer(b"".join(py), dtype=np.uint8)
    return np.ascontiguousarray(blob), offs


def fixed_blobs(col, width: int) -> np.ndarray:
    py = [bytes(x) for x in col.to_pylist()]
    if not py:
        return np.empty((0, width), dtype=np.uint8)
    buf = b"".join(py)
    assert len(buf) == len(py) * width, (len(buf), len(py), width)
    return np.ascontiguousarray(np.frombuffer(buf, dtype=np.uint8).reshape(len(py), width))


def script_pushes(s: bytes) -> list[bytes]:
    out, i, n = [], 0, len(s)
    try:
        while i < n:
            op = s[i]; i += 1
            if 1 <= op <= 75:
                ln = op
            elif op == 76:
                ln = s[i]; i += 1
            elif op == 77:
                ln = struct.unpack_from("<H", s, i)[0]; i += 2
            elif op == 78:
                ln = struct.unpack_from("<I", s, i)[0]; i += 4
            else:
                continue
            if i + ln > n:
                break
            out.append(s[i : i + ln])
            i += ln
    except (IndexError, struct.error):
        pass
    return out


def six_encodings(pk: bytes) -> list[bytes]:
    if len(pk) == 33 and pk[0] in (2, 3):
        raw = pk
    elif len(pk) == 65 and pk[0] == 4:
        raw = pk
    elif len(pk) == 65 and pk[0] in (6, 7):
        if (pk[64] & 1) != (pk[0] - 6):
            return []
        raw = b"\x04" + pk[1:]
    else:
        return []
    try:
        u = coincurve.PublicKey(raw).format(compressed=False)
    except Exception:
        return []
    x, y = u[1:33], int.from_bytes(u[33:65], "big")
    ye, yo = (y, SECP_P - y) if y % 2 == 0 else (SECP_P - y, y)
    ye_b, yo_b = ye.to_bytes(32, "big"), yo.to_bytes(32, "big")
    return [
        b"\x02" + x, b"\x03" + x,
        b"\x04" + x + ye_b, b"\x04" + x + yo_b,
        b"\x06" + x + ye_b, b"\x07" + x + yo_b,
    ]


def h160(b: bytes) -> bytes:
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()


def prog_of(st: str, script: bytes) -> bytes | None:
    n = len(script)
    if st == "p2pkh" and n == 25:
        return script[3:23]
    if st == "p2wpkh" and n == 22:
        return script[2:22]
    if st == "p2sh" and n == 23:
        return script[2:22]
    if st == "p2wsh" and n == 34:
        return script[2:34]
    return None


def extract_delta(con: duckdb.DuckDBPyConnection) -> dict:
    """Copy blocks (BASE_H+1)..TIP_H plus Dec 1..TIP_H spend/output views into DELTA_DIR."""
    DELTA_DIR.mkdir(parents=True, exist_ok=True)
    chain_m = json.loads(config.CHAIN_MANIFEST.read_text())
    keys_m = json.loads(config.KEYS_MANIFEST.read_text())
    assert min(chain_m["parts_tip"], chain_m["linked_tip"], keys_m["keys_tip"]) >= TIP_H

    lo, hi = BASE_H + 1, TIP_H
    tk_lo, tk_hi = lo << 15, ((hi + 1) << 15) - 1
    log(f"Extracting delta {lo:,}..{hi:,} from chain lake...")

    queries = {
        "outputs": f"SELECT tx_key, height, vout, value, script_type, script FROM read_parquet({lake_files('parts', 'outputs', lo, hi)!r}) WHERE height BETWEEN {lo} AND {hi}",
        "inputs": f"SELECT tx_key, height, vin, redeem_script_len, redeem_script, witness_script_len, witness_script, tap_depth, tap_leaf_version FROM read_parquet({lake_files('parts', 'inputs', lo, hi)!r}) WHERE height BETWEEN {lo} AND {hi}",
        "link": f"SELECT tx_key, vin, prev_tx_key, prev_value, prev_script_type FROM read_parquet({lake_files('linked_inc', 'inputs_link', lo, hi)!r}) WHERE tx_key BETWEEN {tk_lo} AND {tk_hi}",
        "spends": f"SELECT prev_tx_key, prev_vout, spend_tx_key, spend_vin FROM read_parquet({lake_files('linked_inc', 'spends', lo, hi)!r}) WHERE spend_tx_key BETWEEN {tk_lo} AND {tk_hi}",
        "keys": f"SELECT tx_key, height, vin, pubkey_h160, script_keys_h160 FROM read_parquet({lake_files('input_keys', 'input_keys', lo, hi)!r}) WHERE height BETWEEN {lo} AND {hi}",
    }
    for name, sql in queries.items():
        con.execute(f"COPY ({sql}) TO '{DELTA_DIR / name}.parquet' (FORMAT PARQUET)")

    # Resolve fallback output scripts for hash-type spends whose input does not carry the full program
    con.sql(f"""
        CREATE OR REPLACE TEMP TABLE _need AS
        SELECT s.prev_tx_key, s.prev_vout
        FROM read_parquet('{DELTA_DIR}/link.parquet') l
        JOIN read_parquet('{DELTA_DIR}/spends.parquet') s
          ON s.spend_tx_key = l.tx_key AND s.spend_vin = l.vin
        LEFT JOIN read_parquet('{DELTA_DIR}/inputs.parquet') i
          ON i.tx_key = l.tx_key AND i.vin = l.vin
        LEFT JOIN read_parquet('{DELTA_DIR}/keys.parquet') k
          ON k.tx_key = l.tx_key AND k.vin = l.vin
        WHERE (l.prev_script_type IN ('p2pkh', 'p2wpkh') AND k.pubkey_h160 IS NULL)
           OR (l.prev_script_type = 'p2sh' AND (i.redeem_script IS NULL OR i.redeem_script_len NOT BETWEEN 1 AND 200))
           OR (l.prev_script_type = 'p2wsh' AND (i.witness_script IS NULL OR i.witness_script_len = 0))
    """)
    need_n = con.execute("SELECT count(*) FROM _need").fetchall()[0][0]
    hs = [r[0] for r in con.execute("SELECT DISTINCT (prev_tx_key >> 15) // 1000 * 1000 FROM _need").fetchall()]
    fb_files = sorted({f for a in hs for f in lake_files("parts", "outputs", a, a + 999)})
    log(f"  {need_n:,} hash-type spends require fallback output lookup across {len(fb_files)} files")
    if fb_files:
        con.execute(f"""
            COPY (
                SELECT o.tx_key, o.vout, o.script_type, o.script
                FROM read_parquet({fb_files!r}) o
                SEMI JOIN _need n ON n.prev_tx_key = o.tx_key AND n.prev_vout = o.vout
            ) TO '{DELTA_DIR}/fallback.parquet' (FORMAT PARQUET)
        """)
    else:
        con.execute(f"""
            COPY (
                SELECT NULL::BIGINT tx_key, NULL::INT vout, NULL::VARCHAR script_type, NULL::BLOB script WHERE false
            ) TO '{DELTA_DIR}/fallback.parquet' (FORMAT PARQUET)
        """)

    return {
        "chain_manifest_seq": chain_m["seq"],
        "chain_manifest_sha256": hashlib.sha256(config.CHAIN_MANIFEST.read_bytes()).hexdigest(),
        "keys_manifest_seq": keys_m["seq"],
        "keys_manifest_sha256": hashlib.sha256(config.KEYS_MANIFEST.read_bytes()).hexdigest(),
        "keys_tip": keys_m["keys_tip"],
    }


def build_delta_tables(con: duckdb.DuckDBPyConnection) -> None:
    """Build delta created outputs (d_made), spent outputs (d_spent), and delta reveal tables."""
    log("Building delta UTXO events (d_made, d_spent)...")
    # 1. Created outputs in (BASE_H+1)..TIP_H (excluding op_return)
    con.execute(f"""
        CREATE OR REPLACE TABLE d_made_all AS
        SELECT
            height AS event_h,
            height AS creation_h,
            value,
            script_type AS st,
            CASE
                WHEN script_type = 'p2pkh'  AND octet_length(script) = 25 THEN script[4:23]
                WHEN script_type = 'p2wpkh' AND octet_length(script) = 22 THEN script[3:22]
                WHEN script_type = 'p2sh'   AND octet_length(script) = 23 THEN script[3:22]
                WHEN script_type = 'p2wsh'  AND octet_length(script) = 34 THEN script[3:34]
                ELSE NULL
            END AS prog
        FROM read_parquet('{DELTA_DIR}/outputs.parquet')
        WHERE script_type <> 'op_return'
    """)
    null_hash_made = con.execute(
        "SELECT count(*) FROM d_made_all WHERE st IN ('p2pkh','p2wpkh','p2sh','p2wsh') AND prog IS NULL"
    ).fetchall()[0][0]
    assert null_hash_made == 0, f"Unexpected NULL prog on created hash outputs: {null_hash_made}"

    # 2. Spent outputs in (BASE_H+1)..TIP_H (all types; resolve prog for hash types)
    # Use Python batch hash160 for redeem_script <= 200B, fallback for >200B
    sp_tbl = con.sql(f"""
        SELECT
            (s.spend_tx_key >> 15)::INTEGER AS event_h,
            (s.prev_tx_key >> 15)::INTEGER AS creation_h,
            l.prev_value AS value,
            l.prev_script_type AS st,
            k.pubkey_h160,
            i.redeem_script_len,
            i.redeem_script,
            i.witness_script_len,
            i.witness_script,
            fb.script AS fb_script
        FROM read_parquet('{DELTA_DIR}/link.parquet') l
        JOIN read_parquet('{DELTA_DIR}/spends.parquet') s
          ON s.spend_tx_key = l.tx_key AND s.spend_vin = l.vin
        LEFT JOIN read_parquet('{DELTA_DIR}/inputs.parquet') i
          ON i.tx_key = l.tx_key AND i.vin = l.vin
        LEFT JOIN read_parquet('{DELTA_DIR}/keys.parquet') k
          ON k.tx_key = l.tx_key AND k.vin = l.vin
        LEFT JOIN read_parquet('{DELTA_DIR}/fallback.parquet') fb
          ON fb.tx_key = s.prev_tx_key AND fb.vout = s.prev_vout
    """).to_arrow_table()

    n_sp = sp_tbl.num_rows
    ev_h = sp_tbl["event_h"].to_pylist()
    cr_h = sp_tbl["creation_h"].to_pylist()
    vals = sp_tbl["value"].to_pylist()
    sts = sp_tbl["st"].to_pylist()
    pkh = sp_tbl["pubkey_h160"].to_pylist()
    rlen = sp_tbl["redeem_script_len"].to_pylist()
    rsc = sp_tbl["redeem_script"].to_pylist()
    wlen = sp_tbl["witness_script_len"].to_pylist()
    wsc = sp_tbl["witness_script"].to_pylist()
    fbsc = sp_tbl["fb_script"].to_pylist()

    # Batch-hash P2SH redeem scripts <= 200 bytes
    p2sh_idx = [i for i in range(n_sp) if sts[i] == "p2sh" and rsc[i] is not None and 1 <= (rlen[i] or 0) <= 200]
    p2sh_progs = {}
    if p2sh_idx:
        bs = [bytes(rsc[i]) for i in p2sh_idx]
        offs = np.empty(len(bs) + 1, dtype=np.int64)
        offs[0] = 0
        pos = 0
        for j, b in enumerate(bs):
            pos += len(b)
            offs[j + 1] = pos
        blob = np.ascontiguousarray(np.frombuffer(b"".join(bs), dtype=np.uint8))
        out20 = np.empty((len(bs), 20), dtype=np.uint8)
        LIB.hash160_var_batch(blob.ctypes.data, offs.ctypes.data, ctypes.c_size_t(len(bs)), out20.ctypes.data, ctypes.c_int(THREADS))
        for j, idx in enumerate(p2sh_idx):
            p2sh_progs[idx] = bytes(out20[j])

    progs = [None] * n_sp
    for i in range(n_sp):
        st = sts[i]
        if st in ("p2pkh", "p2wpkh"):
            if pkh[i] is not None:
                progs[i] = bytes(pkh[i])
            elif fbsc[i] is not None:
                progs[i] = prog_of(st, bytes(fbsc[i]))
        elif st == "p2sh":
            if i in p2sh_progs:
                progs[i] = p2sh_progs[i]
            elif fbsc[i] is not None:
                progs[i] = prog_of(st, bytes(fbsc[i]))
        elif st == "p2wsh":
            if wsc[i] is not None and (wlen[i] or 0) > 0:
                b = bytes(wsc[i])
                progs[i] = b if len(b) == 32 and (wlen[i] or 0) > 200 else hashlib.sha256(b).digest()
            elif fbsc[i] is not None:
                progs[i] = prog_of(st, bytes(fbsc[i]))
        if st in HASH_TYPES:
            assert progs[i] is not None, f"Missing prog for spent hash output idx={i}, st={st}"

    con.register("_sp_arrow", pa.table({
        "event_h": pa.array(ev_h, pa.int32()),
        "creation_h": pa.array(cr_h, pa.int32()),
        "value": pa.array(vals, pa.int64()),
        "st": pa.array(sts, pa.string()),
        "prog": pa.array(progs, pa.binary()),
    }))
    con.execute("CREATE OR REPLACE TABLE d_spent_all AS SELECT * FROM _sp_arrow")
    log(f"  d_made_all={con.execute('SELECT count(*) FROM d_made_all').fetchall()[0][0]:,}, d_spent_all={n_sp:,}")

    # 3. Delta key & script first-reveal heights in (BASE_H+1)..TIP_H (exact Stage 03a rules)
    log("Computing delta key/script first-reveal heights...")
    key_h160, key_fh = [], []

    # 3a. input_keys pubkey_h160 & script_keys_h160
    t_ik = con.sql(f"""
        SELECT h160, min(height)::INTEGER AS fh FROM (
            SELECT pubkey_h160 AS h160, height FROM read_parquet('{DELTA_DIR}/keys.parquet') WHERE pubkey_h160 IS NOT NULL
            UNION ALL
            SELECT unnest(script_keys_h160) AS h160, height FROM read_parquet('{DELTA_DIR}/keys.parquet') WHERE script_keys_h160 IS NOT NULL
        ) GROUP BY 1
    """).to_arrow_table()
    if t_ik.num_rows:
        key_h160 += [bytes(x) for x in t_ik["h160"].to_pylist()]
        key_fh += t_ik["fh"].to_pylist()

    # 3b. P2PK & bare multisig output keys -> 6 encodings
    t_pm = con.sql(f"""
        SELECT script, min(height)::INTEGER AS fh
        FROM read_parquet('{DELTA_DIR}/outputs.parquet')
        WHERE script_type IN ('p2pk', 'multisig')
        GROUP BY 1
    """).to_arrow_table()
    if t_pm.num_rows:
        pks_fh = {}
        for sc, fh in zip(t_pm["script"].to_pylist(), t_pm["fh"].to_pylist()):
            for p in script_pushes(bytes(sc)):
                if len(p) in (33, 65):
                    for enc in six_encodings(p):
                        h = h160(enc)
                        if h not in pks_fh or fh < pks_fh[h]:
                            pks_fh[h] = fh
        for h, fh in pks_fh.items():
            key_h160.append(h)
            key_fh.append(fh)

    # 3c. P2TR output x-only keys -> 02/03 compressed HASH160
    t_tr = con.sql(f"""
        SELECT script[3:34] AS xkey, min(height)::INTEGER AS fh
        FROM read_parquet('{DELTA_DIR}/outputs.parquet')
        WHERE script_type = 'p2tr' AND octet_length(script) = 34
        GROUP BY 1
    """).to_arrow_table()
    if t_tr.num_rows:
        xs = fixed_blobs(t_tr["xkey"], 32)
        h02 = np.empty((len(xs), 20), dtype=np.uint8)
        h03 = np.empty((len(xs), 20), dtype=np.uint8)
        LIB.xonly_to_0203_h160_batch(xs.ctypes.data, ctypes.c_size_t(len(xs)), h02.ctypes.data, h03.ctypes.data, ctypes.c_int(THREADS))
        fhs = t_tr["fh"].to_pylist()
        key_h160 += [bytes(r) for r in h02] + [bytes(r) for r in h03]
        key_fh += fhs + fhs

    # 3d. Tapscript <= 200B leaf version 0xc0 CHECKSIG-followed x-only keys
    t_tap = con.sql(f"""
        SELECT witness_script AS sc, min(height)::INTEGER AS fh
        FROM read_parquet('{DELTA_DIR}/inputs.parquet')
        WHERE tap_depth >= 0 AND tap_leaf_version = 192 AND witness_script_len BETWEEN 34 AND 200 AND witness_script IS NOT NULL
        GROUP BY 1
    """).to_arrow_table()
    if t_tap.num_rows:
        blob, offs = flat_blobs(t_tap["sc"])
        cap = max(t_tap.num_rows * 6, 1024)
        out_x = np.empty((cap, 32), dtype=np.uint8)
        out_idx = np.empty(cap, dtype=np.int32)
        got = LIB.extract_checksig_xkeys_batch(blob.ctypes.data, offs.ctypes.data, ctypes.c_size_t(t_tap.num_rows),
                                               out_idx.ctypes.data, out_x.ctypes.data, ctypes.c_int64(cap))
        assert got >= 0 and got <= cap
        if got > 0:
            xs = np.ascontiguousarray(out_x[:got])
            h02 = np.empty((got, 20), dtype=np.uint8)
            h03 = np.empty((got, 20), dtype=np.uint8)
            LIB.xonly_to_0203_h160_batch(xs.ctypes.data, ctypes.c_size_t(got), h02.ctypes.data, h03.ctypes.data, ctypes.c_int(THREADS))
            fhs_tap = t_tap["fh"].to_pylist()
            tfhs = [fhs_tap[int(idx)] for idx in out_idx[:got]]
            key_h160 += [bytes(r) for r in h02] + [bytes(r) for r in h03]
            key_fh += tfhs + tfhs

    con.register("_dk", pa.table({"h160": pa.array(key_h160, pa.binary()), "fh": pa.array(key_fh, pa.int32())}))
    con.sql("""
        CREATE OR REPLACE TABLE d_key AS
        SELECT h160, min(fh)::INTEGER AS fh, (CAST(('0x' || hex(h160[1:1])) AS INTEGER) >> 2)::INTEGER AS part
        FROM _dk GROUP BY 1
    """)

    # 3e. Scripts: revealed redeem & witness scripts -> d_s20 (raw + wrapped) & d_s32 (own + cross)
    s20h, s20fh = [], []
    s32h, s32fh, s32own = [], [], []
    t_sc = con.sql(f"""
        SELECT sc, is_sha, is_wsh_own, min(height)::INTEGER AS fh FROM (
            SELECT redeem_script AS sc, (redeem_script_len > 200) AS is_sha, false AS is_wsh_own, height
            FROM read_parquet('{DELTA_DIR}/inputs.parquet')
            WHERE redeem_script_len > 0 AND redeem_script IS NOT NULL
            UNION ALL
            SELECT witness_script AS sc, (witness_script_len > 200) AS is_sha, true AS is_wsh_own, height
            FROM read_parquet('{DELTA_DIR}/inputs.parquet')
            WHERE tap_depth < 0 AND witness_script_len > 0 AND witness_script IS NOT NULL
        ) GROUP BY 1, 2, 3
    """).to_arrow_table()
    if t_sc.num_rows:
        n = t_sc.num_rows
        blob, offs = flat_blobs(t_sc["sc"])
        is_sha = np.ascontiguousarray(t_sc["is_sha"].to_numpy(zero_copy_only=False).astype(np.uint8))
        is_own = t_sc["is_wsh_own"].to_pylist()
        fhs = t_sc["fh"].to_pylist()
        raw20 = np.empty((n, 20), dtype=np.uint8)
        wrap20 = np.empty((n, 20), dtype=np.uint8)
        h32 = np.empty((n, 32), dtype=np.uint8)
        LIB.script_cross_hashes_batch(
            blob.ctypes.data, offs.ctypes.data, is_sha.ctypes.data, ctypes.c_size_t(n),
            raw20.ctypes.data, wrap20.ctypes.data, h32.ctypes.data, ctypes.c_int(THREADS),
        )
        for i in range(n):
            fh_i = int(fhs[i])
            if not is_sha[i]:
                s20h.append(bytes(raw20[i])); s20fh.append(fh_i)
            s20h.append(bytes(wrap20[i])); s20fh.append(fh_i)
            s32h.append(bytes(h32[i])); s32fh.append(fh_i); s32own.append(1 if is_own[i] else 0)

    # P2SH-P2WPKH wrapper of every revealed key
    kt = con.sql("SELECT h160, fh FROM d_key").to_arrow_table()
    if kt.num_rows:
        arr20 = fixed_blobs(kt["h160"], 20)
        w20 = np.empty((len(arr20), 20), dtype=np.uint8)
        LIB.p2sh_p2wpkh_wrap_batch(arr20.ctypes.data, ctypes.c_size_t(len(arr20)), w20.ctypes.data, ctypes.c_int(THREADS))
        s20h += [bytes(r) for r in w20]
        s20fh += kt["fh"].to_pylist()

    con.register("_ds20", pa.table({"h20": pa.array(s20h, pa.binary()), "fh": pa.array(s20fh, pa.int32())}))
    con.execute("""
        CREATE OR REPLACE TABLE d_s20 AS
        SELECT h20, min(fh)::INTEGER AS fh, (CAST(('0x' || hex(h20[1:1])) AS INTEGER) >> 2)::INTEGER AS part
        FROM _ds20 GROUP BY 1
    """)
    con.register("_ds32", pa.table({
        "h32": pa.array(s32h, pa.binary()),
        "fh": pa.array(s32fh, pa.int32()),
        "is_own": pa.array(s32own, pa.int8()),
    }))
    con.execute("""
        CREATE OR REPLACE TABLE d_s32 AS
        SELECT
            h32,
            min(fh)::INTEGER AS fh,
            min(fh) FILTER (WHERE is_own = 1)::INTEGER AS fh_own,
            (CAST(('0x' || hex(h32[1:1])) AS INTEGER) >> 2)::INTEGER AS part
        FROM _ds32 GROUP BY 1
    """)
    con.execute("""
        CREATE OR REPLACE TABLE d_own20 AS
        SELECT
            st, prog,
            min(event_h)::INTEGER AS fh,
            (CAST(('0x' || hex(prog[1:1])) AS INTEGER) >> 2)::INTEGER AS part
        FROM d_spent_all
        WHERE st IN ('p2pkh', 'p2wpkh', 'p2sh')
        GROUP BY 1, 2
    """)
    log(
        f"  delta reveals: d_key={con.execute('SELECT count(*) FROM d_key').fetchall()[0][0]:,}, "
        f"d_s20={con.execute('SELECT count(*) FROM d_s20').fetchall()[0][0]:,}, "
        f"d_s32={con.execute('SELECT count(*) FROM d_s32').fetchall()[0][0]:,}, "
        f"d_own20={con.execute('SELECT count(*) FROM d_own20').fetchall()[0][0]:,}"
    )


def compute_checkpoints(con: duckdb.DuckDBPyConnection, checkpoints: list[tuple[str, int, int]]) -> dict:
    """Compute exact key-level exposed stock across all daily + parity heights."""
    log(f"Evaluating {len(checkpoints)} checkpoints ({checkpoints[0][1]:,}..{checkpoints[-1][1]:,})...")
    # Block timestamps 0..TIP_H for exact 365-day dormancy
    blk_files = lake_files("parts", "blocks", 0, TIP_H)
    con.execute(f"""
        CREATE OR REPLACE TABLE blk_time AS
        SELECT height, time FROM read_parquet({blk_files!r}) WHERE height <= {TIP_H}
    """)

    # Accumulators: acc[label][st][metric] = [utxos, sats]
    # metric in: unspent, exposed, dormant_unspent, dormant_exposed
    acc = {lbl: defaultdict(lambda: defaultdict(lambda: [0, 0])) for lbl, _, _ in checkpoints}
    vband_acc = {lbl: defaultdict(lambda: defaultdict(lambda: [0, 0])) for lbl, _, _ in checkpoints}

    # --- 1. Structural & other types ---
    struct_path = UTXO_ROOT / "structural_other.parquet"
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE _struct_delta AS
        SELECT event_h, creation_h, value, st AS script_type, 1 AS sgn FROM d_made_all WHERE st NOT IN ('p2pkh','p2wpkh','p2sh','p2wsh')
        UNION ALL
        SELECT event_h, creation_h, value, st AS script_type, -1 AS sgn FROM d_spent_all WHERE st NOT IN ('p2pkh','p2wpkh','p2sh','p2wsh')
    """)
    for lbl, h, h_ts in checkpoints:
        dorm_cut_ts = h_ts - DORMANT_SECS
        if h <= BASE_H:
            rows = con.execute(f"""
                SELECT u.script_type,
                       CASE WHEN u.value >= 10000000000 THEN 'ge_100btc'
                            WHEN u.value >= 100000000   THEN '1_to_100btc'
                            ELSE 'lt_1btc' END AS vband,
                       (bt.time <= {dorm_cut_ts}) AS is_dorm,
                       count(*)::BIGINT AS n,
                       CAST(sum(u.value) AS HUGEINT) AS sats
                FROM read_parquet('{struct_path}') u
                JOIN blk_time bt ON bt.height = u.height
                WHERE u.height <= {h} AND (u.spend_h IS NULL OR u.spend_h > {h})
                GROUP BY 1, 2, 3
            """).fetchall()
        else:
            rows = con.execute(f"""
                SELECT script_type, vband, is_dorm,
                       CAST(sum(n) AS BIGINT) AS n,
                       CAST(sum(sats) AS HUGEINT) AS sats
                FROM (
                    SELECT u.script_type,
                           CASE WHEN u.value >= 10000000000 THEN 'ge_100btc'
                                WHEN u.value >= 100000000   THEN '1_to_100btc'
                                ELSE 'lt_1btc' END AS vband,
                           (bt.time <= {dorm_cut_ts}) AS is_dorm,
                           1::BIGINT AS n,
                           u.value::HUGEINT AS sats
                    FROM read_parquet('{struct_path}') u
                    JOIN blk_time bt ON bt.height = u.height
                    WHERE u.height <= {BASE_H} AND (u.spend_h IS NULL OR u.spend_h > {BASE_H})
                    UNION ALL
                    SELECT d.script_type,
                           CASE WHEN d.value >= 10000000000 THEN 'ge_100btc'
                                WHEN d.value >= 100000000   THEN '1_to_100btc'
                                ELSE 'lt_1btc' END AS vband,
                           (bt.time <= {dorm_cut_ts}) AS is_dorm,
                           d.sgn::BIGINT AS n,
                           (d.sgn * d.value)::HUGEINT AS sats
                    FROM _struct_delta d
                    JOIN blk_time bt ON bt.height = d.creation_h
                    WHERE d.event_h <= {h}
                ) GROUP BY 1, 2, 3
            """).fetchall()
        for st, vb, is_dorm, n, sats in rows:
            ni, si = int(n), int(sats)
            acc[lbl][st]["unspent"][0] += ni
            acc[lbl][st]["unspent"][1] += si
            vband_acc[lbl][vb]["unspent"][0] += ni
            vband_acc[lbl][vb]["unspent"][1] += si
            if is_dorm:
                acc[lbl][st]["dormant_unspent"][0] += ni
                acc[lbl][st]["dormant_unspent"][1] += si
            if st in STRUCTURAL_TYPES:
                acc[lbl][st]["exposed"][0] += ni
                acc[lbl][st]["exposed"][1] += si
                vband_acc[lbl][vb]["exposed"][0] += ni
                vband_acc[lbl][vb]["exposed"][1] += si
                if is_dorm:
                    acc[lbl][st]["dormant_exposed"][0] += ni
                    acc[lbl][st]["dormant_exposed"][1] += si

    # --- 2. Hash types (p = 0..63) ---
    con.execute("""
        CREATE OR REPLACE TABLE d_hash_events AS
        SELECT event_h, creation_h, value, st AS script_type, prog, 1 AS sgn,
               (CAST(('0x' || hex(prog[1:1])) AS INTEGER) >> 2)::INTEGER AS part
        FROM d_made_all WHERE st IN ('p2pkh','p2wpkh','p2sh','p2wsh')
        UNION ALL
        SELECT event_h, creation_h, value, st AS script_type, prog, -1 AS sgn,
               (CAST(('0x' || hex(prog[1:1])) AS INTEGER) >> 2)::INTEGER AS part
        FROM d_spent_all WHERE st IN ('p2pkh','p2wpkh','p2sh','p2wsh')
    """)

    le_base = [(lbl, h, h_ts) for lbl, h, h_ts in checkpoints if h <= BASE_H]
    gt_base = [(lbl, h, h_ts) for lbl, h, h_ts in checkpoints if h > BASE_H]

    for p in range(N_PARTS):
        up = UTXO_ROOT / f"hash_part_{p:02d}.parquet"
        kp = WORK_ROOT / "h20_key" / f"part_{p:02d}.parquet"
        sp20 = WORK_ROOT / "h20_script" / f"part_{p:02d}.parquet"
        sp32 = WORK_ROOT / "h32_script" / f"part_{p:02d}.parquet"
        own20 = WORK_ROOT / "own_spent_addr20" / f"part_{p:02d}.parquet"

        # 2a. Base table rows (for <= BASE_H and as the BASE_H starting stock for > BASE_H)
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE _p_base AS
            SELECT
                u.height AS creation_h,
                u.spend_h,
                bt.time AS creation_ts,
                u.value,
                u.script_type,
                CASE WHEN u.value >= 10000000000 THEN 'ge_100btc'
                     WHEN u.value >= 100000000   THEN '1_to_100btc'
                     ELSE 'lt_1btc' END AS vband,
                CASE
                    WHEN u.script_type IN ('p2pkh','p2wpkh') THEN least(k.first_h, dk.fh)
                    WHEN u.script_type = 'p2sh'              THEN least(s20.first_h, d20.fh)
                    WHEN u.script_type = 'p2wsh'             THEN least(s32.first_h, d32.fh)
                END AS fh_primary,
                CASE
                    WHEN u.script_type IN ('p2pkh','p2wpkh','p2sh') THEN least(o20.first_own_spend_h, dow.fh)
                    WHEN u.script_type = 'p2wsh'                    THEN least(s32.first_h_own_only, d32.fh_own)
                END AS fh_own
            FROM read_parquet('{up}') u
            JOIN blk_time bt ON bt.height = u.height
            LEFT JOIN read_parquet('{kp}') k ON u.script_type IN ('p2pkh','p2wpkh') AND k.h160 = u.prog
            LEFT JOIN (SELECT h160, fh FROM d_key WHERE part = {p}) dk ON u.script_type IN ('p2pkh','p2wpkh') AND dk.h160 = u.prog
            LEFT JOIN read_parquet('{sp20}') s20 ON u.script_type = 'p2sh' AND s20.h20 = u.prog
            LEFT JOIN (SELECT h20, fh FROM d_s20 WHERE part = {p}) d20 ON u.script_type = 'p2sh' AND d20.h20 = u.prog
            LEFT JOIN read_parquet('{sp32}') s32 ON u.script_type = 'p2wsh' AND s32.h32 = u.prog
            LEFT JOIN (SELECT h32, fh, fh_own FROM d_s32 WHERE part = {p}) d32 ON u.script_type = 'p2wsh' AND d32.h32 = u.prog
            LEFT JOIN read_parquet('{own20}') o20 ON u.script_type IN ('p2pkh','p2wpkh','p2sh') AND o20.script_type = u.script_type AND o20.prog = u.prog
            LEFT JOIN (SELECT st, prog, fh FROM d_own20 WHERE part = {p}) dow ON u.script_type IN ('p2pkh','p2wpkh','p2sh') AND dow.st = u.script_type AND dow.prog = u.prog
        """)

        # 2b. Delta events for partition p (> BASE_H)
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE _p_delta AS
            SELECT
                e.event_h,
                e.creation_h,
                bt.time AS creation_ts,
                e.value,
                e.script_type,
                e.sgn,
                CASE WHEN e.value >= 10000000000 THEN 'ge_100btc'
                     WHEN e.value >= 100000000   THEN '1_to_100btc'
                     ELSE 'lt_1btc' END AS vband,
                CASE
                    WHEN e.script_type IN ('p2pkh','p2wpkh') THEN least(k.first_h, dk.fh)
                    WHEN e.script_type = 'p2sh'              THEN least(s20.first_h, d20.fh)
                    WHEN e.script_type = 'p2wsh'             THEN least(s32.first_h, d32.fh)
                END AS fh_primary,
                CASE
                    WHEN e.script_type IN ('p2pkh','p2wpkh','p2sh') THEN least(o20.first_own_spend_h, dow.fh)
                    WHEN e.script_type = 'p2wsh'                    THEN least(s32.first_h_own_only, d32.fh_own)
                END AS fh_own
            FROM (SELECT * FROM d_hash_events WHERE part = {p}) e
            JOIN blk_time bt ON bt.height = e.creation_h
            LEFT JOIN read_parquet('{kp}') k ON e.script_type IN ('p2pkh','p2wpkh') AND k.h160 = e.prog
            LEFT JOIN (SELECT h160, fh FROM d_key WHERE part = {p}) dk ON e.script_type IN ('p2pkh','p2wpkh') AND dk.h160 = e.prog
            LEFT JOIN read_parquet('{sp20}') s20 ON e.script_type = 'p2sh' AND s20.h20 = e.prog
            LEFT JOIN (SELECT h20, fh FROM d_s20 WHERE part = {p}) d20 ON e.script_type = 'p2sh' AND d20.h20 = e.prog
            LEFT JOIN read_parquet('{sp32}') s32 ON e.script_type = 'p2wsh' AND s32.h32 = e.prog
            LEFT JOIN (SELECT h32, fh, fh_own FROM d_s32 WHERE part = {p}) d32 ON e.script_type = 'p2wsh' AND d32.h32 = e.prog
            LEFT JOIN read_parquet('{own20}') o20 ON e.script_type IN ('p2pkh','p2wpkh','p2sh') AND o20.script_type = e.script_type AND o20.prog = e.prog
            LEFT JOIN (SELECT st, prog, fh FROM d_own20 WHERE part = {p}) dow ON e.script_type IN ('p2pkh','p2wpkh','p2sh') AND dow.st = e.script_type AND dow.prog = e.prog
        """)

        for lbl, h, h_ts in le_base:
            dorm_cut_ts = h_ts - DORMANT_SECS
            rows = con.execute(f"""
                SELECT
                    script_type, vband, (creation_ts <= {dorm_cut_ts}) AS is_dorm,
                    count(*)::BIGINT AS n_u,
                    CAST(sum(value) AS HUGEINT) AS s_u,
                    count(*) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h})::BIGINT AS n_e,
                    CAST(COALESCE(sum(value) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h}), 0) AS HUGEINT) AS s_e
                FROM _p_base
                WHERE creation_h <= {h} AND (spend_h IS NULL OR spend_h > {h})
                GROUP BY 1, 2, 3
            """).fetchall()
            for st, vb, is_dorm, nu, su, ne, se in rows:
                acc[lbl][st]["unspent"][0] += int(nu); acc[lbl][st]["unspent"][1] += int(su)
                acc[lbl][st]["exposed"][0] += int(ne); acc[lbl][st]["exposed"][1] += int(se)
                vband_acc[lbl][vb]["unspent"][0] += int(nu); vband_acc[lbl][vb]["unspent"][1] += int(su)
                vband_acc[lbl][vb]["exposed"][0] += int(ne); vband_acc[lbl][vb]["exposed"][1] += int(se)
                if is_dorm:
                    acc[lbl][st]["dormant_unspent"][0] += int(nu); acc[lbl][st]["dormant_unspent"][1] += int(su)
                    acc[lbl][st]["dormant_exposed"][0] += int(ne); acc[lbl][st]["dormant_exposed"][1] += int(se)

        for lbl, h, h_ts in gt_base:
            dorm_cut_ts = h_ts - DORMANT_SECS
            rows = con.execute(f"""
                SELECT script_type, vband, is_dorm,
                       CAST(sum(nu) AS BIGINT), CAST(sum(su) AS HUGEINT),
                       CAST(sum(ne) AS BIGINT), CAST(sum(se) AS HUGEINT)
                FROM (
                    SELECT script_type, vband, (creation_ts <= {dorm_cut_ts}) AS is_dorm,
                           count(*)::BIGINT AS nu,
                           CAST(sum(value) AS HUGEINT) AS su,
                           count(*) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h})::BIGINT AS ne,
                           CAST(COALESCE(sum(value) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h}), 0) AS HUGEINT) AS se
                    FROM _p_base
                    WHERE creation_h <= {BASE_H} AND (spend_h IS NULL OR spend_h > {BASE_H})
                    GROUP BY 1, 2, 3
                    UNION ALL
                    SELECT script_type, vband, (creation_ts <= {dorm_cut_ts}) AS is_dorm,
                           CAST(sum(sgn) AS BIGINT) AS nu,
                           CAST(sum(sgn * value) AS HUGEINT) AS su,
                           CAST(COALESCE(sum(sgn) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h}), 0) AS BIGINT) AS ne,
                           CAST(COALESCE(sum(sgn * value) FILTER (WHERE fh_primary <= {h} OR fh_own <= {h}), 0) AS HUGEINT) AS se
                    FROM _p_delta
                    WHERE event_h <= {h}
                    GROUP BY 1, 2, 3
                ) GROUP BY 1, 2, 3
            """).fetchall()
            for st, vb, is_dorm, nu, su, ne, se in rows:
                acc[lbl][st]["unspent"][0] += int(nu); acc[lbl][st]["unspent"][1] += int(su)
                acc[lbl][st]["exposed"][0] += int(ne); acc[lbl][st]["exposed"][1] += int(se)
                vband_acc[lbl][vb]["unspent"][0] += int(nu); vband_acc[lbl][vb]["unspent"][1] += int(su)
                vband_acc[lbl][vb]["exposed"][0] += int(ne); vband_acc[lbl][vb]["exposed"][1] += int(se)
                if is_dorm:
                    acc[lbl][st]["dormant_unspent"][0] += int(nu); acc[lbl][st]["dormant_unspent"][1] += int(su)
                    acc[lbl][st]["dormant_exposed"][0] += int(ne); acc[lbl][st]["dormant_exposed"][1] += int(se)

        if (p + 1) % 16 == 0:
            log(f"  joined hash partitions {p + 1}/{N_PARTS}")

    out = {}
    for lbl, h, h_ts in checkpoints:
        by_type = {}
        tot_u_n = tot_u_s = tot_e_n = tot_e_s = tot_du_s = tot_de_s = tot_undet_s = 0
        for st in ALL_TYPES:
            un, us = acc[lbl][st]["unspent"]
            en, es = acc[lbl][st]["exposed"]
            dun, dus = acc[lbl][st]["dormant_unspent"]
            den, des = acc[lbl][st]["dormant_exposed"]
            by_type[st] = {
                "unspent_utxos": un, "unspent_sats": us, "unspent_btc": round(us / 1e8, 8),
                "exposed_utxos": en, "exposed_sats": es, "exposed_btc": round(es / 1e8, 8),
                "dormant_unspent_sats": dus, "dormant_exposed_sats": des,
            }
            tot_u_n += un; tot_u_s += us
            tot_e_n += en; tot_e_s += es
            tot_du_s += dus; tot_de_s += des
            if st in OTHER_TYPES:
                tot_undet_s += us
        vb_out = {}
        for vb in ("lt_1btc", "1_to_100btc", "ge_100btc"):
            un, us = vband_acc[lbl][vb]["unspent"]
            en, es = vband_acc[lbl][vb]["exposed"]
            vb_out[vb] = {
                "unspent_utxos": un, "unspent_sats": us, "unspent_btc": round(us / 1e8, 8),
                "exposed_utxos": en, "exposed_sats": es, "exposed_btc": round(es / 1e8, 8),
                "exposed_share": round(es / us, 6) if us else 0.0,
            }
        out[lbl] = {
            "height": h,
            "utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(h_ts)),
            "totals": {
                "unspent_utxos": tot_u_n,
                "unspent_sats": tot_u_s,
                "unspent_btc": round(tot_u_s / 1e8, 8),
                "exposed_utxos": tot_e_n,
                "exposed_sats": tot_e_s,
                "exposed_btc": round(tot_e_s / 1e8, 8),
                "exposed_share": round(tot_e_s / tot_u_s, 6),
                "undetermined_sats": tot_undet_s,
                "undetermined_btc": round(tot_undet_s / 1e8, 8),
                "dormant_unspent_sats": tot_du_s,
                "dormant_exposed_sats": tot_de_s,
                "dormant_exposed_btc": round(tot_de_s / 1e8, 8),
                "dormant_share_of_exposed": round(tot_de_s / tot_e_s, 6) if tot_e_s else 0.0,
            },
            "by_type": by_type,
            "by_value_band": vb_out,
        }
    return out


def compute_window_activity(con: duckdb.DuckDBPyConnection) -> dict:
    """Descriptive post-cut transaction concentration, P2PK coinbase sweeps, and fresh-destination shares."""
    log("Computing December 1-13 descriptive transaction, P2PK coinbase, and destination-freshness metrics...")
    lo, hi = DEC_START_H, TIP_H
    tk_lo, tk_hi = lo << 15, ((hi + 1) << 15) - 1
    out_files = lake_files("parts", "outputs", lo, hi)
    link_files = lake_files("linked_inc", "inputs_link", lo, hi)

    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE _dec_in AS
        SELECT
            tx_key,
            (tx_key >> 15)::INTEGER AS height,
            (prev_tx_key >> 15)::INTEGER AS prev_h,
            prev_value AS val,
            prev_script_type AS st
        FROM read_parquet({link_files!r})
        WHERE tx_key BETWEEN {tk_lo} AND {tk_hi}
    """)
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE _dec_out AS
        SELECT
            tx_key,
            height,
            value,
            script_type AS st,
            CASE
                WHEN script_type = 'p2pkh'  AND octet_length(script) = 25 THEN script[4:23]
                WHEN script_type = 'p2wpkh' AND octet_length(script) = 22 THEN script[3:22]
                WHEN script_type = 'p2sh'   AND octet_length(script) = 23 THEN script[3:22]
                WHEN script_type = 'p2wsh'  AND octet_length(script) = 34 THEN script[3:34]
                ELSE NULL
            END AS prog,
            CASE
                WHEN script_type IN ('p2pkh','p2wpkh','p2sh','p2wsh')
                     AND octet_length(script) IN (22, 23, 25, 34)
                THEN (CAST(('0x' || hex(
                    CASE WHEN script_type = 'p2pkh' THEN script[4:4] ELSE script[3:3] END
                )) AS INTEGER) >> 2)::INTEGER
                ELSE -1
            END AS part
        FROM read_parquet({out_files!r})
        WHERE height BETWEEN {lo} AND {hi} AND script_type <> 'op_return'
    """)

    # Mark every non-OP_RETURN output created in Dec 1..13 as fresh_at_tip (hash-based & unrevealed through TIP_H)
    # Join partition-by-partition against FR + delta reveal tables
    con.execute("CREATE OR REPLACE TEMP TABLE _dec_out_fresh (tx_key BIGINT, height INTEGER, value BIGINT, st VARCHAR, is_fresh_hash BOOLEAN)")
    # Non-hash outputs are never fresh hash-based
    con.execute("""
        INSERT INTO _dec_out_fresh
        SELECT tx_key, height, value, st, false FROM _dec_out WHERE part < 0
    """)
    for p in range(N_PARTS):
        kp = WORK_ROOT / "h20_key" / f"part_{p:02d}.parquet"
        sp20 = WORK_ROOT / "h20_script" / f"part_{p:02d}.parquet"
        sp32 = WORK_ROOT / "h32_script" / f"part_{p:02d}.parquet"
        own20 = WORK_ROOT / "own_spent_addr20" / f"part_{p:02d}.parquet"
        con.execute(f"""
            INSERT INTO _dec_out_fresh
            SELECT
                o.tx_key, o.height, o.value, o.st,
                (
                    CASE
                        WHEN o.st IN ('p2pkh','p2wpkh') THEN least(k.first_h, dk.fh) IS NULL AND least(o20.first_own_spend_h, dow.fh) IS NULL
                        WHEN o.st = 'p2sh'              THEN least(s20.first_h, d20.fh) IS NULL AND least(o20.first_own_spend_h, dow.fh) IS NULL
                        WHEN o.st = 'p2wsh'             THEN least(s32.first_h, d32.fh) IS NULL AND least(s32.first_h_own_only, d32.fh_own) IS NULL
                        ELSE false
                    END
                ) AS is_fresh_hash
            FROM (SELECT * FROM _dec_out WHERE part = {p}) o
            LEFT JOIN read_parquet('{kp}') k ON o.st IN ('p2pkh','p2wpkh') AND k.h160 = o.prog
            LEFT JOIN (SELECT h160, fh FROM d_key WHERE part = {p}) dk ON o.st IN ('p2pkh','p2wpkh') AND dk.h160 = o.prog
            LEFT JOIN read_parquet('{sp20}') s20 ON o.st = 'p2sh' AND s20.h20 = o.prog
            LEFT JOIN (SELECT h20, fh FROM d_s20 WHERE part = {p}) d20 ON o.st = 'p2sh' AND d20.h20 = o.prog
            LEFT JOIN read_parquet('{sp32}') s32 ON o.st = 'p2wsh' AND s32.h32 = o.prog
            LEFT JOIN (SELECT h32, fh, fh_own FROM d_s32 WHERE part = {p}) d32 ON o.st = 'p2wsh' AND d32.h32 = o.prog
            LEFT JOIN read_parquet('{own20}') o20 ON o.st IN ('p2pkh','p2wpkh','p2sh') AND o20.script_type = o.st AND o20.prog = o.prog
            LEFT JOIN (SELECT st, prog, fh FROM d_own20 WHERE part = {p}) dow ON o.st IN ('p2pkh','p2wpkh','p2sh') AND dow.st = o.st AND dow.prog = o.prog
        """)

    # Per-tx destination output shares
    con.execute("""
        CREATE OR REPLACE TEMP TABLE _tx_dest AS
        SELECT
            tx_key,
            sum(value)::HUGEINT AS out_tot,
            sum(value) FILTER (WHERE st IN ('p2pkh','p2wpkh','p2sh','p2wsh'))::HUGEINT AS out_hash,
            sum(value) FILTER (WHERE is_fresh_hash)::HUGEINT AS out_fresh_hash,
            sum(value) FILTER (WHERE st = 'p2wpkh')::HUGEINT AS out_p2wpkh,
            sum(value) FILTER (WHERE st = 'p2wsh')::HUGEINT AS out_p2wsh,
            sum(value) FILTER (WHERE st = 'p2tr')::HUGEINT AS out_p2tr
        FROM _dec_out_fresh
        GROUP BY 1
    """)

    windows = {
        "dec01_pre": (DEC_START_H, config.PIN_POSTCUT_DEC01),
        "dec02_09_pq": (config.PIN_POSTCUT_DEC01 + 1, config.PIN_POSTCUT_DEC09),
        "dec10_13_post_ledger": (config.PIN_POSTCUT_DEC09 + 1, TIP_H),
        "dec02_13_all_shock": (config.PIN_POSTCUT_DEC01 + 1, TIP_H),
        "dec01_13_all": (DEC_START_H, TIP_H),
    }
    res = {}
    for wname, (wlo, whi) in windows.items():
        # 1. Early 2009-2010 P2PK coinbase 50-BTC outputs (prev_h < 100,000, val == 50 BTC)
        cb_row = con.execute(f"""
            SELECT
                count(*)::BIGINT AS n_out,
                count(DISTINCT i.tx_key)::BIGINT AS n_tx,
                COALESCE(sum(i.val), 0)::HUGEINT AS sats,
                COALESCE(sum(i.val * COALESCE(d.out_fresh_hash, 0) / NULLIF(d.out_tot, 0)), 0)::DOUBLE AS fresh_sats,
                COALESCE(sum(i.val * COALESCE(d.out_p2wsh, 0) / NULLIF(d.out_tot, 0)), 0)::DOUBLE AS to_p2wsh_sats,
                COALESCE(sum(i.val * COALESCE(d.out_p2wpkh, 0) / NULLIF(d.out_tot, 0)), 0)::DOUBLE AS to_p2wpkh_sats,
                COALESCE(sum(i.val * COALESCE(d.out_p2tr, 0) / NULLIF(d.out_tot, 0)), 0)::DOUBLE AS to_p2tr_sats
            FROM _dec_in i
            LEFT JOIN _tx_dest d ON d.tx_key = i.tx_key
            WHERE i.height BETWEEN {wlo} AND {whi}
              AND i.st = 'p2pk' AND i.prev_h < 100000 AND i.val = 5000000000
        """).fetchall()[0]
        cb_sats = int(cb_row[2])
        p2pk_cb = {
            "outputs": int(cb_row[0]),
            "txs": int(cb_row[1]),
            "sats": cb_sats,
            "btc": round(cb_sats / 1e8, 8),
            "fresh_hash_share": round(float(cb_row[3]) / cb_sats, 6) if cb_sats else 0.0,
            "to_p2wsh_share": round(float(cb_row[4]) / cb_sats, 6) if cb_sats else 0.0,
            "to_p2wpkh_share": round(float(cb_row[5]) / cb_sats, 6) if cb_sats else 0.0,
            "to_p2tr_share": round(float(cb_row[6]) / cb_sats, 6) if cb_sats else 0.0,
        }

        # 2. Per-script-type spending concentration & destination freshness
        by_st = {}
        for st in ("p2pk", "p2tr", "p2sh", "p2wpkh", "p2pkh", "p2wsh"):
            tx_rows = con.execute(f"""
                WITH t AS (
                    SELECT i.tx_key, sum(i.val)::HUGEINT AS s_in,
                           sum(i.val) FILTER (WHERE i.val >= 10000000000)::HUGEINT AS s_ge100
                    FROM _dec_in i
                    WHERE i.height BETWEEN {wlo} AND {whi} AND i.st = '{st}'
                    GROUP BY 1
                ),
                r AS (
                    SELECT t.tx_key, t.s_in, COALESCE(t.s_ge100, 0) AS s_ge100,
                           row_number() OVER (ORDER BY t.s_in DESC, t.tx_key) AS rn,
                           COALESCE(d.out_tot, 0) AS out_tot,
                           COALESCE(d.out_hash, 0) AS out_hash,
                           COALESCE(d.out_fresh_hash, 0) AS out_fresh_hash,
                           COALESCE(d.out_p2wpkh, 0) AS out_p2wpkh
                    FROM t LEFT JOIN _tx_dest d ON d.tx_key = t.tx_key
                )
                SELECT
                    count(*)::BIGINT,
                    COALESCE(sum(s_in), 0)::HUGEINT,
                    COALESCE(sum(s_ge100), 0)::HUGEINT,
                    COALESCE(sum(s_in) FILTER (WHERE rn = 1), 0)::HUGEINT,
                    COALESCE(sum(s_in) FILTER (WHERE rn <= 10), 0)::HUGEINT,
                    COALESCE(sum(s_in * out_hash / NULLIF(out_tot, 0)), 0)::DOUBLE,
                    COALESCE(sum(s_in * out_fresh_hash / NULLIF(out_tot, 0)), 0)::DOUBLE,
                    COALESCE(sum(s_in * out_p2wpkh / NULLIF(out_tot, 0)), 0)::DOUBLE
                FROM r
            """).fetchall()[0]
            tot_s = int(tx_rows[1])
            by_st[st] = {
                "txs": int(tx_rows[0]),
                "spent_sats": tot_s,
                "spent_btc": round(tot_s / 1e8, 8),
                "ge_100btc_sats": int(tx_rows[2]),
                "ge_100btc_share": round(int(tx_rows[2]) / tot_s, 6) if tot_s else 0.0,
                "top1_tx_share": round(int(tx_rows[3]) / tot_s, 6) if tot_s else 0.0,
                "top10_tx_share": round(int(tx_rows[4]) / tot_s, 6) if tot_s else 0.0,
                "to_hash_share": round(float(tx_rows[5]) / tot_s, 6) if tot_s else 0.0,
                "to_fresh_hash_share": round(float(tx_rows[6]) / tot_s, 6) if tot_s else 0.0,
                "to_p2wpkh_share": round(float(tx_rows[7]) / tot_s, 6) if tot_s else 0.0,
            }

        res[wname] = {
            "start_height": wlo,
            "end_height": whi,
            "p2pk_coinbase_2009_2010_50btc": p2pk_cb,
            "by_input_type": by_st,
        }
    return res


def main() -> None:
    t0 = time.time()
    con = make_con()
    pins = extract_delta(con)
    build_delta_tables(con)

    # Exact daily UTC block boundaries 2026-11-30..2026-12-13 + parity heights
    dec_blks = lake_files("parts", "blocks", config.PIN_TIP_NOV30, TIP_H)
    day_rows = con.execute(f"""
        SELECT strftime(to_timestamp(time), '%Y-%m-%d') AS d,
               max(height)::INTEGER AS h_end,
               max(time)::BIGINT AS ts_end
        FROM read_parquet({dec_blks!r})
        WHERE height BETWEEN {config.PIN_TIP_NOV30} AND {TIP_H}
        GROUP BY 1 ORDER BY 1
    """).fetchall()
    extra_ts = dict(con.execute(f"""
        SELECT height, time FROM read_parquet({dec_blks!r})
        WHERE height IN (978760, 979092)
    """).fetchall())

    checkpoints = [(d, int(h), int(ts)) for d, h, ts in day_rows]
    checkpoints.append(("parity_978760", 978_760, int(extra_ts[978_760])))
    checkpoints.append(("parity_979092", 979_092, int(extra_ts[979_092])))

    cp_res = compute_checkpoints(con, checkpoints)

    # --- Mandatory 0-satoshi parity checks against stage06_crosscheck.json ---
    s06 = json.loads((config.DATA_DIR / "stage06_crosscheck.json").read_text())
    parity_checks = {}
    for s06_lbl, our_lbl in (
        ("p04_nov30_978255", "2026-11-30"),
        ("shridlock_978760", "parity_978760"),
        ("tip_979092", "parity_979092"),
    ):
        ref = s06["checkpoints"][s06_lbl]
        got = cp_res[our_lbl]
        assert got["height"] == ref["height"]
        assert got["totals"]["unspent_sats"] == ref["totals"]["unspent_sats"], (
            s06_lbl, got["totals"]["unspent_sats"], ref["totals"]["unspent_sats"]
        )
        assert got["totals"]["exposed_sats"] == ref["totals"]["primary_bip362"]["sats"], (
            s06_lbl, got["totals"]["exposed_sats"], ref["totals"]["primary_bip362"]["sats"]
        )
        for st in ALL_TYPES:
            assert got["by_type"][st]["unspent_sats"] == ref["by_type"][st]["unspent_sats"], (s06_lbl, st, "unspent")
            assert got["by_type"][st]["exposed_sats"] == ref["by_type"][st]["primary_bip362"]["sats"], (s06_lbl, st, "exposed")
        parity_checks[s06_lbl] = {
            "height": got["height"],
            "unspent_diff_sats": 0,
            "exposed_diff_sats": 0,
            "all_types_exact_satoshi_match": True,
        }
    log("Parity checks vs stage06_crosscheck.json at 978,255 / 978,760 / 979,092: 0-SATOSHI EXACT OK!")

    # --- Exact supply accounting check from 979,092 to 980,056 ---
    made_sats = int(con.execute("SELECT sum(value) FROM d_made_all").fetchall()[0][0])
    spent_sats = int(con.execute("SELECT sum(value) FROM d_spent_all").fetchall()[0][0])
    delta_sup = cp_res["2026-12-13"]["totals"]["unspent_sats"] - cp_res["parity_979092"]["totals"]["unspent_sats"]
    assert delta_sup == made_sats - spent_sats, (delta_sup, made_sats - spent_sats)
    log(f"Supply identity 979,092 -> 980,056 exact: delta={delta_sup:,} sats ({delta_sup/1e8:.8f} BTC)")

    # --- Descriptive transaction / P2PK / destination-freshness breakdown ---
    windows = compute_window_activity(con)

    # --- Summary deltas across key post-cut dates ---
    def delta_summary(a_lbl: str, b_lbl: str) -> dict:
        a, b = cp_res[a_lbl], cp_res[b_lbl]
        out = {
            "from_date": a_lbl, "from_height": a["height"],
            "to_date": b_lbl, "to_height": b["height"],
            "supply_change_sats": b["totals"]["unspent_sats"] - a["totals"]["unspent_sats"],
            "exposed_change_sats": b["totals"]["exposed_sats"] - a["totals"]["exposed_sats"],
            "exposed_change_btc": round((b["totals"]["exposed_sats"] - a["totals"]["exposed_sats"]) / 1e8, 8),
            "exposed_share_pp": round((b["totals"]["exposed_share"] - a["totals"]["exposed_share"]) * 100, 4),
            "dormant_exposed_change_sats": b["totals"]["dormant_exposed_sats"] - a["totals"]["dormant_exposed_sats"],
            "dormant_exposed_change_btc": round((b["totals"]["dormant_exposed_sats"] - a["totals"]["dormant_exposed_sats"]) / 1e8, 8),
            "by_type_exposed_change_btc": {
                st: round((b["by_type"][st]["exposed_sats"] - a["by_type"][st]["exposed_sats"]) / 1e8, 8)
                for st in ALL_TYPES
            },
            "by_type_exposed_change_sats": {
                st: b["by_type"][st]["exposed_sats"] - a["by_type"][st]["exposed_sats"]
                for st in ALL_TYPES
            },
            "by_value_band_exposed_change_sats": {
                vb: b["by_value_band"][vb]["exposed_sats"] - a["by_value_band"][vb]["exposed_sats"]
                for vb in ("lt_1btc", "1_to_100btc", "ge_100btc")
            },
        }
        return out

    daily_series = {d: cp_res[d] for d, _, _ in day_rows}
    result = {
        "stage": "06b_december_postcut",
        "window": {
            "primary_cut_date": "2026-11-30",
            "primary_cut_height": config.PIN_TIP_NOV30,
            "postcut_end_date": "2026-12-13",
            "postcut_end_height": TIP_H,
            "full_utc_days": len(day_rows) - 1,
        },
        "pins": pins,
        "parity_checks": parity_checks,
        "supply_identity_979092_to_980056": {
            "created_non_opret_sats": made_sats,
            "spent_sats": spent_sats,
            "net_sats": delta_sup,
            "exact_match": True,
        },
        "deltas": {
            "nov30_to_dec01": delta_summary("2026-11-30", "2026-12-01"),
            "dec01_to_dec09": delta_summary("2026-12-01", "2026-12-09"),
            "nov30_to_dec09": delta_summary("2026-11-30", "2026-12-09"),
            "dec09_to_dec13": delta_summary("2026-12-09", "2026-12-13"),
            "nov30_to_dec13": delta_summary("2026-11-30", "2026-12-13"),
        },
        "daily_checkpoints": daily_series,
        "window_activity": windows,
    }

    out_path = config.DATA_DIR / "stage06b_december_postcut.json"
    out_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    sha = hashlib.sha256(out_path.read_bytes()).hexdigest()
    log(f"Wrote {out_path} sha256={sha} in {time.time() - t0:.1f}s")
    for k in ("2026-11-30", "2026-12-01", "2026-12-05", "2026-12-07", "2026-12-09", "2026-12-10", "2026-12-13"):
        t = daily_series[k]["totals"]
        bt = daily_series[k]["by_type"]
        log(
            f"  {k} (h={daily_series[k]['height']}): exposed={t['exposed_btc']:,.2f} BTC ({t['exposed_share']*100:.2f}%) | "
            f"p2pk={bt['p2pk']['exposed_btc']:,.0f} p2tr={bt['p2tr']['exposed_btc']:,.0f} "
            f"p2sh={bt['p2sh']['exposed_btc']:,.0f} p2wpkh={bt['p2wpkh']['exposed_btc']:,.0f} "
            f"p2pkh={bt['p2pkh']['exposed_btc']:,.0f} p2wsh={bt['p2wsh']['exposed_btc']:,.0f}"
        )


if __name__ == "__main__":
    main()
