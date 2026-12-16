#!/usr/bin/env python3
"""
Stage 03a: Reusable 64-partitioned chain-wide first-reveal key/script database
(blocks 0..979,092) + multi-height UTXO checkpoint store (975,019..979,092).

Implements SPECIFICATION.md §3.2 (key-level first-reveal rules):
  - Key domain = union of input reveals (input_keys.pubkey_h160, script_keys_h160,
    CHECKSIG-filtered tap_script_keys) AND output exposes (P2PK, bare multisig, P2TR,
    spent or not).
  - P2PK and bare multisig full keys are curve-validated via libsecp256k1 (coincurve)
    and expanded to all 6 BIP-362 encodings (02, 03, 04 even/odd, 06, 07).
  - P2TR output keys and tapscript x-only keys are mapped to HASH160(0x02||x) and
    HASH160(0x03||x).
  - Separately tracks CHECKSIG-filtered tap_script_keys (witness_script_len <= 200),
    non-inscription >200B tap_script_keys, and unfiltered input_keys.tap_script_keys
    so Stage 03 and Stage 06 report exact row and BTC deltas.
  - Script domain = own-spent P2SH/P2WSH programs (exact at any script length via
    outputs + outputs_link), P2SH-P2WPKH wrappers HASH160(0x0014||h160) for every
    published key, and cross-format revealed redeem/witness scripts (plus tapscript
    cross-forms tracked separately for duncan0k §11.2 item 6 comparison).

Outputs live strictly in git-ignored data/work/ (never committed, local scratch only):
  - data/work/first_reveal/h20_key/part_00..63.parquet
  - data/work/first_reveal/h20_script/part_00..63.parquet
  - data/work/first_reveal/h32_script/part_00..63.parquet
  - data/work/first_reveal/own_spent_addr20/part_00..63.parquet
  - data/work/first_reveal/manifest.json
  - data/work/utxo_checkpoints/hash_part_00..63.parquet
  - data/work/utxo_checkpoints/structural_other.parquet
"""

import argparse
import ctypes
import gc
import glob
import hashlib
import json
import resource
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

import coincurve
import duckdb
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config

N_PARTS = 64
HI_H = config.PIN_TIP_RQ5            # 979,092 (monotonic MIN(h) valid for all H <= 979,092)
UTXO_MIN_H = config.PIN_TIP_DUNCAN   # 975,019 (captures all UTXOs alive at any H in [975019..979092])
MAX_SPEND_TK = ((HI_H + 1) << 15) - 1
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

WORK_ROOT = config.WORK_DIR / "first_reveal"
STAGE_ROOT = WORK_ROOT / "_stage"
UTXO_ROOT = config.WORK_DIR / "utxo_checkpoints"
SO_PATH = config.WORK_DIR / "fast_hash.so"
C_SRC = config.SRC_DIR / "fast_hash.c"
N_THREADS = 8

# Bitmask constants
K_PUBKEY_H160 = 1
K_SCRIPT_KEYS = 2
K_P2PK_OUT    = 4
K_MSIG_OUT    = 8
K_P2TR_OUT    = 16
K_TAP_CSIG    = 32
K_TAP_UNFILT  = 64
K_TAP_GT200NI = 128

S20_OWN_SPENT = 1
S20_P2WPKH_WR = 2
S20_CROSS_RW  = 4
S20_CROSS_TAP = 8

S32_OWN_SPENT = 1
S32_CROSS_RW  = 2
S32_CROSS_TAP = 4


def init_runtime() -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 65536:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(65536, hard), hard))


def load_fast_hash() -> ctypes.CDLL:
    config.WORK_DIR.mkdir(parents=True, exist_ok=True)
    if (not SO_PATH.exists()) or (C_SRC.stat().st_mtime > SO_PATH.stat().st_mtime):
        cmd = [
            "gcc", "-O3", "-march=native", "-fopenmp", "-shared", "-fPIC",
            str(C_SRC), "-o", str(SO_PATH),
        ]
        subprocess.run(cmd, check=True)
    lib = ctypes.CDLL(str(SO_PATH))
    lib.hash160_var_batch.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int,
    ]
    lib.hash160_var_batch.restype = None
    lib.xonly_to_0203_h160_batch.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int,
    ]
    lib.xonly_to_0203_h160_batch.restype = None
    lib.p2sh_p2wpkh_wrap_batch.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int,
    ]
    lib.p2sh_p2wpkh_wrap_batch.restype = None
    lib.script_cross_hashes_batch.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int,
    ]
    lib.script_cross_hashes_batch.restype = None
    lib.extract_checksig_xkeys_batch.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int64,
    ]
    lib.extract_checksig_xkeys_batch.restype = ctypes.c_int64

    # Quick self-test on Genesis pubkey + G wrapper
    gen = np.frombuffer(bytes.fromhex(
        "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61de"
        "b649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
    ), dtype=np.uint8)
    offs = np.array([0, len(gen)], dtype=np.int64)
    out20 = np.empty(20, dtype=np.uint8)
    lib.hash160_var_batch(gen.ctypes.data, offs.ctypes.data, 1, out20.ctypes.data, 1)
    assert bytes(out20).hex() == "62e907b15cbf27d5425399ebf6f0fb50ebb88f18", "fast_hash Genesis self-test failed"

    g_x = np.frombuffer(bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"), dtype=np.uint8)
    oe = np.empty(20, dtype=np.uint8)
    oo = np.empty(20, dtype=np.uint8)
    lib.xonly_to_0203_h160_batch(g_x.ctypes.data, 1, oe.ctypes.data, oo.ctypes.data, 1)
    assert bytes(oe).hex() == "751e76e8199196d454941c45d1b3a323f1433bd6", "fast_hash G xonly self-test failed"

    w = np.empty(20, dtype=np.uint8)
    lib.p2sh_p2wpkh_wrap_batch(oe.ctypes.data, 1, w.ctypes.data, 1)
    exp_w = hashlib.new("ripemd160", hashlib.sha256(b"\x00\x14" + bytes(oe)).digest()).digest()
    assert bytes(w) == exp_w, "fast_hash wrapper self-test failed"
    return lib


def make_con(mem_gb: int = 16, threads: int = 8) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute(
        f"SET memory_limit='{mem_gb}GB'; SET threads={threads}; "
        "SET preserve_insertion_order=false; SET temp_directory='/tmp/duckdb_spill';"
    )
    return con


def write_bucketed_fixed(
    hashes_u8: np.ndarray,
    heights_i32: np.ndarray,
    width: int,
    out_dir: Path,
    tag: str,
    mask_u8: np.ndarray | None = None,
) -> int:
    """Scatter fixed-width hashes (N, width) into 64 hash-prefix buckets (byte0 >> 2)."""
    n = len(heights_i32)
    if n == 0:
        return 0
    h2d = hashes_u8.reshape(n, width)
    buckets = h2d[:, 0] >> 2
    order = np.argsort(buckets, kind="stable")
    counts = np.bincount(buckets, minlength=N_PARTS)

    pos = 0
    for p in range(N_PARTS):
        c = int(counts[p])
        if c == 0:
            continue
        pdir = out_dir / f"part_{p:02d}"
        pdir.mkdir(parents=True, exist_ok=True)
        idx = order[pos:pos + c]
        sub_h = np.ascontiguousarray(h2d[idx])
        arr_h = pa.FixedSizeBinaryArray.from_buffers(pa.binary(width), c, [None, pa.py_buffer(sub_h)])
        cols = {"h": arr_h, "first_h": pa.array(heights_i32[idx], type=pa.int32())}
        if mask_u8 is not None:
            cols["mask"] = pa.array(mask_u8[idx], type=pa.uint8())
        pq.write_table(pa.table(cols), pdir / f"{tag}.parquet", compression="zstd")
        pos += c
    return n


def script_pushes(s: bytes) -> list[bytes]:
    out, i, n = [], 0, len(s)
    try:
        while i < n:
            op = s[i]
            i += 1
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
            out.append(s[i:i + ln])
            i += ln
    except (IndexError, struct.error):
        pass
    return out


def expand_full_pubkey_6_encodings(pk: bytes) -> list[bytes]:
    """Validate secp256k1 point (02/03/04/06/07) via coincurve and return all 6 BIP-362 encodings."""
    ln = len(pk)
    if ln == 33 and pk[0] in (2, 3):
        raw = pk
    elif ln == 65 and pk[0] == 4:
        raw = pk
    elif ln == 65 and pk[0] in (6, 7):
        if (pk[64] & 1) != (pk[0] - 6):
            return []
        raw = b"\x04" + pk[1:]
    else:
        return []
    try:
        uncomp = coincurve.PublicKey(raw).format(compressed=False)
    except Exception:
        return []
    x = uncomp[1:33]
    y_int = int.from_bytes(uncomp[33:65], "big")
    if y_int & 1:
        y_odd = uncomp[33:65]
        y_even = (SECP_P - y_int).to_bytes(32, "big")
    else:
        y_even = uncomp[33:65]
        y_odd = (SECP_P - y_int).to_bytes(32, "big")
    return [
        b"\x02" + x,
        b"\x03" + x,
        b"\x04" + x + y_even,
        b"\x04" + x + y_odd,
        b"\x06" + x + y_even,
        b"\x07" + x + y_odd,
    ]


def arrow_col_to_fixed_u8(col: pa.ChunkedArray, width: int) -> np.ndarray:
    """Convert a DuckDB BLOB Arrow ChunkedArray of uniform length `width` into contiguous uint8 (N, width).
    Iterates chunks directly to avoid PyArrow's 2 GB 32-bit binary offset overflow in combine_chunks()."""
    total = len(col)
    if total == 0:
        return np.empty((0, width), dtype=np.uint8)
    out = np.empty((total, width), dtype=np.uint8)
    pos = 0
    for chunk in col.chunks:
        nc = len(chunk)
        if nc == 0:
            continue
        if pa.types.is_fixed_size_binary(chunk.type):
            assert chunk.type.byte_width == width
            out[pos:pos + nc] = np.frombuffer(
                chunk.buffers()[1], dtype=np.uint8, offset=chunk.offset * width, count=nc * width
            ).reshape(nc, width)
        else:
            if hasattr(pa.types, "is_binary_view") and pa.types.is_binary_view(chunk.type):
                chunk = chunk.cast(pa.large_binary())
            dt = np.int64 if pa.types.is_large_binary(chunk.type) else np.int32
            offs = np.frombuffer(
                chunk.buffers()[1], dtype=dt, offset=chunk.offset * np.dtype(dt).itemsize, count=nc + 1
            )
            start, end = int(offs[0]), int(offs[-1])
            if end - start == nc * width and np.all(np.diff(offs) == width):
                out[pos:pos + nc] = np.frombuffer(
                    chunk.buffers()[2], dtype=np.uint8, offset=start, count=nc * width
                ).reshape(nc, width)
            else:
                for i, val in enumerate(chunk.to_pylist()):
                    out[pos + i] = np.frombuffer(val, dtype=np.uint8, count=width)
        pos += nc
    return out


def arrow_varbin_to_flat(col: pa.ChunkedArray) -> tuple[np.ndarray, np.ndarray]:
    """Convert Arrow binary/large_binary/binary_view ChunkedArray into (contiguous uint8 ndarray, int64 offsets[N+1]).
    Iterates chunks directly to avoid PyArrow's 2 GB 32-bit binary offset overflow in combine_chunks()."""
    total = len(col)
    if total == 0:
        return np.empty(0, dtype=np.uint8), np.zeros(1, dtype=np.int64)
    chunk_infos = []
    tot_bytes = 0
    for chunk in col.chunks:
        nc = len(chunk)
        if nc == 0:
            continue
        if hasattr(pa.types, "is_binary_view") and pa.types.is_binary_view(chunk.type):
            chunk = chunk.cast(pa.large_binary())
        dt = np.int64 if pa.types.is_large_binary(chunk.type) else np.int32
        offs = np.frombuffer(
            chunk.buffers()[1], dtype=dt, offset=chunk.offset * np.dtype(dt).itemsize, count=nc + 1
        ).astype(np.int64)
        start, end = int(offs[0]), int(offs[-1])
        chunk_infos.append((chunk, nc, offs, start, end))
        tot_bytes += (end - start)

    all_offs = np.empty(total + 1, dtype=np.int64)
    all_data = np.empty(tot_bytes, dtype=np.uint8)
    row_pos = 0
    byte_pos = 0
    all_offs[0] = 0
    for chunk, nc, offs, start, end in chunk_infos:
        nbytes = end - start
        if nbytes > 0:
            all_data[byte_pos:byte_pos + nbytes] = np.frombuffer(
                chunk.buffers()[2], dtype=np.uint8, offset=start, count=nbytes
            )
        all_offs[row_pos + 1:row_pos + nc + 1] = (offs[1:] - start) + byte_pos
        row_pos += nc
        byte_pos += nbytes
    return all_data, all_offs


def xonly_table_to_bucketed_h20(
    lib: ctypes.CDLL,
    x32_u8: np.ndarray,
    heights_i32: np.ndarray,
    out_dir: Path,
    tag: str,
    mask_val: int,
) -> int:
    n = len(heights_i32)
    if n == 0:
        return 0
    x_c = np.ascontiguousarray(x32_u8.reshape(n, 32))
    out_e = np.empty((n, 20), dtype=np.uint8)
    out_o = np.empty((n, 20), dtype=np.uint8)
    lib.xonly_to_0203_h160_batch(
        x_c.ctypes.data, ctypes.c_size_t(n),
        out_e.ctypes.data, out_o.ctypes.data, ctypes.c_int(N_THREADS),
    )
    both_h = np.vstack([out_e, out_o])
    both_ht = np.concatenate([heights_i32, heights_i32])
    both_m = np.full(2 * n, mask_val, dtype=np.uint8)
    return write_bucketed_fixed(both_h, both_ht, 20, out_dir, tag, mask_u8=both_m)


# ===================================================================================================
# PHASE 1: Outputs -> P2PK / bare multisig / P2TR keys + own-spent P2SH/P2WSH/addr + UTXO checkpoints
# ===================================================================================================
def run_phase1(lib: ctypes.CDLL) -> dict:
    marker = WORK_ROOT / "_done_phase1.json"
    if marker.exists():
        print("[Phase 1] Already complete, skipping.", flush=True)
        return json.loads(marker.read_text())

    t0 = time.time()
    print("[Phase 1] Extracting P2PK, bare multisig, P2TR output keys + own-spent scripts + UTXO checkpoints...", flush=True)
    con = make_con(mem_gb=16, threads=N_THREADS)
    con.execute(f"ATTACH '{config.CATALOG_DB}' AS chain (READ_ONLY)")

    # 1A. P2PK & bare multisig (dedup scripts in DuckDB first — includes Genesis tx_key=0!)
    t1 = time.time()
    rows = con.execute(f"""
        SELECT script_type, script, min(height) AS mh
        FROM chain.outputs
        WHERE height <= {HI_H}
          AND script_type IN ('p2pk', 'multisig')
          AND script IS NOT NULL
        GROUP BY 1, 2
    """).fetchall()
    print(f"  [1A] Distinct P2PK/multisig scripts: {len(rows):,} in {time.time()-t1:.1f}s", flush=True)

    pk_min_h: dict[tuple[int, bytes], int] = {}
    for st, sc, mh in rows:
        mask_bit = K_P2PK_OUT if st == "p2pk" else K_MSIG_OUT
        sc_b = bytes(sc)
        for p in script_pushes(sc_b):
            if (len(p) == 33 and p[0] in (2, 3)) or (len(p) == 65 and p[0] in (4, 6, 7)):
                key = (mask_bit, p)
                prev = pk_min_h.get(key)
                if prev is None or mh < prev:
                    pk_min_h[key] = int(mh)

    enc_blobs: list[bytes] = []
    enc_hts: list[int] = []
    enc_masks: list[int] = []
    valid_p2pk_pks = 0
    valid_msig_pks = 0
    invalid_pks = 0
    for (mbit, pk), mh in pk_min_h.items():
        encs = expand_full_pubkey_6_encodings(pk)
        if not encs:
            invalid_pks += 1
            continue
        if mbit == K_P2PK_OUT:
            valid_p2pk_pks += 1
        else:
            valid_msig_pks += 1
        for e in encs:
            enc_blobs.append(e)
            enc_hts.append(mh)
            enc_masks.append(mbit)

    offs = np.zeros(len(enc_blobs) + 1, dtype=np.int64)
    for i, b in enumerate(enc_blobs):
        offs[i + 1] = offs[i] + len(b)
    flat_u8 = np.frombuffer(b"".join(enc_blobs), dtype=np.uint8)
    out20 = np.empty((len(enc_blobs), 20), dtype=np.uint8)
    lib.hash160_var_batch(
        flat_u8.ctypes.data, offs.ctypes.data, len(enc_blobs),
        out20.ctypes.data, N_THREADS,
    )
    write_bucketed_fixed(
        out20, np.array(enc_hts, dtype=np.int32), 20,
        STAGE_ROOT / "h20_key", "p1a_p2pk_msig",
        mask_u8=np.array(enc_masks, dtype=np.uint8),
    )
    print(
        f"  [1A] Expanded valid p2pk={valid_p2pk_pks:,}, msig={valid_msig_pks:,} "
        f"(invalid={invalid_pks:,}) -> {len(enc_blobs):,} 6-enc hashes in {time.time()-t1:.1f}s",
        flush=True,
    )

    # 1B. P2TR output keys (0..979,092, batched by height range)
    t2 = time.time()
    out_files = sorted(glob.glob(str(config.PARTS_DIR / "outputs_*.parquet")))
    out_by_start = {
        int(Path(p).stem.split("_")[-2]): p
        for p in out_files
        if int(Path(p).stem.split("_")[-2]) <= (HI_H // 1000) * 1000
    }
    starts = sorted(out_by_start.keys())
    p2tr_total_unique_batches = 0
    for b_idx in range(0, len(starts), 20):
        batch_starts = starts[b_idx:b_idx + 20]
        batch_files = [out_by_start[s] for s in batch_starts]
        tbl = con.sql(f"""
            SELECT script[3:34] AS q, CAST(min(height) AS INTEGER) AS mh
            FROM read_parquet({batch_files!r})
            WHERE height <= {HI_H}
              AND script_type = 'p2tr'
              AND octet_length(script) = 34
            GROUP BY 1
        """).to_arrow_table()
        if tbl.num_rows > 0:
            q_u8 = arrow_col_to_fixed_u8(tbl["q"], 32)
            mh_i32 = tbl["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
            xonly_table_to_bucketed_h20(
                lib, q_u8, mh_i32,
                STAGE_ROOT / "h20_key", f"p1b_p2tr_b{b_idx//20:02d}", K_P2TR_OUT,
            )
            p2tr_total_unique_batches += tbl.num_rows
    print(f"  [1B] P2TR output keys (batch-dedup rows={p2tr_total_unique_batches:,}) in {time.time()-t2:.1f}s", flush=True)

    # 1C. Chunked outputs + outputs_link + _inc_spends
    t3 = time.time()
    inc_dir = config.CHAIN_LAKE_DIR / "linked_inc"
    inc_files = sorted(glob.glob(str(inc_dir / "spends_*.parquet")))
    con.execute(f"""
        CREATE TEMP TABLE _inc_spends AS
        SELECT prev_tx_key, prev_vout, spend_tx_key
        FROM read_parquet({inc_files!r})
        WHERE spend_tx_key <= {MAX_SPEND_TK}
    """)
    n_inc = con.execute("SELECT count(*) FROM _inc_spends").fetchone()[0]
    print(f"  [1C] Loaded {n_inc:,} incremental spends (<= {HI_H})", flush=True)

    linked_dir = config.CHAIN_LAKE_DIR / "linked"
    linked_by_start = {
        int(Path(p).stem.split("_")[-2]): p
        for p in sorted(glob.glob(str(linked_dir / "outputs_link_*.parquet")))
    }

    utxo_hash_stage = UTXO_ROOT / "_hash_stage"
    utxo_struct_stage = UTXO_ROOT / "_struct_stage"
    utxo_hash_stage.mkdir(parents=True, exist_ok=True)
    utxo_struct_stage.mkdir(parents=True, exist_ok=True)
    excl_tks_sql = ",".join(str(x) for x in config.CONSENSUS_UNSPENDABLE_TX_KEYS)

    total_utxo_hash = 0
    total_utxo_struct = 0
    for b_idx in range(0, len(starts), 20):
        batch_id = b_idx // 20
        batch_starts = starts[b_idx:b_idx + 20]
        con.execute("DROP TABLE IF EXISTS _b_own20; DROP TABLE IF EXISTS _b_own32; DROP TABLE IF EXISTS _b_utxo_h; DROP TABLE IF EXISTS _b_utxo_s;")
        con.execute("CREATE TEMP TABLE _b_own20 (st VARCHAR, prog BLOB, sh INTEGER)")
        con.execute("CREATE TEMP TABLE _b_own32 (prog BLOB, sh INTEGER)")
        con.execute("CREATE TEMP TABLE _b_utxo_h (height INTEGER, spend_h INTEGER, value BIGINT, script_type VARCHAR, prog BLOB)")
        con.execute("CREATE TEMP TABLE _b_utxo_s (height INTEGER, spend_h INTEGER, value BIGINT, script_type VARCHAR)")

        for sh in batch_starts:
            of = out_by_start[sh]
            lf = linked_by_start.get(sh)
            lo_tk = sh << 15
            hi_tk = ((min(sh + 999, HI_H) + 1) << 15) - 1

            if lf is not None:
                join_cte = f"""
                    WITH o AS (
                        SELECT tx_key, height, vout, value, script_type, script
                        FROM read_parquet('{of}')
                        WHERE height <= {HI_H} AND script_type != 'op_return'
                    ),
                    l AS (SELECT tx_key, vout, spend_tx_key FROM read_parquet('{lf}')),
                    s AS (SELECT prev_tx_key, prev_vout, spend_tx_key FROM _inc_spends WHERE prev_tx_key BETWEEN {lo_tk} AND {hi_tk}),
                    j AS (
                        SELECT o.tx_key, o.height, o.value, o.script_type, o.script,
                               CASE
                                   WHEN COALESCE(l.spend_tx_key, s.spend_tx_key) IS NOT NULL
                                    AND COALESCE(l.spend_tx_key, s.spend_tx_key) <= {MAX_SPEND_TK}
                                   THEN CAST(COALESCE(l.spend_tx_key, s.spend_tx_key) >> 15 AS INTEGER)
                                   ELSE NULL
                               END AS spend_h
                        FROM o
                        LEFT JOIN l ON l.tx_key = o.tx_key AND l.vout = o.vout
                        LEFT JOIN s ON s.prev_tx_key = o.tx_key AND s.prev_vout = o.vout
                    )
                """
            else:
                join_cte = f"""
                    WITH o AS (
                        SELECT tx_key, height, vout, value, script_type, script
                        FROM read_parquet('{of}')
                        WHERE height <= {HI_H} AND script_type != 'op_return'
                    ),
                    s AS (SELECT prev_tx_key, prev_vout, spend_tx_key FROM _inc_spends WHERE prev_tx_key BETWEEN {lo_tk} AND {hi_tk}),
                    j AS (
                        SELECT o.tx_key, o.height, o.value, o.script_type, o.script,
                               CASE
                                   WHEN s.spend_tx_key IS NOT NULL AND s.spend_tx_key <= {MAX_SPEND_TK}
                                   THEN CAST(s.spend_tx_key >> 15 AS INTEGER)
                                   ELSE NULL
                               END AS spend_h
                        FROM o
                        LEFT JOIN s ON s.prev_tx_key = o.tx_key AND s.prev_vout = o.vout
                    )
                """

            con.execute(f"CREATE OR REPLACE TEMP TABLE _cj AS {join_cte} SELECT * FROM j")

            con.execute("""
                INSERT INTO _b_own20
                SELECT script_type,
                       CASE WHEN script_type = 'p2pkh' THEN script[4:23] ELSE script[3:22] END AS prog,
                       min(spend_h) AS sh
                FROM _cj
                WHERE spend_h IS NOT NULL
                  AND ((script_type = 'p2pkh' AND octet_length(script) = 25)
                    OR (script_type = 'p2wpkh' AND octet_length(script) = 22)
                    OR (script_type = 'p2sh' AND octet_length(script) = 23))
                GROUP BY 1, 2
            """)

            con.execute("""
                INSERT INTO _b_own32
                SELECT script[3:34] AS prog, min(spend_h) AS sh
                FROM _cj
                WHERE spend_h IS NOT NULL AND script_type = 'p2wsh' AND octet_length(script) = 34
                GROUP BY 1
            """)

            con.execute(f"""
                INSERT INTO _b_utxo_h
                SELECT height, spend_h, value, script_type,
                       CASE
                           WHEN script_type = 'p2pkh'  THEN script[4:23]
                           WHEN script_type = 'p2wpkh' THEN script[3:22]
                           WHEN script_type = 'p2sh'   THEN script[3:22]
                           WHEN script_type = 'p2wsh'  THEN script[3:34]
                       END AS prog
                FROM _cj
                WHERE tx_key NOT IN ({excl_tks_sql})
                  AND (spend_h IS NULL OR spend_h > {UTXO_MIN_H})
                  AND ((script_type = 'p2pkh' AND octet_length(script) = 25)
                    OR (script_type = 'p2wpkh' AND octet_length(script) = 22)
                    OR (script_type = 'p2sh' AND octet_length(script) = 23)
                    OR (script_type = 'p2wsh' AND octet_length(script) = 34))
            """)

            con.execute(f"""
                INSERT INTO _b_utxo_s
                SELECT height, spend_h, value, script_type
                FROM _cj
                WHERE tx_key NOT IN ({excl_tks_sql})
                  AND (spend_h IS NULL OR spend_h > {UTXO_MIN_H})
                  AND script_type NOT IN ('p2pkh', 'p2wpkh', 'p2sh', 'p2wsh')
            """)

        t_sh = con.sql("""
            SELECT prog, CAST(min(sh) AS INTEGER) AS mh
            FROM _b_own20 WHERE st = 'p2sh' GROUP BY 1
        """).to_arrow_table()
        if t_sh.num_rows > 0:
            p20 = arrow_col_to_fixed_u8(t_sh["prog"], 20)
            mh = t_sh["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
            write_bucketed_fixed(
                p20, mh, 20, STAGE_ROOT / "h20_script", f"p1c_own_p2sh_b{batch_id:02d}",
                mask_u8=np.full(len(mh), S20_OWN_SPENT, dtype=np.uint8),
            )

        for st_name in ("p2pkh", "p2wpkh", "p2sh"):
            t_ad = con.sql(f"""
                SELECT prog, CAST(min(sh) AS INTEGER) AS mh
                FROM _b_own20 WHERE st = '{st_name}' GROUP BY 1
            """).to_arrow_table()
            if t_ad.num_rows > 0:
                p20 = arrow_col_to_fixed_u8(t_ad["prog"], 20)
                mh = t_ad["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
                write_bucketed_fixed(p20, mh, 20, STAGE_ROOT / f"own_{st_name}", f"b{batch_id:02d}")

        t_wsh = con.sql("""
            SELECT prog, CAST(min(sh) AS INTEGER) AS mh
            FROM _b_own32 GROUP BY 1
        """).to_arrow_table()
        if t_wsh.num_rows > 0:
            p32 = arrow_col_to_fixed_u8(t_wsh["prog"], 32)
            mh = t_wsh["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
            write_bucketed_fixed(
                p32, mh, 32, STAGE_ROOT / "h32_script", f"p1c_own_p2wsh_b{batch_id:02d}",
                mask_u8=np.full(len(mh), S32_OWN_SPENT, dtype=np.uint8),
            )

        nh = con.execute("SELECT count(*) FROM _b_utxo_h").fetchone()[0]
        ns = con.execute("SELECT count(*) FROM _b_utxo_s").fetchone()[0]
        total_utxo_hash += nh
        total_utxo_struct += ns
        if nh > 0:
            con.execute(f"""
                COPY (
                    SELECT height, spend_h, value, script_type, prog,
                           CAST(('0x' || hex(prog[1:1])) AS INTEGER) >> 2 AS part
                    FROM _b_utxo_h
                ) TO '{utxo_hash_stage}/b{batch_id:02d}'
                (FORMAT PARQUET, PARTITION_BY (part), COMPRESSION ZSTD, OVERWRITE_OR_IGNORE)
            """)
        if ns > 0:
            con.execute(f"""
                COPY _b_utxo_s TO '{utxo_struct_stage}/b{batch_id:02d}.parquet' (FORMAT PARQUET, COMPRESSION ZSTD)
            """)
        print(
            f"  [1C] batch {batch_id+1:02d}/{(len(starts)+19)//20:02d} (h<={batch_starts[-1]+999:,}): "
            f"utxo_h={total_utxo_hash:,}, utxo_s={total_utxo_struct:,}, elapsed={time.time()-t3:.1f}s",
            flush=True,
        )
        gc.collect()

    print("  [1C] Consolidating UTXO checkpoint files...", flush=True)
    for p in range(N_PARTS):
        pfiles = sorted(glob.glob(str(utxo_hash_stage / f"b*/part={p}/*.parquet")))
        if pfiles:
            con.execute(f"""
                COPY (SELECT height, spend_h, value, script_type, prog FROM read_parquet({pfiles!r}))
                TO '{UTXO_ROOT}/hash_part_{p:02d}.parquet' (FORMAT PARQUET, COMPRESSION ZSTD)
            """)
    sfiles = sorted(glob.glob(str(utxo_struct_stage / "*.parquet")))
    if sfiles:
        con.execute(f"""
            COPY (SELECT height, spend_h, value, script_type FROM read_parquet({sfiles!r}))
            TO '{UTXO_ROOT}/structural_other.parquet' (FORMAT PARQUET, COMPRESSION ZSTD)
        """)
    shutil.rmtree(utxo_hash_stage, ignore_errors=True)
    shutil.rmtree(utxo_struct_stage, ignore_errors=True)
    con.close()

    stats = {
        "valid_p2pk_pks": valid_p2pk_pks,
        "valid_msig_pks": valid_msig_pks,
        "invalid_p2pk_msig_pks": invalid_pks,
        "p2tr_batch_unique_rows": p2tr_total_unique_batches,
        "utxo_checkpoint_hash_rows": total_utxo_hash,
        "utxo_checkpoint_struct_rows": total_utxo_struct,
        "elapsed_s": round(time.time() - t0, 1),
    }
    marker.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"[Phase 1] Done in {stats['elapsed_s']}s", flush=True)
    return stats


# ===================================================================================================
# PHASE 2: input_keys -> pubkey_h160, script_keys_h160, unfiltered tap_script_keys
# ===================================================================================================
def run_phase2(lib: ctypes.CDLL) -> dict:
    marker = WORK_ROOT / "_done_phase2.json"
    if marker.exists():
        print("[Phase 2] Already complete, skipping.", flush=True)
        return json.loads(marker.read_text())

    t0 = time.time()
    print("[Phase 2] Scanning input_keys (pubkey_h160, script_keys_h160, unfiltered tap_script_keys)...", flush=True)
    con = make_con(mem_gb=16, threads=N_THREADS)

    ik_files = sorted(glob.glob(str(config.KEYS_DIR / "input_keys_*.parquet")))
    ik_by_start = {
        int(Path(p).stem.split("_")[-2]): p
        for p in ik_files
        if int(Path(p).stem.split("_")[-2]) <= (HI_H // 1000) * 1000
    }
    starts = sorted(ik_by_start.keys())
    tot_pk = 0
    tot_sk = 0
    tot_tk = 0

    for b_idx in range(0, len(starts), 20):
        batch_id = b_idx // 20
        batch_starts = starts[b_idx:b_idx + 20]
        bfiles = [ik_by_start[s] for s in batch_starts]
        tb = time.time()

        t_pk = con.sql(f"""
            SELECT pubkey_h160 AS h, CAST(min(height) AS INTEGER) AS mh
            FROM read_parquet({bfiles!r})
            WHERE height <= {HI_H} AND pubkey_h160 IS NOT NULL AND octet_length(pubkey_h160) = 20
            GROUP BY 1
        """).to_arrow_table()
        if t_pk.num_rows > 0:
            h_u8 = arrow_col_to_fixed_u8(t_pk["h"], 20)
            mh = t_pk["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
            write_bucketed_fixed(
                h_u8, mh, 20, STAGE_ROOT / "h20_key", f"p2_pk_b{batch_id:02d}",
                mask_u8=np.full(len(mh), K_PUBKEY_H160, dtype=np.uint8),
            )
            tot_pk += t_pk.num_rows

        t_sk = con.sql(f"""
            SELECT k AS h, CAST(min(height) AS INTEGER) AS mh
            FROM (
                SELECT height, unnest(script_keys_h160) AS k
                FROM read_parquet({bfiles!r})
                WHERE height <= {HI_H} AND script_keys_h160 IS NOT NULL
            )
            WHERE k IS NOT NULL AND octet_length(k) = 20
            GROUP BY 1
        """).to_arrow_table()
        if t_sk.num_rows > 0:
            h_u8 = arrow_col_to_fixed_u8(t_sk["h"], 20)
            mh = t_sk["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
            write_bucketed_fixed(
                h_u8, mh, 20, STAGE_ROOT / "h20_key", f"p2_sk_b{batch_id:02d}",
                mask_u8=np.full(len(mh), K_SCRIPT_KEYS, dtype=np.uint8),
            )
            tot_sk += t_sk.num_rows

        if batch_starts[-1] + 999 >= 709_632:
            t_tk = con.sql(f"""
                SELECT k AS x, CAST(min(height) AS INTEGER) AS mh
                FROM (
                    SELECT height, unnest(tap_script_keys) AS k
                    FROM read_parquet({bfiles!r})
                    WHERE height BETWEEN 709632 AND {HI_H} AND tap_script_keys IS NOT NULL
                )
                WHERE k IS NOT NULL AND octet_length(k) = 32
                GROUP BY 1
            """).to_arrow_table()
            if t_tk.num_rows > 0:
                x_u8 = arrow_col_to_fixed_u8(t_tk["x"], 32)
                mh = t_tk["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
                xonly_table_to_bucketed_h20(
                    lib, x_u8, mh,
                    STAGE_ROOT / "h20_key_unfilt", f"p2_tap_unfilt_b{batch_id:02d}", K_TAP_UNFILT,
                )
                tot_tk += t_tk.num_rows

        print(
            f"  [Phase 2] batch {batch_id+1:02d}/{(len(starts)+19)//20:02d} (h<={batch_starts[-1]+999:,}): "
            f"pk={t_pk.num_rows:,} sk={t_sk.num_rows:,} ({time.time()-tb:.1f}s)",
            flush=True,
        )
        gc.collect()

    con.close()
    stats = {
        "batch_unique_pk_rows": tot_pk,
        "batch_unique_sk_rows": tot_sk,
        "batch_unique_unfilt_tap_x_rows": tot_tk,
        "elapsed_s": round(time.time() - t0, 1),
    }
    marker.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"[Phase 2] Done in {stats['elapsed_s']}s", flush=True)
    return stats


# ===================================================================================================
# PHASE 3: parts/inputs -> CHECKSIG-filtered tap_script_keys + cross-format revealed scripts
# ===================================================================================================
def run_phase3(lib: ctypes.CDLL) -> dict:
    marker = WORK_ROOT / "_done_phase3.json"
    if marker.exists():
        print("[Phase 3] Already complete, skipping.", flush=True)
        return json.loads(marker.read_text())

    t0 = time.time()
    print("[Phase 3] Scanning parts/inputs (CHECKSIG-filtered tapscripts + cross-format redeem/witness scripts)...", flush=True)
    con = make_con(mem_gb=16, threads=N_THREADS)

    in_files = sorted(glob.glob(str(config.PARTS_DIR / "inputs_*.parquet")))
    in_by_start = {
        int(Path(p).stem.split("_")[-2]): p
        for p in in_files
        if int(Path(p).stem.split("_")[-2]) <= (HI_H // 1000) * 1000
    }
    ik_files = sorted(glob.glob(str(config.KEYS_DIR / "input_keys_*.parquet")))
    ik_by_start = {
        int(Path(p).stem.split("_")[-2]): p
        for p in ik_files
        if int(Path(p).stem.split("_")[-2]) <= (HI_H // 1000) * 1000
    }
    starts = sorted(in_by_start.keys())

    tot_csig_x = 0
    tot_gt200_ni_x = 0
    tot_rw_scripts = 0
    tot_tap_scripts = 0

    for b_idx in range(0, len(starts), 20):
        batch_id = b_idx // 20
        batch_starts = starts[b_idx:b_idx + 20]
        bfiles = [in_by_start[s] for s in batch_starts]
        tb = time.time()

        # 3A. CHECKSIG-filtered tap_script_keys (tap_depth >= 0, leaf version 0xc0, witness_script_len <= 200)
        if batch_starts[-1] + 999 >= 709_632:
            t_ts = con.sql(f"""
                SELECT witness_script AS ws, CAST(min(height) AS INTEGER) AS mh
                FROM read_parquet({bfiles!r})
                WHERE height BETWEEN 709632 AND {HI_H}
                  AND tap_depth >= 0
                  AND tap_leaf_version = 192
                  AND witness_script_len BETWEEN 1 AND 200
                  AND witness_script IS NOT NULL
                GROUP BY 1
            """).to_arrow_table()
            if t_ts.num_rows > 0:
                blob, offs = arrow_varbin_to_flat(t_ts["ws"])
                mh_arr = t_ts["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
                max_out = max(1024, t_ts.num_rows * 6)
                out_row = np.empty(max_out, dtype=np.int32)
                out_x = np.empty((max_out, 32), dtype=np.uint8)
                cnt = lib.extract_checksig_xkeys_batch(
                    blob.ctypes.data, offs.ctypes.data, ctypes.c_size_t(t_ts.num_rows),
                    out_row.ctypes.data, out_x.ctypes.data, ctypes.c_int64(max_out),
                )
                assert cnt >= 0, f"extract_checksig_xkeys_batch overflowed max_out={max_out}"
                if cnt > 0:
                    x_found = out_x[:cnt]
                    h_found = mh_arr[out_row[:cnt]]
                    xonly_table_to_bucketed_h20(
                        lib, x_found, h_found,
                        STAGE_ROOT / "h20_key", f"p3a_tap_csig_b{batch_id:02d}", K_TAP_CSIG,
                    )
                    tot_csig_x += int(cnt)

            # 3B. Non-inscription tapscripts > 200 B (join to input_keys.tap_script_keys)
            ik_bfiles = [ik_by_start[s] for s in batch_starts]
            t_gt = con.sql(f"""
                WITH gt AS (
                    SELECT tx_key, vin, height
                    FROM read_parquet({bfiles!r})
                    WHERE height BETWEEN 709632 AND {HI_H}
                      AND tap_depth >= 0
                      AND tap_leaf_version = 192
                      AND witness_script_len > 200
                      AND NOT inscription
                ),
                ik AS (
                    SELECT tx_key, vin, tap_script_keys
                    FROM read_parquet({ik_bfiles!r})
                    WHERE height BETWEEN 709632 AND {HI_H}
                      AND tap_script_keys IS NOT NULL
                )
                SELECT k AS x, CAST(min(height) AS INTEGER) AS mh
                FROM (
                    SELECT gt.height, unnest(ik.tap_script_keys) AS k
                    FROM gt JOIN ik ON ik.tx_key = gt.tx_key AND ik.vin = gt.vin
                )
                WHERE k IS NOT NULL AND octet_length(k) = 32
                GROUP BY 1
            """).to_arrow_table()
            if t_gt.num_rows > 0:
                x_u8 = arrow_col_to_fixed_u8(t_gt["x"], 32)
                mh = t_gt["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
                xonly_table_to_bucketed_h20(
                    lib, x_u8, mh,
                    STAGE_ROOT / "h20_key_gt200", f"p3b_tap_gt200ni_b{batch_id:02d}", K_TAP_GT200NI,
                )
                tot_gt200_ni_x += t_gt.num_rows

        # 3C. Cross-format revealed redeem/witness scripts (non-taproot)
        t_rw = con.sql(f"""
            WITH all_rw AS (
                SELECT redeem_script AS sc, (redeem_script_len > 200) AS is_sha, height
                FROM read_parquet({bfiles!r})
                WHERE height <= {HI_H}
                  AND redeem_script_len > 0
                  AND redeem_script IS NOT NULL
                  AND NOT (redeem_script_len = 22 AND hex(redeem_script[1:2]) = '0014')
                UNION ALL
                SELECT witness_script AS sc, (witness_script_len > 200) AS is_sha, height
                FROM read_parquet({bfiles!r})
                WHERE height <= {HI_H}
                  AND tap_depth < 0
                  AND witness_script_len > 0
                  AND witness_script IS NOT NULL
            )
            SELECT sc, is_sha, CAST(min(height) AS INTEGER) AS mh
            FROM all_rw
            GROUP BY 1, 2
        """).to_arrow_table()
        if t_rw.num_rows > 0:
            n_rw = t_rw.num_rows
            blob, offs = arrow_varbin_to_flat(t_rw["sc"])
            is_sha = np.ascontiguousarray(t_rw["is_sha"].to_numpy(zero_copy_only=False).astype(np.uint8))
            mh = t_rw["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
            out_h20_raw = np.empty((n_rw, 20), dtype=np.uint8)
            out_h20_wrap = np.empty((n_rw, 20), dtype=np.uint8)
            out_h32 = np.empty((n_rw, 32), dtype=np.uint8)
            lib.script_cross_hashes_batch(
                blob.ctypes.data, offs.ctypes.data, is_sha.ctypes.data, ctypes.c_size_t(n_rw),
                out_h20_raw.ctypes.data, out_h20_wrap.ctypes.data, out_h32.ctypes.data,
                ctypes.c_int(N_THREADS),
            )
            raw_sel = (is_sha == 0)
            if np.any(raw_sel):
                write_bucketed_fixed(
                    out_h20_raw[raw_sel], mh[raw_sel], 20,
                    STAGE_ROOT / "h20_script", f"p3c_rw_raw_b{batch_id:02d}",
                    mask_u8=np.full(int(np.sum(raw_sel)), S20_CROSS_RW, dtype=np.uint8),
                )
            write_bucketed_fixed(
                out_h20_wrap, mh, 20,
                STAGE_ROOT / "h20_script", f"p3c_rw_wrap_b{batch_id:02d}",
                mask_u8=np.full(n_rw, S20_CROSS_RW, dtype=np.uint8),
            )
            write_bucketed_fixed(
                out_h32, mh, 32,
                STAGE_ROOT / "h32_script", f"p3c_rw_h32_b{batch_id:02d}",
                mask_u8=np.full(n_rw, S32_CROSS_RW, dtype=np.uint8),
            )
            tot_rw_scripts += n_rw

        # 3D. Tapscript cross-format hashes (tracked separately for duncan0k §11.2 item 6)
        if batch_starts[-1] + 999 >= 709_632:
            t_tp = con.sql(f"""
                SELECT witness_script AS sc, (witness_script_len > 200) AS is_sha, CAST(min(height) AS INTEGER) AS mh
                FROM read_parquet({bfiles!r})
                WHERE height BETWEEN 709632 AND {HI_H}
                  AND tap_depth >= 0
                  AND witness_script_len > 0
                  AND witness_script IS NOT NULL
                GROUP BY 1, 2
            """).to_arrow_table()
            if t_tp.num_rows > 0:
                n_tp = t_tp.num_rows
                blob, offs = arrow_varbin_to_flat(t_tp["sc"])
                is_sha = np.ascontiguousarray(t_tp["is_sha"].to_numpy(zero_copy_only=False).astype(np.uint8))
                mh = t_tp["mh"].to_numpy(zero_copy_only=False).astype(np.int32)
                out_h20_raw = np.empty((n_tp, 20), dtype=np.uint8)
                out_h20_wrap = np.empty((n_tp, 20), dtype=np.uint8)
                out_h32 = np.empty((n_tp, 32), dtype=np.uint8)
                lib.script_cross_hashes_batch(
                    blob.ctypes.data, offs.ctypes.data, is_sha.ctypes.data, ctypes.c_size_t(n_tp),
                    out_h20_raw.ctypes.data, out_h20_wrap.ctypes.data, out_h32.ctypes.data,
                    ctypes.c_int(N_THREADS),
                )
                raw_sel = (is_sha == 0)
                if np.any(raw_sel):
                    write_bucketed_fixed(
                        out_h20_raw[raw_sel], mh[raw_sel], 20,
                        STAGE_ROOT / "h20_script_tap", f"p3d_tap_raw_b{batch_id:02d}",
                        mask_u8=np.full(int(np.sum(raw_sel)), S20_CROSS_TAP, dtype=np.uint8),
                    )
                write_bucketed_fixed(
                    out_h20_wrap, mh, 20,
                    STAGE_ROOT / "h20_script_tap", f"p3d_tap_wrap_b{batch_id:02d}",
                    mask_u8=np.full(n_tp, S20_CROSS_TAP, dtype=np.uint8),
                )
                write_bucketed_fixed(
                    out_h32, mh, 32,
                    STAGE_ROOT / "h32_script_tap", f"p3d_tap_h32_b{batch_id:02d}",
                    mask_u8=np.full(n_tp, S32_CROSS_TAP, dtype=np.uint8),
                )
                tot_tap_scripts += n_tp

        print(
            f"  [Phase 3] batch {batch_id+1:02d}/{(len(starts)+19)//20:02d} (h<={batch_starts[-1]+999:,}): "
            f"rw={t_rw.num_rows:,}, csig_x={tot_csig_x:,}, gt200_ni={tot_gt200_ni_x:,} ({time.time()-tb:.1f}s)",
            flush=True,
        )
        gc.collect()

    con.close()
    stats = {
        "checksig_tap_x_hits": tot_csig_x,
        "gt200_noninscr_tap_x_rows": tot_gt200_ni_x,
        "rw_batch_unique_scripts": tot_rw_scripts,
        "tap_batch_unique_scripts": tot_tap_scripts,
        "elapsed_s": round(time.time() - t0, 1),
    }
    marker.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"[Phase 3] Done in {stats['elapsed_s']}s", flush=True)
    return stats


# ===================================================================================================
# PHASE 4: 64-partition exact reduce + P2SH-P2WPKH wrapper derivation
# ===================================================================================================
def run_phase4(lib: ctypes.CDLL) -> dict:
    marker = WORK_ROOT / "_done_phase4.json"
    if marker.exists():
        print("[Phase 4] Already complete, skipping.", flush=True)
        return json.loads(marker.read_text())

    t0 = time.time()
    print("[Phase 4] Reducing 64 hash partitions + deriving P2SH-P2WPKH wrappers...", flush=True)
    con = make_con(mem_gb=18, threads=N_THREADS)

    for sub in ("h20_key", "h20_script", "h32_script", "own_spent_addr20"):
        (WORK_ROOT / sub).mkdir(parents=True, exist_ok=True)

    tot_h20_key_primary = 0
    tot_h20_key_all = 0
    wrap_stage = STAGE_ROOT / "h20_wrap"
    prim_mask = K_PUBKEY_H160 | K_SCRIPT_KEYS | K_P2PK_OUT | K_MSIG_OUT | K_P2TR_OUT | K_TAP_CSIG
    gt200_mask = prim_mask | K_TAP_GT200NI

    for p in range(N_PARTS):
        prim_files = sorted(glob.glob(str(STAGE_ROOT / "h20_key" / f"part_{p:02d}" / "*.parquet")))
        gt_files = sorted(glob.glob(str(STAGE_ROOT / "h20_key_gt200" / f"part_{p:02d}" / "*.parquet")))
        un_files = sorted(glob.glob(str(STAGE_ROOT / "h20_key_unfilt" / f"part_{p:02d}" / "*.parquet")))
        all_files = prim_files + gt_files + un_files
        assert all_files, f"No h20_key staging files for partition {p}"

        out_p = WORK_ROOT / "h20_key" / f"part_{p:02d}.parquet"
        con.execute(f"""
            COPY (
                SELECT
                    h AS h160,
                    CAST(min(CASE WHEN (mask & {prim_mask}) != 0 THEN first_h END) AS INTEGER) AS first_h,
                    CAST(min(CASE WHEN (mask & {gt200_mask}) != 0 THEN first_h END) AS INTEGER) AS first_h_gt200,
                    CAST(min(first_h) AS INTEGER) AS first_h_unfilt,
                    CAST(bit_or(mask) AS UTINYINT) AS src_mask
                FROM read_parquet({all_files!r})
                GROUP BY 1
            ) TO '{out_p}' (FORMAT PARQUET, COMPRESSION ZSTD)
        """)

        tbl = con.sql(f"""
            SELECT h160, first_h FROM read_parquet('{out_p}') WHERE first_h IS NOT NULL
        """).to_arrow_table()
        n_all = con.execute(f"SELECT count(*) FROM read_parquet('{out_p}')").fetchone()[0]
        tot_h20_key_all += n_all
        tot_h20_key_primary += tbl.num_rows

        if tbl.num_rows > 0:
            h_u8 = np.ascontiguousarray(arrow_col_to_fixed_u8(tbl["h160"], 20))
            fh = tbl["first_h"].to_numpy(zero_copy_only=False).astype(np.int32)
            wrap_u8 = np.empty((tbl.num_rows, 20), dtype=np.uint8)
            lib.p2sh_p2wpkh_wrap_batch(
                h_u8.ctypes.data, ctypes.c_size_t(tbl.num_rows),
                wrap_u8.ctypes.data, ctypes.c_int(N_THREADS),
            )
            write_bucketed_fixed(
                wrap_u8, fh, 20, wrap_stage, f"wrap_from_p{p:02d}",
                mask_u8=np.full(tbl.num_rows, S20_P2WPKH_WR, dtype=np.uint8),
            )

        if (p + 1) % 16 == 0 or p == N_PARTS - 1:
            print(
                f"  [4A] h20_key {p+1:02d}/64: primary={tot_h20_key_primary:,}, all={tot_h20_key_all:,}, elapsed={time.time()-t0:.1f}s",
                flush=True,
            )

    tot_h20_script = 0
    for p in range(N_PARTS):
        s_files = sorted(glob.glob(str(STAGE_ROOT / "h20_script" / f"part_{p:02d}" / "*.parquet")))
        w_files = sorted(glob.glob(str(wrap_stage / f"part_{p:02d}" / "*.parquet")))
        t_files = sorted(glob.glob(str(STAGE_ROOT / "h20_script_tap" / f"part_{p:02d}" / "*.parquet")))
        all_f = s_files + w_files + t_files
        out_p = WORK_ROOT / "h20_script" / f"part_{p:02d}.parquet"
        con.execute(f"""
            COPY (
                SELECT
                    h AS h20,
                    CAST(min(CASE WHEN (mask & {S20_OWN_SPENT|S20_P2WPKH_WR|S20_CROSS_RW}) != 0 THEN first_h END) AS INTEGER) AS first_h,
                    CAST(min(CASE WHEN (mask & {S20_OWN_SPENT|S20_CROSS_RW}) != 0 THEN first_h END) AS INTEGER) AS first_h_script_only,
                    CAST(min(CASE WHEN (mask & {S20_P2WPKH_WR}) != 0 THEN first_h END) AS INTEGER) AS first_h_wrap_only,
                    CAST(min(first_h) AS INTEGER) AS first_h_incl_tap,
                    CAST(bit_or(mask) AS UTINYINT) AS src_mask
                FROM read_parquet({all_f!r})
                GROUP BY 1
            ) TO '{out_p}' (FORMAT PARQUET, COMPRESSION ZSTD)
        """)
        tot_h20_script += con.execute(f"SELECT count(*) FROM read_parquet('{out_p}')").fetchone()[0]
        if (p + 1) % 16 == 0 or p == N_PARTS - 1:
            print(f"  [4B] h20_script {p+1:02d}/64: rows={tot_h20_script:,}, elapsed={time.time()-t0:.1f}s", flush=True)

    tot_h32_script = 0
    for p in range(N_PARTS):
        s_files = sorted(glob.glob(str(STAGE_ROOT / "h32_script" / f"part_{p:02d}" / "*.parquet")))
        t_files = sorted(glob.glob(str(STAGE_ROOT / "h32_script_tap" / f"part_{p:02d}" / "*.parquet")))
        all_f = s_files + t_files
        out_p = WORK_ROOT / "h32_script" / f"part_{p:02d}.parquet"
        con.execute(f"""
            COPY (
                SELECT
                    h AS h32,
                    CAST(min(CASE WHEN (mask & {S32_OWN_SPENT|S32_CROSS_RW}) != 0 THEN first_h END) AS INTEGER) AS first_h,
                    CAST(min(CASE WHEN (mask & {S32_OWN_SPENT}) != 0 THEN first_h END) AS INTEGER) AS first_h_own_only,
                    CAST(min(first_h) AS INTEGER) AS first_h_incl_tap,
                    CAST(bit_or(mask) AS UTINYINT) AS src_mask
                FROM read_parquet({all_f!r})
                GROUP BY 1
            ) TO '{out_p}' (FORMAT PARQUET, COMPRESSION ZSTD)
        """)
        tot_h32_script += con.execute(f"SELECT count(*) FROM read_parquet('{out_p}')").fetchone()[0]

    tot_own20 = 0
    for p in range(N_PARTS):
        unions = []
        for st_name in ("p2pkh", "p2wpkh", "p2sh"):
            fs = sorted(glob.glob(str(STAGE_ROOT / f"own_{st_name}" / f"part_{p:02d}" / "*.parquet")))
            if fs:
                unions.append(f"SELECT '{st_name}' AS script_type, h AS prog, first_h FROM read_parquet({fs!r})")
        out_p = WORK_ROOT / "own_spent_addr20" / f"part_{p:02d}.parquet"
        con.execute(f"""
            COPY (
                SELECT script_type, prog, CAST(min(first_h) AS INTEGER) AS first_own_spend_h
                FROM ({' UNION ALL '.join(unions)})
                GROUP BY 1, 2
            ) TO '{out_p}' (FORMAT PARQUET, COMPRESSION ZSTD)
        """)
        tot_own20 += con.execute(f"SELECT count(*) FROM read_parquet('{out_p}')").fetchone()[0]

    print(
        f"  [4C-D] h32_script={tot_h32_script:,}, own_spent_addr20={tot_own20:,}, elapsed={time.time()-t0:.1f}s",
        flush=True,
    )
    con.close()

    shutil.rmtree(STAGE_ROOT, ignore_errors=True)

    stats = {
        "h20_key_primary_distinct": tot_h20_key_primary,
        "h20_key_all_distinct": tot_h20_key_all,
        "h20_script_distinct": tot_h20_script,
        "h32_script_distinct": tot_h32_script,
        "own_spent_addr20_distinct": tot_own20,
        "elapsed_s": round(time.time() - t0, 1),
    }
    marker.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"[Phase 4] Done in {stats['elapsed_s']}s", flush=True)
    return stats


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", action="store_true", help="Remove prior staging/work and rebuild from scratch")
    args = ap.parse_args()

    init_runtime()
    if args.clean:
        shutil.rmtree(WORK_ROOT, ignore_errors=True)
        shutil.rmtree(UTXO_ROOT, ignore_errors=True)
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    STAGE_ROOT.mkdir(parents=True, exist_ok=True)
    UTXO_ROOT.mkdir(parents=True, exist_ok=True)

    chain_m = json.loads(config.CHAIN_MANIFEST.read_text())
    keys_m = json.loads(config.KEYS_MANIFEST.read_text())
    assert keys_m["keys_tip"] >= HI_H, f"input_keys tip {keys_m['keys_tip']} < {HI_H}"

    lib = load_fast_hash()
    t_all = time.time()
    p1 = run_phase1(lib)
    p2 = run_phase2(lib)
    p3 = run_phase3(lib)
    p4 = run_phase4(lib)

    manifest = {
        "stage": "03a_first_reveal",
        "hi_height": HI_H,
        "utxo_min_height": UTXO_MIN_H,
        "n_parts": N_PARTS,
        "pins": {
            "chain_manifest_seq": chain_m["seq"],
            "chain_manifest_sha256": hashlib.sha256(config.CHAIN_MANIFEST.read_bytes()).hexdigest(),
            "keys_manifest_seq": keys_m["seq"],
            "keys_manifest_sha256": hashlib.sha256(config.KEYS_MANIFEST.read_bytes()).hexdigest(),
            "keys_tip": keys_m["keys_tip"],
        },
        "phase1": p1,
        "phase2": p2,
        "phase3": p3,
        "phase4": p4,
        "total_elapsed_s": round(time.time() - t_all, 1),
    }
    (WORK_ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"ALL PHASES COMPLETE in {manifest['total_elapsed_s']}s -> {WORK_ROOT / 'manifest.json'}", flush=True)


if __name__ == "__main__":
    main()
