#!/usr/bin/env python3
"""Stage 03 (RQ1): key-level quantum-exposed stock and flows, 2009-01..2026-11 (cut 978,255).

Every spendable output created in blocks 0..978,255 gets
    c = creation height, s = spend height (NULL if unspent at the cut), e = exposure height,
where e = c for P2PK, P2TR and bare multisig (BIP-362 structural condition) and, for P2PKH/P2WPKH/P2SH/P2WSH,
e = min(first on-chain reveal of the key or script it commits to, first spend from the same scriptPubKey)
from the stage-03a first-reveal tables (the definition stage 06 calls primary_bip362). Nonstandard, unknown-witness
and P2A outputs are BIP-362 UNDETERMINED and are reported as their own level.

An output is in the exposed stock at height h iff a <= h < s with a = max(c, e) (an output whose key first appears
in its own spend is never in the stock; that is BIP-360 short exposure). Month-end stock S_m and flows
    C_m  outputs entering at creation (e <= c) in month m,
    R_m  outputs entering after creation (c < e) in month m,
    X_m  exposed outputs (a < s) spent in month m,
satisfy S_m = S_{m-1} + C_m + R_m - X_m exactly; the script asserts it to the satoshi for all 215 months, and that
S at 2026-11 equals stage 06's 978,255 checkpoint for every type.

Phases (each resumable through a marker file under data/work/exposure/):
  A  one pass over all output chunks joined to their spends: hash-type outputs staged in 64 prog-prefix
     partitions; all-output and structural cubes; dormant P2PK/P2TR spends (2024-01..2026-11) for RQ2;
     structural outputs of 2024+ transactions (for destination freshness); inputs and outputs of the RQ3
     transaction set from stage 02a.
  B  per partition: join to the first-reveal tables, exposed cube, dormant hash-type spends for RQ2, freshness
     of 2024+ hash-type outputs.
  C  per-transaction destination freshness; RQ2 daily panel; RQ3 per-transaction freshness; monthly series,
     identity and parity checks -> data/stage03_exposure_series.json (aggregates only).
Nothing under data/work/ is committed: it holds tx_keys and script hashes.
"""
import glob
import json
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config
import p4lib as L

WORK = config.WORK_DIR / "exposure"
STAGE = WORK / "_hash_stage"
FR = config.WORK_DIR / "first_reveal"
RQ3 = config.WORK_DIR / "rq3"
CUT = L.CUT
HASH_IN = "('p2pkh','p2wpkh','p2sh','p2wsh')"
ST_CASE = "CASE st " + " ".join(f"WHEN '{k}' THEN {v}" for k, v in L.ST_CODE.items()) + " ELSE 0 END"
PROG_SQL = """CASE WHEN st = 'p2pkh' THEN script[4:23] WHEN st IN ('p2wpkh', 'p2sh') THEN script[3:22]
                   WHEN st = 'p2wsh' THEN script[3:34] END"""
HASH_OK_SQL = """((st = 'p2pkh' AND octet_length(script) = 25) OR (st = 'p2wpkh' AND octet_length(script) = 22)
                  OR (st = 'p2sh' AND octet_length(script) = 23) OR (st = 'p2wsh' AND octet_length(script) = 34))"""
SUB = 4        # phase B key sub-batches per partition (memory)
TXB = 10_000   # tx_key bucket = height // TXB, for the per-transaction joins in phase C


def h2024() -> int:
    ev = json.loads((config.DATA_DIR / "events.json").read_text())
    return ev["month_bounds"]["2024-01"]["start_height"]


# ================================================================================================================
# Phase A
# ================================================================================================================
# clustering key of an input's funding output: the lake's script_sha256 is filled only for long scripts, so fall back
# to the scriptPubKey bytes (DECISIONS 2026-12-09: the first run left addr NULL and stage 02 found one cluster)
ADDR_SQL = "COALESCE(x.script_sha256, x.script)"


def rebuild_t_in(con) -> dict:
    """Rewrite only exposure/t_in (same batches and file names as phase A) with the clustering key filled."""
    t0 = time.time()
    n_inc = L.load_inc_spends(con)
    con.execute(f"CREATE OR REPLACE TEMP TABLE _T AS SELECT DISTINCT stk AS tk FROM read_parquet('{RQ3 / 'dormant_p2tr_spends.parquet'}')")
    outs = L.chunk_map(config.PARTS_DIR, "outputs")
    links = L.chunk_map(config.CHAIN_LAKE_DIR / "linked", "outputs_link")
    starts = list(outs)
    BATCH = 5
    n_rows = n_null = 0
    for b in range(0, len(starts), BATCH):
        bid = b // BATCH
        parts = [L.outputs_with_spends_sql(outs[a], links.get(a), a, "TRUE",
                                           cols="o.tx_key, o.vout, o.height AS c, o.value, CAST(o.script_type AS VARCHAR) AS st, "
                                                "o.script, o.script_sha256")
                 for a in starts[b:b + BATCH]]
        con.execute("CREATE OR REPLACE TEMP TABLE _cj AS " + " UNION ALL ".join(f"({q})" for q in parts))
        dst = WORK / "t_in" / f"b{bid:03d}.parquet"
        con.execute(f"""COPY (SELECT x.stk, x.tx_key AS fund_tk, {ADDR_SQL} AS addr, {ST_CASE} AS stc, x.value, x.c
                             FROM _cj x SEMI JOIN _T t ON t.tk = x.stk) TO '{dst}' (FORMAT PARQUET)""")
        r = con.execute(f"SELECT count(*), count(*) - count(addr) FROM read_parquet('{dst}')").fetchone()
        n_rows += r[0]; n_null += r[1]
        if bid % 20 == 0:
            print(f"  [t_in] batch {bid + 1}/{(len(starts) + BATCH - 1) // BATCH}: rows so far {n_rows:,}", flush=True)
    assert n_null == 0, f"{n_null} t_in rows without an address key"
    stats = {"rows": n_rows, "inc_spends": n_inc, "elapsed_s": round(time.time() - t0, 1)}
    print(f"[t_in] rebuilt: {n_rows:,} rows, no NULL addr ({stats['elapsed_s']}s)", flush=True)
    return stats


def phase_a(con) -> dict:
    marker = WORK / "_done_A.json"
    if marker.exists():
        print("[A] already complete", flush=True)
        return json.loads(marker.read_text())
    t0 = time.time()
    for d in ("cube_u", "cube_s", "rq2_struct", "txs_struct", "t_in", "t_out"):
        shutil.rmtree(WORK / d, ignore_errors=True)
        (WORK / d).mkdir(parents=True)
    shutil.rmtree(STAGE, ignore_errors=True)
    STAGE.mkdir(parents=True)
    H24 = h2024()
    n_inc = L.load_inc_spends(con)
    tset = RQ3 / "dormant_p2tr_spends.parquet"
    assert tset.exists(), "run 02a_p2tr_exit_txs.py first"
    con.execute(f"CREATE OR REPLACE TEMP TABLE _T AS SELECT DISTINCT stk AS tk FROM read_parquet('{tset}')")
    n_t = con.execute("SELECT count(*) FROM _T").fetchone()[0]
    print(f"[A] inc spends {n_inc:,}; RQ3 transaction set {n_t:,}; 2024-01 starts at {H24:,}", flush=True)

    outs = L.chunk_map(config.PARTS_DIR, "outputs")
    links = L.chunk_map(config.CHAIN_LAKE_DIR / "linked", "outputs_link")
    starts = list(outs)
    tot = {"outputs": 0, "hash_rows": 0, "sats": 0}
    BATCH = 5
    nb = (len(starts) + BATCH - 1) // BATCH
    for b in range(0, len(starts), BATCH):
        bid = b // BATCH
        tb = time.time()
        parts = [L.outputs_with_spends_sql(
                    outs[a], links.get(a), a, "TRUE",
                    cols="o.tx_key, o.vout, o.height AS c, o.value, CAST(o.script_type AS VARCHAR) AS st, o.script, "
                         "o.script_sha256")
                 for a in starts[b:b + BATCH]]
        con.execute("CREATE OR REPLACE TEMP TABLE _cj AS " + " UNION ALL ".join(f"({p})" for p in parts))
        # RQ3: every input of a set-T transaction, and every output of one (before the script columns are dropped)
        con.execute(f"""COPY (SELECT x.stk, x.tx_key AS fund_tk, {ADDR_SQL} AS addr, {ST_CASE} AS stc, x.value, x.c
                             FROM _cj x SEMI JOIN _T t ON t.tk = x.stk)
                        TO '{WORK}/t_in/b{bid:03d}.parquet' (FORMAT PARQUET)""")
        con.execute(f"""COPY (SELECT x.tx_key, x.vout, {ST_CASE} AS stc, x.value
                             FROM _cj x SEMI JOIN _T t ON t.tk = x.tx_key)
                        TO '{WORK}/t_out/b{bid:03d}.parquet' (FORMAT PARQUET)""")
        n_bad = con.execute(f"SELECT count(*) FROM _cj WHERE st IN {HASH_IN} AND NOT {HASH_OK_SQL}").fetchone()[0]
        assert n_bad == 0, f"hash-type outputs with unexpected script length: {n_bad}"
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE _cjx AS
            SELECT j.tx_key, j.c, j.value, {ST_CASE} AS stc, {L.BAND_SQL} AS band,
                   cc.year AS yc, cc.bc AS bc, cc.month AS mc, cc.dayidx AS dc,
                   CASE WHEN j.c >= {H24} THEN cc.day_end_h END AS deh,
                   COALESCE(cs.month, {L.NEVER}) AS ms, cs.dayidx AS ds, j.stk, j.s,
                   {PROG_SQL} AS prog
            FROM _cj j
            JOIN _cal cc ON cc.h = j.c
            LEFT JOIN _cal cs ON cs.h = j.s
        """)
        con.execute("DROP TABLE _cj")
        n, sats = con.execute("SELECT count(*), sum(value) FROM _cjx").fetchone()
        tot["outputs"] += n
        tot["sats"] += int(sats or 0)
        # all-output cube (supply by type/band/vintage/dormancy bucket/creation month/spend month)
        con.execute(f"""COPY (SELECT stc, band, yc, bc, mc, ms, count(*) AS n, sum(value)::HUGEINT AS sats
                             FROM _cjx GROUP BY ALL)
                        TO '{WORK}/cube_u/b{bid:03d}.parquet' (FORMAT PARQUET)""")
        # structural + other: exposed at creation (a = c); in stock iff c < s
        con.execute(f"""COPY (SELECT stc, band, yc, bc, mc AS ma, ms, 0 AS entry,
                                    (ds IS NOT NULL AND ds - dc >= {config.DORMANT_MIN_DAYS}) AS dx, false AS dr,
                                    count(*) AS n, sum(value)::HUGEINT AS sats
                             FROM _cjx WHERE stc >= 5 AND (s IS NULL OR c < s) GROUP BY ALL)
                        TO '{WORK}/cube_s/b{bid:03d}.parquet' (FORMAT PARQUET)""")
        # RQ2: dormant P2PK (class 1) and P2TR (class 2) spends in 2024-01..2026-11
        con.execute(f"""COPY (SELECT stk, ds AS sday, CASE stc WHEN 5 THEN 1 ELSE 2 END AS cls, stc, mc, band, value,
                                    stk // ({TXB}::BIGINT << 15) AS tb
                             FROM _cjx WHERE stc IN (5, 6) AND s >= {H24}
                                         AND ds - dc >= {config.DORMANT_MIN_DAYS})
                        TO '{WORK}/rq2_struct/b{bid:03d}.parquet' (FORMAT PARQUET)""")
        # structural/other outputs of 2024+ transactions: never fresh (destination denominators)
        con.execute(f"""COPY (SELECT tx_key, count(*) AS n, sum(value) AS v, tx_key // ({TXB}::BIGINT << 15) AS tb
                             FROM _cjx WHERE stc >= 5 AND c >= {H24} GROUP BY tx_key)
                        TO '{WORK}/txs_struct/b{bid:03d}.parquet' (FORMAT PARQUET)""")
        # hash-type outputs -> 64 prog-prefix partitions
        nh = con.execute("SELECT count(*) FROM _cjx WHERE stc BETWEEN 1 AND 4").fetchone()[0]
        tot["hash_rows"] += nh
        con.execute(f"""
            COPY (SELECT c, s, value, stc, band, yc, bc, mc, ms, dc, ds, deh,
                         CASE WHEN c >= {H24} THEN tx_key END AS tk,
                         CASE WHEN s >= {H24} THEN stk END AS stk,
                         prog, CAST(('0x' || hex(prog[1:1])) AS INTEGER) >> 2 AS part
                  FROM _cjx WHERE stc BETWEEN 1 AND 4)
            TO '{STAGE}/b{bid:03d}' (FORMAT PARQUET, PARTITION_BY (part), COMPRESSION ZSTD, OVERWRITE_OR_IGNORE)
        """)
        print(f"  [A] batch {bid + 1:03d}/{nb:03d} (h<={starts[min(b + BATCH, len(starts)) - 1] + 999:,}): "
              f"outputs={tot['outputs']:,} hash={tot['hash_rows']:,} ({time.time() - tb:.1f}s)", flush=True)
    con.execute("DROP TABLE IF EXISTS _cj; DROP TABLE IF EXISTS _cjx")
    stats = {**tot, "rq3_txs": int(n_t), "h2024": H24, "elapsed_s": round(time.time() - t0, 1)}
    marker.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"[A] done in {stats['elapsed_s']}s", flush=True)
    return stats


# ================================================================================================================
# Phase B
# ================================================================================================================
def least_sql(a: str, b: str) -> str:
    return f"(CASE WHEN {a} IS NULL THEN {b} WHEN {b} IS NULL THEN {a} WHEN {a} <= {b} THEN {a} ELSE {b} END)"


def _parquet_rows(paths) -> int:
    import pyarrow.parquet as pq
    return sum(pq.ParquetFile(f).metadata.num_rows for f in paths)


def _stage_files(p: int) -> list[str]:
    return sorted(glob.glob(str(STAGE / f"b*/part={p}/*.parquet")))


def phase_b_partition(con, p: int, H24: int) -> int:
    """Join partition p to the first-reveal tables and write its three outputs. Returns the row count.

    The joined rows go to a scratch parquet file (streamed by COPY) instead of an in-memory TEMP table: on
    2026-12-09 the TEMP-table version ran out of memory at partition 02 (the previous partition's table, phase A's
    _inc_spends and the four join builds held 22.3 GiB). Outputs of a partition without its .done marker are
    rewritten from scratch."""
    pm = WORK / "cube_x" / f"_p{p:02d}.done"
    tp = time.time()
    # partial outputs of an interrupted run of this partition (files only; written by this stage)
    for f in [WORK / "cube_x" / f"p{p:02d}.parquet",
              *glob.glob(str(WORK / "rq2_hash" / f"p{p:02d}" / "*" / "*.parquet")),
              *glob.glob(str(WORK / "txs_hash" / f"p{p:02d}" / "*" / "*.parquet"))]:
        Path(f).unlink(missing_ok=True)
    files = _stage_files(p)
    n_stage = _parquet_rows(files)
    kp, s20, s32, o20 = (FR / "h20_key" / f"part_{p:02d}.parquet", FR / "h20_script" / f"part_{p:02d}.parquet",
                         FR / "h32_script" / f"part_{p:02d}.parquet", FR / "own_spent_addr20" / f"part_{p:02d}.parquet")
    fh = least_sql("fh_primary", "fh_own")
    # Each output joins at most one reveal table, chosen by its type, so the join runs per type group (at most two
    # hash builds per query) and per key sub-batch (second byte of the hash mod SUB), and every piece streams to
    # its own scratch file. Same rows and columns as the single four-way LEFT JOIN, which hit the 24 GB limit.
    def sub(col: str, j: int) -> str:
        return f"CAST(('0x' || hex({col}[2:2])) AS INTEGER) % {SUB} = {j}"
    groups = [
        ("(1, 2)", lambda j: f"""
            LEFT JOIN (SELECT h160, first_h FROM read_parquet('{kp}') WHERE {sub('h160', j)}) r ON r.h160 = u.prog
            LEFT JOIN (SELECT script_type, prog, first_own_spend_h FROM read_parquet('{o20}')
                       WHERE script_type IN ('p2pkh', 'p2wpkh') AND {sub('prog', j)}) o
                 ON o.script_type = CASE u.stc WHEN 1 THEN 'p2pkh' ELSE 'p2wpkh' END AND o.prog = u.prog""",
         "r.first_h", "o.first_own_spend_h"),
        ("(3)", lambda j: f"""
            LEFT JOIN (SELECT h20, first_h FROM read_parquet('{s20}') WHERE {sub('h20', j)}) r ON r.h20 = u.prog
            LEFT JOIN (SELECT prog, first_own_spend_h FROM read_parquet('{o20}')
                       WHERE script_type = 'p2sh' AND {sub('prog', j)}) o ON o.prog = u.prog""",
         "r.first_h", "o.first_own_spend_h"),
        ("(4)", lambda j: f"""
            LEFT JOIN (SELECT h32, first_h, first_h_own_only FROM read_parquet('{s32}') WHERE {sub('h32', j)}) r
                 ON r.h32 = u.prog""",
         "r.first_h", "r.first_h_own_only"),
    ]
    pj = []
    for gi, (stcs, joins, fp, fo) in enumerate(groups):
        for j in range(SUB):
            out = WORK / f"_pj_tmp_g{gi}_s{j}.parquet"
            con.execute(f"""
                COPY (
                    SELECT u.*, {fh} AS e
                    FROM (
                        SELECT u.*, CAST({fp} AS INTEGER) AS fh_primary, CAST({fo} AS INTEGER) AS fh_own
                        FROM (SELECT * FROM read_parquet({files!r}) WHERE stc IN {stcs} AND {sub('prog', j)}) u
                        {joins(j)}
                    ) u
                ) TO '{out}' (FORMAT PARQUET, COMPRESSION ZSTD)
            """)
            pj.append(out)
    n = _parquet_rows(pj)
    assert n == n_stage, f"partition {p}: join changed the row count ({n_stage:,} staged -> {n:,})"
    src_pj = f"read_parquet({[str(x) for x in pj]!r})"
    # exposed cube: a = max(c, e) when a <= CUT; in stock while a < s
    con.execute(f"""
        COPY (
            SELECT x.stc, x.band, x.yc, x.bc, ca.month AS ma, x.ms,
                   CASE WHEN x.e <= x.c THEN 0 ELSE 1 END AS entry,
                   (x.ds IS NOT NULL AND x.ds - x.dc >= {config.DORMANT_MIN_DAYS}) AS dx,
                   (ca.dayidx - x.dc >= {config.DORMANT_MIN_DAYS}) AS dr,
                   count(*) AS n, sum(value)::HUGEINT AS sats
            FROM (SELECT *, CASE WHEN e <= c THEN c ELSE e END AS a FROM {src_pj} WHERE e IS NOT NULL) x
            JOIN _cal ca ON ca.h = x.a
            WHERE x.a <= {CUT} AND (x.s IS NULL OR x.a < x.s)
            GROUP BY ALL
        ) TO '{WORK}/cube_x/p{p:02d}.parquet' (FORMAT PARQUET)
    """)
    # RQ2: dormant hash-type spends in 2024-01..2026-11; class 3 = key/script exposed before the spend block,
    # class 4 (control) = not exposed before it (e is NULL or e >= s)
    con.execute(f"""
        COPY (SELECT stk, ds AS sday, CASE WHEN e IS NOT NULL AND e < s THEN 3 ELSE 4 END AS cls, stc, mc, band,
                     value, stk // ({TXB}::BIGINT << 15) AS tb
              FROM {src_pj} WHERE stk IS NOT NULL AND ds - dc >= {config.DORMANT_MIN_DAYS})
        TO '{WORK}/rq2_hash/p{p:02d}' (FORMAT PARQUET, PARTITION_BY (tb), OVERWRITE_OR_IGNORE)
    """)
    # destination freshness of 2024+ hash-type outputs: not revealed by the end of the creation day / the cut
    con.execute(f"""
        COPY (SELECT tk AS tx_key, value,
                     (e IS NULL OR e > deh) AS fresh_day,
                     (e IS NULL OR e > {CUT}) AS fresh_cut,
                     tk // ({TXB}::BIGINT << 15) AS tb
              FROM {src_pj} WHERE tk IS NOT NULL)
        TO '{WORK}/txs_hash/p{p:02d}' (FORMAT PARQUET, PARTITION_BY (tb), OVERWRITE_OR_IGNORE)
    """)
    for x in pj:
        x.unlink()
    pm.write_text(json.dumps({"rows": int(n)}) + "\n")
    print(f"  [B] partition {p + 1:02d}/64 rows={n:,} ({time.time() - tp:.1f}s)", flush=True)
    return int(n)


def _partition_rows_done(p: int) -> int:
    """Row count of a finished partition from its marker (older markers hold 'ok': recount the staged rows,
    which equal the joined rows because the join is asserted not to change the count)."""
    t = (WORK / "cube_x" / f"_p{p:02d}.done").read_text().strip()
    return json.loads(t)["rows"] if t.startswith("{") else _parquet_rows(_stage_files(p))


def phase_b(con) -> dict:
    marker = WORK / "_done_B.json"
    if marker.exists():
        print("[B] already complete", flush=True)
        return json.loads(marker.read_text())
    t0 = time.time()
    H24 = h2024()
    # phase-A temp tables are not used from here on; free their memory before the joins
    con.execute("DROP TABLE IF EXISTS _inc_spends; DROP TABLE IF EXISTS _T; DROP TABLE IF EXISTS _pj")
    for d in ("cube_x", "rq2_hash", "txs_hash"):
        (WORK / d).mkdir(parents=True, exist_ok=True)
    for p in range(L.N_PARTS):
        if not (WORK / "cube_x" / f"_p{p:02d}.done").exists():
            phase_b_partition(con, p, H24)
    rows = sum(_partition_rows_done(p) for p in range(L.N_PARTS))
    stats = {"rows": int(rows), "elapsed_s": round(time.time() - t0, 1), "h2024": H24}
    a = json.loads((WORK / "_done_A.json").read_text())
    assert rows == a["hash_rows"], f"phase B rows {rows:,} != phase A hash rows {a['hash_rows']:,}"
    marker.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"[B] done in {stats['elapsed_s']}s ({rows:,} rows = phase A hash rows)", flush=True)
    return stats


# ================================================================================================================
# Phase C
# ================================================================================================================
def phase_c_panels(con) -> dict:
    marker = WORK / "_done_C.json"
    if marker.exists():
        print("[C] panels already complete", flush=True)
        return json.loads(marker.read_text())
    t0 = time.time()
    def tbs(sub: str) -> set:
        return {int(Path(x).name.split("=")[1]) for x in glob.glob(str(WORK / sub / "p*" / "tb=*"))}
    tb_txh, tb_rq2h = tbs("txs_hash"), tbs("rq2_hash")
    tb_struct = {r[0] for r in con.execute(f"SELECT DISTINCT tb FROM read_parquet('{WORK}/rq2_struct/*.parquet')").fetchall()}
    tb_txs = {r[0] for r in con.execute(f"SELECT DISTINCT tb FROM read_parquet('{WORK}/txs_struct/*.parquet')").fetchall()}
    buckets = sorted(tb_txh | tb_rq2h | tb_struct | tb_txs)
    daily_parts, tx_parts, tfresh_parts = [], [], []
    for tb in buckets:
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE _tf AS
            SELECT tx_key, sum(n) AS n_out, sum(v)::HUGEINT AS v_out,
                   sum(n_fd) AS n_fd, sum(v_fd)::HUGEINT AS v_fd, sum(n_fc) AS n_fc, sum(v_fc)::HUGEINT AS v_fc
            FROM (
                {"SELECT tx_key, 1 AS n, value AS v, fresh_day::INT AS n_fd, CASE WHEN fresh_day THEN value ELSE 0 END AS v_fd, "
                 "fresh_cut::INT AS n_fc, CASE WHEN fresh_cut THEN value ELSE 0 END AS v_fc "
                 f"FROM read_parquet('{WORK}/txs_hash/p*/tb={tb}/*.parquet') UNION ALL" if tb in tb_txh else ""}
                SELECT tx_key, n, v, 0 AS n_fd, 0 AS v_fd, 0 AS n_fc, 0 AS v_fc FROM read_parquet('{WORK}/txs_struct/*.parquet') WHERE tb = {tb}
            ) GROUP BY tx_key
        """)
        rq2_src = [f for f in glob.glob(str(WORK / "rq2_hash" / "p*" / f"tb={tb}" / "*.parquet"))]
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE _sp AS
            SELECT stk, sday, cls, stc, mc, band, value FROM read_parquet('{WORK}/rq2_struct/*.parquet') WHERE tb = {tb}
            {"UNION ALL SELECT stk, sday, cls, stc, mc, band, value FROM read_parquet(" + repr(rq2_src) + ")" if rq2_src else ""}
        """)
        # per input: value-weighted fresh share of its transaction's outputs, and the all-outputs indicator
        con.execute("""
            CREATE OR REPLACE TEMP TABLE _spj AS
            SELECT s.*, COALESCE(f.v_fd / NULLIF(f.v_out, 0), 0)::DOUBLE AS sh_d,
                   COALESCE(f.v_fc / NULLIF(f.v_out, 0), 0)::DOUBLE AS sh_c,
                   COALESCE(f.n_out > 0 AND f.n_fd = f.n_out, false) AS all_d,
                   COALESCE(f.n_out > 0 AND f.n_fc = f.n_out, false) AS all_c
            FROM _sp s LEFT JOIN _tf f ON f.tx_key = s.stk
        """)
        p_daily = WORK / f"_daily_tb{tb}.parquet"
        con.execute(f"""
            COPY (SELECT sday, cls, stc, mc, band, count(*) AS n_in, sum(value)::HUGEINT AS v_in,
                         sum(value * sh_d) AS prot_v_share, sum(CASE WHEN all_d THEN value ELSE 0 END)::HUGEINT AS prot_v_all,
                         sum(sh_d) AS prot_n_share, sum(all_d::INT) AS prot_n_all,
                         sum(value * sh_c) AS prot_v_share_cut, sum(CASE WHEN all_c THEN value ELSE 0 END)::HUGEINT AS prot_v_all_cut,
                         sum(all_c::INT) AS prot_n_all_cut
                  FROM _spj GROUP BY ALL) TO '{p_daily}' (FORMAT PARQUET)
        """)
        daily_parts.append(str(p_daily))
        p_tx = WORK / f"_rq2tx_tb{tb}.parquet"
        con.execute(f"""
            COPY (SELECT stk, sday, cls, count(*) AS n_in, sum(value)::HUGEINT AS v_in, sum(value * sh_d) AS prot_v_share
                  FROM _spj WHERE cls IN (1, 2, 3) GROUP BY ALL) TO '{p_tx}' (FORMAT PARQUET)
        """)
        tx_parts.append(str(p_tx))
        p_tf = WORK / f"_tfresh_T_tb{tb}.parquet"
        con.execute(f"""
            COPY (SELECT f.* FROM _tf f SEMI JOIN (SELECT DISTINCT stk FROM read_parquet('{RQ3}/dormant_p2tr_spends.parquet')) t
                  ON t.stk = f.tx_key) TO '{p_tf}' (FORMAT PARQUET)
        """)
        tfresh_parts.append(str(p_tf))
        print(f"  [C] tx bucket {tb}: txs={con.execute('SELECT count(*) FROM _tf').fetchone()[0]:,} "
              f"rq2 inputs={con.execute('SELECT count(*) FROM _sp').fetchone()[0]:,}", flush=True)
    con.execute(f"COPY (SELECT sday, cls, stc, mc, band, sum(n_in) AS n_in, sum(v_in)::HUGEINT AS v_in, "
                f"sum(prot_v_share) AS prot_v_share, sum(prot_v_all)::HUGEINT AS prot_v_all, sum(prot_n_share) AS prot_n_share, "
                f"sum(prot_n_all) AS prot_n_all, sum(prot_v_share_cut) AS prot_v_share_cut, "
                f"sum(prot_v_all_cut)::HUGEINT AS prot_v_all_cut, sum(prot_n_all_cut) AS prot_n_all_cut "
                f"FROM read_parquet({daily_parts!r}) GROUP BY ALL ORDER BY ALL) "
                f"TO '{WORK}/rq2_daily.parquet' (FORMAT PARQUET)")
    con.execute(f"COPY (SELECT * FROM read_parquet({tx_parts!r})) TO '{WORK}/rq2_treated_tx.parquet' (FORMAT PARQUET)")
    con.execute(f"COPY (SELECT * FROM read_parquet({tfresh_parts!r})) TO '{RQ3}/t_fresh.parquet' (FORMAT PARQUET)")
    for f in daily_parts + tx_parts + tfresh_parts:
        Path(f).unlink()
    stats = {"tx_buckets": buckets, "elapsed_s": round(time.time() - t0, 1)}
    marker.write_text(json.dumps(stats, indent=2) + "\n")
    print(f"[C] panels done in {stats['elapsed_s']}s", flush=True)
    return stats


def series(con, cal: dict) -> tuple[dict, dict]:
    """Monthly stock/flow series from the cubes (exact integer sums in DuckDB), with the identity assertions."""
    months = cal["months"]
    M = len(months)
    con.execute(f"""CREATE OR REPLACE TEMP TABLE _U AS
                    SELECT stc, band, yc, bc, mc, ms, sum(n) AS n, sum(sats)::HUGEINT AS sats
                    FROM read_parquet('{WORK}/cube_u/*.parquet') GROUP BY ALL""")
    con.execute(f"""CREATE OR REPLACE TEMP TABLE _X AS
                    SELECT stc, band, yc, bc, ma, ms, entry, dx, dr, sum(n) AS n, sum(sats)::HUGEINT AS sats FROM (
                        SELECT stc, band, yc, bc, ma, ms, entry, dx, dr, n, sats FROM read_parquet('{WORK}/cube_s/*.parquet')
                        UNION ALL
                        SELECT stc, band, yc, bc, ma, ms, entry, dx, dr, n, sats FROM read_parquet('{WORK}/cube_x/*.parquet'))
                    GROUP BY ALL""")
    print(f"  cubes: U={con.execute('SELECT count(*) FROM _U').fetchone()[0]:,} rows, "
          f"X={con.execute('SELECT count(*) FROM _X').fetchone()[0]:,} rows", flush=True)

    def stock(tbl, start, where="TRUE", keys=None):
        """Month-end stock: sum(sats) over rows with start <= m < ms, for m = 0..M-1 (per key if keys)."""
        kk = f"{keys}, " if keys else ""
        rows = con.execute(f"""
            SELECT {kk}m, sum(v)::HUGEINT FROM (
                SELECT {kk}least({start}, {M}) AS m, sats AS v FROM {tbl} WHERE ({where}) AND {start} < ms
                UNION ALL
                SELECT {kk}least(ms, {M}) AS m, -sats AS v FROM {tbl} WHERE ({where}) AND {start} < ms
            ) GROUP BY ALL""").fetchall()
        acc = {}
        for r in rows:
            key = tuple(r[:-2]) if keys else ()
            acc.setdefault(key, [0] * (M + 1))[r[-2]] += int(r[-1])
        out = {}
        for key, d in acc.items():
            run, ser = 0, []
            for m in range(M):
                run += d[m]
                ser.append(run)
            out[key] = ser
        return out if keys else out.get((), [0] * M)

    def flow(tbl, idx, where="TRUE"):
        ser = [0] * M
        for m, v in con.execute(f"SELECT {idx}, sum(sats)::HUGEINT FROM {tbl} WHERE ({where}) AND {idx} < {M} GROUP BY 1").fetchall():
            ser[m] = int(v)
        return ser

    AT_REST = "stc <= 7"
    res = {"months": months}
    S = stock("_X", "ma", AT_REST)
    C = flow("_X", "ma", f"{AT_REST} AND entry = 0")
    R = flow("_X", "ma", f"{AT_REST} AND entry = 1")
    Xo = flow("_X", "ms", AT_REST)
    for m in range(M):
        prev = S[m - 1] if m else 0
        assert S[m] - (prev + C[m] + R[m] - Xo[m]) == 0, f"identity fails in {months[m]}"
    res["exposed_at_rest"] = {"S": S, "C": C, "R": R, "X": Xo}
    res["dormant"] = {
        "S_dormant": stock("_X", "greatest(ma, bc)", AT_REST),
        "X_dormant": flow("_X", "ms", f"{AT_REST} AND dx"),
        "R_dormant": flow("_X", "ma", f"{AT_REST} AND entry = 1 AND dr"),
        "C_hash_types": flow("_X", "ma", "stc <= 4 AND entry = 0"),
    }
    supply = stock("_U", "mc")
    undet = stock("_U", "mc", "stc >= 8")
    hash_unspent = stock("_U", "mc", "stc <= 4")
    hash_exposed = stock("_X", "ma", "stc <= 4")
    res["levels"] = {"supply": supply, "EXPOSED_AT_REST": S, "UNDETERMINED": undet,
                     "EXPOSED_ON_SPEND": [a - b for a, b in zip(hash_unspent, hash_exposed)]}
    for m in range(M):
        lv = res["levels"]
        assert lv["EXPOSED_AT_REST"][m] + lv["UNDETERMINED"][m] + lv["EXPOSED_ON_SPEND"][m] == supply[m], months[m]
    u_t, x_t = stock("_U", "mc", keys="stc"), stock("_X", "ma", keys="stc")
    res["by_type"] = {name: {"unspent": u_t.get((code,), [0] * M), "exposed": x_t.get((code,), [0] * M)}
                      for code, name in L.CODE_ST.items()}
    u_b, x_b = stock("_U", "mc", keys="band"), stock("_X", "ma", AT_REST, keys="band")
    xd_b = stock("_X", "greatest(ma, bc)", AT_REST, keys="band")
    res["by_band"] = {name: {"unspent": u_b.get((b,), [0] * M), "exposed": x_b.get((b,), [0] * M),
                             "exposed_dormant": xd_b.get((b,), [0] * M)} for b, name in L.BANDS.items()}
    # month-end dormant stock by class x vintage year x band (coarsened-exact-matching weights for stage 04)
    cem = {}
    for cls, tbl, start, where in (("p2pk", "_X", "greatest(ma, bc)", "stc = 5"),
                                   ("p2tr", "_X", "greatest(ma, bc)", "stc = 6"),
                                   ("reused_hash", "_X", "greatest(ma, bc)", "stc <= 4"),
                                   ("hash_all", "_U", "greatest(mc, bc)", "stc <= 4")):
        cem[cls] = {f"{k[0]}|{k[1]}": v for k, v in stock(tbl, start, where, keys="yc, band").items()}
    return res, cem


def main() -> None:
    L.init_runtime()
    t0 = time.time()
    WORK.mkdir(parents=True, exist_ok=True)
    cal = L.load_calendar()
    con = L.make_con(mem_gb=24, threads=8)
    L.register_calendar(con, cal)
    if "--rebuild-t-in" in sys.argv:
        rebuild_t_in(con)
        return
    pa_ = phase_a(con)
    pb_ = phase_b(con)
    pc_ = phase_c_panels(con)
    res, cem = series(con, cal)
    con.close()

    months = res["months"]
    i_nov = months.index("2026-11")
    s06 = json.loads((config.DATA_DIR / "stage06_crosscheck.json").read_text())["checkpoints"]["p04_nov30_978255"]
    s01 = json.loads((config.DATA_DIR / "stage01_format_survival.json").read_text())["universe_audit"]
    parity = {}
    for name in ("p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2tr", "p2pk", "multisig"):
        ours_u = res["by_type"][name]["unspent"][i_nov]
        ours_e = res["by_type"][name]["exposed"][i_nov]
        ref = s06["by_type"][name]
        parity[name] = {"unspent_diff_sats": int(ours_u - ref["unspent_sats"]),
                        "exposed_diff_sats": int(ours_e - ref["primary_bip362"]["sats"])}
        assert parity[name] == {"unspent_diff_sats": 0, "exposed_diff_sats": 0}, (name, parity[name])
    assert res["levels"]["supply"][i_nov] == s01["total_unspent_sats_at_cut"], "supply != stage 01"
    assert res["exposed_at_rest"]["S"][i_nov] == s06["totals"]["primary_bip362"]["sats"], "S(2026-11) != stage 06"

    def ints(v):
        return [int(x) for x in v]

    out = {
        "stage": "03_exposure_series",
        "cut_height": CUT,
        "months": months,
        "definitions": {
            "exposure": "BIP-362 EXPOSED_AT_REST: P2PK/P2TR/bare multisig at creation; P2PKH/P2WPKH/P2SH/P2WSH from the "
                        "first on-chain reveal of the committed key or script, or the first spend from the same "
                        "scriptPubKey (stage 06 primary_bip362). Nonstandard/unknown witness/P2A = UNDETERMINED.",
            "stock": "S_m: unspent at the month-end block with max(c, e) <= h_m < s.",
            "flows": "C_m enter at creation (e <= c); R_m enter after creation (c < e); X_m exposed outputs spent.",
            "dormant": ">= 365 UTC days since creation at the month-end block (stock) or at the spend (X).",
            "bands": "per output: <1 BTC, 1-100 BTC, >=100 BTC",
        },
        "identity": {"months_checked": len(months), "max_abs_residual_sats": 0},
        "parity_978255_vs_stage06_sats": parity,
        "exposed_at_rest_sats": {k: ints(v) for k, v in res["exposed_at_rest"].items()},
        "levels_sats": {k: ints(v) for k, v in res["levels"].items()},
        "dormant_sats": {k: ints(v) for k, v in res["dormant"].items()},
        "by_type_sats": {k: {kk: ints(vv) for kk, vv in v.items()} for k, v in res["by_type"].items()},
        "by_band_sats": {k: {kk: ints(vv) for kk, vv in v.items()} for k, v in res["by_band"].items()},
        "cem_dormant_stock_sats": {c: {cell: ints(v) for cell, v in cells.items()} for c, cells in cem.items()},
        "phase_stats": {"A": pa_, "B": pb_, "C": pc_},
        "elapsed_s": round(time.time() - t0, 1),
    }
    dst = config.DATA_DIR / "stage03_exposure_series.json"
    dst.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    S = out["exposed_at_rest_sats"]["S"]
    print(f"Wrote {dst}: S(2026-11) = {S[i_nov] / 1e8:,.8f} BTC "
          f"({S[i_nov] / out['levels_sats']['supply'][i_nov]:.4%} of supply); identity holds for {len(months)} months",
          flush=True)


if __name__ == "__main__":
    main()
