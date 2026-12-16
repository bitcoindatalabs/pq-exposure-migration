"""Shared helpers for stages 02a, 02, 03 and 04 (chain-lake chunk maps, output->spend joins,
height->day/month lookup tables). Read-only on the chain lake; everything written goes under data/work/.
"""
from __future__ import annotations

import csv
import glob
import json
import resource
from datetime import date, timedelta
from pathlib import Path

import duckdb
import numpy as np

import config

CUT = config.PIN_TIP_NOV30                       # 978,255 (2026-11-30 23:58:21 UTC)
MAX_SPEND_TK_CUT = ((CUT + 1) << 15) - 1         # spends confirmed at heights <= CUT
EPOCH = date(2009, 1, 3)
N_PARTS = 64
HASH_TYPES = ("p2pkh", "p2wpkh", "p2sh", "p2wsh")
STRUCT_TYPES = ("p2pk", "p2tr", "multisig")
OTHER_TYPES = ("nonstandard", "witness_unknown", "p2a")
ST_CODE = {"p2pkh": 1, "p2wpkh": 2, "p2sh": 3, "p2wsh": 4, "p2pk": 5, "p2tr": 6, "multisig": 7,
           "nonstandard": 8, "witness_unknown": 9, "p2a": 10}
CODE_ST = {v: k for k, v in ST_CODE.items()}
BAND_SQL = ("CASE WHEN value >= 10000000000 THEN 2 WHEN value >= 100000000 THEN 1 ELSE 0 END")  # 0:<1, 1:1-100, 2:>=100 BTC
BANDS = {0: "lt_1btc", 1: "1_to_100btc", 2: "ge_100btc"}
NEVER = 32767   # month/bucket index for "never" (unspent / never exposed through the cut)


def init_runtime() -> None:
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 65536:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(65536, hard), hard))


def make_con(mem_gb: int = 24, threads: int = 8) -> duckdb.DuckDBPyConnection:
    con = duckdb.connect()
    con.execute(
        f"SET memory_limit='{mem_gb}GB'; SET threads={threads}; "
        "SET preserve_insertion_order=false; SET temp_directory='/tmp/duckdb_spill';"
    )
    return con


def chunk_map(directory: Path, prefix: str, max_h: int = CUT) -> dict[int, str]:
    """{chunk_start_height: path} for files named <prefix>_<start>_<end>.parquet with start <= max_h."""
    out = {}
    for p in glob.glob(str(directory / f"{prefix}_*.parquet")):
        a = int(Path(p).stem.split("_")[-2])
        if a <= max_h:
            out[a] = p
    return dict(sorted(out.items()))


def inc_spend_files() -> list[str]:
    return sorted(glob.glob(str(config.CHAIN_LAKE_DIR / "linked_inc" / "spends_*.parquet")))


def load_inc_spends(con, max_spend_tk: int = MAX_SPEND_TK_CUT) -> int:
    """Incremental spends (after the linked/ tip) into TEMP TABLE _inc_spends, as in 03a phase 1C."""
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE _inc_spends AS
        SELECT prev_tx_key, prev_vout, spend_tx_key
        FROM read_parquet({inc_spend_files()!r})
        WHERE spend_tx_key <= {max_spend_tk}
    """)
    return con.execute("SELECT count(*) FROM _inc_spends").fetchone()[0]


def outputs_with_spends_sql(out_file: str, link_file: str | None, chunk_start: int, where: str,
                            cols: str = "o.*", max_h: int = CUT) -> str:
    """SELECT over one 1,000-block outputs chunk joined to its spend (linked/ + linked_inc), spends <= max_h.

    Exactly the join used by 03a phase 1C (which reproduced duncan0k's and shridlock's totals), with the spending
    tx_key kept. `where` filters the outputs chunk (alias o, before the join); `cols` selects from o plus
    `stk` (spending tx_key or NULL) and `s` (spend height or NULL).
    """
    max_tk = ((max_h + 1) << 15) - 1
    lo_tk = chunk_start << 15
    hi_tk = ((min(chunk_start + 999, max_h) + 1) << 15) - 1
    excl = ",".join(str(x) for x in config.CONSENSUS_UNSPENDABLE_TX_KEYS)
    link_cte = (f", l AS (SELECT tx_key, vout, spend_tx_key FROM read_parquet('{link_file}'))" if link_file else "")
    l_join = "LEFT JOIN l ON l.tx_key = o.tx_key AND l.vout = o.vout" if link_file else ""
    l_stk = "l.spend_tx_key" if link_file else "CAST(NULL AS BIGINT)"
    return f"""
        WITH o AS (
            SELECT * FROM read_parquet('{out_file}')
            WHERE height <= {max_h} AND script_type != 'op_return' AND tx_key NOT IN ({excl}) AND ({where})
        ){link_cte},
        s AS (SELECT prev_tx_key, prev_vout, spend_tx_key FROM _inc_spends
              WHERE prev_tx_key BETWEEN {lo_tk} AND {hi_tk}),
        j AS (
            SELECT o.*,
                   CASE WHEN COALESCE({l_stk}, s.spend_tx_key) <= {max_tk}
                        THEN COALESCE({l_stk}, s.spend_tx_key) END AS stk
            FROM o {l_join}
            LEFT JOIN s ON s.prev_tx_key = o.tx_key AND s.prev_vout = o.vout
        )
        SELECT {cols}, stk, CAST(stk >> 15 AS INTEGER) AS s FROM j o
    """


# ----------------------------------------------------------------------------------------------------------------
# Height -> UTC day / month lookups (block-height boundaries from stage 00, so every mapping is monotone)
# ----------------------------------------------------------------------------------------------------------------
def load_calendar(max_h: int = CUT) -> dict:
    """Arrays indexed by height 0..max_h: dayidx (days since 2009-01-03 of the block's UTC day per stage 00's
    first_height boundaries), month index (0 = 2009-01), plus month-end heights and dormancy thresholds."""
    rows = list(csv.DictReader(open(config.FROZEN_DIR / "daily_chain_controls.csv")))
    first_h = np.array([int(r["first_height"]) for r in rows], dtype=np.int64)
    day_ord = np.array([(date.fromisoformat(r["utc_day"]) - EPOCH).days for r in rows], dtype=np.int32)
    heights = np.arange(max_h + 1, dtype=np.int64)
    pos = np.searchsorted(first_h, heights, side="right") - 1
    dayidx = day_ord[pos].astype(np.int32)

    ev = json.loads((config.DATA_DIR / "events.json").read_text())
    months = sorted(ev["month_bounds"].keys())
    m_start = np.array([ev["month_bounds"][m]["start_height"] for m in months], dtype=np.int64)
    assert ev["month_bounds"][months[-1]]["end_height"] == max_h == CUT
    # month-end block h_m = the block before the first block timestamped in the next month (block timestamps are
    # not monotone: stage 00's end_height overlaps the next month's start in 2013-11 and 2026-10)
    m_end = np.append(m_start[1:] - 1, max_h)
    month = np.searchsorted(m_start, heights, side="right") - 1
    # dormancy threshold per month end: last height whose day is >= 365 days before the month-end block's day
    cd = np.array([np.searchsorted(dayidx, dayidx[h] - 365, side="right") - 1 for h in m_end], dtype=np.int64)
    # bc[h] = first month index m with h <= cd[m] (output created at h is >= 365 days old at month end m)
    bc = np.searchsorted(cd, heights, side="left").astype(np.int32)
    bc[bc >= len(months)] = NEVER
    # end height of each block's UTC day (for "fresh as of the end of spend day")
    day_last_h = np.empty(len(first_h), dtype=np.int64)
    day_last_h[:-1] = first_h[1:] - 1
    day_last_h[-1] = max_h
    day_end_h = day_last_h[pos]
    year = np.array([int(months[m][:4]) for m in month], dtype=np.int16)
    return {
        "dayidx": dayidx, "month": month.astype(np.int16), "months": months, "m_end": m_end, "m_start": m_start,
        "cd": cd, "bc": bc, "day_end_h": day_end_h, "year": year,
        "first_h_by_day": dict(zip([r["utc_day"] for r in rows], first_h.tolist())),
    }


def register_calendar(con, cal: dict) -> None:
    """TEMP TABLE _cal(h, dayidx, month, bc, day_end_h, year) for joins inside DuckDB."""
    import pyarrow as pa
    n = len(cal["dayidx"])
    tbl = pa.table({
        "h": pa.array(np.arange(n, dtype=np.int32)),
        "dayidx": pa.array(cal["dayidx"]),
        "month": pa.array(cal["month"]),
        "bc": pa.array(cal["bc"].astype(np.int16)),
        "day_end_h": pa.array(cal["day_end_h"].astype(np.int32)),
        "year": pa.array(cal["year"]),
    })
    con.register("_cal_arrow", tbl)
    con.execute("CREATE OR REPLACE TEMP TABLE _cal AS SELECT * FROM _cal_arrow")
    con.unregister("_cal_arrow")


def day_str(dayidx: int) -> str:
    return (EPOCH + timedelta(days=int(dayidx))).isoformat()
