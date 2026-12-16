#!/usr/bin/env python3
"""Stage 02a (RQ3 pre-pass): every dormant (>= 365 days) P2TR output spent in 2024-01..2026-11 (blocks up to 978,255).

Scans the P2TR outputs of the chain lake (heights >= 709,000, Taproot activation 709,632) joined to their spends,
keeps spends confirmed in [first block of 2024-01-01, 978,255] whose output was at least 365 UTC days old, and writes
input-level rows to data/work/rq3/dormant_p2tr_spends.parquet (git-ignored; holds spending tx_keys, never committed).
Stage 03 reads the distinct spending transactions (set T) to collect their other inputs and their outputs; stage 02
does the RQ3 analysis.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config
import p4lib as L

OUT_DIR = config.WORK_DIR / "rq3"


def main() -> None:
    L.init_runtime()
    t0 = time.time()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cal = L.load_calendar()
    ev = json.loads((config.DATA_DIR / "events.json").read_text())
    h2024 = ev["month_bounds"]["2024-01"]["start_height"]

    con = L.make_con()
    L.register_calendar(con, cal)
    n_inc = L.load_inc_spends(con)
    print(f"[02a] incremental spends loaded: {n_inc:,}; 2024-01 starts at {h2024:,}", flush=True)

    outs = L.chunk_map(config.PARTS_DIR, "outputs")
    links = L.chunk_map(config.CHAIN_LAKE_DIR / "linked", "outputs_link")
    con.execute("CREATE TEMP TABLE _sp (stk BIGINT, s INTEGER, c INTEGER, tx_key BIGINT, vout INTEGER, value BIGINT)")
    for a, f in outs.items():
        if a < 709_000:
            continue
        sql = L.outputs_with_spends_sql(f, links.get(a), a, "script_type = 'p2tr'",
                                        cols="o.tx_key, o.vout, o.height AS c, o.value")
        con.execute(f"""
            INSERT INTO _sp
            SELECT q.stk, q.s, q.c, q.tx_key, q.vout, q.value
            FROM ({sql}) q
            JOIN _cal cc ON cc.h = q.c
            JOIN _cal cs ON cs.h = q.s
            WHERE q.s BETWEEN {h2024} AND {L.CUT} AND cs.dayidx - cc.dayidx >= {config.DORMANT_MIN_DAYS}
        """)
    n, n_tx, sats = con.execute("SELECT count(*), count(DISTINCT stk), sum(value) FROM _sp").fetchone()
    out = OUT_DIR / "dormant_p2tr_spends.parquet"
    con.execute(f"COPY (SELECT * FROM _sp ORDER BY stk, tx_key, vout) TO '{out}' (FORMAT PARQUET, COMPRESSION ZSTD)")
    (OUT_DIR / "_done_02a.json").write_text(json.dumps(
        {"inputs": int(n), "spending_txs": int(n_tx), "sats": int(sats), "h2024": h2024, "cut": L.CUT,
         "elapsed_s": round(time.time() - t0, 1)}, indent=2) + "\n")
    print(f"[02a] dormant P2TR spends 2024-01..2026-11: {n:,} inputs in {n_tx:,} txs, {sats / 1e8:,.8f} BTC "
          f"({time.time() - t0:.1f}s) -> {out}", flush=True)


if __name__ == "__main__":
    main()
