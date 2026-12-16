#!/usr/bin/env python3
"""Stage 02 (RQ3): who spent dormant P2TR outputs in 2024-01..2026-11, and where did the value go?

Inputs (all git-ignored under data/work/, written by stages 02a and 03):
  rq3/dormant_p2tr_spends.parquet   dormant (>= 365 d) P2TR inputs spent in [2024-01-01, block 978,255]
  exposure/t_in/*.parquet            every input of those spending transactions (set T)
  exposure/t_out/*.parquet           every non-OP_RETURN output of T
  rq3/t_fresh.parquet                per T transaction: value of hash-type outputs not revealed by the end of the
                                     spend day / by block 978,255
Method (SPECIFICATION §5, pre-registered):
  1. allocate each transaction's dormant-P2TR input value over all its non-OP_RETURN outputs by value;
  2. drop CoinJoin-like transactions (n_in >= 5 and >= 3 outputs of one identical value >= 10,000 sat), then build
     clusters by the common-input heuristic over all inputs of T (variant A), and also joining transactions funded by
     a common parent transaction (variant B); report cluster counts, top-1/3/5 shares and HHI only;
  3. fresh-key test: share of the value allocated to hash-type outputs that went to outputs not revealed by the end
     of the spend day, and not revealed through block 978,255.
Writes data/stage02_p2tr_exits.json: aggregates only (no txids, addresses or entity names).
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
from scipy.sparse import coo_matrix
from scipy.sparse.csgraph import connected_components

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config
import p4lib as L

RQ3 = config.WORK_DIR / "rq3"
EXP = config.WORK_DIR / "exposure"
FOCUS = ("2026-05", "2026-11")
TYPE_NAMES = {1: "p2pkh", 2: "p2wpkh", 3: "p2sh", 4: "p2wsh", 5: "p2pk", 6: "p2tr", 7: "multisig", 8: "other",
              9: "other", 10: "other"}


def cluster_ids(n_tx: int, tx_idx: np.ndarray, node_idx: np.ndarray, n_nodes: int) -> np.ndarray:
    """Connected components of the bipartite graph tx -- node; returns a component id per transaction."""
    rows = np.concatenate([tx_idx, n_tx + node_idx])
    cols = np.concatenate([n_tx + node_idx, tx_idx])
    g = coo_matrix((np.ones(len(rows), dtype=np.int8), (rows, cols)), shape=(n_tx + n_nodes, n_tx + n_nodes))
    _, lab = connected_components(g, directed=False)
    return lab[:n_tx]


def conc(values: np.ndarray) -> dict:
    v = np.sort(values[values > 0])[::-1].astype(float)
    tot = v.sum()
    if tot <= 0:
        return {"clusters": 0, "top1_share": None, "top3_share": None, "top5_share": None, "hhi": None}
    sh = v / tot
    return {"clusters": int(len(v)), "top1_share": round(float(sh[:1].sum()), 6),
            "top3_share": round(float(sh[:3].sum()), 6), "top5_share": round(float(sh[:5].sum()), 6),
            "hhi": round(float((sh ** 2).sum()), 6)}


def main() -> None:
    t0 = time.time()
    cal = L.load_calendar()
    months = cal["months"]
    con = L.make_con(mem_gb=16)
    # per-transaction dormant-P2TR input value and spend month
    tx = con.execute(f"""
        SELECT d.stk, any_value(d.s) AS s, sum(d.value)::BIGINT AS d_val, count(*) AS d_n
        FROM read_parquet('{RQ3}/dormant_p2tr_spends.parquet') d GROUP BY d.stk ORDER BY d.stk
    """).fetchnumpy()
    n_tx = len(tx["stk"])
    con.execute("CREATE TEMP TABLE _tx AS SELECT stk, row_number() OVER (ORDER BY stk) - 1 AS i "
                f"FROM (SELECT DISTINCT stk FROM read_parquet('{RQ3}/dormant_p2tr_spends.parquet'))")
    # inputs: n_in, total input value, address and funding-tx node ids
    ins = con.execute(f"""
        SELECT t.i, x.value, dense_rank() OVER (ORDER BY x.addr) - 1 AS a, dense_rank() OVER (ORDER BY x.fund_tk) - 1 AS f
        FROM read_parquet('{EXP}/t_in/*.parquet') x JOIN _tx t ON t.stk = x.stk
    """).fetchnumpy()
    outs = con.execute(f"""
        SELECT t.i, x.stc, x.value FROM read_parquet('{EXP}/t_out/*.parquet') x JOIN _tx t ON t.stk = x.tx_key
    """).fetchnumpy()
    cj = con.execute(f"""
        WITH o AS (SELECT t.i, x.value FROM read_parquet('{EXP}/t_out/*.parquet') x JOIN _tx t ON t.stk = x.tx_key),
             eq AS (SELECT i, max(c) AS max_eq FROM (SELECT i, value, count(*) AS c FROM o
                    WHERE value >= {config.COINJOIN_MIN_OUTPUT_SATS} GROUP BY i, value) GROUP BY i)
        SELECT i, max_eq FROM eq
    """).fetchnumpy()
    fr = con.execute(f"""SELECT t.i, f.v_out, f.v_fd, f.v_fc FROM read_parquet('{RQ3}/t_fresh.parquet') f
                         JOIN _tx t ON t.stk = f.tx_key""").fetchnumpy()
    con.close()

    n_in = np.bincount(ins["i"], minlength=n_tx)
    in_val = np.bincount(ins["i"], weights=ins["value"].astype(float), minlength=n_tx)
    assert (n_in >= tx["d_n"]).all(), "a T transaction has fewer inputs than dormant P2TR inputs"
    max_eq = np.zeros(n_tx, dtype=np.int64)
    max_eq[cj["i"]] = cj["max_eq"]
    is_cj = (n_in >= config.COINJOIN_MIN_INPUTS) & (max_eq >= config.COINJOIN_MIN_EQUAL_OUTPUTS)

    out_tot = np.bincount(outs["i"], weights=outs["value"].astype(float), minlength=n_tx)
    d_val = tx["d_val"].astype(float)
    # allocation weight of each output: its value share of the transaction's non-OP_RETURN outputs
    w = np.where(out_tot[outs["i"]] > 0, outs["value"] / np.maximum(out_tot[outs["i"]], 1), 0.0)
    alloc = d_val[outs["i"]] * w
    tname = np.array([TYPE_NAMES.get(int(c), "other") for c in outs["stc"]])
    mon = cal["month"][tx["s"]]
    mon_o = mon[outs["i"]]

    v_fd = np.zeros(n_tx)
    v_fc = np.zeros(n_tx)
    v_fd[fr["i"]] = fr["v_fd"].astype(float)
    v_fc[fr["i"]] = fr["v_fc"].astype(float)
    is_hash_o = np.isin(outs["stc"], [1, 2, 3, 4])
    hash_val = np.bincount(outs["i"], weights=np.where(is_hash_o, outs["value"], 0).astype(float), minlength=n_tx)
    to_hash = np.where(out_tot > 0, d_val * hash_val / np.maximum(out_tot, 1), 0.0)
    to_fresh_day = np.where(out_tot > 0, d_val * v_fd / np.maximum(out_tot, 1), 0.0)
    to_fresh_cut = np.where(out_tot > 0, d_val * v_fc / np.maximum(out_tot, 1), 0.0)

    # single-type vs mixed-type spends
    first_t = {}
    for i, t in zip(outs["i"], tname):
        s = first_t.setdefault(int(i), set())
        s.add(t)
    single_type = np.array([next(iter(first_t[i])) if i in first_t and len(first_t[i]) == 1 else "mixed"
                            for i in range(n_tx)])

    # clusters (CoinJoin-like transactions removed before clustering)
    keep_in = ~is_cj[ins["i"]]
    comp_a = cluster_ids(n_tx, ins["i"][keep_in], ins["a"][keep_in], int(ins["a"].max()) + 1)
    nodes_b = np.concatenate([ins["a"][keep_in], ins["a"].max() + 1 + ins["f"][keep_in]])
    tx_b = np.concatenate([ins["i"][keep_in], ins["i"][keep_in]])
    comp_b = cluster_ids(n_tx, tx_b, nodes_b, int(ins["a"].max()) + int(ins["f"].max()) + 2)

    all_types = sorted(set(tname.tolist()))
    all_single = sorted(set(single_type.tolist()))

    def window_stats(mask_tx: np.ndarray) -> dict:
        m_o = mask_tx[outs["i"]]
        dest = {}
        for t in all_types:
            dest[t] = round(float(alloc[m_o & (tname == t)].sum()) / 1e8, 8)
        tot = float(d_val[mask_tx].sum())
        alloc_tot = float(alloc[m_o].sum())
        keep = mask_tx & ~is_cj
        th = float(to_hash[mask_tx].sum())
        single = {}
        for t in all_single:
            single[t] = round(float(d_val[mask_tx & (single_type == t)].sum()) / 1e8, 8)
        return {
            "txs": int(mask_tx.sum()), "dormant_p2tr_inputs": int(tx["d_n"][mask_tx].sum()),
            "dormant_p2tr_btc": round(tot / 1e8, 8),
            "allocated_btc_check": round(alloc_tot / 1e8, 8),
            "destination_btc_value_weighted": dest,
            "destination_share_value_weighted": {k: (round(v * 1e8 / alloc_tot, 6) if alloc_tot else None) for k, v in dest.items()},
            "single_type_spend_btc": single,
            "coinjoin_like_excluded": {"txs": int((mask_tx & is_cj).sum()), "btc": round(float(d_val[mask_tx & is_cj].sum()) / 1e8, 8)},
            "clusters_common_input": conc(np.bincount(comp_a[keep], weights=d_val[keep])) if keep.any() else conc(np.zeros(1)),
            "clusters_common_input_and_funding": conc(np.bincount(comp_b[keep], weights=d_val[keep])) if keep.any() else conc(np.zeros(1)),
            "fresh_key_test": {
                "to_hash_type_btc": round(th / 1e8, 8),
                "fresh_as_of_spend_day_btc": round(float(to_fresh_day[mask_tx].sum()) / 1e8, 8),
                "fresh_through_cut_btc": round(float(to_fresh_cut[mask_tx].sum()) / 1e8, 8),
                "fresh_as_of_spend_day_share_of_hash": round(float(to_fresh_day[mask_tx].sum()) / th, 6) if th else None,
                "fresh_through_cut_share_of_hash": round(float(to_fresh_cut[mask_tx].sum()) / th, 6) if th else None,
            },
        }

    i24 = months.index("2024-01")
    monthly = {months[m]: window_stats(mon == m) for m in range(i24, len(months))}
    f0, f1 = months.index(FOCUS[0]), months.index(FOCUS[1])
    res = {
        "stage": "02_p2tr_exits",
        "cut_height": L.CUT,
        "definitions": {
            "dormant": ">= 365 UTC days between creation and spend day",
            "allocation": "each transaction's dormant-P2TR input value split over all its non-OP_RETURN outputs by value",
            "coinjoin_like": f"n_in >= {config.COINJOIN_MIN_INPUTS} and >= {config.COINJOIN_MIN_EQUAL_OUTPUTS} outputs "
                             f"of one identical value >= {config.COINJOIN_MIN_OUTPUT_SATS} sat (excluded before clustering)",
            "clusters": "connected components over the transactions' input scriptPubKeys (A) and, in addition, "
                        "their inputs' funding transactions (B); concentration is over dormant-P2TR BTC",
            "fresh": "hash-type destination output whose key/script is not revealed on chain by the end of the spend "
                     "day (primary) or through block 978,255 (strict)",
        },
        "window_2024_01_2026_11": window_stats(mon >= i24),
        "focus_2026_05_2026_11": window_stats((mon >= f0) & (mon <= f1)),
        "baseline_2024_01_2026_04": window_stats((mon >= i24) & (mon < f0)),
        "monthly": monthly,
        "elapsed_s": round(time.time() - t0, 1),
    }
    dst = config.DATA_DIR / "stage02_p2tr_exits.json"
    dst.write_text(json.dumps(res, indent=1, sort_keys=True) + "\n")
    fo = res["focus_2026_05_2026_11"]
    print(f"Wrote {dst}: focus window {fo['dormant_p2tr_btc']:,.2f} BTC in {fo['txs']:,} txs; "
          f"clusters A={fo['clusters_common_input']}; fresh(day)={fo['fresh_key_test']['fresh_as_of_spend_day_share_of_hash']}",
          flush=True)


if __name__ == "__main__":
    main()
