#!/usr/bin/env python3
"""
Stage 00: Verify frozen manifest & snapshot pins, check Probe 04 and key-rotation estimator parity,
build canonical monthly/yearly block calendars (data/events.json), extract daily chain fee & SegWit
tx-share controls (data/frozen/daily_chain_controls.csv), and fetch daily BTC/USD controls
(data/external/btc_usd_daily.csv).
"""

import csv
import datetime
import hashlib
import json
import math
import sys
import urllib.request
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as cm
import config

COINMETRICS_URL = (
    "https://community-api.coinmetrics.io/v4/timeseries/asset-metrics"
    "?assets=btc&metrics=PriceUSD&frequency=1d&start_time=2010-07-18&end_time=2026-12-01&page_size=10000"
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_pins() -> dict:
    chain_m = json.loads(config.CHAIN_MANIFEST.read_text())
    keys_m = json.loads(config.KEYS_MANIFEST.read_text())
    chain_sha = sha256_file(config.CHAIN_MANIFEST)
    keys_sha = sha256_file(config.KEYS_MANIFEST)
    assert keys_m["keys_tip"] >= config.PIN_TIP_RQ5, f"input_keys tip {keys_m['keys_tip']} < {config.PIN_TIP_RQ5}"

    utxo_sha = sha256_file(config.UTXO_977301)
    assert utxo_sha == config.UTXO_977301_SHA256, f"UTXO 977301 SHA mismatch: {utxo_sha}"

    probe_checks = {}
    for fname, expected_sha in config.PROBE04_CSV_SHA256.items():
        p = config.SCOPING_PROBES_DIR / fname
        actual_sha = sha256_file(p)
        assert actual_sha == expected_sha, f"Probe 04 SHA mismatch for {fname}: {actual_sha} != {expected_sha}"
        probe_checks[fname] = {"sha256": actual_sha, "match": True}

    return {
        "chain_manifest_seq": chain_m.get("seq"),
        "chain_manifest_sha256": chain_sha,
        "keys_manifest_seq": keys_m.get("seq"),
        "keys_manifest_sha256": keys_sha,
        "keys_tip": keys_m.get("keys_tip"),
        "utxo_977301_sha256": utxo_sha,
        "probe04_csv_parity": probe_checks,
    }


def check_estimator_parity() -> dict:
    """Assert deterministic numerical parity of ported key-rotation estimators (ppml_did, ols_hac_did)."""
    t_pre = [10.0 + (i % 3) for i in range(28)]
    t_post = [20.0 + 2.0 * (i % 3) for i in range(28)]
    c_pre = [50.0 + (i % 5) for i in range(28)]
    c_post = [50.0 + (i % 5) for i in range(28)]
    lf_pre = [math.log(5.0 + 0.1 * (i % 7)) for i in range(28)]
    lf_post = [math.log(5.0 + 0.1 * (i % 7)) for i in range(28)]
    res = cm.ppml_did(t_pre, t_post, c_pre, c_post, lf_pre=lf_pre, lf_post=lf_post, fee_ctrl=True, n_boot=99, block=7, seed=42)
    lr_pre = cm.log_ratio_series(t_pre, c_pre)
    lr_post = cm.log_ratio_series(t_post, c_post)
    hac_beta, hac_se, hac_t, hac_p = cm.ols_hac_did(lr_pre, lr_post, max_lag=7)
    assert abs(res["ppml_did_ratio"] - 2.0) < 0.02, f"unexpected ppml_did: {res}"
    assert abs(math.exp(hac_beta) - 2.0) < 0.08, f"unexpected ols_hac_did: {math.exp(hac_beta)}"
    return {
        "synthetic_true_did": 2.0,
        "ppml_fee_did": round(float(res["ppml_did_ratio"]), 6),
        "ols_hac_did": round(float(math.exp(hac_beta)), 6),
        "parity_pass": True,
    }


def build_calendars_and_daily_controls() -> tuple[dict, dict]:
    con = duckdb.connect()
    con.execute("SET memory_limit='8GB'; SET threads=4;")
    con.execute(f"ATTACH '{config.CATALOG_DB}' AS chain (READ_ONLY)")

    # Verify exact Nov 30 / Dec 1 boundary
    b_cut = con.execute(
        f"SELECT height, time FROM chain.blocks WHERE height IN ({config.PIN_TIP_NOV30}, {config.PIN_TIP_NOV30 + 1}) ORDER BY height"
    ).fetchall()
    assert len(b_cut) == 2
    t_cut = datetime.datetime.fromtimestamp(int(b_cut[0][1]), datetime.timezone.utc)
    t_next = datetime.datetime.fromtimestamp(int(b_cut[1][1]), datetime.timezone.utc)
    assert t_cut.strftime("%Y-%m-%d") == "2026-11-30" and t_next.strftime("%Y-%m-%d") == "2026-12-01"

    rows = con.execute(f"""
        SELECT height, time, n_tx, bs_txs, bs_swtxs, bs_totalfee, bs_medianfee, bs_avgfeerate, weight
        FROM chain.blocks
        WHERE height <= {config.PIN_TIP_NOV30}
        ORDER BY height
    """).fetchall()

    # Build monthly block boundaries, yearly boundaries, daily chain controls, and milestone heights
    month_bounds = {}
    year_bounds = {}
    day_first_h = {}
    daily = {}

    for h, tm, n_tx, bs_txs, bs_swtxs, bs_tf, bs_mf, bs_afr, wt in rows:
        dt = datetime.datetime.fromtimestamp(int(tm), datetime.timezone.utc)
        ym = dt.strftime("%Y-%m")
        yr = dt.strftime("%Y")
        day = dt.strftime("%Y-%m-%d")

        if ym not in month_bounds:
            month_bounds[ym] = {"start_height": int(h), "end_height": int(h), "n_blocks": 0}
        month_bounds[ym]["end_height"] = max(month_bounds[ym]["end_height"], int(h))
        month_bounds[ym]["n_blocks"] += 1

        if yr not in year_bounds:
            year_bounds[yr] = {"start_height": int(h), "end_height": int(h), "n_blocks": 0}
        year_bounds[yr]["end_height"] = max(year_bounds[yr]["end_height"], int(h))
        year_bounds[yr]["n_blocks"] += 1

        if day not in day_first_h:
            day_first_h[day] = int(h)
        if day not in daily:
            daily[day] = {
                "n_blocks": 0, "n_tx": 0, "bs_txs": 0, "bs_swtxs": 0,
                "total_fee_sats": 0, "total_weight": 0, "avg_feerates": [],
            }
        d = daily[day]
        d["n_blocks"] += 1
        d["n_tx"] += int(n_tx or 0)
        d["bs_txs"] += int(bs_txs or 0)
        d["bs_swtxs"] += int(bs_swtxs or 0)
        d["total_fee_sats"] += int(bs_tf or 0)
        d["total_weight"] += int(wt or 0)
        if bs_afr is not None:
            d["avg_feerates"].append(float(bs_afr))

    # Write daily chain controls CSV
    config.FROZEN_DIR.mkdir(parents=True, exist_ok=True)
    ctrl_csv = config.FROZEN_DIR / "daily_chain_controls.csv"
    with ctrl_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["utc_day", "first_height", "n_blocks", "n_tx", "bs_txs", "bs_swtxs", "segwit_tx_share", "total_fee_sats", "median_block_avgfeerate_sat_vb"])
        for day in sorted(daily):
            d = daily[day]
            sw_share = (d["bs_swtxs"] / d["bs_txs"]) if d["bs_txs"] > 0 else 0.0
            afrs = sorted(d["avg_feerates"])
            med_fr = afrs[len(afrs) // 2] if afrs else 0.0
            w.writerow([day, day_first_h[day], d["n_blocks"], d["n_tx"], d["bs_txs"], d["bs_swtxs"], f"{sw_share:.6f}", d["total_fee_sats"], f"{med_fr:.4f}"])

    # Monthly SegWit tx share (Chaincode proxy directly from blocks.bs_swtxs / blocks.bs_txs)
    monthly_segwit = {}
    for day, d in daily.items():
        ym = day[:7]
        if ym not in monthly_segwit:
            monthly_segwit[ym] = [0, 0]
        monthly_segwit[ym][0] += d["bs_swtxs"]
        monthly_segwit[ym][1] += d["bs_txs"]
    monthly_segwit_out = {
        ym: {
            "bs_swtxs": v[0], "bs_txs": v[1],
            "segwit_tx_share": round(v[0] / v[1], 6) if v[1] > 0 else 0.0,
        }
        for ym, v in sorted(monthly_segwit.items())
    }

    # Resolve milestone block heights
    def resolve_events(ev_dict):
        out = {}
        for k, v in ev_dict.items():
            ds = v["date"].isoformat()
            out[k] = {
                "t0_utc_day": ds,
                "first_height_of_day": day_first_h.get(ds),
                "label": v["label"],
                "verified": v.get("verified", True),
            }
        return out

    events = {
        "cut_heights": {
            "primary_nov30": {"height": config.PIN_TIP_NOV30, "utc": t_cut.strftime("%Y-%m-%d %H:%M:%S UTC")},
            "next_dec01": {"height": config.PIN_TIP_NOV30 + 1, "utc": t_next.strftime("%Y-%m-%d %H:%M:%S UTC")},
            "parity_p07": {"height": config.PIN_TIP_P07},
            "parity_duncan0k": {"height": config.PIN_TIP_DUNCAN},
            "rq5_nofork_pq": {"height": config.PIN_TIP_RQ5},
        },
        "pre_registered_milestones": resolve_events(config.PRE_REG_MILESTONES),
        "joint_window_babbush_bip361": {k: v.isoformat() for k, v in config.JOINT_WINDOW_BABBUSH_BIP361.items()},
        "exploratory_milestones": resolve_events(config.EXPLORATORY_MILESTONES),
        "n_months": len(month_bounds),
        "first_month": min(month_bounds),
        "last_month": max(month_bounds),
        "month_bounds": {k: month_bounds[k] for k in sorted(month_bounds)},
        "year_bounds": {k: year_bounds[k] for k in sorted(year_bounds)},
        "monthly_segwit_tx_share": monthly_segwit_out,
    }
    events_path = config.DATA_DIR / "events.json"
    events_path.write_text(json.dumps(events, indent=2, sort_keys=True) + "\n")

    ctrl_meta = {
        "file": str(ctrl_csv.relative_to(config.PAPER_ROOT)),
        "sha256": sha256_file(ctrl_csv),
        "rows": len(daily),
        "first_day": min(daily),
        "last_day": max(daily),
    }
    return events, ctrl_meta


def fetch_btcusd() -> dict:
    raw_dir = config.EXTERNAL_DIR / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_path = raw_dir / "coinmetrics_btc_priceusd_1d.json"
    if not raw_path.exists():
        req = urllib.request.Request(COINMETRICS_URL, headers={"User-Agent": "bitcoindatalabs-research/1.0"})
        raw_bytes = urllib.request.urlopen(req, timeout=30).read()
        raw_path.write_bytes(raw_bytes)
    data = json.loads(raw_path.read_text())
    assert not data.get("next_page_token"), "Coin Metrics response paginated"

    price_csv = config.EXTERNAL_DIR / "btc_usd_daily.csv"
    rows = []
    prev = None
    for d in data["data"]:
        day = d["time"][:10]
        p = float(d["PriceUSD"])
        lr = math.log(p / prev) if prev is not None and p > 0 and prev > 0 else None
        rows.append((day, p, lr))
        prev = p

    with price_csv.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["utc_day", "price_usd", "log_return"])
        for day, p, lr in rows:
            w.writerow([day, f"{p:.6f}", "" if lr is None else f"{lr:.8f}"])

    return {
        "source": "Coin Metrics Community API v4 (PriceUSD, 1d, CC BY-NC 4.0; not redistributed)",
        "file": str(price_csv.relative_to(config.PAPER_ROOT)),
        "sha256": sha256_file(price_csv),
        "rows": len(rows),
        "first_day": rows[0][0],
        "last_day": rows[-1][0],
    }


def main():
    cm.init_runtime()
    pins = verify_pins()
    est_parity = check_estimator_parity()
    events, ctrl_meta = build_calendars_and_daily_controls()
    btc_meta = fetch_btcusd()

    manifest = {
        "stage": "00_frozen_extracts",
        "pins": pins,
        "estimator_parity": est_parity,
        "events_json_sha256": sha256_file(config.DATA_DIR / "events.json"),
        "daily_chain_controls": ctrl_meta,
        "btc_usd_daily": btc_meta,
    }
    out_path = config.DATA_DIR / "stage00_manifest.json"
    out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"Stage 00 OK: {events['n_months']} months ({events['first_month']}..{events['last_month']}), "
          f"daily_controls={ctrl_meta['rows']} days, btcusd={btc_meta['rows']} days ({btc_meta['first_day']}..{btc_meta['last_day']})")
    print("stage00_manifest.json sha256:", sha256_file(out_path))


if __name__ == "__main__":
    main()
