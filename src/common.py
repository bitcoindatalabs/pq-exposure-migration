"""
common.py: shared econometric and runtime helpers ported verbatim from our key-rotation study
(papers/07-cold-storage-key-rotation/src/common.py; cited). Stage 00 asserts numerical parity
between this module and the key-rotation study estimators on a deterministic fixture.

Estimators (SPECIFICATION.md section 4.3):
  * ppml_did   : Poisson pseudo-ML 2x2 DiD on daily series, exact zeros allowed, optional
                 per-series log(1 + fee-rate) slope, moving-block-bootstrap CIs.
  * ols_hac_did: OLS on daily log-ratio with Newey-West (Bartlett) HAC standard errors.
  * milestones_net / holm_adjust helpers.
"""

from __future__ import annotations

import csv
import math
import resource
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from zoneinfo import ZoneInfo

import numpy as np
from scipy import stats as scipy_stats

CHAIN_DIR = Path("/data/bitcoin/data/chain")
CATALOG_DB = CHAIN_DIR / "catalog.duckdb"
MANIFEST_JSON = CHAIN_DIR / "manifest.json"
LN_OUTPOINTS_PQ = Path("/data/Lightning/Data/parquet/onchain/ln_funding_outpoints.parquet")
LN_LOCK = Path(os.environ.get("LN_LOCK_FILE", "/tmp/shared_lightning_lake.lock"))
SPILL_DIR = Path("/tmp/duckdb_spill")
SATS_PER_BTC = 100_000_000
MIN_DORMANT = 52560  # 365d in blocks
LOG_EPS = 0.5        # continuity constant for log-ratios (round 1 used 1e-6, which produced the sign flips)


def init_runtime() -> None:
    sys.stdout.reconfigure(line_buffering=True)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < 65536:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(65536, hard), hard))


def sql_file_list(paths: Sequence[str]) -> str:
    return "[" + ", ".join("'" + p.replace("'", "''") + "'" for p in paths) + "]"


def write_csv(path: Path, rows: List[dict]) -> None:
    if not rows:
        return
    fields: List[str] = []
    for r in rows:                      # union of columns, first-seen order (some rows carry extra diagnostics)
        for k in r:
            if k not in fields:
                fields.append(k)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, restval="")
        w.writeheader()
        w.writerows(rows)


def fnum(x: float, nd: int = 3):
    """JSON/CSV-safe rounded float (NaN -> None)."""
    if x is None or (isinstance(x, float) and (math.isnan(x) or math.isinf(x))):
        return None
    return round(float(x), nd)


def fsci(x: float):
    if x is None or (isinstance(x, float) and (math.isnan(x) or math.isinf(x))):
        return None
    return float(f"{x:.3e}")


# --------------------------------------------------------------------------------------------
# Estimators
# --------------------------------------------------------------------------------------------
def welch_t(a: List[float], b: List[float]) -> Tuple[float, float, float]:
    if len(a) < 2 or len(b) < 2:
        return float("nan"), float("nan"), float("nan")
    if statistics.variance(a) == 0.0 and statistics.variance(b) == 0.0:
        return 0.0, float(len(a) + len(b) - 2), 1.0
    res = scipy_stats.ttest_ind(a, b, equal_var=False)
    return float(res.statistic), float(res.df), float(res.pvalue)


def log_ratio_series(t: Sequence[float], c: Sequence[float], eps: float = LOG_EPS) -> List[float]:
    return [math.log((x + eps) / (y + eps)) for x, y in zip(t, c)]


def ols_hac_did(pre_vals: List[float], post_vals: List[float], max_lag: int = 3) -> Tuple[float, float, float, float]:
    """y = a + b*Post_t with Newey-West HAC SE. Returns (b, se, t, p)."""
    y = np.array(list(pre_vals) + list(post_vals), dtype=float)
    d = np.array([0.0] * len(pre_vals) + [1.0] * len(post_vals), dtype=float)
    X = np.column_stack([np.ones_like(d), d])
    n, k = X.shape
    XtX_inv = np.linalg.inv(X.T @ X)
    beta = XtX_inv @ (X.T @ y)
    u = y - X @ beta
    S = (X * u[:, None]).T @ (X * u[:, None])
    for lag in range(1, min(max_lag + 1, n)):
        w = 1.0 - lag / (max_lag + 1.0)
        G = (X[lag:] * u[lag:, None]).T @ (X[:-lag] * u[:-lag, None])
        S = S + w * (G + G.T)
    V = (n / max(1, n - k)) * (XtX_inv @ S @ XtX_inv)
    se = float(math.sqrt(max(1e-18, V[1, 1])))
    t_hac = float(beta[1] / se)
    p_hac = float(2.0 * scipy_stats.t.sf(abs(t_hac), df=n - k))
    return float(beta[1]), se, t_hac, p_hac


def _poisson_irls(X: np.ndarray, y: np.ndarray, max_iter: int = 80, tol: float = 1e-9) -> np.ndarray:
    n, k = X.shape
    mu = y + 0.5
    eta = np.log(mu)
    beta = np.zeros(k)
    ridge = 1e-9 * np.eye(k)
    for _ in range(max_iter):
        z = eta + (y - mu) / mu
        XtW = X.T * mu
        beta_new = np.linalg.solve(XtW @ X + ridge, XtW @ z)
        eta = np.clip(X @ beta_new, -30.0, 30.0)
        mu = np.exp(eta)
        done = np.max(np.abs(beta_new - beta)) < tol
        beta = beta_new
        if done:
            break
    return beta


def _ppml_design(t_pre, t_post, c_pre, c_post, lf_pre, lf_post, fee_ctrl: bool):
    n_pre, n_post = len(t_pre), len(t_post)
    y = np.concatenate([t_pre, t_post, c_pre, c_post]).astype(float)
    treat = np.concatenate([np.ones(n_pre + n_post), np.zeros(n_pre + n_post)])
    post = np.concatenate([np.zeros(n_pre), np.ones(n_post), np.zeros(n_pre), np.ones(n_post)])
    cols = [np.ones_like(y), treat, post, treat * post]
    if fee_ctrl:
        lf = np.concatenate([lf_pre, lf_post, lf_pre, lf_post]).astype(float)
        lf = lf - float(np.mean(lf_pre))
        cols.append(lf * treat)          # script-specific elasticity, treated cohort
        cols.append(lf * (1.0 - treat))  # script-specific elasticity, control cohort
    return np.column_stack(cols), y


def _block_idx(rng: np.random.Generator, n: int, block: int) -> np.ndarray:
    block = max(1, min(block, n))
    n_blocks = int(math.ceil(n / block))
    starts = rng.integers(0, n - block + 1, size=n_blocks)
    return np.concatenate([np.arange(s, s + block) for s in starts])[:n]


def ppml_did(
    t_pre: Sequence[float], t_post: Sequence[float], c_pre: Sequence[float], c_post: Sequence[float],
    lf_pre: Optional[Sequence[float]] = None, lf_post: Optional[Sequence[float]] = None,
    fee_ctrl: bool = False, n_boot: int = 399, block: int = 3, seed: int = 20261124,
) -> dict:
    """Poisson PML DiD. beta = coefficient on Treated x Post. exp(beta) is the DiD ratio.

    Days are resampled in moving blocks (separately within the pre and post windows, both cohorts together),
    which keeps the daily autocorrelation and the treated/control coupling. Seed is fixed so reruns are identical.
    """
    t_pre = np.asarray(t_pre, float); t_post = np.asarray(t_post, float)
    c_pre = np.asarray(c_pre, float); c_post = np.asarray(c_post, float)
    nan = {"ppml_beta": float("nan"), "ppml_did_ratio": float("nan"), "ppml_se": float("nan"),
           "ppml_p": float("nan"), "ppml_ci_lo": float("nan"), "ppml_ci_hi": float("nan")}
    if t_pre.sum() <= 0 or c_pre.sum() <= 0 or (t_post.sum() + c_post.sum()) <= 0:
        return nan
    if fee_ctrl:
        lf_pre = np.asarray(lf_pre, float); lf_post = np.asarray(lf_post, float)
    try:
        X, y = _ppml_design(t_pre, t_post, c_pre, c_post, lf_pre, lf_post, fee_ctrl)
        beta = float(_poisson_irls(X, y)[3])
    except np.linalg.LinAlgError:
        return nan
    rng = np.random.default_rng(seed)
    n_pre, n_post = len(t_pre), len(t_post)
    boots = []
    for _ in range(n_boot):
        ip = _block_idx(rng, n_pre, block)
        iq = _block_idx(rng, n_post, block)
        try:
            Xb, yb = _ppml_design(
                t_pre[ip], t_post[iq], c_pre[ip], c_post[iq],
                None if not fee_ctrl else lf_pre[ip], None if not fee_ctrl else lf_post[iq], fee_ctrl)
            boots.append(float(_poisson_irls(Xb, yb)[3]))
        except np.linalg.LinAlgError:
            continue
    boots = np.array([b for b in boots if math.isfinite(b)])
    if len(boots) < 50:
        return {**nan, "ppml_beta": beta, "ppml_did_ratio": math.exp(beta)}
    se = float(np.std(boots, ddof=1))
    z = beta / se if se > 0 else float("nan")
    p = float(2.0 * scipy_stats.norm.sf(abs(z))) if math.isfinite(z) else float("nan")
    lo, hi = np.percentile(boots, [2.5, 97.5])
    return {"ppml_beta": beta, "ppml_did_ratio": math.exp(beta), "ppml_se": se, "ppml_p": p,
            "ppml_ci_lo": math.exp(float(lo)), "ppml_ci_hi": math.exp(float(hi))}


def did_block(
    pre: List[dict], post: List[dict], t_col: str, c_col: str,
    fee_col: Optional[str] = "log_fee", n_boot: int = 399, block: int = 3,
) -> dict:
    """One treated-vs-control comparison with every estimator round 2 reports side by side."""
    tr_pre = [float(r[t_col]) for r in pre]; tr_post = [float(r[t_col]) for r in post]
    ct_pre = [float(r[c_col]) for r in pre]; ct_post = [float(r[c_col]) for r in post]
    tr_pre_m, tr_post_m = statistics.mean(tr_pre), statistics.mean(tr_post)
    ct_pre_m, ct_post_m = statistics.mean(ct_pre), statistics.mean(ct_post)
    tr_rat = tr_post_m / tr_pre_m if tr_pre_m > 0 else float("nan")
    ct_rat = ct_post_m / ct_pre_m if ct_pre_m > 0 else float("nan")
    did = tr_rat / ct_rat if ct_rat and ct_rat > 0 else float("nan")
    lr_pre = log_ratio_series(tr_pre, ct_pre); lr_post = log_ratio_series(tr_post, ct_post)
    log_did = statistics.mean(lr_post) - statistics.mean(lr_pre)
    t_w, df_w, p_w = welch_t(lr_post, lr_pre)
    b_hac, _, t_hac, p_hac = ols_hac_did(lr_pre, lr_post, max_lag=3)
    out = {
        "pre_days": len(pre), "post_days": len(post),
        "tr_pre_mean": fnum(tr_pre_m, 2), "tr_post_mean": fnum(tr_post_m, 2), "tr_ratio": fnum(tr_rat),
        "ct_pre_mean": fnum(ct_pre_m, 2), "ct_post_mean": fnum(ct_post_m, 2), "ct_ratio": fnum(ct_rat),
        "did_ratio": fnum(did), "did_pct": fnum(100.0 * (did - 1.0), 1) if math.isfinite(did) else None,
        "geom_did_ratio": fnum(math.exp(log_did)),
        "sign_flip": bool(math.isfinite(did) and ((did > 1.0) != (log_did > 0.0))),
        "welch_t": fnum(t_w, 2), "welch_p": fsci(p_w),
        "hac3_t": fnum(t_hac, 2), "hac3_p": fsci(p_hac),
    }
    p0 = ppml_did(tr_pre, tr_post, ct_pre, ct_post, fee_ctrl=False, n_boot=n_boot, block=block)
    out.update({"ppml_did": fnum(p0["ppml_did_ratio"]), "ppml_p": fsci(p0["ppml_p"]),
                "ppml_ci_lo": fnum(p0["ppml_ci_lo"]), "ppml_ci_hi": fnum(p0["ppml_ci_hi"])})
    if fee_col and all(fee_col in r for r in pre + post):
        lf_pre = [float(r[fee_col]) for r in pre]; lf_post = [float(r[fee_col]) for r in post]
        p1 = ppml_did(tr_pre, tr_post, ct_pre, ct_post, lf_pre, lf_post, fee_ctrl=True, n_boot=n_boot, block=block)
        out.update({"ppml_fee_did": fnum(p1["ppml_did_ratio"]), "ppml_fee_p": fsci(p1["ppml_p"]),
                    "ppml_fee_ci_lo": fnum(p1["ppml_ci_lo"]), "ppml_fee_ci_hi": fnum(p1["ppml_ci_hi"])})
    return out


def mde_excess_per_day(pre_vals: Sequence[float], n_post: int, alpha_z: float = 1.96, power_z: float = 0.8416) -> float:
    """Minimum detectable post-minus-pre mean shift (events/day) at 80% power, two-sided 5%,
    using the pre-window daily SD (ignores autocorrelation, so it is optimistic)."""
    sd = statistics.stdev(pre_vals)
    return (alpha_z + power_z) * sd * math.sqrt(1.0 / len(pre_vals) + 1.0 / n_post)


# --------------------------------------------------------------------------------------------
# Cumulative-excess milestones
# --------------------------------------------------------------------------------------------
def milestones_net(rows: List[dict], col: str, pre_mean: float) -> dict:
    """Net (unclamped) cumulative excess over the pre-window daily mean.

    gross_positive_excess is the round-1 clamped variant, kept only to show the size of the drift."""
    cum = 0.0
    gross = 0.0
    series = []
    for r in rows:
        dev = float(r[col]) - pre_mean
        cum += dev
        gross += max(0.0, dev)
        series.append((r["rel_day"], cum))
    tot = series[-1][1] if series else 0.0
    out = {"net_30d_excess": round(tot, 2), "gross_positive_excess_clamped": round(gross, 2)}
    for frac, lbl in [(0.50, "p50"), (0.75, "p75"), (0.90, "p90")]:
        hit = next((x for x in series if tot > 0 and x[1] >= frac * tot), None)
        out[lbl] = hit[0] if hit else None
    return out


# --------------------------------------------------------------------------------------------
# Daily fee-rate panel (weight / fee-elasticity control)
# --------------------------------------------------------------------------------------------
def daily_log_fee(con, lo: int, hi: int) -> Dict[str, float]:
    """log(sat/vB) per UTC day = log(sum(bs_totalfee) / (sum(weight)/4)); populated for every era."""
    rows = con.execute(
        f"""
        SELECT strftime(to_timestamp(time) AT TIME ZONE 'UTC', '%Y-%m-%d') AS d,
               SUM(bs_totalfee)::DOUBLE / NULLIF(SUM(weight) / 4.0, 0) AS fee_sat_vb
        FROM chain.blocks WHERE height BETWEEN {lo} AND {hi}
        GROUP BY 1 ORDER BY 1
        """
    ).fetchall()
    return {str(d): math.log(max(float(f), 0.01)) for d, f in rows if f is not None}


def attach_fee(rows: List[dict], fee: Dict[str, float]) -> None:
    for r in rows:
        r["log_fee"] = fee[r["utc_day"]]


# --------------------------------------------------------------------------------------------
# Lightning funding outpoints (read-only snapshot helper)
# --------------------------------------------------------------------------------------------
def lightning_busy_reason(now: Optional[datetime] = None) -> Optional[str]:
    now = now or datetime.now(ZoneInfo("America/Chicago"))
    m = now.hour * 60 + now.minute
    if 5 * 60 + 15 <= m < 7 * 60 + 30:
        return "05:15-07:30 (close scanner, cross-check, morning post)"
    if m >= 20 * 60 + 45 or m < 30:
        return "20:45-00:30 (nightly pipeline, 23:00 sync)"
    return None


_LN_COPY_CODE = (
    "import sys, duckdb\n"
    "src, dst, max_h = sys.argv[1], sys.argv[2], int(sys.argv[3])\n"
    "con = duckdb.connect()\n"
    "cols = [r[0] for r in con.execute(f\"DESCRIBE SELECT * FROM '{src}'\").fetchall()]\n"
    "assert 'scid' in cols and 'funding_height' in cols, cols\n"
    "con.execute(f\"COPY (SELECT ((split_part(scid,'x',1)::BIGINT << 15) | split_part(scid,'x',2)::BIGINT) AS prev_tx_key, "
    "split_part(scid,'x',3)::BIGINT AS prev_vout FROM '{src}' WHERE scid IS NOT NULL AND funding_height <= {max_h}) "
    "TO '{dst}' (FORMAT PARQUET)\")\n"
    "n_all, n_sel, mx = con.execute(f\"SELECT COUNT(*), COUNT(*) FILTER (WHERE funding_height <= {max_h}), MAX(funding_height) FROM '{src}'\").fetchone()\n"
    "print(f'ln_funding_outpoints rows={n_all} selected={n_sel} max_funding_height={mx}')\n"
)


def load_ln_funding_outpoints(con, max_funding_height: int) -> dict:
    """Copy the public LN funding outpoints (funding_height <= max) to /tmp under the lake lock and load them
    into the temp table _ln_pub(prev_tx_key, prev_vout). Exits non-zero if it cannot: the LN exclusion is
    part of the result, so a probe must not silently run without it."""
    busy = lightning_busy_reason()
    if busy:
        raise SystemExit(
            f"REFUSING Lightning-lake read inside busy window {busy}. Rerun outside it (busy-window guard).")
    SPILL_DIR.mkdir(parents=True, exist_ok=True)
    dst = SPILL_DIR / "ln_funding_outpoints.parquet"
    cmd = [sys.executable, "-I", "-c", _LN_COPY_CODE,
           str(LN_OUTPOINTS_PQ), str(dst), str(max_funding_height)]
    rc = subprocess.run(cmd, capture_output=True, text=True)
    if rc.returncode != 0 or not dst.exists():
        raise SystemExit(f"LN outpoint load failed (rc={rc.returncode}): {rc.stderr.strip()[:400]}")
    print("  " + rc.stdout.strip())
    con.execute(f"CREATE TEMP TABLE _ln_pub AS SELECT DISTINCT prev_tx_key, prev_vout FROM '{dst}'")
    n = con.execute("SELECT COUNT(*) FROM _ln_pub").fetchone()[0]
    st = LN_OUTPOINTS_PQ.stat()
    return {
        "source": str(LN_OUTPOINTS_PQ),
        "source_mtime_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "max_funding_height_selected": max_funding_height,
        "distinct_public_funding_outpoints_loaded": int(n),
        "read_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "locked_with": "shared_lightning_lake.lock",
    }


# --------------------------------------------------------------------------------------------
# Multisig quorum decoding (shared by probes 02 and 03)
# --------------------------------------------------------------------------------------------
def quorum_case_sql(else_expr: str = "NULL") -> str:
    """SQL CASE for the quorum label of an input in parts/inputs.

    * Scripts <= 200 B are stored whole, so OP_M ... OP_N OP_CHECKMULTISIG is decoded from the first and last bytes.
    * Scripts > 200 B are truncated, so only the length is usable:
        - compressed bare multisig is 3 + 34*N bytes, so len >= 207 and (len-3) % 34 == 0 means N >= 6  -> 'ms_ge6_compressed'
        - uncompressed keys are 3 + 66*N bytes (201 B = 3 keys, 267 B = 4 keys)                          -> 'ms_uncompressed_gt200'
        - anything else (miniscript, timelocked, mixed keys)                                              -> 'other_gt200'
      All three need n_ecdsa_sigs >= 2. Round 1 called every such script '>5-key multisig' (B3).
    """

    def dec(col: str, ln: str) -> str:
        return f"""
            WHEN {ln} BETWEEN 37 AND 200 AND {col} IS NOT NULL
                 AND substr(hex({col}), -2) = 'AE'
                 AND substr(hex({col}), 1, 2) IN ('51','52','53','54','55','56')
                 AND substr(hex({col}), -4, 2) IN ('51','52','53','54','55','56')
            THEN
                (CASE substr(hex({col}), 1, 2) WHEN '51' THEN '1' WHEN '52' THEN '2' WHEN '53' THEN '3'
                    WHEN '54' THEN '4' WHEN '55' THEN '5' WHEN '56' THEN '6' END)
                || '-of-' ||
                (CASE substr(hex({col}), -4, 2) WHEN '51' THEN '1' WHEN '52' THEN '2' WHEN '53' THEN '3'
                    WHEN '54' THEN '4' WHEN '55' THEN '5' WHEN '56' THEN '6' END)"""

    return f"""CASE
            {dec('witness_script', 'witness_script_len')}
            {dec('redeem_script', 'redeem_script_len')}
            WHEN ((witness_script_len >= 207 AND (witness_script_len - 3) % 34 = 0)
               OR (redeem_script_len  >= 207 AND (redeem_script_len  - 3) % 34 = 0)) AND n_ecdsa_sigs >= 2
            THEN 'ms_ge6_compressed'
            WHEN ((witness_script_len > 200 AND (witness_script_len - 3) % 66 = 0)
               OR (redeem_script_len  > 200 AND (redeem_script_len  - 3) % 66 = 0)) AND n_ecdsa_sigs >= 2
            THEN 'ms_uncompressed_gt200'
            WHEN (witness_script_len > 200 OR redeem_script_len > 200) AND n_ecdsa_sigs >= 2
            THEN 'other_gt200'
            ELSE {else_expr}
        END"""
