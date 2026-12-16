"""
Paths, frozen data pins, protocol commit pins, and pre-registered parameters for this study
(*Do Bitcoin Holders Move Quantum-Exposed Coins? Evidence from Key-Level Exposure and Flows, 2009–2026*).

All pins and pre-registered event windows are frozen here before any RQ1-RQ3 exact-flag run.
Any change to a pin or window requires a dated deviation entry in DECISIONS.md.

Environment overrides (optional):
  CHAIN_LAKE_DIR      read-only Bitcoin chain lake root
  UTXO_SNAPSHOT_DIR        frozen UTXO snapshot directory (for 977,301 parity)
  SCOPING_PROBES_DIR   saved Probe 04 outputs (for Stage 00 parity)
"""

import os
from datetime import date
from pathlib import Path

# --- Paths ---------------------------------------------------------------------------------------------------------
SRC_DIR = Path(__file__).resolve().parent
PAPER_ROOT = SRC_DIR.parent
PAPER_DIR = PAPER_ROOT / "paper"
DATA_DIR = PAPER_ROOT / "data"
FROZEN_DIR = DATA_DIR / "frozen"       # aggregate panels (git-ignored)
EXTERNAL_DIR = DATA_DIR / "external"   # BTC/USD & external reference tables (git-ignored)
WORK_DIR = DATA_DIR / "work"           # hash-partitioned first-reveal staging (git-ignored, never committed)

CHAIN_LAKE_DIR = Path(os.environ.get("CHAIN_LAKE_DIR", "/data/bitcoin/data/chain"))
CATALOG_DB = CHAIN_LAKE_DIR / "catalog.duckdb"
CHAIN_MANIFEST = CHAIN_LAKE_DIR / "manifest.json"
KEYS_DIR = CHAIN_LAKE_DIR / "input_keys"
KEYS_MANIFEST = KEYS_DIR / "manifest.json"
PARTS_DIR = CHAIN_LAKE_DIR / "parts"

UTXO_SNAPSHOT_DIR = Path(os.environ.get("UTXO_SNAPSHOT_DIR", "/data/frozen/utxo_snapshot"))
UTXO_977301 = UTXO_SNAPSHOT_DIR / "utxo_h977301.parquet"
UTXO_977301_SHA256 = "e8e5e0d4832ff632cbd4fb5b9cf556915c898f5329dd3d94957e8db5613cadf6"
UTXO_977301_N = 162_871_950

EXTERNAL_ROOT = Path(os.environ.get("EXTERNAL_AUDIT_DIR", "./external"))
SCOPING_PROBES_DIR = Path(os.environ.get("SCOPING_PROBES_DIR", EXTERNAL_ROOT / "scoping_probes"))

DUCKDB_SETTINGS = (
    "SET memory_limit='24GB'; "
    "SET threads=8; "
    "SET temp_directory='/tmp/duckdb_spill';"
)

# Consensus-unspendable / BIP30-overwritten coinbase outputs present in parts/outputs but absent from Bitcoin Core's UTXO set:
#   tx_key=0           (block 0, Genesis coinbase, 50 BTC)
#   tx_key=3005546496  (block 91,722, BIP30 duplicate coinbase overwritten by block 91,880, 50 BTC)
#   tx_key=3008495616  (block 91,812, BIP30 duplicate coinbase overwritten by block 91,842, 50 BTC)
CONSENSUS_UNSPENDABLE_TX_KEYS = (0, 3_005_546_496, 3_008_495_616)

# --- Frozen block height cuts ------------------------------------------------------------------------------
PIN_TIP_NOV30 = 978_255        # 2026-11-30 23:58:21 UTC (primary cut; 978,256 is 2026-12-01 00:05:55 UTC)
PIN_TIP_P07 = 977_301          # 2026-11-24 01:10:46 UTC (Key-rotation study / Probe 04 / SEC S7-2026-35 parity)
PIN_TIP_DUNCAN = 975_019       # 2026-11-08 04:25:07 UTC (duncan0k Delving 3088 parity)
PIN_TIP_RQ5 = 980_056          # 2026-12-13 23:58:03 UTC (RQ5 no-soft-fork PQ census; 13 full UTC days of Dec)
PIN_TIP_POSTCUT = 980_056      # 2026-12-13 23:58:03 UTC (descriptive post-cut observation: 1-13 Dec 2026)
PIN_POSTCUT_DEC01 = 978_395    # 2026-12-01 23:54:15 UTC (pre-advisory day)
PIN_POSTCUT_DEC09 = 979_480    # 2026-12-09 23:36:27 UTC (end of Dec 2-9 window, before Dec 10 22:32 UTC Ledger alert)
RQ5_SCAN_START = 958_000       # just before StarkWare QSB mainnet lock (958,306, 2026-07-16)

# Manifest pins verified 2026-12-07 (newer manifests are acceptable iff covered >= PIN_TIP_RQ5 and hashes on
# immutable heights match; stage 00 records the exact manifest seq/sha observed at run time).
PIN_CHAIN_MANIFEST_SEQ = 39
PIN_CHAIN_MANIFEST_SHA256 = "7ba53ea51fab2bbe4f88676f05d291c4594319cf6d58fdc5411320a633286a98"
PIN_KEYS_MANIFEST_SEQ = 8
PIN_KEYS_MANIFEST_SHA256 = "1c26a36369e68949b984abdbc5ea9bfccb9d6c292a7f3da2b74e1516a5c6a9df"

# --- Protocol & reference commit pins ----------------------------------------------------------------------
PROTOCOL_PINS = {
    "bip_362_pr2294_commit": "89b9ef8ea235",   # v0.8.1, 2026-12-08 (was b5d67cb77d7c v0.8.0; DECISIONS 2026-12-09)
    "bip_361_commit": "da7cc678d522",          # 2026-04-17
    "bip_360_commit": "59520473c15b",          # 2026-12-05 (was 5fd96e901f0e; DECISIONS 2026-12-09)
    "fireblocks_pqb_commit": "e99da3d2ed5d",   # 2026-12-01
    "espresso_pqsb_delving": "delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228",  # 2026-12-05
    "bitcoin_years_zenodo": "10.5281/zenodo.24287389",  # 2026-11-16 (7,174,934 BTC / 35.67% on 2026-11-15)
    "babbush_prx_quantum_doi": "10.1103/j3xf-bw18",
}

# Published protocol demonstration vectors (publicly announced on GitHub / Delving / X by their authors)
PUBLIC_PQ_VECTORS = {
    "qsb_lock":   {"height": 958_306, "txid": "43d8d42e3c2b986cd3791eae6ee09775eab2b16b78705305ded2e7b45a23c8b4"},
    "qsb_spend":  {"height": 964_199, "txid": "305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07"},
    "pqb_lock":   {"height": 975_813, "txid": "7bad128d9968b6256977061ea896b838fd2564a51d1dd6ecc9c95bc4c0d66788"},
    "pqb_spend":  {"height": 975_838, "txid": "0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757"},
    "pqsb_fund":  {"height": 978_454, "txid": "287ee9f21a63c07d6f924ef5753461d276c02cce8fb9ee6f26e6499c193e2ad3"},
    "pqsb_spend": {"height": 978_456, "txid": "aa73b4816285c47069c989753a756c0afe24924a7140fd4456d8c1459e3bc8b7"},
}

# --- Pre-registered milestones & event windows -------------------------------------------------------------
PRE_REG_MILESTONES = {
    "nist_fips":     {"date": date(2024, 8, 13), "label": "NIST FIPS 203-205 finalization", "verified": True},
    "chaincode_pq":  {"date": date(2025, 5, 28), "label": "Chaincode Labs PQ report (released 2025-05-28; Delving #1730)", "verified": True},
    "babbush_2026":  {"date": date(2026, 3, 30), "label": "Babbush et al. arXiv:2603.28846 v1", "verified": True},
    "bip_361_merge": {"date": date(2026, 4, 14), "label": "BIP-361 merged (#1895)", "verified": True},
}

JOINT_WINDOW_BABBUSH_BIP361 = {
    "pre_start": date(2026, 3, 2),
    "pre_end": date(2026, 3, 29),
    "post_start": date(2026, 3, 30),
    "post_end": date(2026, 5, 12),
}

EXPLORATORY_MILESTONES = {
    "bip_360_num":   {"date": date(2024, 12, 18), "label": "BIP-360 number assignment (exploratory)"},
    "lopp_bdev":     {"date": date(2025, 7, 12),  "label": "Lopp bitcoindev PQ sunset post (exploratory)"},
}

EVENT_PRE_DAYS = 28
EVENT_POST_DAYS = 28
DORMANT_MIN_DAYS = 365
HAC_LAGS = 7
BOOTSTRAP_REPS = 399
BOOTSTRAP_BLOCK_LEN = 7
BOOTSTRAP_SEED = 42

# RQ3 CoinJoin exclusion heuristic (pre-registered)
COINJOIN_MIN_INPUTS = 5
COINJOIN_MIN_EQUAL_OUTPUTS = 3
COINJOIN_MIN_OUTPUT_SATS = 10_000

# Probe 04 parity pins (Stage 00)
PROBE04_CSV_SHA256 = {
    "probe_04_p2tr_destinations_monthly.csv": "07564628ffb975a93a619d847cf0f5301e807cd280c3177ef3f75902161bde92",
    "probe_04_pq_monthly_velocity.csv": "31e862499386c2d79523cde4b74951a556425d5f7e92b623000a33f37afa05ad",
    "probe_04_pq_whale_exposure.csv": "56c1e5dafbae931b6e77e111e24e0aad980d0248fb3efc5f8475bc5e8a390538",
}
