# Do Bitcoin Holders Move Quantum-Exposed Coins? Evidence from Key-Level Exposure and Flows, 2009–2026

**Authors:** Saurabh Kumar, Marisha Sahay (Bitcoin Data Labs)

Code, aggregate data, and LaTeX source for our key-level measurement of Bitcoin's quantum-exposed supply from January 2009 through November 2026, together with a descriptive post-cut check and no-soft-fork post-quantum census through 13 December 2026.

* **Paper (compiled PDF):** [`paper/main.pdf`](./paper/main.pdf)
* **Paper (arXiv):** [arXiv:2612.26891](https://arxiv.org/abs/2612.26891) ([HTML](https://arxiv.org/html/2612.26891), [PDF](https://arxiv.org/pdf/2612.26891)) · DOI [10.48550/arXiv.2612.26891](https://doi.org/10.48550/arXiv.2612.26891) · [Bitcoin Data Labs research](https://bitcoindatalabs.org/research.html#pq-exposure-migration) · [plain-language guide](https://bitcoindatalabs.github.io/deep-dives/analyses/2026-12-do-holders-move-quantum-coins/)
* **Companion paper:** S. Kumar and M. Sahay, *When Do Bitcoin Holders Rotate Their Keys? Evidence from Wallet Vulnerability Disclosures, 2013–2026*, [arXiv:2612.21075](https://arxiv.org/abs/2612.21075)

## Key findings

**How much supply is exposed at rest, and why did it grow?** At the 30 November 2026 cut (block `978,255`), `7.24 million BTC` (`35.96%` of circulating supply) sat in `EXPOSED_AT_REST` outputs under BIP 362 (`v0.8.1`), matching keys rather than addresses (within `0.009%` of an independent key-level count at block `975,019`). Most exposed value (`73.3%`, `5.30 million BTC`) sits in reused hash-based formats (`P2WPKH` `2.20M`, `P2PKH` `1.16M`, `P2SH` `1.15M`, `P2WSH` `0.80M`), ahead of `P2PK` (`1.71M`) and `P2TR` (`0.22M`). The exposed share rose from its January 2021 low (`29.0%`) because keys and scripts of unspent outputs were revealed elsewhere on the ledger (`5.79M BTC` exposed in place since January 2024), not through new payments to public keys.

**How fast does stored value leave older formats?** SegWit carried half of all transactions by October 2019 and nine in ten by May 2023, yet `48.96%` of supply (`9.85M BTC`) still sat in pre-SegWit formats (`P2PK`, `P2PKH`, `P2SH`) at the cut. Conditional on one dormant year, half of `P2PKH` value leaves within `1.65` years (`11.5%` remains after ten years); dormant `P2PK` (`97%` coinbase outputs) has not reached its half-life in `17.6` years (`64.5%` unspent at ten years).

**Did holders rotate to fresh keys after 2024–2026 milestones?** Across `12` pre-registered difference-in-differences tests (NIST FIPS 203–205, Chaincode Labs report, Babbush et al., BIP-361 merge), `0/12` protective-outflow tests survive Holm's correction, and dormant `P2PK` coins almost never moved to fresh keys. Dormant `P2TR` spending after the BIP-361 merge grew roughly with the dormant `P2TR` stock (`1.3×` per BTC of dormant stock), and `62.4%` of value reaching hash-based outputs went to keys that were already public.

**No-soft-fork post-quantum constructions on mainnet (blocks `958,000`–`980,056`, through 13 December 2026):** `45` bare nonstandard outputs (QSB, PQB, PQSB-legacy) and `5,524` PQSB-segwit `P2WSH` spends across ten witness-script lengths (`0.2098 BTC`, `6.24` full blocks). Every PQSB-segwit spend sits at Bitcoin's `201`-operation consensus limit and executes ECDSA checks; `6` of `5,517` distinct spent one-time locks were already spent more than once on mainnet (one spent `3` times).

**Descriptive post-cut check (1–13 December 2026, block `980,056`):** Following the 2 December U.S. National Security Agency post-quantum advisory and 3/7 December developer statements, the exposed stock fell by `878,277 BTC` (`−4.37` percentage points) to `6.36 million BTC` (`31.59%`). Outputs of at least `100 BTC` (`92.2%` of that drop) and reused hash-based formats (`92.2%`) drove the decline, while `98.8%` of `P2PK` (`1.69M BTC`) remained unspent. Stopping address reuse shrinks most current exposure without a soft fork, yet roughly a third of supply stays in dormant coins.

## Repository structure

* `paper/`: LaTeX source (`main.tex`, `sections/`, `references.bib`, `figures/`, `tables/`, `numbers.tex`) and the compiled `main.pdf`.
* `src/00_*.py` … `src/08_*.py`: pipeline stages (`00` frozen extracts, `01` format survival, `02`/`02a` dormant `P2TR` exits, `03`/`03a` 215-month key-level exposure series, `04` milestone event study, `05` no-soft-fork PQ census, `06` multi-height cross-checks, `06b` descriptive 1–13 December post-cut check, `07` macro and table generator, `08` figure generator); `src/fast_hash.c`: OpenMP SHA-256/RIPEMD-160 helper; `src/common.py`, `src/p4lib.py`, `src/config.py`: shared estimators, helpers, and frozen cut pins.
* `data/*.json`: aggregate results behind every figure, table, and in-text number.
* `scripts/package_arxiv.py`: builds the clean arXiv source tarball.

## Reproducing the results

### 1. Dependencies
```bash
pip install -r requirements.txt
```

### 2. Rebuilding figures, numbers, tables, and the paper from committed aggregates
Stages `07` and `08` read only the committed `data/*.json` files in this repository and reproduce `paper/figures/*.pdf`, `paper/numbers.tex`, and `paper/tables/table_*.tex` byte for byte:
```bash
python src/08_figures.py
python src/07_numbers.py
cd paper && latexmk -pdf main.tex
cd .. && python scripts/package_arxiv.py             # -> dist/pq-exposure-migration-arxiv.tar.gz
```

### 3. Running the full chain pipeline
Re-running stages `00`–`06b` from scratch requires a Bitcoin chain lake (`CHAIN_LAKE_DIR`) with `input_keys` extracts, the frozen block-`977,301` UTXO snapshot (`UTXO_SNAPSHOT_DIR`), and external controls cached by stage `00`:
```bash
python src/00_frozen_extracts.py
python src/01_format_survival.py
python src/03a_first_reveal.py
python src/06_crosscheck.py
python src/03_exposure_series.py
python src/02a_p2tr_exit_txs.py
python src/02_p2tr_exits.py
python src/04_milestones.py
python src/05_nofork_pq_audit.py
python src/06b_december_postcut.py
python src/08_figures.py
python src/07_numbers.py
```

## Data and privacy policy
Everything in this repository is aggregate: counts and BTC by month, day, output type, creation year, or value band. Zero Bitcoin addresses, raw public keys, key hashes, signature values, individual holder transaction identifiers, or named entities appear in any committed file or the paper. The only transaction identifiers in `src/config.py` and `data/stage05_nofork_pq.json` are the six publicly announced developer demonstration vectors for QSB, PQB, and PQSB.

## How to cite
Please cite the paper (GitHub's *Cite this repository* button gives the same metadata from [`CITATION.cff`](./CITATION.cff)):
```bibtex
@misc{kumar2026pqexposure,
  title         = {Do Bitcoin Holders Move Quantum-Exposed Coins? Evidence from Key-Level Exposure and Flows, 2009--2026},
  author        = {Saurabh Kumar and Marisha Sahay},
  year          = {2026},
  eprint        = {2612.26891},
  archivePrefix = {arXiv},
  primaryClass  = {cs.CR},
  doi           = {10.48550/arXiv.2612.26891},
  url           = {https://arxiv.org/abs/2612.26891}
}
```

## License
Code and aggregate data: MIT (see [`LICENSE`](./LICENSE)).
