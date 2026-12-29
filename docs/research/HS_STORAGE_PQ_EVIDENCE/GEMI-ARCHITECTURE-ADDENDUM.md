# Addendum — Reconciliation with Exact Paths

## 1. What Changes from the Original Audit

* **`HS-ST01` report & test evidence confirmed (`docs/research/HS-ST01-SWARM-STRESS.md`):**
  * **Atlas baseline (reported, not rerun here):** 174/174 checks passed on `age v1.4.0` (60 concurrent round trips, 100 single-bit mutations, 5 truncations, wrong key, 8-way same-destination races, 256 MiB round trip).
  * **Gemini native swarm (reported, not rerun here):** 39 unittest methods — 38 passed, 1 failed 4 subtests because worker `crypto` over-expected `inspect()` to reject truncated headers. Independent retest confirmed all 8 `restore()` attempts (original and recomputed receipts) rejected without publishing plaintext.
  * **Additional code-review observations now corroborated:** `AgeVault` does **not** verify companion tool (`age-inspect`, `age-keygen`) versions (only `age --version`), `stderr` capture is unbounded, and raw `FileExistsError` may escape on destination races (callers must catch `OSError` alongside `VaultError`).
* **Truncation & `inspect()` scope:** Explicitly confirmed that `inspect()` (`hs_storage/vault.py:117-126`) is **header/metadata-only**, not full ciphertext authentication.
* **Exact vault test coverage confirmed (`tests/test_storage_pq.py`):**
  * Covers `WitnessSeedTests` (native `ed25519`/`ml-dsa-44` seed roundtrip, lines 13–27) and `AgeStorageTests` (skip-gated on `HS_AGE_BIN`, lines 30–121): PQ roundtrip + official interop, wrong key, tamper with trusted & recomputed receipts, truncation even when rehashed, legacy `x25519` rejection, no-overwrite, malformed receipt schema/size/digest, symlink/malformed recipient, and `0o644` key permissions.
  * **Confirmed gap in tests:** No test exercises cross-project/cross-object replacement, witness-anchored rollback, identity-file swap TOCTOU, or duplicate-key receipt JSON.
* **Status boundary (`docs/research/PRODUCT_12_15_STATUS.md`):** 253 total tests expected per runner (243 prior + 4 policy + 4 integrated + 2 console). Only the 4 pure policy tests are locally verified; hosted integration, inventory, and UI endpoint tests remain pending. No production release.

## 2. Existing Trained Classifier Reuse & Actual Test Boundary

* **Existing model (`hs_intelligence/telemetry.py:45-64` & `docs/research/PHASE8_INTELLIGENCE.md`):**
  * `Classifier` is already implemented: a **CPU-trained categorical Naive Bayes** fitted on 400 synthetic rows, evaluated against 200 disjoint synthetic holdout rows (`dataset`, lines 29–43) across 4 bounded ordinal features (`auth_failures`, `integrity_errors`, `timeouts`, `key_pressure`) and 5 classes (`normal`, `auth_abuse`, `integrity`, `availability`, `key_exhaustion`), compared to the largest-signal `baseline` rule (lines 66–68).
  * `sanitize` (lines 17–27) already enforces the **redaction boundary** — discarding free-text `note` (including prompt-injection strings) before model/specialist input.
  * `analyze` (lines 70–79) returns `authority="advisory_only"` with `proposal` limited to `"hold_sensitive"` or `"no_change"`.
* **Reuse boundary for the 3 verifier models:**
  * Reuse `sanitize` + `Classifier` directly as the **baseline** for the local anomaly/telemetry detector — do **not** treat its synthetic score margin as a calibrated probability or production evidence.
  * Data generator and holdout are authored together in `telemetry.py` (`PHASE8_INTELLIGENCE.md:6`), so it is **not** independent external validation.
  * For protocol classification and adversarial review, new synthetic corpora and independent deterministic gates are still required; neither exists yet.

## 3. Top Three Actions

1. **Implement authenticated `project+object+recipient`-bound manifest (`hs.vault.manifest.v1`)** signed with existing `hs_crypto.adapters.ALGORITHMS` (`ed25519` + `ml-dsa-44`), and anchor its head via `hs_fabric.anchor.Witness` / `verify_pair` before `restore` publishes plaintext.
2. **Harden `hs_storage/vault.py` custody and parsing:** stage the identity file privately before `_identity()` + `age -d -i`, check `age-inspect`/`age-keygen` versions (not just `age`), bound `stderr` capture, normalize `FileExistsError` or document `OSError` contract, and use strict duplicate-key/float-rejecting JSON parsing for CLI receipts.
3. **Add `ml-dsa-44` support to `hs_authority/protocol.py` and persist `ShadowController` state** (`hs_intelligence/governance.py`) in SQLite WAL (`synchronous=FULL`, `trusted_schema=OFF`) so authority quorum survives `classical_ec` faults and shadow epochs survive restarts.

