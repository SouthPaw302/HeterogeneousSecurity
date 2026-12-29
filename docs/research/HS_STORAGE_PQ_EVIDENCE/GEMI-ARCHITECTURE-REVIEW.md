# HeterogeneousSecurity (HS) — Second Independent Architecture Review

> **Scope & evidence note:** Review-only inspection of the workspace checkout via direct file reads (no shell commands, no edits, no network). **Not located at probed paths:** the `HS-ST01` report (`docs/research/HS-ST01.md`) and vault/product test files (`tests/test_vault.py`, `tests/test_storage_vault.py`, `tests/test_hs_storage.py`, `tests/test_product.py`). Per `AGENTS.md`, no claims are made about those unread files, and no test pass/fail results are asserted.

---

## 1. Existing Implementation vs. Gaps (Code-Grounded)

### A. Encrypted Vault (`hs_storage/vault.py`)
* **What exists:**
  * `AgeVault` (`hs_storage/vault.py:98-181`) wraps pinned `age`/`age-inspect`/`age-keygen` (`VERSION = 'v1.4.0'`, `ALGORITHM = 'mlkem768x25519'`, lines 18–20).
  * Path hardening: `_path` rejects `..` and symlinks/reparse points (`hs_storage/vault.py:30-42`).
  * Atomic, non-replacing publication: `_publish` calls `os.fsync` and `os.link(stage, destination)` (`hs_storage/vault.py:72-77`).
  * Single native hybrid PQ recipient/identity enforcement: `_recipient` (`hs_storage/vault.py:80-83`), `_identity` (`hs_storage/vault.py:128-142`, enforces `0o077 == 0` permissions on POSIX), and `inspect` (`hs_storage/vault.py:117-126`, checks `stanza_types == ['mlkem768x25519']`, `postquantum == 'yes'`, `armor is False`).
  * TOCTOU-hardened restore staging: `restore` copies ciphertext to a private stage while hashing and enforces `size <= receipt['ciphertext_bytes']` and exact SHA-256 match before calling `age-inspect` and `age -d` (`hs_storage/vault.py:157-181`).
* **What is missing for project+object+recipient-bound manifest:**
  * `_receipt` (`hs_storage/vault.py:86-89`) only binds `{schema, algorithm, ciphertext_sha256, ciphertext_bytes}`. It does **not** bind `project`, `object_id`, `recipient` (public key or fingerprint), `generation`/`epoch`, or `sequence`/`version`.
  * `restore` (`hs_storage/vault.py:157-181`) never verifies that the decrypted `identity` corresponds to an expected `recipient` inside a signed manifest (it only validates format in `_identity`).
  * **No custom crypto needed:** An authenticated manifest should be a canonical JSON payload signed using existing `hs_crypto/adapters.py` (`ed25519` + `ml-dsa-44` dual-signature) containing `{schema, project, object_id, recipient_sha256, ciphertext_sha256, ciphertext_bytes, age_version, algorithm, seq, epoch, previous_manifest_sha256, created_at}`. Plaintext remains encrypted by `age` (`mlkem768x25519`).

### B. Reusability of Existing Signatures, Authority, Quorum & Receipts
* **`hs_crypto/adapters.py` (Reusable — strong base):**
  * `ALGORITHMS` (`hs_crypto/adapters.py:10-13`) provides vetted `ed25519` (`classical_ec`, `sha512`) and `ml-dsa-44` (`module_lattice`, `shake`).
  * `validate_registry` (`hs_crypto/adapters.py:37-47`) enforces strict scope, key lengths, and no key reuse.
  * **Limitation:** `TENANTS = ("alpha", "beta")` and `ROLES = ("endpoint", "approval")` (`hs_crypto/adapters.py:14-15`) and `protocol: "hs.phase5.v1"` (`hs_crypto/adapters.py:51`) are hardcoded for the Phase 5 gateway. Reuse the primitives (`b64`, `unb64`, `key_id`, `ALGORITHMS`) with a **new domain-separated protocol tag** (e.g. `hs.vault.manifest.v1`) rather than reusing `hs_crypto.adapters.message`.
* **`hs_authority/` (Partially reusable — Ed25519-only & single-host):**
  * `hs_authority/protocol.py:10-11` defines `DOMAINS = {"a":"custody_ab", "b":"custody_ab", "c":"custody_c", "d":"custody_d"}` and `THRESHOLD = 2`. `validate_votes` (`hs_authority/protocol.py:38-55`) correctly deduplicates by domain, rejects negative votes, and enforces freshness (`now - t <= 30`).
  * `hs_authority/policy.py:18-24` explicitly marks `custody_quorum` as sharing `["host", "classical_ec", "sha512", "crypto_backend", "hmac_sha256", "origin", "receipt_signer"]`.
  * **Limitation:** Authority votes and receipts are **Ed25519-only** (`hs_authority/protocol.py:13-30`) — there is no PQ signature option. A classical EC break disables the entire authority layer.
* **`hs_fabric/receipts.py` & `hs_fabric/ledger.py` (Reusable pattern, not directly reusable schema):**
  * `WorkerKeys` (`hs_fabric/receipts.py:45-93`) supports hybrid `ALGORITHMS` and automatically injects `"crypto:" + family` and `"digest:" + digest` into declared domains (line 69).
  * `RunLedger` (`hs_fabric/ledger.py:16-189`) provides SQLite WAL/`synchronous=FULL`/`trusted_schema=OFF` with monotonic clock and binding check (`_clock`, line 56), but its schema is hardcoded to `hs_lab.oracle.expected` fixed workloads (`hs_fabric/ledger.py:11, 134`).
* **`hs_fabric/anchor.py` (Reusable directly for rollback/fork resistance):**
  * `Witness` (`hs_fabric/anchor.py:47-84`) maintains a hash-chained checkpoint `(ledger, seq, previous, state)` with `BEGIN IMMEDIATE` and `synchronous=FULL`.
  * `verify_pair` (`hs_fabric/anchor.py:109-115`) requires **two distinct witnesses** with **algorithm diversity** (`{'ed25519', 'ml-dsa-44'}`). This is directly reusable to anchor vault manifest heads.
* **`hs_intelligence/` (Advisory only — reusable pattern for evidence binding):**
  * `AuthenticatedIngestion` (`hs_intelligence/ingestion.py:44-109`) and `DurableIngestion` (`hs_intelligence/durable.py:33-170`) demonstrate monotonic sequence + non-overlapping window + growing quarantine + `registry_replacement` protection.
  * `ShadowController` (`hs_intelligence/governance.py:30-70`) cleanly separates `evaluator` and `operator` Ed25519 keys, enforces exact epoch match, and recomputes metrics instead of trusting booleans (`hs_intelligence/governance.py:42-43`). **Limitation:** in-memory only (docstring lines 3–4), no restart or rollback resistance.
* **`hs_product/guard.py` & `hs_product/policy.py` (Hold gate only):**
  * `Guard` (`hs_product/guard.py:24-110`) binds evidence, ledger, and dual-witness anchor into a single `state` hash checked via `verify_pair`, then re-reads state to detect concurrent mutation (`hs_product/guard.py:105`).
  * `check_health` (`hs_product/policy.py:10-28`) deliberately ignores model labels (`hs_product/policy.py:26-27`) and fails closed on any non-zero or uncorroborated feature.

---

## 2. Rollback, Replay, Replacement, Custody & Restore TOCTOU

| Risk | Current Status | Gap / Potential Bug |
|---|---|---|
| **Manifest swap / cross-project replacement** | `AgeVault._receipt` has no `project`, `object_id`, or `recipient` field. | A valid ciphertext + valid receipt from project A can be replayed as project B's object if both use the same recipient key or if the caller doesn't verify identity. |
| **Rollback / fork of vault state** | `AgeVault` is stateless; it has no `seq`, `previous`, or witness check. | Replacing `(ciphertext, receipt)` with an older valid pair succeeds silently unless anchored in `hs_fabric.anchor.Witness` via `verify_pair`. |
| **Restore TOCTOU (local path)** | `restore` copies ciphertext to private stage before hashing and decrypting (`hs_storage/vault.py:165-177`). | Good protection on `ciphertext`. **Residual TOCTOU:** `self._identity(identity)` (`hs_storage/vault.py:128-142`) validates the key file before `age -d -i key` (`hs_storage/vault.py:176`), leaving a narrow window where the identity file could be swapped between validation and invocation. |
| **Guard TOCTOU** | `Guard.__call__` compares `state == self.state(q, int(time.time()))` (`hs_product/guard.py:105`). | Detects drift during the check, but there is no cross-store atomic commit between `GuardedGateway.execute_reserved` (`hs_product/guard.py:124-126`) and the SQLite DBs. Docstring acknowledges this (line 5). |
| **Shared custody & host compromise** | Explicitly documented in `hs_authority/policy.py:25-26`, `hs_fabric/anchor.py:1`, and `hs_product/guard.py:5`. | All witnesses, authority workers, and vault tools currently run on one host. Logical domain diversity (`verify_pair`, `DOMAINS`) is **not** physical custody independence. |
| **Potential bug — non-constant-time / unvalidated CLI receipt** | `hs_storage/vault.py:197` loads receipt with bare `json.loads(_source(a.receipt).read_text())`. | Unlike `hs_authority/protocol.py:80-89` (`decode`), this does not reject duplicate JSON keys, floats, or non-finite constants before `_check_receipt`. |

---

## 3. Three Local HS Verifier Models — Synthetic Plan & Deterministic Gates

All three models must remain **advisory-only** (never minting authority, signing manifests, or overriding deterministic checks), matching `hs_intelligence/evidence.py:92-109` and `hs_product/policy.py:26-27`.

| Model | Role | Synthetic Training / Eval Corpus | Independent Deterministic Gate (Must Pass First) |
|---|---|---|---|
| **1. Protocol Classifier** | Classify observed vault/IPC transcripts into expected schema/regime vs. malformed/downgrade attempts. | Predeclared disjoint splits (following `hs_intelligence/shadow.py:24-40`): valid `hs.storage.age-pq.v1` seals/restores, classic `x25519` downgrades, multi-stanza injections, armored blobs, unknown JSON keys. | Exact schema/regex check (`_recipient`, `_check_receipt`, `inspect`), pinned `age` version, no duplicate JSON keys. Model can only **tighten (abstain/hold)**, never allow a rejected transcript. |
| **2. Anomaly Detector** | Flag timing, size, replay, or access-pattern drift across vault operations and witness checkpoints. | Synthetic event streams with labeled fault injections: clock rollback, repeated `seq`, bursty `restore` failures, unusual `ciphertext_bytes` delta, witness latency spikes. | `DurableIngestion`-style monotonic `seq` and non-overlapping window check + `check_health` (`corroborated == 4`, all values `0`). Any anomaly sets a hold signal for operator review. |
| **3. Adversarial Reviewer** | Offline/shadow model that inspects proposed manifest/policy diffs for cross-tenant leakage, key reuse, or weakened requirements. | Synthetic policy/manifest mutations with ground-truth oracle labels (e.g., removing `ml-dsa-44` from `verify_pair`, reusing authority key as endpoint key, dropping `project` binding). | `ShadowController`-style separated `evaluator`/`operator` keys (`hs_intelligence/governance.py:30-70`) with recomputed metrics (`root_violations == 0`, `other_tenant_changes == 0`, `candidate_false_allows == 0`). |

---

## 4. Top 5 Highest-Priority Research Changes & Minimal Test Proposals

1. **Authenticated `project+object+recipient`-bound vault manifest (no custom crypto)**
   * *Change:* Define canonical `hs.vault.manifest.v1` binding `project`, `object_id`, `recipient_sha256`, `ciphertext_sha256`, `ciphertext_bytes`, `algorithm`, `age_version`, `seq`, `epoch`, and `previous_manifest_sha256`, signed with dual `ed25519` + `ml-dsa-44` using `hs_crypto.adapters.ALGORITHMS` (new domain tag).
   * *Minimal test:* Reject manifest replay across two projects, cross-object ciphertext swap, and mismatched `recipient_sha256` on `restore`.
2. **Anchor vault manifest heads to dual-algorithm witnesses**
   * *Change:* Feed the vault manifest head into `hs_fabric.anchor.Witness` and verify with `verify_pair` (`hs_fabric/anchor.py:109-115`) before releasing plaintext in `restore`.
   * *Minimal test:* Roll back `(ciphertext, manifest)` to `seq - 1` while witness is at `seq` → must fail with `rollback_or_divergence`.
3. **Eliminate identity-file TOCTOU & strict JSON parsing in `hs_storage/vault.py`**
   * *Change:* Copy/read the identity into a private staged file (mode `0o600`) inside `_stage` before validating and passing it to `age -d -i`; replace bare `json.loads` at line 197 with strict duplicate-key/float-rejecting parsing modeled on `hs_authority/protocol.py:80-89`.
   * *Minimal test:* Duplicate-key receipt JSON is rejected; symlink swap of identity path fails closed.
4. **Add PQ signature support to `hs_authority` votes and receipts**
   * *Change:* Generalize `hs_authority/protocol.py` from Ed25519-only to accept `hs_crypto.adapters.ALGORITHMS` so a classical EC failure does not disable the entire authority layer (`hs_authority/policy.py:21-24`).
   * *Minimal test:* Disable `classical_ec` fault flag; verify quorum still requires distinct domains with `ml-dsa-44` votes and rejects Ed25519-only bundles.
5. **Persist `ShadowController` state with witness-anchored epochs**
   * *Change:* Move `hs_intelligence/governance.py` in-memory `epoch`/`state`/`history` to SQLite WAL (`synchronous=FULL`, `trusted_schema=OFF`) matching `DurableIngestion` and `RunLedger`.
   * *Minimal test:* Restart controller with a stale `holdout` report from `epoch - 1` → must fail with `stale_report`.

