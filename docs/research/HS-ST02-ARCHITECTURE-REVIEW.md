# HS-ST02 — direct Gemi architecture review

Scope: read-only review of exact public branch commit 9d017fca38495f766b2fb3f5b46e2d34bb1750ce. Official Antigravity CLI 1.6.5, existing OAuth session, no swarm this time, no business/customer data or paid runners. First completion SUCCESS 30.042s with 20 read_file calls; follow-up SUCCESS 68.329s with five exact-path read_file calls. No source edits. Original review did not locate some test/report files; the follow-up reconciled them.

## Independently confirmed decisions
1. Reuse native Ed25519 and ML-DSA-44 primitives in `hs_crypto/adapters.py`, not the hardcoded Phase 5 gateway message format. Introduce a distinct domain-separated authenticated manifest carrying object, project, recipient, ciphertext digest/length, algorithms, sequence, previous manifest and key generation. Keep sensitive plaintext metadata inside the private encrypted manifest or separately controlled authenticated metadata. Enforce required signatures according to an explicit fault regime, not an implicit downgrade.
2. Reuse the existing `hs_fabric/anchor.py` Witness / verify_pair building blocks (dual-algorithm check, sequence/previous state). Actual independence requires different custody and a trusted latest checkpoint, not two witnesses on one host. Bind anti-rollback state to the signed manifest and qualify restart/replay/tamper.
3. Harden trust boundaries: strict canonical JSON parser, authenticated object binding, tool provenance/version checks, key-file descriptor/custody strategy that avoids unnecessary plaintext key copies, and bounded error handling. Separate later authority migration and durable governance from the storage pilot. Raw FileExistsError contract and metadata-only inspect behavior must remain documented. Identity/directory TOCTOU and crash orphan handling are still not verified.
4. Additional independent retest: actual age-backed CLI accepted a receipt with duplicate algorithm members when the last value was correct, restoring the exact intended synthetic plaintext. Confirmed parser ambiguity; **not** ciphertext forgery or downgrade. Reject duplicate members before validation.
5. HS already has an actual fitted categorical Naive Bayes classifier in `hs_intelligence/telemetry.py`. Atlas reran it: 400 training records, 200 fixed synthetic holdout, 189/200 learned vs 182/200 largest-signal rules. The generator/holdout are internally authored, not external or live-security evidence. Reuse as advisory anomaly baseline; develop independently labeled protocol classifier and policy mutation reviewer. No model may create authorization; signed evidence and deterministic gates remain authoritative. Train and qualify on synthetic/redacted cases only, with segregated holdout and replay/restart tests.

## Evidence
- [Gemi original direct source review](HS_STORAGE_PQ_EVIDENCE/GEMI-ARCHITECTURE-REVIEW.md)
- [Exact-source follow-up](HS_STORAGE_PQ_EVIDENCE/GEMI-ARCHITECTURE-ADDENDUM.md)
- [Atlas actual duplicate-JSON retest](HS_STORAGE_PQ_EVIDENCE/gemi-duplicate-key-retest.json)
- [Stress qualification](HS-ST01-SWARM-STRESS.md)
- Existing intelligence benchmark: `PYTHONDONTWRITEBYTECODE=1 python -c 'from hs_intelligence.telemetry import evaluate_classifier; print(evaluate_classifier())'`

Planning and verification only. No changes to HS code, owner keys, production branches, or Nexus live vault. 
