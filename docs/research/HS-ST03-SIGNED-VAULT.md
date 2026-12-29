# HS-ST03 — signed storage and witnessed restore

Source changes: `hs_storage/vault.py`, `hs_storage/signed_manifest.py`, `tests/test_signed_vault.py`; tested code revision `38da4ad7db7e6f929d8456b36de7a36510d24ccf`. No production promotion or owner key generation.

## What was added
- Canonical, domain-separated manifest protocol `hs.vault.manifest.v1` binds project, object, recipient fingerprint, trusted generation, ciphertext hash/length, algorithm/version, sequence, and previous manifest/checkpoint.
- Both Ed25519 and ML-DSA-44 signatures required against operator-provisioned public pins. Distinct signing/witness keys; unknown or substituted keys, scope, signatures, or downgraded encryption rejected. No custom cryptographic primitives.
- Reuse existing HS checkpoint witness pair: previous hash-linked state, same-project latest head, fresh nonce and verification of both pinned witness signatures before decrypting and immediately before publishing plaintext. Local administrative updates deliberately fail closed on divergence. Witnesses are not independently trusted just because algorithms differ.
- Strict bounded JSON parsing rejects duplicate keys, floats, nonfinite/deep input. Inspect is metadata-only. All three official age binaries checked for v1.4.0; ignored subprocess stderr rather than buffering unbounded output. Use no-follow/nonblocking descriptor opens and regular-file checks on POSIX data paths. Explicit owner-local private identity snapshot, exact recipient binding; no key sent to provider. Key snapshots cleaned on handled paths, not guaranteed after a hard crash.
- Fresh destinations only; atomic same-filesystem hard-link publish, no overwrite. Existing transport remains available for compatibility but authenticated recovery uses signed manifest wrapper.

## Independent review and actual tests
Gemi CLI 1.6.5 reviewed the candidate in 32.891 s (eight source reads; it wrote a local review artifact, not repo code). All five review points addressed: validate bounded scalar fields before canonical serialization, strengthen descriptor opens, check owner signatures in standalone latest verification, remove immediately duplicated key derivation, add tests for malformed/large/deep envelopes, FIFO/symlinks, wrong plaintext digest, previous scope, signing pins. An added depth test initially failed because the parser accepted 2000 nested arrays; explicit bounded depth check fixed it. No failure hidden.

Actual Linux CPU tests with pinned age v1.4.0 digest `63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd` and project-pinned cryptography 51.0.1:
- 21/21 signed-vault tests including genuine signatures/witnesses, wrong keys, substitution, stale/fork/divergent histories, replay, restart, duplicate receipts and second challenge.
- 11/11 previous age/witness tests.
- 1/1 evidence anchor rollback test.
- 188/188 previously selected nonsocket regression tests rerun successfully (this set overlaps the anchor test). [Full log](HS_STORAGE_PQ_EVIDENCE/HS-ST03-selected-regressions.log). Socket-dependent integration remains unqualified.
- Original Atlas HS-ST01 stress harness rerun on modified adapter: 174/174 explicit checks passed, including 256 MiB exact round trip (0.821s seal, 1.197s restore). Harness receipt identifies its original fixture source; this report identifies tested new code. Timing is environment-specific.
- Cross-project SI05 encrypted replica integration qualified separately in NeuralMesh with a locally trained synthetic HS classifier.

## Reproduce
At the tested HS revision, install pinned requirements-phase7.txt; set HS_AGE_BIN to absolute verified age installation; run `python -m unittest discover -s tests -p test_signed_vault.py -v`, `python -m unittest discover -s tests -p test_storage_pq.py -v`, `python -m unittest discover -s tests -p test_evidence_anchor.py -v`, and `python docs/research/HS_STORAGE_PQ_EVIDENCE/atlas_stress.py`.

## Remaining deployment boundaries
No physical independent witnesses/replicas or owner key custody/provisioning, rotation or backup recovery qualified. Generation pins must be protected independently from the storage provider; no automatic key-rotation migration. Concurrent ancestry directory replacement, remote split-brain, backend authentication and atomic distributed head advancement are not solved by local checks; serialize administrative publication/recovery in this pilot. A witness advance after last check but before plaintext publish is not a cross-host atomic transaction. Key/temporary-file power-loss recovery, Windows, multihost service test, real production weight migration and independent security audit remain separate. Do not publish actual private metadata, customer data, or secrets. Signed metadata intentionally carries object identifiers; use opaque IDs and encrypt private manifests as appropriate. Low-level inspect alone cannot authenticate data.

The vault research implementation and integration now have actual executable evidence; no claim of production or physical recovery readiness.
