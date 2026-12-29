# HS-ST01 — independent stress test and native Gemini swarm

2026-12-29. Tested the original HS portable PQ storage adapter from `9c07aa27bb9fd7118c81c3dee66bca842cf3a3a4`; no production changes, actual owner keys, private messages, family records, paid runners or code modifications. Linux, official age v1.4.0 archive pinned SHA-256 `63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd`; all three executables report v1.4.0.

## Independent baseline (Atlas)
174/174 explicit checks passed. 60 real seal/restore round trips spanning empty payloads and chunk boundaries under eight-way concurrency; 100 single-bit ciphertext mutations (including recomputed receipts), five truncations; wrong key; eight-way same-destination races with exactly one winner; 256 MiB synthetic round trip (268435456 bytes) matched hash, 0.741 s seal, 1.362 s restore; 67179 bytes of overhead. Parallel small-file wall time 0.951 s, environment-specific. Handled-error stage cleanup passed. No published plaintext on rejected operations. The valid replacement with an untrusted receipt was intentionally accepted to demonstrate the documented trust-model limitation; not a security success criterion. Trusted original receipt and independently trusted plaintext digest rejected the replacement.

## Actual Gemini native swarm
Official Antigravity CLI 1.6.5, authenticated Starter subscription; local coordination, provider model inference. 44.407 seconds, final SUCCESS, eight board messages; five member roles (coordinator, crypto, concurrency, trust, automatic monitor) all applied Gemini Helium Low. Three worker-delivered files, 1000 lines total, no claim of tests run by Gemini. Coordinator reported 55,540 tokens plus separately reported cache/thinking counters; not full swarm billing. All original source preserved. Atlas independently reviewed and executed the generated tests against real age.

- 39 unittest methods: 38 passed, one method failed four subtests. No skipped tests. Some failure recovery tests use mocks; real encryption, decryption, tampering and concurrent operations are not mocked.
- Worker crypto expected `inspect()` to reject all truncation. Four truncated ciphertexts retained a parseable PQ header, so this expectation failed. Independent retest: each of four truncations passed metadata inspection, but **all eight restore attempts** (original trusted receipt and recalculated receipt respectively) were rejected without publishing any plaintext. Inspection is metadata, not full ciphertext authentication.
- Worker trust independently reproduced valid same-recipient ciphertext/receipt substitution if no trusted plaintext digest or object-binding receipt is supplied. This is the known caller trust boundary, a blocker for production deployment until authenticated manifest binding is integrated; not a cryptographic break.
- Worker crypto flagged identity check/use race under malicious concurrent local writers; companion tool versions are not checked by wrapper, though the pinned test distribution's three binaries were verified. stderr capture is unbounded if a compromised executable produces large output. These are code-review observations, not independently reproduced attacks.
- Worker concurrency confirmed atomic no-overwrite and handled-error cleanup. Raw FileExistsError may propagate in a race; library callers must handle OSError as well as VaultError. Hostile storage-directory replacement and SIGKILL/power-loss orphan cleanup remain outside this pilot's qualified threat model.

## Decision
Primitive and routine restoration/storage stress qualification is promising. Do not claim quantum-proof or production-safe; security signoff requires authenticated object/project/recipient-bound manifests, separately controlled recovery keys, hardened executable and identity custody, crash recovery and physical independent replica testing. Keep the public inspect API's metadata-only scope explicit. No main merge or production promotion.

## Evidence
- [Atlas stress script](HS_STORAGE_PQ_EVIDENCE/atlas_stress.py), [full result](HS_STORAGE_PQ_EVIDENCE/atlas-stress-result.json)
- Original independently authored Gemini tests: [A](HS_STORAGE_PQ_EVIDENCE/gemi_a_test.py), [B](HS_STORAGE_PQ_EVIDENCE/gemi_b_test.py), [C](HS_STORAGE_PQ_EVIDENCE/gemi_c_test.py)
- [Unmodified first-run results and independent truncation retest](HS_STORAGE_PQ_EVIDENCE/gemi-stress-run.log)

Reproduce from checkout with `HS_AGE_BIN` pointing to the absolute verified age toolchain, `PYTHONPATH=.`, running `python docs/research/HS_STORAGE_PQ_EVIDENCE/atlas_stress.py` and `python -m unittest discover -s docs/research/HS_STORAGE_PQ_EVIDENCE -p 'gemi_*_test.py' -v`. Original Gemini tests intentionally retained, including the overly strong inspect expectation.
