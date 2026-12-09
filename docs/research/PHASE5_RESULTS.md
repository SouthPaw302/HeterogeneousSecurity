# Phase 5 — Hosted cryptographic agility results

Date: 2026-12-09. Tested revision: `5204b5b3763537c14102d5f26353f9b68ad75a12`.
[Hosted run 48255589414](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48255589414).
Status: local cryptographic integration proof passed; independent review and production gates remain open.

## Verified results

| Hosted environment | Tests | Runtime | Backend |
|---|---:|---:|---|
| ubuntu-latest | 79/79 | 5.030 s | OpenSSL 4.1.1 |
| ubuntu-24.04 | 79/79 | 3.264 s | OpenSSL 4.1.1 |

Both jobs passed the earlier Phase 2 benchmark and Phase 3 targeted suite as well. Each 79-test suite includes 59 previous tests and 20 Phase 5 tests: 15 gateway/agility tests and five primitive tests. Actual pip freeze on both jobs: cryptography 51.0.1, cffi 2.1.1, pycparser 3.12. Only cryptography is explicitly pinned in requirements; the other observed versions are not a reproducible lock. Wheel hashes, dependency notices and independent supply-chain review are still required.

## Real primitives

- Ed25519: RFC 8032 fixed empty-message vector, public key and signature verified.
- HMAC-SHA-256: RFC 4231 fixed vector verified.
- AES-256-GCM: fixed zero-key/nonce empty-message vector verified; modified tag denied. Isolated primitive only.
- ML-DSA-44: actual key generation, raw public-key import, signing and verification, changed-message rejection, malformed key rejection; 1312-byte public key, 2420-byte signature.
- ML-KEM-768: actual encapsulation/decapsulation (32-byte shared secret, 1088-byte ciphertext), truncated ciphertext rejected, correct-length modified ciphertext produced a different secret via implicit rejection. Standalone KEM only, not an authenticated channel.

No official ACVP PQC known-answer suite or independent implementation interoperability has been run. Standardized primitives are not equivalent to FIPS module or system certification.

## Actual gateway

Normal operation requires Ed25519 and ML-DSA-44 proofs for BOTH enrolled endpoint and approval roles. A client-selected single-algorithm profile is rejected. Trusted permanent revocation changes policy epoch. With declared classical loss, an actual ML-DSA-only request commits its synthetic effect; with declared lattice loss, an actual Ed25519-only request commits its synthetic effect. Both algorithms lost, SHA-256/HMAC origin dependency lost, or shared cryptographic backend lost: deny. Scoped endpoint key revocation leaves another tenant's profile unchanged. SHAKE loss disables lattice signature path. Old epochs, replay, malformed or duplicate signatures, cross-tenant/role misuse, algorithm/key substitution, changed signed requests, unauthenticated origin calls and revocation after reservation were covered.

These are real library calls and real loopback gateway effects under synthetic fault declarations. They are not cryptanalysis. The origin is still HMAC-authenticated, the HTTP path carries nonconfidential synthetic data, and both signing algorithms share a library, machine and authority boundary. No claim of independent custody, encrypted transport or post-cryptographic security. Key enrollment registry is immutable within persisted policy; controlled key rotation, signed policy migration and offline recovery are not implemented. No fallback to another profile on verification failure.

## Initial failure

[First run 48255494396](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48255494396) failed before scheduling jobs. An unquoted YAML colon in the pip install command was corrected using a folded scalar. Earlier workflows were scoped to their original dependency-free suites to prevent them importing the new library-dependent tests on stacked pull requests. The corrected run above passed both jobs. No previous kernel or origin enforcement logic replaced; gateway dispatch now uses an observation adapter hook.

## Phase 6 handoff

Implement independent authority and evidence boundaries, separate custody and authenticated origin receipts, with explicit common host/library/credential failure domains. Begin with separately scoped local processes, key provisioning and deny-on-unavailable authority; do not count processes on one host as independent physical security domains. Require exact action binding, signed and fresh approval evidence, distinct domain quorum, replay prevention, revocation and stale-epoch rejection at enforcement. Exercise mis-scoped, duplicated, conflicting or missing authority evidence and compromised issuer simulations; preserve previous test suites. Real distributed administration, host isolation, authenticated policy rollout and independent review remain mandatory before external exposure. SLH-DSA adapter, PQC ACVP/interoperability, transport encryption and reviewed key establishment remain separate open work.
