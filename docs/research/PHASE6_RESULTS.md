# Phase 6 — Hosted verification

Date: 2026-12-09. Tested revision: `608021adf27e98adad9d0e059357851584719815`.
[GitHub Actions 48257725812](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48257725812).
Status: local process-separated authority proof passed; physical independence and production gates remain open.

| Runner | Tests | Runtime |
|---|---:|---:|
| ubuntu-latest | 98/98 | 10.998 s |
| ubuntu-24.04 | 98/98 | 11.469 s |

Both jobs also passed Phase 2 benchmark and Phase 3 targeted checks. The 98 tests comprise 79 previous tests and 19 new tests (6 vote/receipt unit tests, 13 process integration tests). No ResourceWarning in the inspected final logs. Direct and transitive package versions pinned to the prior observed environment: cryptography 51.0.1, cffi 2.1.1, pycparser 3.12; hashes and full licensing clearance still open.

Initial [run 48257497909](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48257497909) passed 96 tests per runner. Review identified a forwarded-vote completeness gap: a gateway could omit a signed denial. Final revision independently polls configured authority sockets at origin, checks matching custody views, and adds omitted-denial and tampered-client-proof regressions. Both passed. The full positive integration case spawns four authority processes and one origin process in addition to gateway/test parent, with verified distinct PIDs.

## Verified behaviors
- Signed, exact-request-bound votes with tenant, authority, custody, freshness, expiry and epoch binding.
- At least two distinct declared custody groups required; A and B share one group and cannot authorize alone; C and D can sustain an operation when A/B unavailable or revoked.
- A reachable valid signed denial vetoes; origin rejects forwarded evidence omitting a reachable denial; origin revalidates actual client signature bundle and votes, checks its own configured routes, requires matching custody groups and current reservation, then commits through existing transaction path.
- Direct origin without reservation or with insufficient votes, tampered signatures, duplicate votes, wrong keys/domains/requests, expired/future evidence and stale epoch rejected.
- Real Ed25519 receipt signed by separately spawned origin after synthetic effect committed; gateway and test client verify scope, time, status, origin key and custody binding. Modified receipts rejected. Origin unavailable yields unconfirmed effect and replay denial.
- Shared classical family loss blocks Phase 6 even if the narrower Phase 5 ML-DSA route could otherwise survive. This is deliberately explicit, not a silent downgrade.

## Limitations
All local processes share a host, OS user, library and provisioning parent; logical custody is a declared model, not physically independent administration. Parent holds all ephemeral signing keys. A compromised common host, dishonest signer, stolen threshold credentials, or adversary able to hide a denial from both gateway and origin remains unresolved. Receipt authenticates signer claims, not independently proven external execution. No confidential HTTP, customer enrollment, policy migration, durable anti-rollback, external execution atomicity or real remote distributed consensus. Extra authority/receipt Ed25519 and retained HMAC origin are computational dependencies. No actual cryptanalysis or deployment. Prior Phase 5 adapter remains unchanged; independent review outstanding.

## Phase 7 handoff — information-theoretic security
Investigate literature and vetted implementations for information-theoretic confidentiality/authentication, secret sharing, entropy assessment and physical custody. Start with explicit assumptions, one-time key accounting, local synthetic messages, no public communication. Distinguish true uniformly random independent pads from CSPRNG output, which cannot establish unconditional secrecy. Use one-time pad only in a research harness with never-reuse reservation, bounded consumption, fail-closed on exhaustion, crash/restore ambiguity and separate authentication material. No custom production crypto; independently review any universal-hash construction or threshold library and exact forgery bounds before acceptance. Demonstrate fewer-than-threshold share secrecy under declared assumptions, recovery limitations and independent custody requirements. Do not claim storage erasure or resistance to privileged endpoint compromise. No private imports without clearance; preserve earlier tests and branches.
