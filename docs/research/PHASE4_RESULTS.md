# Phase 4 — Hosted gateway verification and next-stage gates

Date: 2026-12-09. Tested code revision: `400147ee7382108e4ccaf0c30bd9f1e9925efd7c`.
[Successful hosted run 48251163369](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48251163369).
Status: loopback-only proof passed, NOT production gateway or validated post-cryptographic protection.

## Observed evidence
| Runner | Python | Unit/integration tests | Demo | Phase 2 benchmark | Phase 3 targeted suite |
|---|---|---|---|---|---|
| ubuntu-24.04 | 3.12.3 | 59/59 (3.938 s) | PASS | PASS | PASS |
| ubuntu-latest | 3.14.4 | 59/59 (3.695 s) | PASS | PASS | PASS |

Both hosted jobs completed successfully. Each suite includes 36 prior kernel/laboratory tests and 23 gateway tests. The demo uses actual HTTP over TCP loopback, HMAC-SHA-256 proofs, Unix-domain origin messaging and a committed synthetic SQLite effect. Initial authenticated request: HTTP 200 / synthetic_effect_committed. Replay: HTTP 403 / policy_denied. Invalid approval: HTTP 403 / request_denied. No ResourceWarning appeared in the corrected job logs inspected.

## Initial failure and correction
The [first run 48251029489](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48251029489) failed. Its ubuntu-latest job ran 57 tests with 10 failures: origin used a role-key mapping rather than the raw origin verification key, causing legitimate requests to fail closed, and the raw double-slash route was normalized by the HTTP parser before the path check. Tests also emitted connection cleanup warnings.
The corrected revision explicitly projects only origin keys to the origin verifier, validates the original request line, closes test DB connections, checks the full configured independence threshold at the origin, and adds grant-expiry and reserved-grant validation regression tests. The previous phase code is unchanged.

## Scope of enforcement evidence
- Authenticated request and separate approval, exact tenant/actor/action/resource/parameter/epoch/nonce binding; deny wrong keys, tampering, evidence injection, duplicate JSON keys, oversized bodies and ambiguous HTTP framing.
- Separate Unix-domain origin socket, private permissions, actual reservation lookup; reject direct requests lacking correct grant even if a caller possesses other role keys. A valid origin grant without a reservation is denied.
- Origin rechecks current fault state and epoch, expiration and exact operation before writing the synthetic row, rejects duplicate effects. Declared quarantine between reservation and effect prevents execution.
- Duplicate concurrent attempts produce exactly one committed synthetic effect; unavailable origin burns the reservation, reports unconfirmed effect and forbids automatic replay.
- Declared HMAC family loss denies both tenants. Quarantining one tenant endpoint denies that tenant while a separately enrolled tenant can operate.
- The 23 tests include one explicit unsafe-boundary negative control: possession of valid endpoint AND approval keys remains sufficient to impersonate approved activity. This is not a security success.

## Unresolved limitations
No confidentiality on loopback HTTP; no TLS or general reverse proxy, customer enrollment, distributed deployment, independent custody or actual post-quantum protection. All HMAC roles rely on one algorithm and local host. The two services run in one process for the demo; Unix permissions and grant verification do not resist privileged local compromise. No detection of unreported endpoint compromise or truthful issuer guarantee; the reference does not solve the two Phase 3 trust-boundary limitations. SQLite rollback, OS compromise, traffic exhaustion, external-effect atomicity, production key management and authenticated service-to-service responses remain open. Source-license and independent security review gates remain open. No customer data, live target scanning or private code import.

## Phase 5 handoff — cryptographic adapters
- Research and pin supported versions of vetted crypto libraries; verify actual supported algorithms and known-answer vectors. Do not implement primitives from scratch.
- Define algorithm registry, mechanism capability/assumption metadata, adapter interfaces and strict signed-request binding. Explicitly separate authentication, integrity, confidentiality and key establishment.
- Compare conventional and standardized post-quantum implementations under identical local synthetic requests; introduce alternate mechanisms only after their evidence and trust dependencies are established. A hybrid key exchange is not itself peer authentication.
- Preserve kernel, origin enforcement, existing regression and collapse-lab invariants. Declare family loss through the trusted control plane; never accept a client-selected downgrade or fallback.
- Test malformed keys/ciphertexts/signatures, key scope, replay, algorithm confusion, stale metadata, unavailable adapters, known-answer/interoperability vectors and no silent fallback. Keep all infrastructure local and synthetic. Report unsupported capabilities as blocked rather than simulated successes.
- Independently review before public listeners or commercial use. Do not claim readiness solely from CI success.
