# Phase 4 — Local gateway and endpoint integration proof

Stacked on Phase 3. Original Python standard-library implementation. No private code imported. Local Linux/Unix research only; no external proxy, production deployment, confidential data, real customer credentials, or security claim against broken HMAC.

## Architecture
Endpoint connector constructs an exact bounded operation and HMAC-SHA-256 proof. A separately scoped approval key authenticates the same request; gateway checks both before deriving request-scoped evidence and submitting it to the Phase 2 kernel. The gateway reserves a single-use request in SQLite, then sends a separately role-bound HMAC grant to a local Unix-domain origin. The origin independently checks the grant, exact policy rule, existing reservation, current epoch, declared faults and expiry; it commits a synthetic effect and unique nonce in the same database transaction. This is a real HTTP exchange and real standard-library HMAC, not simulated crypto. The origin is not exposed on TCP; the socket resides in a mode-0700 directory and is mode 0600.

All keys are generated ephemerally with the OS CSPRNG in the test/demo, never committed. No API accepts evidence, faults, policy or clock from the network caller. Separate role keys are not independent security domains: all depend on HMAC-SHA-256, the local host, process trust and SQLite. A shared HMAC failure invalidates all signed routes; no silent downgrade. Quarantining one tenant endpoint does not revoke the other. The test's control plane can declare failures; it does not detect actual cryptanalytic compromise.

## Narrow operation
Only POST /v1/execute on 127.0.0.1, an ephemeral port. Two enrolled synthetic tenants, one exact write rule per tenant, one constant nonconfidential value. Requests bind tenant, actor, action, resource, params, nonce, ID, expiry and epoch. No general remote execution, arbitrary forwarding, secret retrieval or external host probing. A valid reservation is not an executed action; origin failure produces an unconfirmed outcome and burns the reservation. No automatic retries. Shared SQLite transaction protects the modeled local effect only. Database snapshot rollback, privileged local access, power-loss guarantees and distributed side effects are not addressed.

## Boundary and controls
No confidentiality claim: plaintext loopback HTTP only for synthetic payloads; no public listener. Strict exact schemas, duplicate JSON key and HTTP framing rejection, size and time budgets, exact path/host, role separation, replay and epoch checks, origin socket access control. Single-threaded HTTP server is deliberately not production-ready and not resilient to local resource exhaustion. A same-user/root attacker or compromised gateway/origin can access keys or state; the two services share host and process in the demo. Socket permissions and signed grants constrain an untrusted network caller, not a privileged local adversary. If an enrolled endpoint and approval key are both stolen, the kernel cannot tell the difference. This negative control remains unsafe under the hypothetical compromise; not a successful security outcome. Authentication of observations does not prove a truthful issuer. Independent hardware/administrative custody remains future work.

## Phase 3 relationship
Phase 3 alternatives were synthetic declarations. This implementation uses only a primary HMAC family: under the corresponding declared HMAC loss it correctly stops authorizing operations. The modeled alternative survival percentages are not evidence of real gateway continuity. Real independent mechanisms must be integrated and reviewed before claiming equivalence.

## Reproduce
python3 -m unittest discover -s tests -v
python3 -m hs_gateway.demo
python3 -m hs_kernel.benchmark
python3 -m hs_lab.targeted

## Acceptance
Hosted tests must verify legitimate effect, malformed/forged requests, tenant separation, replay, direct-origin attempts (including a valid origin grant without reservation), stale epoch, declared shared-family fault, unavailable origin, concurrent replay, clock rollback, and quarantine between reservation and effect. Negative control with both keys remains an explicit limitation. Independent review, real endpoint isolation, mature TLS termination and authenticated evidence adapters with genuinely independent custody remain open.
