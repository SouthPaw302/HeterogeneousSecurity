# Heterogeneous trust: property-specific failure model

## Fundamental rule
For each operation define required properties: confidentiality, integrity, authentication, authorization, availability, freshness and optionally non-repudiation. Represent each supporting mechanism as a capability with dependencies and evidence. For every required property at least one approved support expression must remain satisfied after transitive invalidation. Requirements can include independent quorum, local physical approval and conjunctions. Unknown or stale evidence is unavailable. Deny when requirements are not met. No numerical trust score can override a failed mandatory property.

## Failure dependency graph
Nodes: primitive family, implementation, runtime, OS, hardware, entropy, transport, issuer, root key, administrator, credential, storage, provider, endpoint, clock, policy engine, evidence source and enforcement point. Edges: depends_on, custody, shared_admin, shared_code, uses_algorithm, can_modify. Treat unknown shared dependencies conservatively. Independence needs positive evidence, not different provider names. Cycles/ambiguous scope reject. Revocation propagates transitively; a recovery must validate fresh evidence and policy epoch.

## Example operation contracts
| Operation | Required guarantees | Degraded behavior |
|---|---|---|
| Publish public cached content | Integrity and origin approval; confidentiality not required | Serve verified previously approved content only if its verification survives; otherwise suspend or clearly isolated public status |
| Retrieve private record | Confidentiality, authentication, authorization, integrity, freshness | Deny if confidential channel or endpoint guarantee absent |
| Privileged configuration | Authentic request, exact target/parameters, freshness, independent approval, non-bypassable effect | Freeze remote writes; pre-enrolled independent offline recovery only |
| Submit security telemetry | Tenant scope, integrity/freshness and confidentiality where sensitive | Redact or buffer locally under approved policy; never silently send plaintext |
| Software update | Approved lineage, artifact integrity, freshness/anti-rollback, authorized promotion | Hold last safe version when supported; do not roll back into known compromised dependency |
| Emergency command | Explicitly approved alternate channel and authentication; single-use authority | Deny on exhausted key material or absent custody; physical procedure if separately established |

## Regimes
R0 ordinary protection; R1 one public-key family unavailable; R2 broad computational primitive loss; R3 network trust unavailable/offline. These are exercise labels, not automatic global switches. A hybrid KEM can preserve some key-establishment properties if its combiner and surviving input are secure; it does not automatically authenticate a peer or preserve data after symmetric failure. Hash-based signatures are computational, not unconditional. Physical custody prevents some remote compromise, not malicious insiders or physical theft.

## Browser and endpoint limitation
Public browser cannot establish trustworthy HTTPS if all supported trust mechanisms and initial trust anchors are broken. Endpoint software must be installed/enrolled before crisis, with independently provisioned roots and a recoverable update chain. A gateway sees plaintext at termination unless a separately designed end-to-end mechanism prevents this; tenant-controlled deployment reduces custody. DNS and route control are not substitutes for identity. A globally observing adversary can collect all unprotected network shares; multipath is not independently secret merely because routes differ.

## OTP and vault
For a truly uniform secret pad equal in size to plaintext, never reused, independent of plaintext and unavailable to adversary, secrecy is information theoretic. Authentication requires its own key material and bound. At 1 Mbps continuous one-way transfer, 10.8 GB/day pad consumed; 100 Mbps consumes 1.08 TB/day, plus independent authentication and opposite-direction allocations. Provision emergency channels, not general CDN. Durable allocation must survive process crash, restore, concurrency and device cloning; burn ambiguous ranges. Secure destruction depends on media and custody. Do not implement unreviewed production crypto. Shard recovery threshold must be enforced across genuinely separate domains; validate shares and quarantine reconstruction.

## Adaptive intelligence
Models classify and recommend. No model can change root policy, mint authority, bypass isolation or silently approve another model's output. Redact payloads; tenant-scoped memory; untrusted log content treated as data. Separate builder, evaluator and promotion authority. Canary, negative controls and rollback are mandatory. A shared model weight/library/provider is correlated.

## Measurement
False allows on declared forbidden operations, false denies on legitimate operations, detection/containment/recovery time, surviving authorized capabilities, evidence completeness, added latency p50/p95/p99, throughput, memory, operational cost, recovery drills. Zero observed false allows on finite tests is not proof of universal security.
