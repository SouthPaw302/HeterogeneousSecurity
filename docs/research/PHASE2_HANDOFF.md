# Phase 2 — Deterministic resilience kernel engineering handoff
Status: proposed implementation; no source code or experiments in this phase.

## Architecture and boundaries
A dependency-light, original reference kernel evaluates a versioned, typed operation contract and evidence set. Use Python standard library initially for readable deterministic test oracle; compare production Go/Rust implementation later. Do not add custom cryptographic primitives. A test harness injects abstract mechanism failures explicitly tagged as simulated. Actual authentication belongs to separately reviewed adapters. Use a local CLI only; no open network listeners or customer data.

## Data contract
Operation: request ID, tenant, actor, action, exact resource, canonical parameters, policy version/epoch, expiration, nonce, required property expressions. Mechanism: ID, family, declared properties, prerequisite IDs, trust domains, evidence requirements. Evidence: source identity, observation scope, epoch, freshness, provenance, status; validated by trusted adapter, never accept caller-provided verified boolean as authority. Policy: approved alternatives, conjunctions, quorum by independent domain, fail-closed rules. Decision: allow/deny/blocked, reason codes, unmet property, disabled dependency closure, evidence references and policy epoch. Recovery: separately authorized transition, monotonic state, current evidence, explicit operator review.

## First increments
A. Strict schema and canonical semantic validation: reject unknown fields/types, duplicate IDs, cycles, ambiguous tenants, invalid scope and unsupported policy.
B. Deterministic graph evaluation and failure propagation, independence checks, stable decision explanations.
C. Property expressions: AND/OR, required independent domains and bounded thresholds; no implicit substitution between properties.
D. Evidence validity, monotonic policy epoch, expiry and replay boundary. Demonstrate transactional reservation semantics using local storage; do not claim durable exactly-once side effect outside modeled scope.
E. Synthetic benchmark fixtures with declared allowed/denied ground truth and independent oracle.
F. External policy integration comparison only after reference invariants pass; OPA for generic policy evaluation, Envoy later as actual enforcement.

## Required tests
- Known-good baseline; missing, stale, malformed or untrusted evidence; unknown dependency; cycle; duplicate ID; cross-tenant record.
- Each individual dependency and multi-family failure; common issuer/admin/provider/host invalidates nominally distinct mechanisms.
- Confidentiality cannot be replaced with behavioral detection; surviving public-key exchange cannot replace broken transport encryption; no silent downgrade.
- Threshold duplicates, same domain, conflicting evidence and unavailable evaluator; deny despite majority AI votes.
- Replay, expired request, stale policy epoch, ambiguous time, concurrent reservation, crash/restart; safe state on uncertain completion.
- Recovery only with separate authorization and fresh evidence; rollback cannot restore explicitly revoked primitive.
- Deterministic repeat under input ordering; property-based checks for monotonic loss of authority under additional failures (unless explicit independent recovery transition).
- Baseline vs heterogeneous policy under identical declared faults: report false allow/deny, operation availability, runtime and limitations. No real-world break claim.

## Acceptance gate
All declared safety-invariant tests pass; zero forbidden allows in the fixed test corpus; report counts and denominators; independent review of oracle and shared dependencies; reproduce on fresh authorized CI runner; document failing scenarios and residual risk. If not met, do not proceed to gateway. No imported code until rights/provenance clearance.

## Implementation sequence and cost
Use project-related GitHub Actions only for CI, isolated tests and benchmarks. Persistent services remain out of scope. Start with the smallest demonstrable kernel rather than UI or model integration. Keep main baseline stable; use a reviewed implementation branch.
