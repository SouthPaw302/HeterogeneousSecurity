# Development roadmap

| Stage | Deliverable | Exit gate |
|---|---|---|
| 0 | Charter, threat model, reuse inventory and operating contract | Reviewable initial documentation |
| 1 | Function-level reuse audit and external technology comparison | Provenance, license, dependency and gap matrix |
| 2 | Security kernel specification and executable policy model | Explicit per-operation guarantees, fail-closed decision tests |
| 3 | Collapse laboratory | Reproducible synthetic failure matrix and conventional baseline |
| 4 | Local gateway and endpoint proof | Bounded authorized operations, no silent downgrade, replay rejection |
| 5 | Cryptographic adapter integration | Reviewed libraries, interoperability and known-answer tests |
| 6 | Independent authorization and evidence | Failure-domain-aware approval, conflicting evidence rejection |
| 7 | Information-theoretic research channel and vault | Validated entropy/custody assumptions, explicit key budgets |
| 8 | Distributed intelligence and adaptive lab | Non-authoritative AI, protected evaluator, reversible promotion |
| 9 | Heterogeneous infrastructure | Independently administered execution and loss-of-provider exercise |
| 10 | Customer console and isolated pilot | Tenant isolation, operational benchmarks, recovery drills |
| 11 | Independent assessment and commercial readiness | External review, remediation, documented limitations |

## First engineering milestone
A local deterministic policy kernel and collapse harness. Define an operation, its required properties, mechanism capabilities and failure dependencies, then deny it when any required property lacks adequate evidence. Exercise normal operation, algorithm loss, correlated worker failure, replay, forged evidence and recovery. The prototype is not a cryptographic implementation or production gateway.

## Candidate external technologies to research
Existing reverse proxies and WAFs, policy engines, standardized PQC libraries, crypto inventories, sandboxing and capability controls, independently administered evidence stores, threshold protocols and information-theoretic authentication. Verify current versions, licensing, assumptions, benchmarks and integration constraints before selection.

## Current status
Stage 0 complete. Stage 1 screening and initial external comparison recorded in [the research report](research/PHASE1_REPORT.md). Provenance/rights and transitive dependency clearance, release pinning and benchmarks are open integration gates. Stage 2 may begin with original dependency-light reference code; see [engineering handoff](research/PHASE2_HANDOFF.md). No imported code, validated security result or commercial pilot yet.

## Reference milestone update (2026-12-12)
Phases 2–10 have hosted reference tests; Phase 10 run 49014811974 passed 238 tests on both runners. Stage 9 independent infrastructure exit gate and Stage 10 actual customer pilot exit gate remain open. Phase 11 internal assessment and reproducible report submitted; external assessment, remediation retest and commercial qualification remain open. See [Phase 11 assessment](research/PHASE11_ASSESSMENT.md). No production release.
