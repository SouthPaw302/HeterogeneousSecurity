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
Stage 0 documentation initialized. Prior portfolio review identified candidates but no code has been imported, no external library selected and no experimental security result established.
