# Phase 3 — Hosted acceptance results

Date: 2026-12-09. Tested revision: `627d3f8cfad9f79ae5201be4b27ccb67961da251`.
[GitHub Actions run 48248311989](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48248311989).
Status: synthetic reference laboratory passed; independent security review remains open.

## Measured results
All six hosted jobs completed successfully: four matrix shards, one regression job and one separate reconciliation job. The regression suite ran 36 tests in 2.490 seconds, including Phase 2 regressions. The targeted suite executed 21 invariant checks and 14 lifecycle checks with zero unexpected outcomes. It additionally reproduced two deliberately unsafe trust-boundary limitations; these are not counted as secure outcomes.

The 12-switch factorial matrix contains 4,096 equally enumerated fault combinations and three operations per combination. Each design was evaluated on all 12,288 cases (24,576 design decisions in the distributed matrix). Each of four shards contributed 3,072 rows.

| Operation | Cases per design | Heterogeneous authorized | Primary-only authorized |
|---|---:|---:|---:|
| Private read | 4096 | 108 | 12 |
| Public publish | 4096 | 120 | 24 |
| Administrative change | 4096 | 72 | 8 |
| Total | 12288 | 300 | 44 |

The heterogeneous reference retains 6.82 times as many authorized cases (2.441% versus 0.358% of the equally enumerated matrix). This is not an availability forecast: most combinations involve multiple failures, no probabilities were assigned, and the alternative capabilities are modeled assumptions. The control retains the same quorum and operation requirements but only primary crypto paths; it is not a commercial product comparison.

Reconciliation: 0 false allows, 0 false denials relative to the declared heterogeneous oracle; 0 baseline mismatches; 0 monotonicity violations. No-fault case allows all three operations in both designs. At one declared fault, the heterogeneous model authorizes 23/36 cases versus 12/36; at two, 67/198 versus 17/198; at three, 97/660 versus 10/660; at four, 75/1485 versus 2/1485; at five, 30/2376 versus 0; at six, 5/2772 versus 0. Both designs deny all cases at seven or more faults.

## Evidence custody
Run artifacts verified present (retention 7 days; scheduled expiry 2026-12-16 UTC):
- [Summary](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48248311989/artifacts/16256933262)
- [Shard 0](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48248311989/artifacts/16257437015)
- [Shard 1](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48248311989/artifacts/16257836028)
- [Shard 2](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48248311989/artifacts/16256643562)
- [Shard 3](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48248311989/artifacts/16256858351)
- [Targeted and Phase 2](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48248311989/artifacts/16258400422)

Counts transcribed from hosted job logs, not estimated. Same GitHub provider, administration, source and oracle author do not establish independent trust. No malicious-runner attestation or real crypto evidence is claimed.

## Findings and mandatory boundary gates
- Losing the endpoint prevents every modeled data path from meeting its requirements. An alternate channel cannot repair a compromised plaintext endpoint.
- Two approvals under shared administration are not independent. The third approval and offline custody are critical; do not count redundant credentials under one administrator as independent.
- The kernel cannot detect an undisclosed endpoint compromise or fabricated observations from a lying trusted adapter. These are explicit unsafe negative controls and remain blockers to operational deployment.
- State tests exercise request binding, replay, epoch, quarantine, recovery and local restart. They do not guarantee atomic external effects, database anti-rollback or hardware custody.
- A separately written oracle was exercised, but the same author created it and the kernel. Require independent reviewer approval before production or any security guarantee.

## Phase 4 engineering handoff
Begin a loopback-only gateway and endpoint proof, never a public listener. Preserve the kernel interface and trust separation. Require a non-bypassable demonstration path for a narrow synthetic action; authenticate real request-scoped observations through a reviewed mechanism under conventional cryptography; explicitly label its dependencies. Keep lab fault declarations in trusted test/control plane rather than public requests. Establish direct-origin bypass rejection, tenant scope, request normalization, expiry, replay, evidence adapter authorization, stale-policy rejection, bounded request/resource budgets, and crash/failure behavior. No external data, secrets, customer endpoints or live enforcement until independent review. Verify negative controls against the new boundary; distinguish observable compromise from unobservable endpoint corruption. Compare with Phase 3 baseline under identical stated assumptions. Keep main and accepted evidence stable; no imported private code without clearance.
