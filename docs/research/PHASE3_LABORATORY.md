# Phase 3 — Collapse laboratory

Status: experimental, synthetic. Built on exact Phase 2 reference revision d32f62be7dda8e28c847735844548992260c4f57; main remains protected. No actual encryption is broken or exercised. No private source imported; no production deployment.

## Design
Twelve declared fault switches: classical, lattice, symmetric, hashes, pad custody, endpoint, edge provider, admin A, admin B, shared administration, clock and offline custody. Exhaustively enumerate 4096 combinations across private read, public publish and administrative change (12,288 decisions per design). Each operation requires exact identity, independent two-domain authority, freshness and integrity; private and admin operations additionally require confidentiality, and admin requires health evidence. Primary-only baseline preserves identical quorum and operational requirements while removing alternative authentication, confidentiality and integrity paths. It is not a model of a specific vendor.

The channels are abstract capability contracts, not complete TLS or OTP protocols. The alternate confidentiality and integrity labels assume separately validated custody and suitable authentication; their practical implementation is a later gate. Independence is declared in this fixture, not measured. A and B share administration and cannot form a quorum alone. Endpoint loss invalidates all data paths. Offline custody is deliberately a single critical dependency for the independent approval C; redundancy is not unlimited.

## Distributed evidence
Four real CPU runner jobs compute disjoint mask partitions with 3072 rows each. Reconciliation runs in a separate job after all shards and regressions pass. Require exact revision, schema, four unique shards, complete expected cases, checksum, valid decisions and reason consistency. Compare each decision against a separately written closed-form oracle and check that additional failures never increase authority. Retain all rows, including denied operations. This uses the scheduling/denominator/evidence patterns identified in the portfolio, not copied private source. Same provider/admin and same repository source mean runners are NOT independent security trust domains. SHA-256 checksums detect corruption only, not malicious rewriting by a compromised worker. The oracle is same-author; independent human review remains required.

## Targeted negative controls
Missing, expired, future, malformed, conflicting, mis-scoped evidence; shared-domain votes; declared primitive and provider failure; replay, clock rollback, quarantine and recovery lifecycle. Two explicitly unsafe boundary demonstrations: undeclared endpoint compromise and fabricated evidence from a lying trusted adapter. The reference kernel accepts their indistinguishable inputs; do not present these two as secure outcomes. They are separately counted limitations and require real authenticated adapters, independent monitoring and non-bypassable enforcement before Phase 4 can become operational.

## Reproduce
python3 -m unittest discover -s tests -v
python3 -m hs_kernel.benchmark
python3 -m hs_lab.targeted
For i=0..3: python3 -m hs_lab.experiment shard --index i --out shard-i.json
python3 -m hs_lab.experiment reconcile --input . --out collapse-summary.json
Run in a clean directory/repository; the reconciler rejects missing or extra matching artifacts. Revision defaults to local outside CI. Workflow artifacts expire after seven days.

## Acceptance
All Phase 2 regressions, all laboratory tests and all targeted expected behaviors pass. All 12,288 cases reconcile for both designs with zero mismatches and monotonicity violations. Publish measured results only after CI; separately report unsafe boundary demonstrations. Do not use simulation survival percentage as a real-world availability forecast. No external audit, protocol integration, authenticated worker attestation, anti-rollback or production assurance in this phase.
