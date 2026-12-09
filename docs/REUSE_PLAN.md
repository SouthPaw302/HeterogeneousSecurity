# Technology reuse plan

The originating engineering portfolio contains patterns worth adapting, rather than importing entire applications. This is a public-safe summary; private upstream source, paths, hashes and deployment details are intentionally excluded. Review licensing and obtain authorization before transferring any code.

| Capability | Candidate reuse | Security-specific gap |
|---|---|---|
| Distributed intelligence | Specialist task routing, bounded tools, evidence reconciliation | Adversarial input isolation, tenant boundaries, independently authenticated workers |
| Deterministic gateway | Strict request schemas, allowlists, duplicate detection, limits | Production identity, transaction semantics, non-bypassable enforcement |
| Computation verification | Replay from trusted inputs and constrained deterministic operators | Independent implementations, trust separation, larger supported scope |
| Resource scheduler | Admission control, worker caps, reliability estimates, accepted-set accounting | Explicit failure-domain scheduling; telemetry cannot itself grant trust |
| Execution evidence | Lifecycle receipts, artifact manifests, provenance | External checkpoints, algorithm agility, independent evidence custody |
| Adaptive laboratory | Separate builder/evaluator/auditor, evidence gates, canary and rollback | Security-specific regression corpus, protected root policy, stronger evaluator identity |
| Persistent memory | Scoped retrieval and incident history | Strict multi-tenant authorization, deletion, provenance and sensitive-data controls |
| Scientific validation | Reproduction, negative controls, predeclared metrics | Threat-specific security properties and adversarial benchmarks |
| Computational fabric | Provider adapters and authorized distributed execution | Persistent production nodes, administrative and credential separation |

## Extraction procedure
For each candidate: record exact authorized source revision and license privately; identify functions and transitive dependencies; write a security contract; assess shared failure modes; port only reviewed minimal logic; write independent tests; measure against baseline; document rejected approaches. Do not label existing research code production-ready.

## Integration rule
AI output is evidence or a proposal, never sufficient authority. Reuse application-level patterns only after review. Established network and cryptographic libraries should implement protocol primitives. No code has been extracted into this repository yet.
