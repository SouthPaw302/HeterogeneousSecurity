# Phase 8 — Hosted verification

Date: 2026-12-11. Tested revision: `38d11e3b06d3f480c64708639e0a540ea2c2b9f4`.
[Hosted run 48738162657](https://github.com/SouthPaw302/HeterogeneousSecurity/actions/runs/48738162657).
Status: advisory intelligence and shadow governance research passed; production deployment, real incident validation and independent review remain open.

| Runner | Tests | Runtime |
|---|---:|---:|
| ubuntu-24.04 | 139/139 | 11.386 s |
| ubuntu-latest | 139/139 | 11.566 s |

Both runners passed all 121 earlier tests and 18 new tests (6 telemetry, 6 shadow, 6 governance), the Phase 8 benchmark, Phase 7 mathematical enumeration, Phase 2 benchmark and Phase 3 targeted suite. No ResourceWarning in inspected logs. No new external dependency; existing Phase 7 pinned requirements used.

## Actual CPU model inference
A categorical Naive Bayes classifier was fitted to 400 synthetic training records and evaluated on 200 distinct synthetic holdout records. Both runners reproduced the following counts.

| Class | Cases | Learned model correct | Largest-signal rule correct |
|---|---:|---:|---:|
| Normal | 40 | 38 | 37 |
| Authentication abuse | 40 | 38 | 40 |
| Integrity | 40 | 37 | 37 |
| Availability | 40 | 39 | 34 |
| Key exhaustion | 40 | 37 | 34 |
| Total | 200 | 189 (94.5%) | 182 (91%) |

Overall improvement is 3.5 percentage points, not a real-world effectiveness estimate. Authentication abuse performance regressed by two cases relative to the control; no assumption that learned inference is uniformly better. Same-author synthetic generators, no live corpus, LLM, external API, or actual distributed inference providers. Free-text notes discarded; four local bounded numeric specialist tasks; model receives no tools or keys through its interface. Tenant-scope, malformed signals, duplicate training data and prompt-injection text redaction were tested. The model is advisory; the policy benchmark uses a preselected catalog candidate, not end-to-end autonomous model-generated policy or live alert verification.

## Shadow policy evaluation
Three disjoint sets of 768 cases each, using actual Phase 3 reference kernel outputs and a formula-based oracle with a synthetic incident condition. The baseline has intentionally unmodeled incident context; false allows below mean disagreement with the extended oracle, not an observed vulnerability in a deployed kernel. Candidate only restricts allowed root decisions. Overbroad negative control reuses holdout.

| Experiment | Cases | Baseline false allows | Baseline false denies | Candidate false allows | Candidate false denies | Gate |
|---|---:|---:|---:|---:|---:|---|
| Scoped holdout | 768 | 36 | 0 | 0 | 0 | pass |
| Overbroad hold-all | 768 | 36 | 0 | 0 | 20 | reject |
| Scoped canary | 768 | 36 | 0 | 0 | 0 | pass |
| Injected alert regression | 768 | 34 | 0 | 0 | 2 | reject/rollback |

All four comparisons had zero root-authority violations and zero out-of-scope tenant changes. Distinct evaluation cases: 2,304; four comparisons: 3,072 (holdout reused). The regression deliberately introduces a false-positive confirmed alert; the signed regression report triggers removal of the experimental shadow restriction and return to baseline shadow, not a live security policy. Baseline shadow is imperfect and no deployed security recovery is claimed.

## Governance findings
Separate ephemeral evaluator/operator Ed25519 signatures, exact candidate/report/epoch binding, controller recomputation of metrics, immutable root authority, signed bad-candidate rejection, replay and candidate swap rejection, and signed rollback tested. Scope remains same-author, same-process logical role separation; no OS sandbox, independently controlled keys, persistent anti-rollback state, authenticated live telemetry or operational promotion path. No production changes. Do not treat model classification as authorization or a reported alert as truth without validated evidence.

## Phase 9 handoff — heterogeneous infrastructure
Build an authorized execution fabric for bounded research jobs with pluggable worker adapters, explicit resource admission, exact revision/task contracts, result reconciliation and failure-domain accounting. Reuse original architectural patterns from NeuralMesh and GodRender, preserve protected evaluator and policy boundaries. Start with local subprocesses and project-related CI, compare separate execution environments only where available and permitted. No CI hosting or commercial traffic. Distinguish computational parallelism from independently administered trust. Validate worker identity, task scope, deadlines, duplicate/foreign/missing results, unavailable providers, common-mode failures and replay; require complete denominators. No secrets, customer telemetry, unreviewed remote code or autonomous production deployment. Independently verify current provider terms before integrating provider APIs. Keep main and prior branches intact. Source-license and wheel-hash clearance and independent review remain open.
