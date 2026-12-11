# Phase 9.1 — Bounded heterogeneous execution reference
Parent 3e690b3fe69df0a365a14ea20f77446ccda7b981. Phase 8.5 run 48742986711 passed 180/180 on both runners (14.541s and 11.347s). Phase 9.1 implementation submitted; hosted results pending.

## Portfolio reuse
Inspected NeuralMesh main 35f0d23a4eb0d45d3e423d1c741532cbcb04c719 wiki/pages/scheduler-v1.md and GodRender main 7c7bbca807c465768f566ec526bf7330a977a629 general/reusable/tools/mesh_scheduler.py, mesh_worker.py, scripts/worker_capabilities.py. GodRender already adapts NeuralMesh admission and result reconciliation. Reuse patterns: explicit worker/work budgets, deferred jobs, complete planned denominator, exact run/revision binding. Original implementation here, no upstream source imported, no license clearance assumed.

## Execution
Fixed synthetic Phase 3 policy workload, 64 jobs maximum per batch, 4 concurrent local slots maximum, inline and actual subprocess adapters. Independent formula oracle validates returned decisions. Exact task/run/revision/worker/mask/operation binding, reject duplicate/foreign results, retain all deferred/missing/rejected/failed/timeout slots. Subprocess uses fixed Python module, sanitized environment, timeout and bounded trusted output; inline timeout is detected after execution, not preemptive. No untrusted arbitrary commands, external target, remote dispatch, or model privileges. Resource budgets are job and concurrency counts, not guaranteed CPU/RAM limits. Subprocess is not a security sandbox. Results are not signed, exact revision is a supplied scope label (CI checkout binds it operationally, no independent attestation), and cross-run replay protection requires a trusted fresh run ID; no durable job ledger yet. No promotion or authorization path.

Two local adapters share all trust dependencies. Provider names do not establish independence. Both hosted CI jobs are GitHub-managed; Ubuntu labels alone do not imply separate providers or independent custody. Declared domain disjointness is descriptive only.

## Provider constraints checked 2026-12-11
- GitHub Actions: project-related testing only; no commercial service or arbitrary unrelated compute. https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features ; standard public runners described at https://docs.github.com/en/actions/concepts/billing-and-usage .
- GitLab hosted runners: namespace compute quota and CI workloads; https://docs.gitlab.com/ci/pipelines/compute_minutes/ and https://docs.gitlab.com/ci/runners/hosted_runners/ . No account or integration provisioned; confirm applicable terms, quota and billing before any execution.
- Cloudflare Workers: free tier 10ms CPU per invocation, 100,000 requests/day per pricing page; https://developers.cloudflare.com/workers/platform/pricing/ . Candidate for bounded edge logic, not this Python workload. No deployment.
No new paid allocation or credentials requested. GitHub is used only to test this repository. No attempt to circumvent quotas or provider restrictions.

## Verification plan
12 new tests, 192 expected per hosted runner. Actual inline/subprocess execution across 24 tasks, common-provider loss simulation (0/24), fixture-labeled provider loss (12/24), budget admission, rejected wrong answer, missing/foreign/duplicate/stale scope, timeout and failure injection, dependency accounting. Separate benchmark prints full slot denominator. Loss tests simulate unavailability locally; no actual provider outage. No security claim derived from CI alone.

## Next gate (Phase 9.2)
Authenticated worker receipts and durable run ledger, measured resource admission, cross-host artifact reconciliation. Then independently administered authorized environments, actual loss-of-provider exercise, and external checkpoint for Phase 8.5 rollback. Current stage cannot meet roadmap Phase 9 exit gate yet. Main and prior branches preserved.
