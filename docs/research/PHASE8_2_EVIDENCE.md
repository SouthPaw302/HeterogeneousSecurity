# Phase 8.2 — Evidence-aware advisory intelligence

Status: implementation submitted for hosted verification. Parent ba6ab625d13467200acdd9b52160ea130d3af59a. Original Phase 8 model, kernel, shadow controller and promotion policy are unchanged.

## Contract
A trusted evaluator configures a tenant-scoped registry of permitted source/feature pairs and declared dependency domains; supplies the expected epoch, bounded freshness context and known compromised domains. Reports contain a source ID, tenant, feature, epoch, exact measurement window and observed integer 0–3 or explicit unknown/null. No text, policy, domain assertions or executable content is accepted. Strict schema and resource limits; unknown sources, wrong tenant/window/epoch, duplicate source-feature reports and malformed values reject the whole batch.

Each feature resolves to one of six states:
- unobserved: no report.
- unknown: explicit unknown, with no usable observation.
- compromised: only quarantined observations or quarantined plus unknown reports.
- uncorroborated: usable values agree but no pair has disjoint declared dependencies.
- conflict: any disagreement among non-quarantined observed values, even against a majority.
- corroborated: all usable observed values agree and at least two have disjoint declared domains.

Quarantined reports cannot vote and are counted separately. A corroborated zero is distinct from an absent value. Quarantine of one source need not stop surviving independent corroboration. Model receives a numeric tuple only if every feature is corroborated; otherwise abstains. No policy recommendation or authority is produced: proposal always no_change, authority always advisory_only. Abstention is not evidence of safety; consumer must not reinterpret it as permission. Existing enforcement remains separate.

## Verification design
Ten new unittest methods include 6^4 = 1,296 synthetic state combinations with exactly one eligible model call, malformed/duplicate/cross-tenant/epoch rejection, dependency correlation, compromised source exclusion, preserved zero, immutable registry input copy, and integration with the existing synthetic-trained classifier. Existing Phase 8 workflow runs the whole test suite on two Ubuntu runners on phase8 branch pushes. Counts here describe test design, not observed CI success. No real telemetry has been used to fit or validate the classifier in this phase.

## Limits and next gate
This is a reference fusion function, not authenticated telemetry ingestion or a production trust boundary. A trusted evaluator must authenticate source identity and normalize semantics (units, coverage, time) before constructing reports; a self-asserted source ID is not proof. Declared domain disjointness is not actual independence. Unknown or incomplete domain inventories must not be enrolled; colluding or jointly compromised undeclared sources can agree on false data. No signatures, physical custody, durable epoch/replay ledger, runtime isolation or trusted time implemented here. A duplicate is rejected within a batch; repeating the same entire batch is possible and produces only a non-authoritative result. Freshness policy uses 300 integer seconds since window end, a provisional research choice, not a measured production threshold. Source registry and compromised-domain context need independent provisioning and review. No partial-feature classifier training, calibration or confidence extrapolation; strict abstention trades coverage for caution. No new dependencies or raw data included.

Phase 8.3: build independently reviewed incident-derived synthetic replay fixtures, specify authenticated evidence ingestion and persistent sequence tracking, and measure coverage and false classifications on separately authorized labeled data. Do not advance production readiness claims.
