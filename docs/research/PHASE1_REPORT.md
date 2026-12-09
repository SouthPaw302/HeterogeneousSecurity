# Phase 1 — Research findings and architecture decisions
Date: 2026-12-08. Status: research baseline; no production implementation or benchmark claim.

## Executive decision
Build a narrowly scoped, customer-controlled cryptographic resilience gateway and continuity assessor first. Do not start with a global CDN, general-purpose VPN, custom cryptographic algorithms or autonomous threat-response agents. Existing portfolio technology substantially reduces orchestration and evaluation work, but not the need for an audited trust root, network enforcement, identity, isolation or cryptographic engineering.

## Research scope and evidence levels
Inventory: 29 accessible repositories; 28 nonempty default-branch trees inspected; 10,143 blob entries (including documentation, generated data and vendored code; not unique files or lines audited); one empty repository. Earlier source-level investigation and this round inspected selected high-value files, not all source. The initially unresolved evolutionary-simulation repository name was not found in the inventory; a similarly named repository exists but cannot be assumed to be the same project. Public report deliberately omits private source locators and revision hashes. Portfolio rights and exact transitive dependency/license clearance remain a gate before code import. No code transferred. No dependency installs, fuzzing, real attacks, or performance tests executed. External sources are dated/linked in the companion reports; vendor descriptions are not independent validation.

## What is new
Build a property-specific dependency graph connecting operations, enforcement boundaries, algorithms, trust roots, operators, custody and failure domains. A policy evaluator determines whether each required security property is still supported after a declared compromise. Independent constraints are conjunctive unless a separately specified, validated alternative supplies the SAME property. A security score or AI vote cannot substitute for missing confidentiality/authentication. This graph and evidence-aware transition mechanism are the candidate differentiator; novelty and patentability are not established.

## Product cut
- Inventory: generate/read CBOM, map endpoints and authorization paths, classify discovered vs inferred vs runtime-confirmed evidence.
- Resilience report: list which business operations survive each declared failure and why; expose unknown dependencies and remediation priorities.
- Enforcement: local gateway on explicitly enrolled applications; simulate policy before enabling blocking, then enforce on a narrow administrative API.
- Continuity: pre-enrolled alternate trust routes where practical, independent recovery, conservative read-only/offline modes.
- Optional intelligence: analyze redacted telemetry and recommend actions; do not give models authority to change root policy.
- Later: managed edge nodes, WAF, endpoint enrollment, secret storage, adaptive lab. Do not claim DDoS-scale capability without network capacity.

## Evidence hierarchy
Specification -> source inspection -> reproducible integration -> adversarial test -> independent assessment -> customer pilot. A lower tier never implies a higher tier. Every report marks simulated failure as simulated. Known-answer cryptography tests prove implementation compatibility, not absence of vulnerabilities.

## Research deliverables
- [Portfolio extraction](PORTFOLIO_EXTRACTION.md)
- [External technologies](EXTERNAL_TECHNOLOGIES.md)
- [Security model](SECURITY_MODEL.md)
- [Commercial plan](COMMERCIAL_PLAN.md)
- [Phase 2 engineering handoff](PHASE2_HANDOFF.md)

## Phase 1 exit
Portfolio screening and initial external comparison complete. Exact private provenance/rights and transitive dependency closure, chosen release pins, integration benchmarks, customer interviews and independent security review remain open. Stage 2 can proceed with an original, dependency-light policy model without importing unresolved source. No public/private material transfer is authorized by this report.
