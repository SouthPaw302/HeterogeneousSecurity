# HeterogeneousSecurity

**Security infrastructure designed to remain useful when cryptographic assumptions fail.**

Heterogeneous security derives protection from fundamentally different mechanisms, not merely different algorithms sharing the same assumptions. This project investigates a commercially deployable security gateway and endpoint network that can explicitly degrade, contain failures, and recover under cryptographic, infrastructure, and authority compromise.

## Research status

Early architecture and research. No production security claims, deployed service, or independently validated cryptographic-collapse resilience. A general collapse of modern cryptography is a hypothetical threat model, not an established event.

## Architecture

- Security kernel: deterministic, property-specific authorization and failure-regime transitions.
- Gateway and endpoint: conventional protected web access while trusted mechanisms survive; pre-provisioned private channels and restrictive fallback modes.
- Cryptographic adapters: vetted implementations, inventory, algorithm agility and independent trust anchors.
- Distributed authority and evidence: isolation, replay protection, independent approval, verifiable receipts and recovery.
- Intelligence and adaptive defense: bounded analysis, independent evaluation, staged promotion and rollback; AI never grants itself authority.
- Collapse laboratory: reproducible, authorized fault-injection tests with explicit security-property and availability outcomes.

## Documentation

- [Project charter](docs/CHARTER.md)
- [Threat model and guarantees](docs/THREAT_MODEL.md)
- [Technology reuse plan](docs/REUSE_PLAN.md)
- [Development roadmap](docs/ROADMAP.md)
- [Agent engineering contract](AGENTS.md)

## Phase 1 research (2026-12-08)

[Research report](docs/research/PHASE1_REPORT.md) · [Portfolio extraction](docs/research/PORTFOLIO_EXTRACTION.md) · [External technologies](docs/research/EXTERNAL_TECHNOLOGIES.md) · [Security model](docs/research/SECURITY_MODEL.md) · [Commercial plan](docs/research/COMMERCIAL_PLAN.md) · [Phase 2 handoff](docs/research/PHASE2_HANDOFF.md).

Portfolio screening and initial external comparison are documented. Code-transfer licensing, exact release pins, experiments and customer validation remain open. Phase 2 can begin with original reference policy code, without importing uncleared source.

## Publication boundary

This public research repository must not contain secrets, private upstream source, internal deployment inventories, customer data, or unreviewed proprietary material. Reuse requires explicit provenance, licensing and review. No unauthorized security testing.

The project is not a substitute for audited production cryptographic or security products.
