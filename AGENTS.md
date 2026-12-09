# Engineering contract

- This repository is the independent research home for HeterogeneousSecurity.
- Read README and docs/THREAT_MODEL.md before proposing work. Preserve threat assumptions, evidence and limitations.
- No invented benchmark results, mock cryptography presented as real, or security claims inferred from successful CI alone.
- Prefer vetted cryptographic libraries and network engines. Never build custom production primitives.
- Fail closed on unknown trust, missing evidence, replay, unapproved downgrade, or exhausted key material.
- Do not let AI agents authorize their own privileges, modify protected evaluator policy, or deploy unreviewed defensive adaptations.
- Separate candidate builders, validators and promotion authorities. Require controlled evaluation and rollback.
- Test only owned or explicitly authorized environments using synthetic data unless a separate approved protocol exists.
- Treat public repository contents as public forever. Never commit private upstream code, secrets, live target inventories, private memory or customer records.
- Preserve source provenance, licensing and independently reproducible tests before importing code.
- Use narrow changes and reviewed branches for implementation; protect accepted baseline. Report blockers and failed tests without hiding them.
- No infrastructure provider is automatically a separate security domain. Record common dependencies and custody.
- Do not claim background work or production readiness without actual evidence.
