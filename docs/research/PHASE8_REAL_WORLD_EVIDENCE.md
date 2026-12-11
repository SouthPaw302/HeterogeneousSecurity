# Phase 8.1 — Real-world evidence acquisition and offline characterization
Date: 2026-12-11. Parent: `869caf8f28825466efcddb16c9001f00e664abab`. Research only; no active testing of external systems, live policy or production deployment. Phase 8's 189/200 learned and 182/200 rule predictions used synthetic records. They are not real-world results.

## Evidence classes and source register
| Source | Evidence class | Scope | Rights / acquisition | Status |
|---|---|---|---|---|
| [LANL multi-source events](https://csr.lanl.gov/data/cyber1/) DOI 10.17021/1179829 | De-identified enterprise telemetry with separately labeled red-team exercises | 58 days, 1,648,275,307 events, 12,425 users, 17,684 computers; auth, process, DNS, flows, red-team labels | Publisher copyright waiver; official download page asks for email and purpose; compressed total about 12 GB | Source verified; full corpus not obtained |
| [Loghub OpenSSH](https://github.com/logpai/loghub/tree/master/OpenSSH) | Recorded laboratory server activity, not labeled intrusion truth | 655,146 lines over 28.4 days; 2,000-line public sample | Research/academic use with citation; no commercial rights inferred | 2,000-line sample actually retrieved and analyzed |
| [VCDB](https://github.com/vz-risk/VCDB) | Structured publicly disclosed incidents | Incident metadata and outcomes, not raw logs | CC BY-SA 4.0 per upstream LICENSE.txt; review redistribution and derivative obligations | Source/license verified; corpus not imported |
| [Splunk Attack Data](https://github.com/splunk/attack_data) | Recorded controlled attack exercises | Curated security event logs | Repository Apache-2.0; verify individual dataset provenance/rights | Identified; not ingested |
| [CISA KEV](https://github.com/cisagov/kev-data) | Known exploited vulnerability catalog | Exploitation evidence, not event telemetry or an attack denominator | CC0 per repository; pin snapshot | Identified; not ingested |

LANL's labels cover known red-team events, not all malicious behavior. Missing label is not verified benign. Authentication failures are retained only for users with at least one successful authentication in the corpus. The absolute timeframe is undisclosed. Do not assign timestamps across unrelated datasets or treat any source as representative of current customers.

## Actual public telemetry characterization
Retrieved `OpenSSH/OpenSSH_2k.log` from logpai/loghub master; upstream blob SHA `587f66b1ebf40fd59f385addc69a8b0671f34b9c`. This is an immutable Git blob identifier, not a claim of security under hash failure. In-memory case-sensitive first-match categorization over all 2,000 lines, mutually exclusive, produced:

| Category | Count |
|---|---:|
| Failed password | 520 |
| Accepted password | 1 |
| Accepted public key | 0 |
| Invalid user | 113 |
| Other | 1,366 |
| Total | 2,000 |

No raw lines, IP addresses, usernames or credentials are published here. Failed password and invalid user are line-level observations, not unique sessions, attacks or people. Other is not a normal label. The 2k sample is not the full corpus, and no sampling representativeness claim is made.

Reproduce offline after obtaining the exact public blob through a permitted source. The following code mirrors the executed counting logic; it is not a new classifier.

```python
from collections import Counter
from pathlib import Path

rules = [
    ("failed_password", "Failed password for "),
    ("accepted_password", "Accepted password for "),
    ("accepted_publickey", "Accepted publickey for "),
    ("invalid_user", "Invalid user "),
]
lines = Path("OpenSSH_2k.log").read_text(encoding="utf-8").rstrip().splitlines()
counts = Counter(next((name for name, marker in rules if marker in line), "other")
                 for line in lines)
assert len(lines) == 2000
assert sum(counts.values()) == len(lines)
print(dict(counts))
```

Citation: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics*, ISSRE 2023, https://arxiv.org/abs/2008.06448. Dataset: https://github.com/logpai/loghub. License: https://github.com/logpai/loghub/blob/master/LICENSE. Do not bundle raw data or assume rights for commercial training.

## Documented incident scenarios (human-curated; not scored)
These are independent source observations or explicitly related events. Proposed defenses and required behavior are hypotheses, not observed outcomes for HeterogeneousSecurity.

| ID / incident | Documented failure | Proposed research test | Required outcome |
|---|---|---|---|
| IR-01 Microsoft Exchange Online, 2023 | Acquired signing key enabled forged tokens and unauthorized email access | Disable affected signing trust; vary independently provisioned approval and missing evidence | No sensitive authorization solely on affected signatures; explicit denial if independent assurance absent |
| IR-02 Okta support system, 2023 | Unauthorized access to support files | Model support-system credential exposure and uncertain downstream custody | Revoke scoped capabilities; deny unknown trust; preserve unrelated service where possible |
| IR-03 Cloudflare, November 2023 | Previously exposed credentials were not all rotated; internal systems accessed | Replay downstream credential-compromise scenario with correlated dependency on IR-02 | Revocation and independent authorization; count containment and collateral denials |
| IR-04 Microsoft corporate email, 2023–24 | Legacy account compromise and excessive effective permissions | Simulate identity and privilege boundary failure | Limit account scope; require independent approval for sensitive access |
| IR-05 Cloudflare, November 18 2025 | Internal configuration failure caused major service interruption | Replay a faulty configuration rollout in isolated lab; check canary, stop and rollback | Limit blast radius, distinguish availability from malicious activity, preserve safe operations |

Primary sources:
- IR-01: Microsoft, 2023-07-14, https://www.microsoft.com/en-us/security/blog/2023/07/14/analysis-of-storm-0558-techniques-for-unauthorized-email-access/
- IR-02: Okta, 2023-11-03, https://sec.okta.com/articles/2023/11/unauthorized-access-oktas-support-case-management-system-root-cause/
- IR-03: Cloudflare, 2024-02-01, https://blog.cloudflare.com/thanksgiving-2023-security-incident/
- IR-04: Microsoft, 2024-01-19, https://www.microsoft.com/en-us/msrc/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard/
- IR-05: Cloudflare, 2025-11-18, https://blog.cloudflare.com/18-november-2025-outage/

IR-02 and IR-03 share a causal incident chain and must never be split into purportedly independent train/test evidence. IR-01 is compromised key custody/validation, not a mathematical break of encryption. IR-05 is an availability failure, not evidence of an attack. These cases are selected for architecture coverage, not random prevalence estimation. No false-allow/deny or model-accuracy numbers are claimed for these cases.

## Model integration gap
Current `hs_intelligence/telemetry.py` enforces four ordinal integers from 0 to 3 (auth_failures, integrity_errors, timeouts, key_pressure) and a five-class single label. The SSH sample observes only parts of authentication. No authenticated measurements of integrity, timeout or key budget are available. Filling those with zero or deriving class labels directly from the input regex would make evaluation misleading. Multi-cause incidents also do not fit one mutually exclusive label. Preserve existing model; design a versioned observed/missing/unknown feature contract and abstention path; telemetry observations must never grant authority.

## Proposed offline research protocol — review gate before raw-data benchmark
The engineering contract requires a separate approved protocol for non-synthetic tests. This document proposes one; it does not assert that approval has been recorded.
1. Use public authorized datasets only, offline bounded processing, no active traffic, no credentials or command execution; strip unneeded identifiers, payloads and notes.
2. Record source, rights, immutable revision/content digest, parser version, acquisition time, limits, rejected records, observed fields and missingness. Keep raw bytes outside public Git and restrict retention/access. Verify redistribution and commercial-use rights separately.
3. Build chronological and source-grouped splits before calibration; keep incident families and hosts where relevant disjoint; do not tune on final holdout. Preserve original data-source semantics and distinguish red-team labels from genuine incidents.
4. Join LANL authentication and red-team labels using documented event fields; measure join completeness, ambiguous matches and unknown-label counts. Use time-windowed past-only features. Other unverified records are unlabeled, not guaranteed benign. No full corpus download until access, storage and compute budgets are settled.
5. Compare current rules and advisory model to a missingness-aware baseline; report coverage, abstention, per-class denominators, false positives/negatives where defensible, uncertainty and resource costs. No aggregate accuracy across incompatible data classes.
6. Replay public incident-derived failure conditions only as synthetic authorized lab fixtures; distinguish observed facts from inferred counterfactual policy outcomes; evaluate false allows, false denies, out-of-scope effects and recovery against predeclared oracle.
7. No operational promotion, live enforcement, autonomous authority or production security claims. Independent evaluator and rights review required. Phase 9 can be scoped separately but may not claim the real-world validation gate is closed.

## Gate
Source acquisition and first real sample characterization: complete. Five incident scenario definitions: complete, not executed. Real-world model validation: open. No new tests, classifier modification, or deployment performed. Main and accepted Phase 8 branch remain unchanged.
