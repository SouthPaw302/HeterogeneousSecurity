# Portfolio extraction and reuse audit
Public-safe functional inventory. Private repository identities, exact paths and revision identifiers are held out of this public report. Findings refer to selected actual source or repository tree/documentation, not verified execution.

| Pattern inspected | Concrete behavior | Disposition and hardening |
|---|---|---|
| Bounded tool gateway | Strict request ID/shape/size; fixed tool catalog; bounded numeric operations; transactional SQLite audit; replay ID checks; read-only DB and fixed subprocess | High priority, adapt contract; tenant identity, canonical encodings, atomic effect/replay semantics, OS sandbox and external evidence custody required |
| Typed computation verifier | Independent replay against trusted caller inputs, checks complete record coverage | Adapt as deterministic validator for supported result types; shared operator semantics are a correlated failure domain |
| Memory boundary | Categorized records and scoped retrieval | Pattern only; heuristic text routing is not access control; enforce tenant and purpose at storage layer |
| Mesh scheduler | Admission cap, explicit deferral, dependency DAG validation, reliability estimator, accepted-set reconciliation | Adapt allocation and denominator preservation; add resource/time limits, independently verified domain tags and explicit authorization; historical success is not trust |
| Execution ledger | Typed selected/verified/executed/consumed stages and file digests | Adapt receipt schema; local mutable JSON and SHA-256 chain alone cannot establish authenticity; independent checkpoint custody |
| Workstation request guard | Loopback binding, bearer/session verification, origin and contained path checks | Reference only; conventional HMAC/token assumptions; production proxy semantics, CSRF, cookies and isolation require independent assessment |
| Evolution evidence gate | Distinct evaluator identity, minimum episodes/days, duplicate detection and regression checks | Adapt experimental lifecycle; labels do not prove independence; authenticate evaluator and require complete metrics, deny missing critical fields |
| Longitudinal canary | Post-deployment evidence, regression rollback, neutral outcome on insufficient data | Adapt promotion governance; explicit authorized rollback target and update-root verification |
| Companion policy compiler | Builds model-facing policy instructions | Reject as enforcement; use only for advisory output |
| Scientific candidate audit | Balanced comparisons, wrong-pair controls and finite metric gates | Adapt experiment design; not an authentication system |
| Security assessment dashboard | Evidence entities, objectives, severity, confidence, filters | Adapt UI/schema; client persistence and mutable records are not authoritative or tenant-safe |
| Browser network scanner | HTTP/image reachability heuristics presented as port observations | Reject as authoritative scanner; authorized server/endpoint observations with uncertainty, no arbitrary probing |
| Remote worker protocol | Bounded operation envelope; worker returns data/artifact, not project authority | Adapt envelope; configured endpoint != verified identity; current redirect behavior and unbounded bodies inappropriate for security plane; use registered destinations, size/time budgets and independent receipts |
| Peer rendezvous | Short-lived rooms, WebSocket state, rate limiting and peer introduction | Adapt ephemeral session lifecycle; short codes are not authentication; ordinary WebRTC/TLS remain dependent on conventional primitives |
| Monitoring worker | Local embedding model and heuristic incident category fallback | Adapt for redacted incident triage; calibrated confidence and privacy boundaries, never permission decisions |
| Edge runtime | Offline-first model execution and governed build, local gateway documented | Candidate for endpoint intelligence; device-side validation and least privilege needed |
| Execution verification fabric | Exact-revision task/result schemas, bounded scope, evidence-only reports and schema validation | Adapt signed/independently authenticated evidence contract; CI success is not authority |
| License audit | Reads package metadata, notice hashes and model conversion provenance | Adapt SBOM/license due diligence; model card assertions alone not redistribution clearance |
| Agent runtime fork | Local gateway, extensive upstream sandbox/identity documentation | Do not import modified safety boundaries or private memory; evaluate clean upstream sandbox independently; MIT root notice observed but subtree obligations still need review |

## Full portfolio screen, by category
29 entries accounted for: legacy websites/planning (2); security assessment (1); multimodal runtime (1); DJ/audio/native networking and scheduling (4); educational application (1); boot/install tool (1); science-fiction terminal (1); local agent fork (1); mobile/web workflow pair (2); language/compiler (1); phrase/simulation-like application (1); media production and lab (3); empty former companion repository (1); remote audio-worker platform (1); fictional-world projects (2); monitoring (1); active evolutionary companion (1); scientific observatory (1); distributed intelligence (1); experimental research engine (1); target security repository (1). Categories are screening summaries, not claims of production capabilities. Some are historical/overlapping projects.

## Transfer rules
1. Select minimal contract and tests, not wholesale application imports.
2. Obtain owner authorization and verify exact source revision, file rights, third-party notices and dependencies before transfer into public or commercial code.
3. Compare against independently written equivalent implementations. Avoid license contamination and correlated bugs.
4. Use public original interfaces until clearance. Maintain restricted provenance separately.
5. No secrets, private prompts, customer telemetry, model weights, deployment addresses or unrelated source in the public repository.

## Licensing decision
No repo-wide clearance is inferred from ownership. A fork root MIT notice was inspected, but the fork is rejected as a trust root. Other internal licensing and dependency closure remain unverified. External component licenses must be captured from exact release artifacts. Use original clean interfaces for Stage 2; implement SBOM, CBOM and notice gate before integration.
