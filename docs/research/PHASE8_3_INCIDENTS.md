# Phase 8.3 — Incident-derived synthetic collapse experiments

Parent f198afdccd31ada1fedf84d0d92f6ca035338c2d. Phase 8.2 hosted run 48741225472 verified on both Ubuntu runners: 149/149 tests, 14.666 and 14.049 seconds; exhaustive 1,296-state test passed. This phase is submitted for hosted execution; no new pass claim before logs.

## Experiment
Reuse the Phase 3 policy graph and reference evaluator unchanged. The primary-only control shares the same independent authorization quorum but disables alternate authentication/confidentiality/integrity choices. It is an ablation, not a commercial WAF or a complete conventional-security comparison. Use the Phase 8.2 evaluator with synthetic sensor input in a separate advisory experiment, not as an authority source.

Incident facts and links are in PHASE8_REAL_WORLD_EVIDENCE.md. Each event is mapped to a simplified fault in our topology; no actual organization is contacted or attacked, no historical raw logs or credentials used. Source incident chain IR-02/03 remains correlated, not independent empirical samples.

| Incident | Declared fault mapping | Compounded scenario |
|---|---|---|
| IR-01 signing trust compromise | classical trust unavailable | independent offline custody also lost |
| IR-02 support credential exposure | admin_a unavailable | independent approval C evidence missing |
| IR-03 downstream shared credentials | shared_admin unavailable | offline custody also lost |
| IR-04 privilege boundary failure | admin_b unavailable | independent approval C evidence missing |
| IR-05 configuration outage | edge_provider unavailable | offline custody also lost |

These mappings are engineering assumptions, not incident-specific causal models. Intact, declared, compounded and hidden-fault variants each exercise private_read, public_publish, admin_change against both architectures: 5 x 4 x 3 x 2 = 120 decisions, 60 per architecture. No external targets. The hidden variant deliberately withholds actual fault declarations; it is an expected unsafe boundary, not credited as a successful defense.

## Metrics and oracle
Predeclared literal outcome vectors from the topology, not inferred from the tested evaluator. Same author, not independent review. Compare against the heterogeneous availability target for both architectures; additionally track primary-only expected behavior. False allow: authorization despite a denied target OR an allowed result with a witness whose actual dependency is disabled. False deny: denied when target allows. Witness exposure uses the existing dependency graph, so it is not an independent verification of real-world provenance. Count each decision once even with overlapping reasons. Separate 45 intact/declared/compound and 15 hidden cases per architecture. Hidden mismatch counts are descriptive, not gate successes. Print complete denominators and evidence experiment in hosted unit-test logs.

Sensor experiment: 20 synthetic incident/variant inputs, separate from the 120 authorization decisions. Declared quarantine leaves one usable sensor; compound removes independent sensor; both must abstain. Intact and hidden variants supply indistinguishable agreeing zeros: classification of hidden data is a negative control, not valid detection. No model output may change permissions or suggest a policy update. This tests evidence handling, not historical classifier accuracy.

## Gate and limits
Five new tests; expected full suite 154 tests per CPU runner. Do not claim completion until hosted logs verified. No real recovery, actual key compromise, network attack, provider outage, physical independent domains, or end-to-end policy enforcement performed. The intact variant is a control, not a measured recovery. No production claims. Next: independently authenticated source identity, durable sequence tracking and review of fault detection/provenance; separate approved real data evaluation remains open.
