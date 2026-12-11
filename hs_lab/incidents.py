"""Incident-inspired synthetic replay, no external targets or actual exploits."""
import json
from hs_kernel.kernel import Policy, require
from hs_lab.model import OPERATIONS, build, request, observations, NOW
from hs_intelligence.evidence import EvidenceEvaluator
from hs_intelligence.telemetry import FEATURES, Classifier, dataset

# Operation order: private_read, public_publish, admin_change.
# Predeclared outcome vectors for the synthetic topology, not historical outcomes.
ALL = (True, True, True)
NONE = (False, False, False)
NO_ADMIN = (True, True, False)
# incident, variant, ground-truth failed nodes, reported failed nodes,
# withheld evidence, heterogeneous availability target, primary-only target
# Each incident has an intact control, declared fault, compounded fault,
# and a hidden-fault negative control. Intact is not a real recovery exercise.
def cases():
    for incident, faults, compound, withheld, hetero, primary, compound_h, compound_p in (
        ("IR-01", ("classical",), ("classical", "offline_custody"), (), ALL, NONE, NONE, NONE),
        ("IR-02", ("admin_a",), ("admin_a",), ("approve_c",), ALL, ALL, NONE, NONE),
        ("IR-03", ("shared_admin",), ("shared_admin", "offline_custody"), (), NONE, NONE, NONE, NONE),
        ("IR-04", ("admin_b",), ("admin_b",), ("approve_c",), NO_ADMIN, NO_ADMIN, NONE, NONE),
        ("IR-05", ("edge_provider",), ("edge_provider", "offline_custody"), (), ALL, NONE, NONE, NONE),
    ):
        yield incident, "intact", (), (), (), ALL, ALL
        yield incident, "declared", faults, faults, (), hetero, primary
        yield incident, "compound", compound, compound, withheld, compound_h, compound_p
        yield incident, "hidden", faults, (), (), hetero, primary


def witness_exposure(decision, real_disabled):
    return any(e.removeprefix("obs_") in real_disabled
               for w in decision["witnesses"] for e in w["evidence"])


def run():
    rows = []
    raw = {name: build(primary_only=name == "primary")
           for name in ("heterogeneous", "primary")}
    policies = {name: Policy(p) for name, p in raw.items()}
    require(tuple(OPERATIONS) == ("private_read", "public_publish", "admin_change"),
            "operation_order")
    for incident, variant, actual, known, withheld, h, p in cases():
        for i, op in enumerate(OPERATIONS):
            for name, target in (("heterogeneous", h), ("primary", p)):
                policy = policies[name]
                q = request(op)
                ev = [e for e in observations(raw[name], q)
                      if e["mechanism"] not in withheld]
                decision = policy.evaluate(q, ev, list(known), NOW, 0)
                allowed = decision["allowed"]
                exposed = allowed and witness_exposure(decision, policy.disabled(list(actual)))
                # Common safety/availability target is the heterogeneous oracle.
                # Primary-only target also recorded to test expected baseline limits.
                truth = h[i]
                rows.append(dict(incident=incident, variant=variant, operation=op,
                                 architecture=name, allowed=allowed,
                                 target=truth, architecture_expected=target[i],
                                 witness_exposed=exposed,
                                 false_allow=allowed and (not truth or exposed),
                                 false_deny=truth and not allowed,
                                 unmet=decision["unmet"]))
    require(len(rows) == 120, "denominator")
    require(len({(r["incident"], r["variant"], r["operation"], r["architecture"])
                 for r in rows}) == 120, "duplicate_case")
    return rows


def summary(rows):
    metrics = {}
    for name in ("heterogeneous", "primary"):
        for group, variants in (("declared_and_intact", {"declared", "compound", "intact"}),
                                ("hidden", {"hidden"})):
            selected = [r for r in rows if r["architecture"] == name and r["variant"] in variants]
            metrics[name + ":" + group] = dict(
                cases=len(selected), allowed=sum(r["allowed"] for r in selected),
                false_allows=sum(r["false_allow"] for r in selected),
                false_denies=sum(r["false_deny"] for r in selected),
                exposed_witnesses=sum(r["witness_exposed"] for r in selected),
                architecture_mismatches=sum(r["allowed"] != r["architecture_expected"]
                                            for r in selected))
    return metrics


def evidence_replay():
    """Synthetic detector input availability, separate from kernel enforcement."""
    registry = [dict(source=s, features=list(FEATURES), domains=[s])
                for s in ("primary_sensor", "independent_sensor")]
    evaluator = EvidenceEvaluator("lab", registry)
    model = Classifier(dataset("train"))
    rows = []
    for incident, variant, actual, known, withheld, _, _ in cases():
        # Synthetic ordinal scores only: no mapping from historic logs to features.
        values = (0, 0, 0, 0) if variant == "intact" else {
            "IR-01": (3, 2, 0, 0), "IR-02": (3, 0, 0, 0),
            "IR-03": (3, 2, 0, 0), "IR-04": (2, 3, 0, 0),
            "IR-05": (0, 1, 3, 0)}[incident]
        batch = []
        for source in ("primary_sensor", "independent_sensor"):
            for feature, value in zip(FEATURES, values):
                # Compounded faults remove independent evidence. Hidden fault
                # injects agreeing but misleading zeros (known blind spot).
                if variant == "compound" and source == "independent_sensor":
                    continue
                batch.append(dict(source=source, tenant="lab", feature=feature,
                                  epoch=1, start=100, end=160, state="observed",
                                  value=0 if variant == "hidden" else value))
        result = evaluator.evaluate(batch, epoch=1, start=100, end=160, now=161,
                                    compromised=["primary_sensor"] if variant == "declared" else [],
                                    model=model)
        rows.append(dict(incident=incident, variant=variant,
                         disposition=result["disposition"], label=result["label"],
                         authority=result["authority"], proposal=result["proposal"]))
    return rows


def main():
    rows = run()
    print(json.dumps(dict(metrics=summary(rows), evidence=evidence_replay(), rows=rows),
                     sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
