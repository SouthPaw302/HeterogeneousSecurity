"""Phase 8.2: bounded evidence fusion, advisory only.

Trusted registry, epoch, window, quarantine and provenance are supplied by
the evaluator, never by the model or untrusted telemetry. Authentication of
the transport and persistence of the epoch are outside this reference module.
"""
from itertools import combinations
from hs_kernel.kernel import exact, require, ident, number, ids
from hs_intelligence.telemetry import FEATURES, LABELS

MAX_REPORTS = 256
MAX_SOURCES = 64


class EvidenceEvaluator:
    """Registry is scoped to one tenant; dependency sets are declared, not proven."""
    def __init__(self, tenant, registry):
        self.tenant = ident(tenant)
        require(type(registry) is list and 0 < len(registry) <= MAX_SOURCES,
                "registry_budget")
        self._registry = {}
        for item in registry:
            exact(item, "source features domains")
            source = ident(item["source"])
            require(source not in self._registry, "duplicate_source")
            features = frozenset(ids(item["features"], len(FEATURES)))
            domains = frozenset(ids(item["domains"], 32))
            require(bool(features) and features <= set(FEATURES), "feature_scope")
            require(bool(domains), "unknown_domains")
            self._registry[source] = (features, domains)

    def resolve(self, batch, *, epoch, start, end, now, compromised):
        # Context is trusted input, not embedded self-asserted report metadata.
        for n in (epoch, start, end, now):
            number(n)
        require(start < end <= now, "invalid_window")
        require(now - end <= 300, "expired_window")
        quarantine = frozenset(ids(compromised, 128))
        require(type(batch) is list and len(batch) <= MAX_REPORTS, "report_budget")
        groups = {f: [] for f in FEATURES}
        seen = set()
        for row in batch:
            exact(row, "source tenant feature epoch start end state value")
            source = ident(row["source"])
            feature = ident(row["feature"])
            require(row["tenant"] == self.tenant, "tenant_scope")
            require(source in self._registry, "unknown_source")
            allowed, domains = self._registry[source]
            require(feature in allowed, "feature_scope")
            for n in (row["epoch"], row["start"], row["end"]):
                number(n)
            require((row["epoch"], row["start"], row["end"]) ==
                    (epoch, start, end), "wrong_epoch_or_window")
            require((source, feature) not in seen, "duplicate_observation")
            seen.add((source, feature))
            state, value = row["state"], row["value"]
            require(state in ("observed", "unknown"), "invalid_state")
            if state == "observed":
                require(type(value) is int and 0 <= value <= 3, "invalid_signal")
            else:
                require(value is None, "unknown_has_value")
            groups[feature].append((source, domains, state, value))

        signals = {}
        for feature, reports in groups.items():
            usable = [r for r in reports if not r[1] & quarantine and r[2] == "observed"]
            tainted = sum(bool(r[1] & quarantine) for r in reports)
            unknown = sum(r[2] == "unknown" and not r[1] & quarantine for r in reports)
            distinct = {r[3] for r in usable}
            independent = any(not a[1] & b[1] for a, b in combinations(usable, 2))
            value = None
            if len(distinct) > 1:
                status = "conflict"
            elif usable and independent:
                status, value = "corroborated", next(iter(distinct))
            elif usable:
                status = "uncorroborated"
            elif tainted:
                status = "compromised"
            elif unknown:
                status = "unknown"
            else:
                status = "unobserved"
            signals[feature] = dict(status=status, value=value,
                                    reports=len(reports), usable=len(usable),
                                    quarantined=tainted, unknown=unknown)

        ready = all(s["status"] == "corroborated" for s in signals.values())
        result = dict(schema="hs.evidence.v1", tenant=self.tenant, epoch=epoch,
                      window=[start, end], features=signals,
                      corroborated=sum(s["status"] == "corroborated"
                                       for s in signals.values()),
                      disposition="classified" if ready else "abstain",
                      label=None, authority="advisory_only",
                      proposal="no_change")
        return result

    def evaluate(self, batch, *, epoch, start, end, now, compromised, model):
        return classify_resolved(self.resolve(batch, epoch=epoch, start=start,
                                  end=end, now=now, compromised=compromised), model)


def classify_resolved(result, model):
    """Trusted caller only; no authority or policy effects."""
    if result["disposition"] == "classified":
        label, _ = model.predict(tuple(result["features"][f]["value"] for f in FEATURES))
        require(label in LABELS, "invalid_model_label")
        return result | {"label": label}
    return result
