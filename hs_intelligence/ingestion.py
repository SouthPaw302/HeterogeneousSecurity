"""Authenticated advisory evidence, using the Phase 5 standard library adapters.

Source registry, audience, clock, epoch and quarantine are trusted evaluator
inputs. A valid signature proves possession of the pinned key under surviving
assumptions, not truth of the reported measurement. No network or policy API.
"""
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from hs_crypto.adapters import ALGORITHMS, b64, unb64
from hs_kernel.kernel import canonical, exact, require, ident, number, ids, Invalid
from hs_intelligence.evidence import EvidenceEvaluator, MAX_REPORTS, MAX_SOURCES
from hs_intelligence.telemetry import FEATURES


def validated_row(row):
    exact(row, "source tenant feature epoch start end state value")
    for key in ("source", "tenant", "feature"):
        ident(row[key])
    require(row["feature"] in FEATURES, "feature_scope")
    for key in ("epoch", "start", "end"):
        number(row[key])
    require(row["start"] < row["end"], "invalid_window")
    if row["state"] == "observed":
        require(type(row["value"]) is int and 0 <= row["value"] <= 3, "invalid_signal")
    else:
        require(row["state"] == "unknown" and row["value"] is None, "invalid_state")
    return dict(row)


def message(audience, generation, algorithm, row):
    ident(audience)
    number(generation)
    require(type(algorithm) is str and algorithm in ALGORITHMS, "unknown_algorithm")
    return canonical(dict(protocol="hs.evidence.signed.v1", audience=audience,
                          generation=generation, algorithm=algorithm,
                          report=validated_row(row))).encode("ascii")


def sign_report(audience, generation, algorithm, row, private_key):
    payload = message(audience, generation, algorithm, row)
    require(isinstance(private_key, ALGORITHMS[algorithm][2]), "key_algorithm")
    return dict(algorithm=algorithm, report=dict(row),
                signature=b64(private_key.sign(payload)))


class AuthenticatedIngestion:
    """One audience, tenant and registry generation. No caller-provided keys."""
    def __init__(self, audience, tenant, generation, registry):
        self._audience = ident(audience)
        self._tenant = ident(tenant)
        number(generation)
        self._generation = generation
        require(type(registry) is list and 0 < len(registry) <= MAX_SOURCES,
                "registry_budget")
        self._keys = {}
        public_keys = set()
        fusion = []
        for item in registry:
            exact(item, "source features domains algorithm public_key")
            source = ident(item["source"])
            alg = item["algorithm"]
            require(source not in self._keys, "duplicate_source")
            require(type(alg) is str and alg in ALGORITHMS, "unknown_algorithm")
            family, digest, _, cls, size, _ = ALGORITHMS[alg]
            raw = item["public_key"]
            require(type(raw) is bytes and len(raw) == size, "public_key_size")
            require(raw not in public_keys, "public_key_reuse")
            try:
                key = cls.from_public_bytes(raw)
            except (ValueError, UnsupportedAlgorithm) as e:
                raise Invalid("public_key_unavailable") from e
            public_keys.add(raw)
            features = ids(item["features"], len(FEATURES))
            require(bool(features) and set(features) <= set(FEATURES), "feature_scope")
            domains = ids(item["domains"], 30)
            require(bool(domains), "unknown_domains")
            # Same algorithm family or digest assumption is a shared dependency,
            # regardless of where the sensor runs. Registry cannot omit it.
            domains = sorted(set(domains) | {"crypto:" + family, "digest:" + digest})
            self._keys[source] = (alg, key, frozenset(features))
            fusion.append(dict(source=source, features=features, domains=domains))
        self._fusion = EvidenceEvaluator(tenant, fusion)

    def evaluate(self, envelopes, *, epoch, start, end, now, compromised, model):
        require(type(envelopes) is list and len(envelopes) <= MAX_REPORTS,
                "report_budget")
        rows = []
        seen = set()
        # Authenticate the complete batch before any model call.
        for envelope in envelopes:
            exact(envelope, "algorithm report signature")
            row = validated_row(envelope["report"])
            require(row["tenant"] == self._tenant, "tenant_scope")
            require(row["source"] in self._keys, "unknown_source")
            alg, key, features = self._keys[row["source"]]
            require(envelope["algorithm"] == alg, "algorithm_scope")
            require(row["feature"] in features, "feature_scope")
            identity = (row["source"], row["feature"])
            require(identity not in seen, "duplicate_observation")
            seen.add(identity)
            sig = unb64(envelope["signature"], ALGORITHMS[alg][5])
            try:
                key.verify(sig, message(self._audience, self._generation, alg, row))
            except (InvalidSignature, ValueError, UnsupportedAlgorithm) as e:
                raise Invalid("signature_invalid_or_unavailable") from e
            rows.append(row)
        result = self._fusion.evaluate(rows, epoch=epoch, start=start, end=end,
                                       now=now, compromised=compromised, model=model)
        return result | dict(authenticated_reports=len(rows),
                             registry_generation=self._generation,
                             audience=self._audience)
