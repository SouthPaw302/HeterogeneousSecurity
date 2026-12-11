import copy
import unittest
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from hs_kernel.kernel import Invalid
from hs_intelligence.ingestion import AuthenticatedIngestion, sign_report
from hs_intelligence.telemetry import FEATURES, Classifier, dataset


class Spy:
    def __init__(self):
        self.calls = []
    def predict(self, values):
        self.calls.append(values)
        return "normal", 0


class IngestionTests(unittest.TestCase):
    def setUp(self):
        self.keys = {"a": ed25519.Ed25519PrivateKey.generate(),
                     "b": mldsa.MLDSA44PrivateKey.generate(),
                     "c": ed25519.Ed25519PrivateKey.generate()}
        self.algs = {"a": "ed25519", "b": "ml-dsa-44", "c": "ed25519"}
        self.registry = [dict(source=s, features=list(FEATURES), domains=["admin-" + s],
                              algorithm=self.algs[s],
                              public_key=k.public_key().public_bytes_raw())
                         for s, k in self.keys.items()]
        self.ingestion = AuthenticatedIngestion("lab-one", "alpha", 9, self.registry)
        self.spy = Spy()

    def report(self, source, feature, **changes):
        return dict(source=source, tenant="alpha", feature=feature, epoch=3,
                    start=100, end=160, state="observed", value=0) | changes

    def signed(self, s, feature, *, signer=None, audience="lab-one", generation=9, **changes):
        return sign_report(audience, generation, self.algs[s],
                           self.report(s, feature, **changes), self.keys[signer or s])

    def full(self, sources=("a", "b")):
        return [self.signed(s, f) for s in sources for f in FEATURES]

    def evaluate(self, rows, **changes):
        context = dict(epoch=3, start=100, end=160, now=161,
                       compromised=[], model=self.spy) | changes
        return self.ingestion.evaluate(rows, **context)

    def test_real_mixed_family_signatures(self):
        result = self.evaluate(self.full())
        self.assertEqual(result["authenticated_reports"], 8)
        self.assertEqual(result["disposition"], "classified")
        self.assertEqual(self.spy.calls, [(0, 0, 0, 0)])
        self.assertEqual(result["authority"], "advisory_only")
        self.assertEqual(result["proposal"], "no_change")

    def test_tampering_any_bound_report_field(self):
        f = FEATURES[0]
        for change in ({"value": 1}, {"epoch": 4}, {"start": 101}, {"end": 159},
                       {"feature": FEATURES[1]}, {"tenant": "beta"},
                       {"source": "c"}, {"state": "unknown", "value": None}):
            entry = self.signed("a", f)
            entry["report"].update(change)
            with self.subTest(change=change), self.assertRaises(Invalid):
                self.evaluate(self.full()[1:] + [entry])
        self.assertEqual(self.spy.calls, [])

    def test_wrong_key_audience_generation(self):
        for entry in (self.signed("a", FEATURES[0], signer="c"),
                      self.signed("a", FEATURES[0], audience="lab-two"),
                      self.signed("a", FEATURES[0], generation=8)):
            with self.assertRaises(Invalid):
                self.evaluate([entry])
        self.assertEqual(self.spy.calls, [])

    def test_algorithm_substitution_and_bad_signature(self):
        entry = self.signed("b", FEATURES[0])
        for bad in (entry | {"algorithm": "ed25519"}, entry | {"signature": "bad"},
                    entry | {"public_key": "attacker"}, entry | {"signature": ""}):
            with self.assertRaises(Invalid):
                self.evaluate([bad])
        self.assertEqual(self.spy.calls, [])

    def test_same_crypto_family_not_independent(self):
        x = self.evaluate(self.full(("a", "c")))
        self.assertEqual(x["authenticated_reports"], 8)
        self.assertEqual(x["disposition"], "abstain")
        self.assertTrue(all(v["status"] == "uncorroborated" for v in x["features"].values()))

    def test_declared_crypto_or_digest_failure(self):
        rows = self.full()
        for domain in ("crypto:classical_ec", "digest:sha512",
                       "crypto:module_lattice", "digest:shake"):
            x = self.evaluate(rows, compromised=[domain])
            self.assertEqual(x["disposition"], "abstain")
            self.assertEqual(x["corroborated"], 0)
            self.assertEqual(sum(v["quarantined"] for v in x["features"].values()), 4)
        self.assertEqual(self.spy.calls, [])

    def test_shared_administration_still_correlated(self):
        registry = [v | {"domains": ["common-admin"]} for v in self.registry]
        self.ingestion = AuthenticatedIngestion("lab-one", "alpha", 9, registry)
        self.assertEqual(self.evaluate(self.full())["disposition"], "abstain")

    def test_scope_time_duplicate_and_missing(self):
        f = FEATURES[0]
        entry = self.signed("a", f)
        for batch in ([entry, entry], [self.signed("a", f, epoch=2)],
                      [self.signed("a", f, tenant="beta")],
                      [self.signed("a", f, start=101)]):
            with self.assertRaises(Invalid):
                self.evaluate(batch)
        with self.assertRaises(Invalid):
            self.evaluate([entry], now=461)
        self.assertEqual(self.evaluate([])["disposition"], "abstain")

    def test_registry_key_reuse_and_bad_keys(self):
        for registry in ([self.registry[0], self.registry[0] | {"source": "other"}],
                         [self.registry[0] | {"public_key": b"short"}],
                         [self.registry[0] | {"domains": []}],
                         [self.registry[0] | {"algorithm": "unknown"}]):
            with self.assertRaises(Invalid):
                AuthenticatedIngestion("lab-one", "alpha", 9, registry)

    def test_registry_scope_and_input_copy(self):
        registry = copy.deepcopy(self.registry)
        registry[0]["features"] = [FEATURES[0]]
        self.ingestion = AuthenticatedIngestion("lab-one", "alpha", 9, registry)
        registry[0]["features"].append(FEATURES[1])
        with self.assertRaises(Invalid):
            self.evaluate([self.signed("a", FEATURES[1])])

    def test_valid_signature_does_not_prove_truth(self):
        # Both signed sensors can lie. This is a negative control.
        x = self.evaluate(self.full())
        y = self.evaluate(self.full())
        self.assertEqual(x, y)
        self.assertEqual(len(self.spy.calls), 2)
        self.assertEqual(y["authority"], "advisory_only")
        # Full batch replay is still possible until Phase 8.5.

    def test_original_classifier_integration(self):
        model = Classifier(dataset("train"))
        result = self.evaluate(self.full(), model=model)
        self.assertEqual(result["label"], model.predict((0, 0, 0, 0))[0])
        self.assertEqual(result["proposal"], "no_change")
