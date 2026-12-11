import itertools
import unittest
from hs_kernel.kernel import Invalid
from hs_intelligence.telemetry import FEATURES, Classifier, dataset
from hs_intelligence.evidence import EvidenceEvaluator


def source(name, domains, features=FEATURES):
    return dict(source=name, features=list(features), domains=list(domains))


def row(name, feature, value=0, state="observed", **kw):
    return dict(source=name, tenant="alpha", feature=feature, epoch=7,
                start=100, end=160, state=state, value=value) | kw


class Spy:
    def __init__(self):
        self.calls = []
    def predict(self, values):
        self.calls.append(values)
        return "normal", 0.0


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.e = EvidenceEvaluator("alpha", [
            source("a", ["host-a", "admin-a"]),
            source("b", ["host-b", "admin-b"]),
            source("c", ["host-c", "admin-a"]),
            source("d", ["host-d", "admin-d"]),
            source("limited", ["limited"], ["auth_failures"]),
        ])
        self.spy = Spy()

    def evaluate(self, rows, **kw):
        ctx = dict(epoch=7, start=100, end=160, now=161,
                   compromised=[], model=self.spy) | kw
        return self.e.evaluate(rows, **ctx)

    def full(self, value=0):
        return [row(s, f, value) for f in FEATURES for s in ("a", "b")]

    def test_observed_zero_is_not_missing(self):
        x = self.evaluate(self.full())
        self.assertEqual((x["disposition"], x["label"]), ("classified", "normal"))
        self.assertEqual(self.spy.calls, [(0, 0, 0, 0)])
        self.assertEqual(x["authority"], "advisory_only")
        self.assertEqual(x["proposal"], "no_change")

    def test_missing_and_unknown_never_imputed(self):
        x = self.evaluate([row("a", FEATURES[0], 3),
                           row("b", FEATURES[0], 3),
                           row("a", FEATURES[1], None, "unknown")])
        self.assertEqual([x["features"][f]["status"] for f in FEATURES],
                         ["corroborated", "unknown", "unobserved", "unobserved"])
        self.assertIsNone(x["label"])
        self.assertEqual(self.spy.calls, [])

    def test_shared_administration_not_independent(self):
        x = self.evaluate([row(s, FEATURES[0], 2) for s in ("a", "c")])
        self.assertEqual(x["features"][FEATURES[0]]["status"], "uncorroborated")

    def test_conflict_no_majority_override(self):
        rows = self.full() + [row("d", FEATURES[0], 3)]
        x = self.evaluate(rows)
        self.assertEqual(x["features"][FEATURES[0]]["status"], "conflict")
        self.assertEqual(x["disposition"], "abstain")
        self.assertEqual(self.spy.calls, [])

    def test_quarantine_and_surviving_corroboration(self):
        x = self.evaluate(self.full(), compromised=["admin-a"])
        self.assertEqual(x["corroborated"], 0)
        self.assertEqual(x["features"][FEATURES[0]]["quarantined"], 1)
        y = self.evaluate([row("a", FEATURES[0], 3)], compromised=["admin-a"])
        self.assertEqual(y["features"][FEATURES[0]]["status"], "compromised")
        z = self.evaluate(self.full() + [row("d", f) for f in FEATURES],
                          compromised=["admin-a"])
        self.assertEqual(z["disposition"], "classified")

    def test_quarantined_outlier_excluded_but_counted(self):
        rows = self.full() + [row("d", FEATURES[0], 3)]
        x = self.evaluate(rows, compromised=["admin-d"])
        self.assertEqual(x["disposition"], "classified")
        self.assertEqual(x["features"][FEATURES[0]]["quarantined"], 1)

    def test_reject_duplicate_scope_replay_and_malformed(self):
        f = FEATURES[0]
        bad = [
            [row("a", f), row("a", f)],
            [row("a", f, tenant="beta")],
            [row("foreign", f)],
            [row("limited", FEATURES[1])],
            [row("a", f, epoch=6)],
            [row("a", f, start=99)],
            [row("a", f, value=True)],
            [row("a", f, value=4)],
            [row("a", f, value=0, state="unknown")],
            [row("a", f, state="compromised")],
            [row("a", f, domains=["pretend-independent"])],
        ]
        for batch in bad:
            with self.subTest(batch=batch), self.assertRaises(Invalid):
                self.evaluate(batch)
        with self.assertRaises(Invalid):
            self.evaluate([], now=461)
        with self.assertRaises(Invalid):
            self.evaluate([], now=159)
        self.assertEqual(self.spy.calls, [])

    def test_registry_requires_domains_and_copies_input(self):
        with self.assertRaises(Invalid):
            EvidenceEvaluator("alpha", [source("x", [])])
        registry = [source("a", ["same"]), source("b", ["same"])]
        e = EvidenceEvaluator("alpha", registry)
        registry[1]["domains"][:] = ["different"]
        x = e.evaluate([row("a", FEATURES[0]), row("b", FEATURES[0])],
                       epoch=7, start=100, end=160, now=161,
                       compromised=[], model=self.spy)
        self.assertEqual(x["features"][FEATURES[0]]["status"], "uncorroborated")

    def test_exhaustive_six_state_matrix(self):
        states = ("unobserved", "unknown", "uncorroborated", "corroborated",
                  "conflict", "compromised")
        cases = 0
        for combo in itertools.product(states, repeat=4):
            rows = []
            for feature, state in zip(FEATURES, combo):
                if state == "unknown":
                    rows.append(row("b", feature, None, "unknown"))
                if state == "uncorroborated":
                    rows.append(row("b", feature))
                if state == "corroborated":
                    rows.extend([row("b", feature), row("d", feature)])
                if state == "conflict":
                    rows.extend([row("b", feature), row("d", feature, 3)])
                if state == "compromised":
                    rows.append(row("a", feature))
            x = self.evaluate(rows, compromised=["admin-a"])
            self.assertEqual(tuple(x["features"][f]["status"] for f in FEATURES), combo)
            ready = combo == ("corroborated",) * 4
            self.assertEqual(x["disposition"], "classified" if ready else "abstain")
            self.assertEqual(x["label"], "normal" if ready else None)
            self.assertEqual(x["proposal"], "no_change")
            self.assertEqual(x["authority"], "advisory_only")
            cases += 1
        self.assertEqual(cases, 1296)
        self.assertEqual(self.spy.calls, [(0, 0, 0, 0)])

    def test_existing_model_integration(self):
        model = Classifier(dataset("train"))
        x = self.evaluate(self.full(), model=model)
        self.assertEqual(x["label"], model.predict((0, 0, 0, 0))[0])
        self.assertEqual(x["proposal"], "no_change")
