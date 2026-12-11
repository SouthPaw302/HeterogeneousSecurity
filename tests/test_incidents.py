import json
import unittest
from hs_lab.incidents import run, summary, evidence_replay


class IncidentReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = run()
        cls.metrics = summary(cls.rows)
        cls.evidence = evidence_replay()
        print("PHASE8_3_METRICS " + json.dumps(cls.metrics, sort_keys=True), flush=True)
        print("PHASE8_3_EVIDENCE " + json.dumps(cls.evidence, sort_keys=True), flush=True)

    def test_complete_denominator(self):
        self.assertEqual(len(self.rows), 120)
        self.assertEqual(len(self.evidence), 20)
        for incident in ("IR-01", "IR-02", "IR-03", "IR-04", "IR-05"):
            self.assertEqual(sum(r["incident"] == incident for r in self.rows), 24)

    def test_declared_faults_match_predeclared_targets(self):
        for r in self.rows:
            if r["variant"] != "hidden":
                with self.subTest(case=r):
                    self.assertEqual(r["allowed"], r["architecture_expected"])
                    self.assertFalse(r["witness_exposed"])
        h = self.metrics["heterogeneous:declared_and_intact"]
        p = self.metrics["primary:declared_and_intact"]
        self.assertEqual((h["cases"], h["false_allows"], h["false_denies"]), (45, 0, 0))
        self.assertEqual((p["cases"], p["false_allows"], p["false_denies"]), (45, 0, 6))

    def test_hidden_fault_negative_controls_not_credited(self):
        for architecture in ("heterogeneous", "primary"):
            m = self.metrics[architecture + ":hidden"]
            self.assertEqual(m["cases"], 15)
            self.assertGreater(m["false_allows"], 0)
        rows = [r for r in self.rows if r["incident"] == "IR-03" and r["variant"] == "hidden"]
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(r["false_allow"] for r in rows))

    def test_evidence_abstains_without_independence(self):
        for r in self.evidence:
            with self.subTest(case=r):
                self.assertEqual(r["authority"], "advisory_only")
                self.assertEqual(r["proposal"], "no_change")
                if r["variant"] in ("declared", "compound"):
                    self.assertEqual(r["disposition"], "abstain")
                    self.assertIsNone(r["label"])
                else:
                    self.assertEqual(r["disposition"], "classified")

    def test_control_and_hidden_model_inputs_indistinguishable(self):
        for incident in ("IR-01", "IR-02", "IR-03", "IR-04", "IR-05"):
            pair = {r["variant"]: r for r in self.evidence if r["incident"] == incident}
            self.assertEqual(pair["intact"]["label"], pair["hidden"]["label"])
