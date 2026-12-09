import copy
import unittest
from hs_kernel.kernel import Policy
from hs_lab.model import FAULTS, OPERATIONS, build, request, observations, faults, NOW
from hs_lab.oracle import expected
from hs_lab.experiment import run_shard,reconcile,digest,keys_for
from hs_lab.targeted import run,lifecycle

class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shards=[run_shard(i,"test-revision") for i in range(4)]

    def test_matrix_coverage(self):
        result=reconcile(self.shards,"test-revision")
        self.assertEqual(result["cases"],12288)
        self.assertTrue(result["accepted"])
        self.assertGreater(result["heterogeneous_allowed"],result["baseline_allowed"])

    def test_exact_partitions(self):
        keys=[set(keys_for(i)) for i in range(4)]
        self.assertTrue(all(len(k)==3072 for k in keys))
        self.assertEqual(len(set.union(*keys)),12288)

    def test_reject_missing_duplicate_foreign(self):
        for shards in (self.shards[:-1],self.shards[:3]+self.shards[:1]):
            with self.assertRaises(ValueError): reconcile(shards,"test-revision")
        with self.assertRaises(ValueError): reconcile(self.shards,"other")

    def test_reject_checksum(self):
        bad=copy.deepcopy(self.shards)
        bad[0]["rows"][0]["heterogeneous"]=False
        with self.assertRaises(ValueError): reconcile(bad,"test-revision")

    def test_reject_rehashed_duplicate(self):
        bad=copy.deepcopy(self.shards)
        bad[0]["rows"][-1]=bad[0]["rows"][0]
        bad[0]["rows_sha256"]=digest(bad[0]["rows"])
        with self.assertRaises(ValueError): reconcile(bad,"test-revision")

    def test_rehashed_wrong_decision_fails_oracle(self):
        bad=copy.deepcopy(self.shards)
        row=bad[0]["rows"][0]
        row.update(heterogeneous=False,reason="required_property_unavailable",unmet=["integrity"])
        bad[0]["rows_sha256"]=digest(bad[0]["rows"])
        out=reconcile(bad,"test-revision")
        self.assertFalse(out["accepted"])
        self.assertEqual(out["false_denies"],1)

    def test_single_switch_oracle(self):
        p=Policy(build())
        for mask in [0]+[1<<i for i in range(12)]:
            for op in OPERATIONS:
                q=request(op,mask)
                self.assertEqual(p.evaluate(q,observations(build(),q),faults(mask),NOW,0)["allowed"],expected(mask,op))

    def test_same_domain_not_two_approvals(self):
        p=Policy(build()); q=request("private_read")
        ev=[x for x in observations(build(),q) if x["mechanism"]!="approve_c"]
        self.assertFalse(p.evaluate(q,ev,[],NOW,0)["allowed"])
        self.assertIn("shared_admin",p.domains["approve_a"] & p.domains["approve_b"])

    def test_targeted(self):
        rows=run()
        self.assertTrue(all(r["pass_"] for r in rows))
        self.assertEqual(sum(r["kind"]=="known_unsafe_boundary" for r in rows),2)

    def test_lifecycle(self):
        self.assertTrue(all(r["pass_"] for r in lifecycle()))
