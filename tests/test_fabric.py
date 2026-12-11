import unittest
from unittest.mock import patch
import subprocess
from hs_fabric.benchmark import jobs
from hs_fabric.coordinator import run, registry, reconcile, LOCAL
from hs_fabric.worker import execute
from hs_kernel.kernel import Invalid

class FabricTests(unittest.TestCase):
    def setUp(self):
        self.jobs = jobs("a"*40, "test-run")
        self.workers = registry(LOCAL)

    def test_real_inline_and_subprocess(self):
        x = run(self.jobs)
        self.assertEqual((x["accepted"], x["planned"], x["complete"]), (24,24,True))
        self.assertFalse(x["independent_authority"])
        self.assertEqual(x["declared_disjoint_pairs"], [])

    def test_budget_preserves_denominator(self):
        x = run(self.jobs, budget=1)
        self.assertEqual((x["planned"], x["accepted"]), (24,1))
        self.assertEqual(sum(s["status"]=="deferred" for s in x["slots"]), 23)

    def test_provider_loss(self):
        x = run(self.jobs, unavailable=["local"])
        self.assertEqual((x["planned"], x["accepted"]), (24,0))
        self.assertTrue(all(s["status"]=="unavailable" for s in x["slots"]))

    def test_partial_provider_loss_simulated(self):
        workers = [LOCAL[0]|{"provider":"a"}, LOCAL[1]|{"provider":"b"}]
        x = run(self.jobs, worker_rows=workers, unavailable=["a"])
        self.assertEqual((x["planned"],x["accepted"]), (24,12))
        self.assertFalse(x["complete"])

    def test_duplicate_foreign_stale_receipt(self):
        j=self.jobs[0]; r=execute(j)
        for rows in ([r,r], [execute(j|{"id":"foreign"})],
                     [execute(j|{"run":"old-run"})],
                     [execute(j|{"revision":"b"*40})],
                     [execute(j|{"worker":"child"})]):
            with self.assertRaises(Invalid):
                reconcile([j], rows, self.workers)

    def test_wrong_result_and_missing(self):
        j,k=self.jobs[:2]; r=execute(j); r["allowed"]=not r["allowed"]
        x=reconcile([j,k],[r],self.workers)
        self.assertEqual([s["status"] for s in x["slots"]],["rejected","missing"])

    def test_timeout(self):
        j=next(j for j in self.jobs if j["worker"]=="child")
        with patch("hs_fabric.coordinator.subprocess_execute",side_effect=subprocess.TimeoutExpired("fixed",1)):
            x=run([j])
        self.assertEqual(x["slots"][0]["status"],"timed_out")

    def test_failure(self):
        j=next(j for j in self.jobs if j["worker"]=="child")
        with patch("hs_fabric.coordinator.subprocess_execute",side_effect=OSError("unavailable")):
            x=run([j])
        self.assertEqual(x["slots"][0]["status"],"failed")

    def test_malformed_and_unbounded_jobs(self):
        j=self.jobs[0]
        for bad in (j|{"command":"arbitrary"},j|{"mask":True},j|{"mask":4096},j|{"worker":"unknown"}):
            with self.assertRaises(Invalid):
                run([bad])
        with self.assertRaises(Invalid):
            run([j,j])
        with self.assertRaises(Invalid):
            run([j],parallel=5)

    def test_domain_accounting_not_provider_count(self):
        workers=registry([LOCAL[0]|{"provider":"a"},LOCAL[1]|{"provider":"b"}])
        x=reconcile(self.jobs,[execute(j) for j in self.jobs],workers)
        self.assertEqual(x["declared_disjoint_pairs"],[])
        self.assertFalse(x["deployment_authorized"])

    def test_unknown_domains_not_admitted(self):
        with self.assertRaises(Invalid):
            registry([LOCAL[0]|{"domains":[]}])

    def test_mixed_run_not_admitted(self):
        with self.assertRaises(Invalid):
            run([self.jobs[0],self.jobs[1]|{"run":"foreign"}])
