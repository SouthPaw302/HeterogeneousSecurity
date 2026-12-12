import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from hs_fabric.benchmark import jobs
from hs_fabric.coordinator import LOCAL
from hs_fabric.resources import MIB, capture
from hs_fabric.scheduler import schedule
from hs_fabric.ledger import RunLedger
from hs_fabric.receipts import execute_signed
from hs_kernel.kernel import Invalid

class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.jobs=jobs("a"*40,"resource-run")
        self.assign={"inline":"pool","child":"pool"}
        self.sample=dict(pool="pool",run="resource-run",revision="a"*40,measured=100,
                         cpu_millis=2000,ram_bytes=1024*MIB,disk_bytes=1024*MIB,status="measured")

    def schedule(self, samples=None, **kw):
        return schedule(self.jobs,LOCAL,self.assign,[self.sample] if samples is None else samples,
                        **(dict(now=100,deadline=160)|kw))

    def test_two_workers_shared_capacity(self):
        p=self.schedule()
        self.assertEqual(len(p["selected"]),24)
        self.assertEqual(len(p["waves"]),12)
        for wave in p["waves"]:
            self.assertEqual(len(wave),2)
            self.assertEqual(len({k.split("-")[0] for k in wave}),2)

    def test_shared_cpu_not_double_counted(self):
        p=self.schedule([self.sample|{"cpu_millis":1000}])
        self.assertEqual(len(p["selected"]),12)
        self.assertTrue(all(len(w)==1 for w in p["waves"]))
        self.assertEqual(len(p["deferred"]),12)

    def test_memory_and_disk_reserves(self):
        for sample in (self.sample|{"ram_bytes":300*MIB},self.sample|{"disk_bytes":70*MIB}):
            p=self.schedule([sample])
            self.assertEqual(len(p["selected"]),0)
            self.assertTrue(all(x["reason"]=="insufficient_capacity" for x in p["deferred"]))

    def test_unknown_missing_stale_measurements(self):
        unknown=self.sample|dict(status="unknown",cpu_millis=None,ram_bytes=None,disk_bytes=None)
        for samples in ([],[unknown],[self.sample|{"measured":69}]):
            p=self.schedule(samples)
            self.assertEqual(len(p["deferred"]),24)
            self.assertTrue(all(x["reason"]=="unverified_capacity" for x in p["deferred"]))

    def test_deadline_and_budget(self):
        p=self.schedule(deadline=105,budget=15)
        self.assertEqual(len(p["selected"]),2)
        self.assertEqual(sum(x["reason"]=="job_budget" for x in p["deferred"]),9)
        self.assertEqual(sum(x["reason"]=="deadline_budget" for x in p["deferred"]),13)
        self.assertEqual(p["planned"],24)

    def test_foreign_duplicate_future_measurements(self):
        for samples in ([self.sample,self.sample],[self.sample|{"run":"foreign"}],
                        [self.sample|{"revision":"b"*40}],[self.sample|{"measured":101}],
                        [self.sample|{"pool":"foreign"}],[self.sample|{"cpu_millis":True}]):
            with self.assertRaises(Invalid):
                self.schedule(samples)

    def test_real_capture_and_unknown_fallback(self):
        with tempfile.TemporaryDirectory() as d:
            observed=capture("pool","resource-run","a"*40,d)
            self.assertIn(observed["status"],("measured","unknown"))
            self.assertLessEqual(abs(observed["measured"]-int(time.time())),5)
            with patch("hs_fabric.resources._linux",side_effect=ValueError("unsupported")):
                unknown=capture("pool","resource-run","a"*40,d)
            self.assertEqual(unknown["status"],"unknown")
            self.assertIsNone(unknown["cpu_millis"])

    def test_separate_declared_pools(self):
        self.assign["child"]="other"
        p=self.schedule([self.sample|{"cpu_millis":1000},
                         self.sample|{"pool":"other","cpu_millis":1000}])
        self.assertEqual(len(p["selected"]),24)
        self.assertFalse(p["independent_authority"])

    def test_durable_selected_nonprefix_and_zero_admission(self):
        keys={"inline":ed25519.Ed25519PrivateKey.generate(),"child":mldsa.MLDSA44PrivateKey.generate()}
        alg={"inline":"ed25519","child":"ml-dsa-44"}
        reg=[dict(id=w,provider="local",domains=["host"],algorithm=alg[w],
                  public_key=k.public_key().public_bytes_raw()) for w,k in keys.items()]
        p=self.schedule(deadline=105)
        with tempfile.TemporaryDirectory() as d:
            l=RunLedger(Path(d)/"runs.sqlite","lab",1,reg,create=True)
            try:
                leases=l.admit(self.jobs,now=100,deadline=105,selected_ids=p["selected"])
                self.assertEqual({x["job"]["id"] for x in leases},set(p["selected"]))
                receipts=[execute_signed("lab",1,alg[x["job"]["worker"]],x,
                                         keys[x["job"]["worker"]]) for x in leases]
                snap=l.ingest("resource-run",receipts,now=101)
                self.assertEqual((snap["planned"],snap["accepted"]),(24,2))
                self.assertEqual(sum(s["status"]=="deferred" for s in snap["slots"]),22)
                empty=[j|{"run":"empty"} for j in self.jobs]
                self.assertEqual(l.admit(empty,now=101,deadline=106,selected_ids=[]),[])
                self.assertEqual(l.finalize("empty",now=101)["planned"],24)
                foreign=[j|{"run":"foreign"} for j in self.jobs]
                with self.assertRaises(Invalid):
                    l.admit(foreign,now=101,deadline=106,selected_ids=["not-a-job"])
            finally:
                l.close()
