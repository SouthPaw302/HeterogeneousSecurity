import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from hs_crypto.adapters import b64
from hs_fabric.benchmark import jobs
from hs_fabric.ledger import RunLedger
from hs_fabric.receipts import execute_signed, sign_receipt, WorkerKeys
from hs_kernel.kernel import Invalid


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "runs.sqlite"
        self.keys = {"inline": mldsa.MLDSA44PrivateKey.generate(),
                     "child": ed25519.Ed25519PrivateKey.generate()}
        self.algs = {"inline": "ml-dsa-44", "child": "ed25519"}
        self.registry = [dict(id=w, provider="local", domains=["host","admin","source"],
                              algorithm=self.algs[w], public_key=k.public_key().public_bytes_raw())
                         for w,k in self.keys.items()]
        self.store = self.open(create=True)
        self.addCleanup(lambda: self.store.close())
        self.jobs = jobs("a"*40, "run-one")
        self.assigned = self.store.admit(self.jobs, now=100, deadline=160)

    def open(self, **kw):
        return RunLedger(self.path, "lab", 1, self.registry, **kw)

    def signed(self, l, **kw):
        w = l["job"]["worker"]
        return execute_signed(kw.get("audience","lab"), kw.get("generation",1),
                              self.algs[w], l, self.keys[kw.get("signer",w)])

    def ingest(self, receipts, now=101):
        return self.store.ingest("run-one", receipts, now=now)

    def test_real_mixed_family_worker_receipts(self):
        rows = [self.signed(l) for l in self.assigned]
        x = self.ingest(rows)
        self.assertEqual((x["planned"],x["accepted"],x["complete"]), (24,24,True))
        self.assertFalse(x["independent_authority"])
        self.assertFalse(x["deployment_authorized"])
        self.assertEqual(self.store.receipt("run-one",self.jobs[0]["id"]), rows[0])
        self.assertTrue(self.store.finalize("run-one",now=102)["closed"])

    def test_child_signs_actual_computation(self):
        l = next(l for l in self.assigned if l["job"]["worker"] == "child")
        # Ephemeral test key provisioned via local stdin; no production secret.
        program = ("import json,sys,base64; "
                   "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; "
                   "from hs_fabric.receipts import execute_signed; "
                   "x=json.load(sys.stdin); "
                   "k=Ed25519PrivateKey.from_private_bytes(base64.b64decode(x['key'])); "
                   "print(json.dumps(execute_signed('lab',1,'ed25519',x['lease'],k)))")
        p = subprocess.run([sys.executable,"-c",program], input=json.dumps(
            dict(key=b64(self.keys["child"].private_bytes_raw()),lease=l)),
            text=True,capture_output=True,check=True,timeout=10)
        self.assertEqual(self.ingest([json.loads(p.stdout)])["accepted"],1)

    def test_signed_tamper_and_wrong_scope(self):
        l = self.assigned[0]
        r = self.signed(l)
        for changed in (r | {"algorithm":"ed25519"},
                        r | {"signature":"bad"},
                        r | {"body":r["body"] | {"allowed":not r["body"]["allowed"]}},
                        r | {"body":r["body"] | {"lease":l | {"deadline":159}}},
                        self.signed(l,audience="other"), self.signed(l,generation=2)):
            with self.assertRaises(Invalid):
                self.ingest([changed])
        self.assertEqual(self.ingest([r])["accepted"],1)

    def test_valid_signature_wrong_answer_rejected(self):
        l = self.assigned[0]
        r = self.signed(l)
        b = r["body"] | {"allowed":not r["body"]["allowed"]}
        bad = sign_receipt("lab",1,"ml-dsa-44",b,self.keys["inline"])
        x = self.ingest([bad])
        self.assertEqual(x["slots"][0]["status"],"rejected")
        self.assertEqual(x["accepted"],0)
        with self.assertRaises(Invalid):
            self.ingest([r])

    def test_valid_signed_foreign_assignment_rejected(self):
        l = self.assigned[0]
        for j in (l["job"] | {"run":"other"}, l["job"] | {"revision":"b"*40},
                  l["job"] | {"id":"unknown"}, l["job"] | {"mask":3},
                  l["job"] | {"worker":"child"}):
            with self.assertRaises(Invalid):
                self.ingest([self.signed(l | {"job":j})])
        self.assertEqual(self.store.snapshot("run-one")["accepted"],0)

    def test_restart_replay_and_run_id_reuse(self):
        r = self.signed(self.assigned[0])
        self.ingest([r])
        self.store.close()
        self.store = self.open()
        self.assertEqual(self.store.snapshot("run-one")["accepted"],1)
        self.assertEqual(self.store.receipt("run-one",self.jobs[0]["id"]),r)
        with self.assertRaisesRegex(Invalid,"receipt_replay"):
            self.ingest([r])
        with self.assertRaisesRegex(Invalid,"run_replay"):
            self.store.admit(self.jobs,now=102,deadline=160)

    def test_atomic_duplicate_batch(self):
        a,b = [self.signed(l) for l in self.assigned[:2]]
        self.ingest([a])
        with self.assertRaises(Invalid):
            self.ingest([b,a],now=110)
        self.assertEqual(self.ingest([b],now=102)["accepted"],2)

    def test_duplicate_in_same_batch(self):
        a = self.signed(self.assigned[0])
        with self.assertRaises(Invalid):
            self.ingest([a,a])
        self.assertEqual(self.ingest([a])["accepted"],1)

    def test_expiry_finalize_preserves_missing(self):
        a = self.signed(self.assigned[0])
        with self.assertRaisesRegex(Invalid,"run_pending"):
            self.store.finalize("run-one",now=101)
        with self.assertRaisesRegex(Invalid,"lease_expired"):
            self.ingest([a],now=160)
        x = self.store.finalize("run-one",now=160)
        self.assertEqual((x["planned"],x["accepted"]), (24,0))
        self.assertTrue(all(s["status"]=="missing" for s in x["slots"]))
        with self.assertRaises(Invalid):
            self.ingest([a],now=161)

    def test_budget_deferred_slots_cannot_accept(self):
        batch = [j | {"run":"run-two"} for j in self.jobs]
        leases = self.store.admit(batch,now=101,deadline=161,budget=1)
        self.assertEqual(len(leases),1)
        l = dict(job=batch[1],issued=101,deadline=161)
        with self.assertRaises(Invalid):
            self.store.ingest("run-two",[self.signed(l)],now=102)
        x = self.store.ingest("run-two",[self.signed(leases[0])],now=102)
        self.assertEqual(sum(s["status"]=="deferred" for s in x["slots"]),23)

    def test_clock_rollback(self):
        self.ingest([self.signed(self.assigned[0])],now=110)
        with self.assertRaisesRegex(Invalid,"clock_rollback"):
            self.ingest([self.signed(self.assigned[1])],now=109)

    def test_registry_replacement_missing_and_key_reuse(self):
        with self.assertRaises(Invalid):
            RunLedger(self.path,"lab",2,self.registry)
        with self.assertRaises(Invalid):
            RunLedger(self.path,"lab",1,[self.registry[0]|{"domains":["changed"]},self.registry[1]])
        with self.assertRaises(Invalid):
            RunLedger(Path(self.tmp.name)/"missing","lab",1,self.registry)
        with self.assertRaises(Invalid):
            WorkerKeys("lab",1,[self.registry[0],self.registry[0]|{"id":"another"}])
        with self.assertRaises(FileExistsError):
            self.open(create=True)

    def test_concurrent_duplicate_receipt(self):
        r = self.signed(self.assigned[0])
        barrier = threading.Barrier(2)
        def submit():
            store = self.open()
            try:
                barrier.wait(timeout=10)
                try:
                    store.ingest("run-one",[r],now=101)
                    return "accepted"
                except Invalid as e:
                    return str(e)
            finally:
                store.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            f = [pool.submit(submit) for _ in range(2)]
            self.assertCountEqual([x.result(timeout=15) for x in f],
                                  ["accepted","receipt_replay_or_not_admitted"])

    def test_uncommitted_process_exit(self):
        program = ("import sqlite3,sys,os; "
                   "d=sqlite3.connect(sys.argv[1],isolation_level=None); "
                   "d.execute('BEGIN IMMEDIATE'); "
                   "d.execute(\"UPDATE slots SET status='accepted' WHERE run='run-one'\"); "
                   "os._exit(23)")
        p = subprocess.run([sys.executable,"-c",program,str(self.path)],timeout=10)
        self.assertEqual(p.returncode,23)
        self.assertEqual(self.store.snapshot("run-one")["accepted"],0)
        self.assertEqual(self.ingest([self.signed(self.assigned[0])])["accepted"],1)
