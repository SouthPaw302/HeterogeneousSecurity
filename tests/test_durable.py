import copy
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from hs_kernel.kernel import Invalid
from hs_intelligence.durable import DurableIngestion, sign_sequenced
from hs_intelligence.ingestion import sign_report
from hs_intelligence.telemetry import FEATURES


class Spy:
    def __init__(self):
        self.calls = 0
    def predict(self, values):
        self.calls += 1
        return "normal", 0


class DurableTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "state.sqlite"
        self.keys = {"a": ed25519.Ed25519PrivateKey.generate(),
                     "b": mldsa.MLDSA44PrivateKey.generate()}
        self.alg = {"a": "ed25519", "b": "ml-dsa-44"}
        self.registry = [dict(source=s, features=list(FEATURES), domains=["admin-" + s],
                              algorithm=self.alg[s], public_key=k.public_key().public_bytes_raw())
                         for s, k in self.keys.items()]
        self.store = self.open(create=True)
        self.addCleanup(lambda: self.store.close())
        self.model = Spy()

    def open(self, **kw):
        return DurableIngestion(self.path, "lab-one", "alpha", 9, self.registry, **kw)

    def item(self, s="a", f=FEATURES[0], seq=1, start=100, end=160, epoch=0):
        row = dict(source=s, tenant="alpha", feature=f, epoch=epoch,
                   start=start, end=end, state="observed", value=0)
        return sign_sequenced("lab-one", 9, self.alg[s], seq, row, self.keys[s])

    def full(self, **kw):
        return [self.item(s, f, **kw) for s in self.keys for f in FEATURES]

    def evaluate(self, batch, start=100, end=160, now=161, model=None):
        return self.store.evaluate(batch, start=start, end=end, now=now,
                                   model=self.model if model is None else model)

    def test_mixed_family_and_exact_replay(self):
        batch = self.full()
        x = self.evaluate(batch)
        self.assertEqual(x["disposition"], "classified")
        self.assertTrue(x["durable_acceptance"])
        with self.assertRaisesRegex(Invalid, "sequence_replay"):
            self.evaluate(batch)
        self.assertEqual(self.model.calls, 1)

    def test_restart_retains_stream_and_clock(self):
        batch = self.full()
        self.evaluate(batch)
        self.store.close()
        self.store = self.open()
        self.assertEqual(self.store.snapshot()["clock"], 161)
        with self.assertRaisesRegex(Invalid, "sequence_replay"):
            self.evaluate(batch)
        x = self.evaluate(self.full(seq=2, start=160, end=220),
                          start=160, end=220, now=221)
        self.assertEqual(x["disposition"], "classified")

    def test_signed_sequence_tamper_and_old_protocol(self):
        entry = self.item()
        with self.assertRaises(Invalid):
            self.evaluate([entry | {"sequence": 2}])
        with self.assertRaises(Invalid):
            self.evaluate([entry | {"sequence": True}])
        v1 = sign_report("lab-one", 9, "ed25519", entry["report"], self.keys["a"])
        with self.assertRaises(Invalid):
            self.evaluate([v1 | {"sequence": 1}])
        self.evaluate([entry])

    def test_new_sequence_cannot_replay_historical_window(self):
        self.evaluate([self.item()])
        with self.assertRaisesRegex(Invalid, "historical_window"):
            self.evaluate([self.item(seq=2)])
        self.evaluate([self.item(seq=2, start=160, end=220)], start=160, end=220, now=221)

    def test_atomic_batch_on_late_replay(self):
        a = self.item()
        b = self.item(s="b")
        self.evaluate([a])
        with self.assertRaisesRegex(Invalid, "sequence_replay"):
            self.evaluate([b, a], now=165)
        self.assertEqual(self.store.snapshot()["clock"], 161)
        self.evaluate([b])
        self.assertEqual(self.model.calls, 0)

    def test_bad_signature_does_not_consume_good_report(self):
        a, b = self.item(), self.item(s="b")
        with self.assertRaises(Invalid):
            self.evaluate([a, b | {"signature": "bad"}])
        self.evaluate([a, b])

    def test_clock_rollback_and_stale_window(self):
        self.evaluate([self.item()], now=170)
        with self.assertRaisesRegex(Invalid, "clock_rollback"):
            self.evaluate([self.item(s="b")], now=169)
        with self.assertRaisesRegex(Invalid, "expired_window"):
            self.evaluate([self.item(s="b")], now=461)

    def test_quarantine_persists_and_invalidates_epoch(self):
        self.assertEqual(self.store.quarantine("crypto:classical_ec", now=170), 1)
        self.store.close()
        self.store = self.open(epoch_floor=1)
        self.assertEqual(self.store.snapshot()["quarantine"], ["crypto:classical_ec"])
        with self.assertRaises(Invalid):
            self.evaluate(self.full(), now=171)
        x = self.evaluate(self.full(epoch=1, start=170, end=230),
                          start=170, end=230, now=231)
        self.assertEqual(x["disposition"], "abstain")
        self.assertEqual(sum(v["quarantined"] for v in x["features"].values()), 4)
        self.assertEqual(self.model.calls, 0)

    def test_sequence_survives_epoch_change(self):
        self.evaluate([self.item()])
        self.store.quarantine("unrelated", now=170)
        with self.assertRaisesRegex(Invalid, "sequence_replay"):
            self.evaluate([self.item(epoch=1, start=170, end=230)],
                          start=170, end=230, now=231)
        self.evaluate([self.item(seq=2, epoch=1, start=170, end=230)],
                      start=170, end=230, now=231)

    def test_registry_replacement_and_epoch_floor(self):
        with self.assertRaisesRegex(Invalid, "epoch_rollback"):
            self.open(epoch_floor=1)
        registry = copy.deepcopy(self.registry)
        registry[0]["domains"] = ["changed"]
        with self.assertRaisesRegex(Invalid, "registry_replacement"):
            DurableIngestion(self.path, "lab-one", "alpha", 9, registry)
        with self.assertRaises(Invalid):
            DurableIngestion(self.path, "lab-one", "alpha", 10, self.registry)
        with self.assertRaises(FileExistsError):
            self.open(create=True)
        reopened = self.open()
        reopened.close()

    def test_missing_ledger_not_silently_created(self):
        path = Path(self.temp.name) / "missing.sqlite"
        with self.assertRaisesRegex(Invalid, "ledger_missing"):
            DurableIngestion(path, "lab-one", "alpha", 9, self.registry)
        self.assertFalse(path.exists())

    def test_concurrent_replay_one_winner(self):
        batch = self.full()
        barrier = threading.Barrier(2)
        def worker():
            store = self.open()
            model = Spy()
            try:
                barrier.wait(timeout=10)
                try:
                    store.evaluate(batch, start=100, end=160, now=161, model=model)
                    return "accepted", model.calls
                except Invalid as e:
                    return str(e), model.calls
            finally:
                store.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: worker(), range(2)))
        self.assertCountEqual(results, [("accepted", 1), ("sequence_replay", 0)])

    def test_uncommitted_process_exit_rolls_back(self):
        # Direct SQLite crash injection: abrupt process death before commit.
        program = ("import sqlite3,sys,os; "
                   "db=sqlite3.connect(sys.argv[1],isolation_level=None); "
                   "db.execute('BEGIN IMMEDIATE'); "
                   "db.execute(\"INSERT INTO stream VALUES('a','auth_failures',99,999)\"); "
                   "db.execute('UPDATE meta SET clock=999 WHERE id=1'); os._exit(23)")
        p = subprocess.run([sys.executable, "-c", program, str(self.path)], timeout=10)
        self.assertEqual(p.returncode, 23)
        self.assertEqual(self.store.snapshot()["clock"], 0)
        self.evaluate([self.item()])

    def test_model_failure_consumes_committed_evidence(self):
        class Broken:
            def predict(self, values):
                raise RuntimeError("model failed")
        batch = self.full()
        with self.assertRaisesRegex(RuntimeError, "model failed"):
            self.evaluate(batch, model=Broken())
        with self.assertRaisesRegex(Invalid, "sequence_replay"):
            self.evaluate(batch)
        self.assertEqual(self.model.calls, 0)
