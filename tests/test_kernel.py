import copy
import itertools
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from hs_kernel.kernel import Policy, State, Invalid, canonical
from hs_kernel.fixtures import policy, req, evidence, NOW

class KernelTests(unittest.TestCase):
    def setUp(self):
        self.raw=policy()
        self.p=Policy(self.raw)
        self.q=req()
        self.ev=evidence(self.raw,self.q)

    def decide(self, failed=(), q=None, ev=None, now=NOW):
        return self.p.evaluate(self.q if q is None else q,self.ev if ev is None else ev,failed,now,0)

    def test_baseline(self):
        self.assertTrue(self.decide()["allowed"])
    def test_single_cipher_failure(self):
        self.assertTrue(self.decide(["cipher"])["allowed"])
        self.assertIn("tls",self.decide(["cipher"])["disabled"])
    def test_no_confidentiality(self):
        self.assertFalse(self.decide(["cipher","pad_custody"])["allowed"])
        self.assertIn("confidentiality",self.decide(["cipher","pad_custody"])["unmet"])
    def test_public_operation_survives(self):
        q=req(resource="public")
        self.assertTrue(self.decide(["cipher","pad_custody"],q,evidence(self.raw,q))["allowed"])
    def test_auth_failure(self):
        self.assertFalse(self.decide(["public_key","physical_root"])["allowed"])
    def test_correlated_quorum(self):
        self.assertFalse(self.decide(["admin_b"])["allowed"])
    def test_shared_issuer_disabled(self):
        self.assertFalse(self.decide(["issuer_approve_b"])["allowed"])
    def test_missing_evidence(self):
        self.assertFalse(self.decide(ev=[])["allowed"])
    def test_duplicate_or_conflict(self):
        e=next(x for x in self.ev if x["mechanism"]=="approve_b")
        self.assertFalse(self.decide(ev=self.ev+[e|{"id":"other","status":"fail"}])["allowed"])
        self.assertFalse(self.decide(ev=self.ev+[e])["allowed"])
    def test_unknown_source(self):
        self.assertFalse(self.decide(ev=[self.ev[0]|{"issuer":"fake"}])["allowed"])
    def test_stale_and_future_observations(self):
        for t in (NOW-61,NOW+1):
            ev=[e|{"observed":t} if e["mechanism"]=="fresh" else e for e in self.ev]
            self.assertFalse(self.decide(ev=ev)["allowed"])
    def test_scope_binding_and_parameter_change(self):
        for q in (self.q|{"tenant":"other"}, self.q|{"params":{"target":"other"}},self.q|{"nonce":"new"}):
            self.assertFalse(self.decide(q=q)["allowed"])
    def test_unknown_request_fields(self):
        self.assertFalse(self.decide(q=self.q|{"requirements":[]})["allowed"])
    def test_epoch_and_expiry(self):
        self.assertFalse(self.decide(q=self.q|{"epoch":1})["allowed"])
        self.assertFalse(self.decide(now=NOW+30)["allowed"])
        self.assertFalse(self.decide(q=self.q|{"expires":True})["allowed"])
    def test_unknown_failure(self):
        self.assertFalse(self.decide(["unknown"])["allowed"])
    def test_bad_policy(self):
        for change in ("cycle","unknown","duplicate","property","missing_domain","missing_auth","bad_threshold"):
            raw=copy.deepcopy(self.raw)
            if change=="cycle": raw["nodes"][0]["deps"]=["tls"]
            if change=="unknown": raw["nodes"][0]["deps"]=["unknown"]
            if change=="duplicate": raw["nodes"].append(raw["nodes"][0])
            if change=="property": raw["rules"][0]["requirements"][-1]["members"]=["tls"]
            if change=="missing_domain": raw["nodes"][0]["domains"]=[]
            if change=="missing_auth": raw["rules"][0]["requirements"].pop(0)
            if change=="bad_threshold": raw["rules"][0]["requirements"][0]["minimum"]=3
            with self.subTest(change=change),self.assertRaises(Invalid): Policy(raw)
    def test_order_deterministic(self):
        self.assertEqual(self.decide(),self.decide(ev=list(reversed(self.ev))))
    def test_monotonicity_exhaustive(self):
        roots=["cipher","pad_custody","public_key","physical_root","admin_a","admin_b","issuer_fresh"]
        verdict={}
        for mask in range(1<<len(roots)):
            failures=[r for i,r in enumerate(roots) if mask & (1<<i)]
            verdict[mask]=self.decide(failures)["allowed"]
        for mask,v in verdict.items():
            if not v:
                for i in range(len(roots)):
                    self.assertFalse(verdict[mask | (1<<i)])
    def test_storage_replay_and_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"s.db"
            s=State(path,self.p)
            self.assertTrue(s.reserve(self.q,self.ev,now=NOW)["allowed"])
            s.close()
            s=State(path,self.p)
            self.assertEqual(s.reserve(self.q,self.ev,now=NOW)["reason"],"replay")
            q=self.q|{"id":"second"}
            self.assertEqual(s.reserve(q,evidence(self.raw,q),now=NOW)["reason"],"replay")
            self.assertEqual(s.reserve(req("next"),evidence(self.raw,req("next")),now=NOW-1)["reason"],"clock_rollback")
            s.close()
    def test_concurrent_reservations(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"s.db"
            State(path,self.p).close()
            def run(_):
                s=State(path,self.p)
                try: return s.reserve(self.q,self.ev,now=NOW)["allowed"]
                finally: s.close()
            with ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(sum(pool.map(run,range(8))),1)
    def test_quarantine_recovery_and_revocation(self):
        with tempfile.TemporaryDirectory() as d:
            s=State(Path(d)/"s.db",self.p)
            self.assertEqual(s.quarantine("cipher",now=NOW),1)
            self.assertFalse(s.reserve(self.q,self.ev,now=NOW)["allowed"])
            q=req("release",1,actor="recovery",action="release",resource="cipher")
            ev=evidence(self.raw,q)
            self.assertFalse(s.reserve(q,[e for e in ev if e["mechanism"]!="health_check"],now=NOW)["allowed"])
            self.assertEqual(s.reserve(q,ev,now=NOW)["next_epoch"],2)
            self.assertNotIn("cipher",s.snapshot()[2])
            s.quarantine("cipher",now=NOW,permanent=True)
            s.quarantine("cipher",now=NOW)
            q=req("release2",4,actor="recovery",action="release",resource="cipher")
            self.assertFalse(s.reserve(q,evidence(self.raw,q),now=NOW)["allowed"])
            self.assertEqual(s.snapshot()[2]["cipher"],1)
            s.close()
    def test_policy_replacement(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"s.db"
            State(path,self.p).close()
            raw=copy.deepcopy(self.raw)
            raw["rules"].reverse()
            with self.assertRaises(Invalid): State(path,Policy(raw))

    def test_recovery_requires_observations_since_epoch(self):
        with tempfile.TemporaryDirectory() as d:
            s=State(Path(d)/"s.db",self.p)
            try:
                s.quarantine("cipher",now=NOW)
                q=req("recover",1,actor="recovery",action="release",resource="cipher")
                self.assertFalse(s.reserve(q,evidence(self.raw,q,NOW-1),now=NOW)["allowed"])
                self.assertTrue(s.reserve(q,evidence(self.raw,q,NOW),now=NOW)["allowed"])
            finally: s.close()

    def test_transitive_domain_overlap(self):
        raw=copy.deepcopy(self.raw)
        raw["nodes"].append(dict(id="shared_host",family="host",deps=[],domains=["shared_host"],properties=[],issuer=None))
        for n in raw["nodes"]:
            if n["id"] in ("admin_a","admin_b"): n["deps"].append("shared_host")
        p=Policy(raw)
        self.assertFalse(p.evaluate(self.q,evidence(raw,self.q),[],NOW,0)["allowed"])
        self.assertIn("approve_b",p.disabled(["shared_host"]))

    def test_evidence_cannot_self_assert_verified(self):
        self.assertFalse(self.decide(ev=[self.ev[0]|{"verified":True}])["allowed"])

    def test_health_evidence_not_substitutable(self):
        self.assertFalse(self.decide(ev=[e for e in self.ev if e["mechanism"] not in ("tls","alternate")])["allowed"])
