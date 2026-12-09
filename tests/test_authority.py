import copy
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from hs_kernel.kernel import State,Invalid
from hs_gateway.protocol import credentials,make_request,grant_envelope
from hs_gateway.demo import serving,post
from hs_crypto.adapters import generate
from hs_crypto.gateway import envelope
from hs_authority.protocol import DOMAINS,new_key,vote,validate_votes,receipt,verify_receipt
from hs_authority.policy import check_bundle
from hs_authority.gateway import AuthorityGateway
from hs_authority.services import Process,authority_worker,origin_worker,exchange,now

class VoteTests(unittest.TestCase):
    def setUp(self):
        pairs={a:new_key() for a in DOMAINS}
        self.private={a:p[0] for a,p in pairs.items()};self.public={a:p[1] for a,p in pairs.items()}
        self.t=now();self.q=make_request("alpha",0,self.t)
    def votes(self,*names):return [vote(self.q,a,self.private[a],self.t) for a in names]
    def check(self,votes,disabled=(),since=0):return validate_votes(self.q,votes,self.public,disabled,self.t,since)
    def test_two_custodies(self):
        self.assertEqual(self.check(self.votes("a","c")),["custody_ab","custody_c"])
        self.assertEqual(self.check(self.votes("c","d")),["custody_c","custody_d"])
    def test_same_custody_and_duplicate(self):
        for v in (self.votes("a","b"),self.votes("a","a","c"),self.votes("a")):
            with self.assertRaises(Invalid):self.check(v)
    def test_revoked_authority_and_domain(self):
        for disabled in ({"authority_a"},{"custody_ab"}):
            with self.assertRaises(Invalid):self.check(self.votes("a","c"),disabled)
    def test_wrong_key_domain_and_tampering(self):
        for kind in ("key","domain","request","signature"):
            v=self.votes("a","c")
            if kind=="key":v[0]=vote(self.q,"a",self.private["b"],self.t)
            elif kind=="domain":v[0]["body"]["domain"]="custody_d"
            elif kind=="request":v[0]["body"]["request"]["tenant"]="beta"
            else:v[0]["signature"]="bad"
            with self.assertRaises(Invalid):self.check(v)
    def test_stale_future_and_negative(self):
        for t,decision in ((self.t-31,"approve"),(self.t+1,"approve"),(self.t,"deny")):
            with self.assertRaises(Invalid):self.check([vote(self.q,"a",self.private["a"],t,decision),*self.votes("c")])
        with self.assertRaises(Invalid):self.check(self.votes("a","c"),since=self.t+1)
    def test_receipt_binding(self):
        key,pub=new_key(); domains=["custody_ab","custody_c"];r=receipt(self.q,key,self.t,domains)
        self.assertEqual(verify_receipt(self.q,r,pub,self.t,domains)["status"],"synthetic_effect_committed")
        for q in (self.q|{"nonce":"changed"},self.q|{"tenant":"beta"},self.q|{"epoch":1}):
            with self.assertRaises(Invalid):verify_receipt(q,r,pub,self.t)
        with self.assertRaises(Invalid):verify_receipt(self.q,r,new_key()[1],self.t)
        with self.assertRaises(Invalid):verify_receipt(self.q,r,pub,self.t+31)
        with self.assertRaises(Invalid):verify_receipt(self.q,r,pub,self.t,["custody_c","custody_d"])

class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="hs6-");self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"state.db";self.origin=os.path.join(self.tmp.name,"origin.sock")
        self.private,self.registry=generate();self.keys=credentials()
        pairs={a:new_key() for a in DOMAINS}
        self.apriv={a:p[0] for a,p in pairs.items()};self.apub={a:p[1] for a,p in pairs.items()}
        self.rpriv,self.rpub=new_key()
        self.q=make_request("alpha",0,now())
        self.env=envelope(self.q,self.private)
        self.paths={a:os.path.join(self.tmp.name,a+".sock") for a in DOMAINS}
        self.g=AuthorityGateway(self.keys,self.registry,self.apub,self.rpub,self.paths,self.db,self.origin,now)
        self.addCleanup(self.g.server_close)
        self.workers={}
    def start(self,*names,deny=None):
        for a in names:
            p=Process(self.paths[a],authority_worker,a,self.apriv[a],self.q,"deny" if a==deny else "approve").start()
            self.workers[a]=p;self.addCleanup(p.close)
    def start_origin(self):
        p=Process(self.origin,origin_worker,{t:k["origin"] for t,k in self.keys.items()},
                  self.registry,self.apub,self.rpriv,self.rpub,self.db,self.paths).start()
        self.addCleanup(p.close);return p
    def http(self,env=None):
        with serving(self.g):return post(self.g.server_port,self.env if env is None else env)
    def count(self):
        with closing(sqlite3.connect(self.db)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='effects'").fetchone():return 0
            return db.execute("SELECT count(*) FROM effects").fetchone()[0]
    def fault(self,name):
        s=State(self.db,self.g.policy)
        try:return s.quarantine(name,now=now(),permanent=True)
        finally:s.close()
    def update_request(self,epoch):
        self.q=make_request("alpha",epoch,now());self.env=envelope(self.q,self.private)
    def test_real_separate_process_effect_receipt(self):
        self.start("a","b","c","d");o=self.start_origin()
        self.assertEqual(len({os.getpid(),o.proc.pid,*[p.proc.pid for p in self.workers.values()]}),6)
        with serving(self.g):
            status,body=post(self.g.server_port,self.env)
            self.assertEqual(status,200)
            verify_receipt(self.q,body["receipt"],self.rpub,now())
            self.assertEqual(post(self.g.server_port,self.env)[0],403)
        self.assertEqual(self.count(),1)
    def test_one_compromised_custody_not_enough(self):
        self.start("a","b");self.start_origin()
        self.assertEqual(self.http()[0],403);self.assertEqual(self.count(),0)
    def test_missing_shared_group_tolerated(self):
        self.start("c","d");self.start_origin()
        self.assertEqual(self.http()[0],200);self.assertEqual(self.count(),1)
    def test_signed_negative_vote_vetoes(self):
        self.start("a","c","d",deny="a");self.start_origin()
        self.assertEqual(self.http()[0],403);self.assertEqual(self.count(),0)
    def test_preapproval_exact_scope(self):
        self.start("a","c");self.start_origin()
        q=make_request("alpha",0,now())
        self.assertEqual(self.http(envelope(q,self.private))[0],403);self.assertEqual(self.count(),0)
    def test_authority_group_revocation(self):
        self.update_request(self.fault("custody_ab"))
        self.start("a","b","c");self.start_origin()
        self.assertEqual(self.http()[0],403);self.assertEqual(self.count(),0)
    def test_revoked_group_surviving_quorum(self):
        self.update_request(self.fault("custody_ab"))
        self.start("c","d");self.start_origin()
        self.assertEqual(self.http()[0],200);self.assertEqual(self.count(),1)
    def test_shared_classical_loss_denies_phase6(self):
        self.update_request(self.fault("classical_ec"))
        self.start("a","c");self.start_origin()
        pq=[("endpoint","ml-dsa-44"),("approval","ml-dsa-44")]
        self.assertEqual(self.http(envelope(self.q,self.private,pq))[0],403);self.assertEqual(self.count(),0)
    def test_direct_origin_requires_votes_and_reservation(self):
        self.start("a","c");self.start_origin()
        votes=self.g.collect(self.q)
        grant=grant_envelope(self.q,self.keys["alpha"]["origin"])["grant"]
        self.assertEqual(exchange(self.origin,{"envelope":self.env,"votes":votes,"grant":grant}),{"ok":False})
        q,ev,_=check_bundle(self.env,votes,self.g.registry,self.apub,self.g.policy,self.db,now())
        s=State(self.db,self.g.policy)
        try:self.assertTrue(s.reserve(q,ev,now=now())["allowed"])
        finally:s.close()
        self.assertEqual(exchange(self.origin,{"envelope":self.env,"votes":votes[:1],"grant":grant}),{"ok":False})
        self.assertEqual(self.count(),0)
        result=exchange(self.origin,{"envelope":self.env,"votes":votes,"grant":grant})
        verify_receipt(self.q,result["receipt"],self.rpub,now())
        self.assertEqual(self.count(),1)
    def test_unavailable_origin_burns_reservation(self):
        self.start("a","c")
        with serving(self.g):
            self.assertEqual(post(self.g.server_port,self.env)[0],503)
            self.assertEqual(post(self.g.server_port,self.env)[0],403)
        self.assertEqual(self.count(),0)
    def test_origin_receipt_tamper(self):
        self.start("a","c");self.start_origin()
        code,body=self.http();self.assertEqual(code,200)
        r=copy.deepcopy(body["receipt"]);r["body"]["status"]="invented"
        with self.assertRaises(Invalid):verify_receipt(self.q,r,self.rpub,now())

    def test_origin_rechecks_omitted_signed_denial(self):
        self.start("a","c","d",deny="a");self.start_origin()
        votes=[v for v in self.g.collect(self.q) if v["body"]["authority"]!="a"]
        grant=grant_envelope(self.q,self.keys["alpha"]["origin"])["grant"]
        # Model a gateway that omits a reachable signed denial and reserves anyway.
        q,ev,_=check_bundle(self.env,votes,self.g.registry,self.apub,self.g.policy,self.db,now())
        s=State(self.db,self.g.policy)
        try:self.assertTrue(s.reserve(q,ev,now=now())["allowed"])
        finally:s.close()
        self.assertEqual(exchange(self.origin,{"envelope":self.env,"votes":votes,"grant":grant}),{"ok":False})
        self.assertEqual(self.count(),0)

    def test_origin_rejects_tampered_client_signatures(self):
        self.start("a","c");self.start_origin()
        votes=self.g.collect(self.q)
        q,ev,_=check_bundle(self.env,votes,self.g.registry,self.apub,self.g.policy,self.db,now())
        s=State(self.db,self.g.policy)
        try:self.assertTrue(s.reserve(q,ev,now=now())["allowed"])
        finally:s.close()
        bad=copy.deepcopy(self.env);bad["signatures"][0]["signature"]="invalid"
        grant=grant_envelope(q,self.keys["alpha"]["origin"])["grant"]
        self.assertEqual(exchange(self.origin,{"envelope":bad,"votes":votes,"grant":grant}),{"ok":False})
        self.assertEqual(self.count(),0)
