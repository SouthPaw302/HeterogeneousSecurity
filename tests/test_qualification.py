import copy
import secrets
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from hs_fabric.qualification import (make_plan,python_worker,node_worker,reconcile,
                                     assess_domains,recovery_plan,experiment,CATEGORIES)
from hs_fabric.anchor import Witness,checkpoint_for_state,digest,verify_latest,verify_state

REV='531b083ad4beaa5542380a7fd61f58a05705c9fd'

class QualificationTests(unittest.TestCase):
    def setUp(self): self.plan=make_plan('test',REV)
    def test_actual_two_runtimes(self):
        self.assertEqual(node_worker(self.plan),python_worker(self.plan))
        self.assertEqual(experiment(REV),dict(normal=54,planned=54,common_loss=0,partial=27,recovered=27,recovery_planned=27,provider_independence=False))
    def test_invalid_plan_and_artifact(self):
        a=python_worker(self.plan)
        for bad in (a|{'run':'old'},a|{'revision':'b'*40},a|{'results':a['results']+[a['results'][0]]},a|{'results':[a['results'][0]|{'mask':True}]}):
            with self.assertRaises(ValueError): reconcile(self.plan,[bad])
    def test_conflict_overrides_agreement(self):
        a=python_worker(self.plan); r=a['results'][0]
        x=reconcile(self.plan,[a,a|{'results':[r|{'allowed':not r['allowed']}]}])
        self.assertEqual(x['accepted'],53); self.assertEqual(x['slots'][0]['status'],'rejected')
    def test_recovery_scope(self):
        partial=reconcile(self.plan,[]); retry=recovery_plan(self.plan,partial,'new-run')
        self.assertEqual(len(retry['tasks']),54)
        with self.assertRaises(ValueError): reconcile(retry,[python_worker(self.plan)])
        with self.assertRaises(ValueError): recovery_plan(self.plan,partial,'test')
        self.assertIsNone(recovery_plan(self.plan,reconcile(self.plan,[python_worker(self.plan)]),'new-run'))
    def test_domain_unknown_and_shared(self):
        a={k:'a-'+k for k in CATEGORIES}; b={k:'b-'+k for k in CATEGORIES}
        self.assertTrue(assess_domains(a,b)['eligible_for_review'])
        self.assertFalse(assess_domains(a,b)['independent_authority'])
        self.assertFalse(assess_domains(a,b|{'source':a['source']})['eligible_for_review'])
        self.assertFalse(assess_domains(a,b|{'clock':None})['eligible_for_review'])

class AnchorTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'anchor.sqlite'; self.key=ed25519.Ed25519PrivateKey.generate()
        self.w=self.open(create=True); self.addCleanup(lambda:self.w.close())
        self.state={'run':'one','accepted':1}; self.c=checkpoint_for_state('ledger',0,'0'*64,self.state)
        self.w.advance(self.c)
    def open(self,**kw): return Witness(self.path,'witness','ledger','ed25519',self.key,**kw)
    def verify(self,r,n,c): return verify_latest(r,witness='witness',nonce=n,alg='ed25519',public=self.key.public_key(),local=c)
    def test_fresh_checkpoint_and_rollback(self):
        n=secrets.token_hex(32); self.assertTrue(self.verify(self.w.attest(n),n,self.c))
        c2=checkpoint_for_state('ledger',1,digest(self.c),{'accepted':2}); self.w.advance(c2)
        self.w.close(); self.w=self.open()
        n=secrets.token_hex(32); r=self.w.attest(n)
        self.assertTrue(self.verify(r,n,c2))
        with self.assertRaisesRegex(ValueError,'rollback_or_divergence'): self.verify(r,n,self.c)
    def test_replay_challenge_and_tamper(self):
        n=secrets.token_hex(32); r=self.w.attest(n)
        with self.assertRaises(ValueError): self.verify(r,secrets.token_hex(32),self.c)
        with self.assertRaises(ValueError): self.verify(r|{'checkpoint':self.c|{'state':'1'*64}},n,self.c)
    def test_fork_and_gap_rejected(self):
        for c in (self.c,checkpoint_for_state('ledger',2,digest(self.c),{}),checkpoint_for_state('ledger',1,'0'*64,{})):
            with self.assertRaises(ValueError): self.w.advance(c)
        self.assertEqual(self.w.head(),self.c)
    def test_binding_and_missing(self):
        with self.assertRaises(ValueError): Witness(self.path,'witness','other','ed25519',self.key)
        with self.assertRaises(ValueError): Witness(self.path.with_name('missing'),'witness','ledger','ed25519',self.key)
        with self.assertRaises(FileExistsError): self.open(create=True)
    def test_state_digest_recomputed(self):
        n=secrets.token_hex(32); r=self.w.attest(n)
        kw=dict(witness='witness',nonce=n,alg='ed25519',public=self.key.public_key(),local=self.c)
        self.assertTrue(verify_state(r,state=self.state,**kw))
        with self.assertRaisesRegex(ValueError,'local_state_mismatch'): verify_state(r,state={'accepted':0},**kw)
    def test_same_family_pair_rejected(self):
        from hs_fabric.anchor import verify_pair
        n=secrets.token_hex(32); r=self.w.attest(n)
        p=dict(witness='witness',alg='ed25519',public=self.key.public_key())
        with self.assertRaisesRegex(ValueError,'witness_diversity'):
            verify_pair([r,r],pins=[p,p|{'witness':'other'}],nonce=n,local=self.c,state=self.state)
