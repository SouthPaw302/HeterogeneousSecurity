"""Hosted qualification: exact sandbox artifact, kernel, signed ledger and witnesses."""
import hashlib
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from hs_fabric.qualification import make_plan,node_worker,experiment
from hs_fabric.anchor import Witness,checkpoint_for_state,digest,verify_pair
from hs_fabric.worker import execute
from hs_fabric.receipts import sign_receipt
from hs_fabric.ledger import RunLedger

ROOT=Path(__file__).resolve().parents[1]

class IntegratedQualification(unittest.TestCase):
    def test_sandbox_reference_matches(self):
        folder=ROOT/'hs_fabric'
        ref=json.loads((folder/'sandbox_reference.json').read_text())
        self.assertEqual(hashlib.sha256((folder/'portable_worker.mjs').read_bytes()).hexdigest(),ref['worker_sha256'])
        p=make_plan(ref['run'],ref['parent_revision'])
        self.assertEqual(digest(node_worker(p)),ref['artifact_sha256'])
        self.assertEqual(len(p['tasks']),ref['cases'])
        print('PHASE9_PORTABILITY '+json.dumps(experiment(ref['parent_revision']),sort_keys=True),flush=True)

    def test_kernel_and_signed_receipt_integration(self):
        p=make_plan('integrated','a'*40); a=node_worker(p)
        keys={'python':ed25519.Ed25519PrivateKey.generate(),'node':mldsa.MLDSA44PrivateKey.generate()}
        algs={'python':'ed25519','node':'ml-dsa-44'}
        registry=[dict(id=w,provider='local',domains=['host','admin','source'],
                       algorithm=algs[w],public_key=k.public_key().public_bytes_raw()) for w,k in keys.items()]
        jobs=[t|dict(run=p['run'],revision=p['revision'],worker=('python' if i%2==0 else 'node'))
              for i,t in enumerate(p['tasks'])]
        with tempfile.TemporaryDirectory() as d:
            l=RunLedger(Path(d)/'ledger.sqlite','lab',1,registry,create=True)
            try:
                leases=l.admit(jobs,now=100,deadline=160)
                receipts=[]
                for lease,result in zip(leases,a['results']):
                    j=lease['job']; w=j['worker']
                    self.assertEqual(execute(j)['allowed'],result['allowed'])
                    receipts.append(sign_receipt('lab',1,algs[w],dict(lease=lease,allowed=result['allowed']),keys[w]))
                self.assertEqual(l.ingest(p['run'],receipts,now=101)['accepted'],54)
                self.assertTrue(l.finalize(p['run'],now=102)['complete'])
                self.assertEqual(len(l.checkpoint_state()['slots']),54)
            finally: l.close()

    def test_two_algorithm_witnesses_against_ledger_rollback(self):
        keys=[ed25519.Ed25519PrivateKey.generate(),mldsa.MLDSA44PrivateKey.generate()]
        algs=['ed25519','ml-dsa-44']
        registry=[dict(id='worker',provider='local',domains=['host'],algorithm=algs[0],
                       public_key=keys[0].public_key().public_bytes_raw())]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            l=RunLedger(root/'ledger.sqlite','lab',1,registry,create=True)
            witnesses=[]
            try:
                for i in range(2):
                    witnesses.append(Witness(root/f'w{i}.sqlite',f'w{i}','ledger',algs[i],keys[i],create=True))
                pins=[dict(witness=f'w{i}',alg=algs[i],public=keys[i].public_key()) for i in range(2)]
                old=l.checkpoint_state(); c0=checkpoint_for_state('ledger',0,'0'*64,old)
                for w in witnesses: w.advance(c0)
                l.admit([dict(id='one',run='new',revision='a'*40,worker='worker',mask=0,operation='private_read')],now=100,deadline=160)
                state=l.checkpoint_state(); c1=checkpoint_for_state('ledger',1,digest(c0),state)
                witnesses[0].advance(c1)
                n=secrets.token_hex(32)
                with self.assertRaises(ValueError): verify_pair([w.attest(n) for w in witnesses],pins=pins,nonce=n,local=c1,state=state)
                witnesses[1].advance(c1)
                n=secrets.token_hex(32); proofs=[w.attest(n) for w in witnesses]
                self.assertTrue(verify_pair(proofs,pins=pins,nonce=n,local=c1,state=state))
                with self.assertRaises(ValueError): verify_pair(proofs,pins=pins,nonce=n,local=c0,state=old)
                with self.assertRaises(ValueError): verify_pair(proofs,pins=pins,nonce=n,local=c1,state=old)
                with self.assertRaises(ValueError): verify_pair(proofs[:1],pins=pins,nonce=n,local=c1,state=state)
            finally:
                l.close()
                for w in witnesses: w.close()
