"""Real local signed evidence, receipts, witness sockets and gateway integration."""
import os
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from dataclasses import replace
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519,mldsa
from hs_kernel.kernel import State,Invalid
from hs_gateway.protocol import credentials,make_request,grant_envelope
from hs_gateway.demo import serving,post
from hs_crypto.adapters import generate
from hs_crypto.gateway import envelope
from hs_authority.protocol import DOMAINS,new_key
from hs_authority.services import Process,authority_worker,origin_worker,exchange,now
from hs_authority.policy import check_bundle
from hs_fabric.anchor import Witness,checkpoint_for_state
from hs_fabric.ledger import RunLedger
from hs_fabric.benchmark import jobs
from hs_fabric.receipts import execute_signed
from hs_intelligence.durable import DurableIngestion,sign_sequenced
from hs_intelligence.telemetry import FEATURES,Classifier,dataset
from hs_product.guard import Guard,GuardedGateway,witness_worker

ALGS=('ed25519','ml-dsa-44')
CLASSES=(ed25519.Ed25519PrivateKey,mldsa.MLDSA44PrivateKey)


class ProductGuardTests(unittest.TestCase):
    def setUp(self):
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.root=Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix='hs-product-')))
        t=now();self.q=make_request('alpha',0,t)
        self.revision='a'*40; self.run='product-run'
        self.evidence_path=self.root/'evidence.sqlite'
        self.backup_path=self.root/'before.sqlite'
        self.run_path=self.root/'runs.sqlite'
        self.db=self.root/'gateway.sqlite'
        self.origin=str(self.root/'origin.sock')
        sensors=[cls.generate() for cls in CLASSES]
        # Declared separated test domains only; all actual services share host.
        er=[dict(source=f's{i}',features=list(FEATURES),domains=[f'fixture-sensor-{i}'],
                 algorithm=ALGS[i],public_key=k.public_key().public_bytes_raw())
            for i,k in enumerate(sensors)]
        proofs=[sign_sequenced('pilot',1,ALGS[i],1,
                    dict(source=f's{i}',tenant='alpha',feature=f,epoch=0,start=t-3,end=t-1,state='observed',value=0),k)
                for i,k in enumerate(sensors) for f in FEATURES]
        e=DurableIngestion(self.evidence_path,'pilot','alpha',1,er,create=True)
        try:
            with closing(sqlite3.connect(self.backup_path)) as b:
                e._db.backup(b)
            x=e.evaluate(proofs,start=t-3,end=t-1,now=t,model=Classifier(dataset('train')))
            self.assertEqual(x['corroborated'],4)
        finally:e.close()
        workers={w:CLASSES[i].generate() for i,w in enumerate(('inline','child'))}
        wa=dict(zip(workers,ALGS))
        rr=[dict(id=w,provider='local',domains=['host','admin'],algorithm=wa[w],
                 public_key=k.public_key().public_bytes_raw()) for w,k in workers.items()]
        l=RunLedger(self.run_path,'pilot',1,rr,create=True)
        try:
            leases=l.admit(jobs(self.revision,self.run),now=t,deadline=t+30)
            rs=[execute_signed('pilot',1,wa[a['job']['worker']],a,workers[a['job']['worker']]) for a in leases]
            self.assertEqual(l.ingest(self.run,rs,now=t)['accepted'],24)
            self.assertTrue(l.finalize(self.run,now=t)['complete'])
        finally:l.close()
        wk=[cls.generate() for cls in CLASSES]
        pins=[dict(witness=f'w{i}',alg=ALGS[i],public=k.public_key().public_bytes_raw(),
                   path=str(self.root/f'w{i}.sock')) for i,k in enumerate(wk)]
        self.guard=Guard(self.q,self.revision,str(self.evidence_path),er,proofs,t-3,t-1,
                         str(self.run_path),rr,self.run,pins)
        state=self.guard.state(self.q,now())
        c=checkpoint_for_state(self.guard.ledger,0,'0'*64,state)
        self.wproc=[]
        for i,k in enumerate(wk):
            path=str(self.root/f'w{i}.sqlite')
            w=Witness(path,f'w{i}',self.guard.ledger,ALGS[i],k,create=True)
            try:w.advance(c)
            finally:w.close()
            p=Process(pins[i]['path'],witness_worker,path,f'w{i}',self.guard.ledger,
                      ALGS[i],k.private_bytes_raw()).start()
            self.stack.callback(p.close);self.wproc.append(p)
        self.keys=credentials(); self.private,self.registry=generate()
        pairs={a:new_key() for a in DOMAINS}
        self.apriv={a:p[0] for a,p in pairs.items()}
        self.apub={a:p[1] for a,p in pairs.items()}
        self.rpriv,self.rpub=new_key()
        self.paths={a:str(self.root/f'{a}.sock') for a in DOMAINS}
        self.env=envelope(self.q,self.private)

    def start_gateway(self):
        g=GuardedGateway(self.keys,self.registry,self.apub,self.rpub,self.paths,self.db,self.origin,now,guard=self.guard)
        self.stack.callback(g.server_close)
        for a in ('a','c'):
            p=Process(self.paths[a],authority_worker,a,self.apriv[a],self.q,'approve').start()
            self.stack.callback(p.close)
        p=Process(self.origin,origin_worker,{t:k['origin'] for t,k in self.keys.items()},
                  self.registry,self.apub,self.rpriv,self.rpub,self.db,self.paths,self.guard).start()
        self.stack.callback(p.close)
        return g

    def count(self):
        with closing(sqlite3.connect(self.db)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='effects'").fetchone():return 0
            return db.execute('SELECT COUNT(*) FROM effects').fetchone()[0]

    def test_exact_request_signed_gateway_commit_and_replay(self):
        self.assertTrue(self.guard(self.q))
        g=self.start_gateway()
        with serving(g):
            code,body=post(g.server_port,self.env)
            self.assertEqual(code,200)
            self.assertEqual(body['status'],'synthetic_effect_committed')
            self.assertEqual(post(g.server_port,self.env)[0],403)
        self.assertEqual(self.count(),1)

    def test_origin_requires_its_own_fresh_witnesses(self):
        g=self.start_gateway()
        votes=g.collect(self.q)
        q,ev,_=check_bundle(self.env,votes,g.registry,self.apub,g.policy,self.db,now())
        s=State(self.db,g.policy)
        try:self.assertTrue(s.reserve(q,ev,now=now())['allowed'])
        finally:s.close()
        # Remove just the socket route; service cleanup remains safe.
        os.unlink(self.guard.witnesses[0]['path'])
        grant=grant_envelope(q,self.keys['alpha']['origin'])['grant']
        self.assertEqual(exchange(self.origin,dict(envelope=self.env,votes=votes,grant=grant)),{'ok':False})
        self.assertEqual(self.count(),0)
        with serving(g):self.assertEqual(post(g.server_port,self.env)[0],403)

    def test_actual_same_epoch_evidence_restore_denied(self):
        self.assertTrue(self.guard(self.q))
        with closing(sqlite3.connect(self.backup_path)) as old, closing(sqlite3.connect(self.evidence_path)) as live:
            old.backup(live)
        with self.assertRaises(Invalid):self.guard(self.q)

    def test_tampered_evidence_and_request_denied(self):
        proofs=[dict(p) for p in self.guard.envelopes]
        proofs[0]=proofs[0]|dict(signature='bad')
        with self.assertRaises(Invalid):replace(self.guard,envelopes=proofs)(self.q)
        with self.assertRaises(Invalid):self.guard(self.q|dict(tenant='beta'))
