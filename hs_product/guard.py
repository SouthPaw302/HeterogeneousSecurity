"""Exact-request additional hold gate for a quiescent isolated lab.

Trusted local provisioning only. Witness paths, public keys, registries and
the request are fixed by operator configuration, not HTTP request fields.
No claim of independent physical custody, atomic cross-store commit or
production-grade health evidence. Guard success is NOT authorization.
"""
from dataclasses import dataclass
import json
import secrets
import sqlite3
import time
from hs_kernel.kernel import canonical, request, exact, require, Invalid
from hs_authority.gateway import AuthorityGateway
from hs_authority.services import exchange, serve
from hs_fabric.anchor import Witness, algorithm, verify_pair
from hs_fabric.benchmark import jobs
from hs_fabric.ledger import RunLedger
from hs_intelligence.durable import DurableIngestion
from hs_product.policy import check_health, check_run, FEATURES


@dataclass(frozen=True)
class Guard:
    approved: dict
    revision: str
    evidence_path: str
    evidence_registry: list
    envelopes: list
    start: int
    end: int
    run_path: str
    run_registry: list
    run_id: str
    witnesses: list
    audience: str = 'pilot'
    generation: int = 1

    @property
    def ledger(self):
        return 'pilot-' + self.approved['tenant']

    def state(self, q, now):
        q = request(q)
        require(canonical(q) == canonical(request(self.approved)) and
                now < q['expires'], 'guard_request_scope')
        require(type(self.envelopes) is list and 0 < len(self.envelopes) <= 16,
                'guard_evidence_budget')
        evidence = DurableIngestion(self.evidence_path,self.audience,q['tenant'],
                                    self.generation,self.evidence_registry)
        try:
            e = evidence.checkpoint_state()
            require(e['epoch'] == q['epoch'] and e['clock'] <= now and not e['quarantine'],
                    'guard_epoch_or_quarantine')
            rows, sequences = evidence._authenticate(self.envelopes)
            streams = {(s,f):(seq,end) for s,f,seq,end in e['streams']}
            require(all(streams.get((row['source'],row['feature'])) == (seq,row['end'])
                        for row,seq in zip(rows,sequences)), 'guard_watermark')
            health = evidence._auth._fusion.resolve(rows,epoch=e['epoch'],
                    start=self.start,end=self.end,now=now,compromised=e['quarantine'])
            check_health(health,tenant=q['tenant'],epoch=q['epoch'],now=now)
            require(e == evidence.checkpoint_state(), 'guard_evidence_changed')
        finally:
            evidence.close()
        fabric = RunLedger(self.run_path,self.audience,self.generation,self.run_registry)
        try:
            f = fabric.checkpoint_state()
            expected = jobs(self.revision,self.run_id)
            snapshot = fabric.snapshot(self.run_id)
            check_run(snapshot,revision=self.revision,run=self.run_id,planned=len(expected),now=now)
            slots = [s for s in f['slots'] if s[0]==self.run_id]
            require([json.loads(s[3])['job'] for s in slots]==expected,'guard_task_scope')
            require(all(s[4]=='accepted' and s[5] is not None for s in slots),'guard_task_receipt')
            # Reverify exact accepted receipts under pinned keys.
            for s in slots:
                receipt = fabric._keys.verify(json.loads(s[5]))
                require(canonical(receipt['lease'])==s[3],'guard_receipt_binding')
                from hs_lab.oracle import expected as oracle
                j = receipt['lease']['job']
                require(receipt['allowed']==oracle(j['mask'],j['operation']),'guard_receipt_result')
            require(f == fabric.checkpoint_state(), 'guard_run_changed')
        finally:
            fabric.close()
        return dict(schema='hs.product.guard.v1',request=q,revision=self.revision,
                    evidence=e,envelopes=self.envelopes,health=health,fabric=f)

    def __call__(self, q):
        try:
            state = self.state(q,int(time.time()))
            require(type(self.witnesses) is list and len(self.witnesses)==2,'guard_witness_count')
            require(len({w['path'] for w in self.witnesses})==2,'guard_witness_routes')
            pins, proofs = [], []
            nonce=secrets.token_hex(32)
            for w in self.witnesses:
                exact(w,'witness alg public path')
                pins.append(dict(witness=w['witness'],alg=w['alg'],
                     public=algorithm(w['alg'])[1].from_public_bytes(w['public'])))
                proofs.append(exchange(w['path'],dict(challenge=nonce)))
            local=proofs[0]['checkpoint']
            require(local['ledger']==self.ledger,'guard_ledger_scope')
            require(verify_pair(proofs,pins=pins,nonce=nonce,local=local,state=state),
                    'guard_anchor')
            require(state==self.state(q,int(time.time())),'guard_state_changed')
            return True
        except (Invalid,ValueError,TypeError,KeyError,IndexError,OSError,sqlite3.Error) as e:
            raise Invalid('product_guard_denied') from e


class GuardedGateway(AuthorityGateway):
    """Additional deny gate, with all Phase 6 checks preserved."""
    def __init__(self,*args,guard,**kwargs):
        require(isinstance(guard,Guard),'guard_required')
        self.guard=guard
        super().__init__(*args,**kwargs)

    def observe_request(self,envelope,now):
        q, ev=super().observe_request(envelope,now)
        require(self.guard(q) is True,'guard_denied')
        return q,ev

    def execute_reserved(self,q,envelope):
        require(self.guard(q) is True,'guard_denied')
        return super().execute_reserved(q,envelope)


def witness_private_key(alg, private_raw):
    """Reconstruct raw 32-byte private seed using the algorithm-specific API."""
    cls=algorithm(alg)[0]
    require(type(private_raw) is bytes and len(private_raw)==32,'witness_private_seed')
    if alg=='ml-dsa-44':
        return cls.from_seed_bytes(private_raw)
    return cls.from_private_bytes(private_raw)


def witness_worker(path,ready,stop,db,witness,ledger,alg,private_raw):
    """Private socket exposes only attestation, not advance or key retrieval."""
    key=witness_private_key(alg,private_raw)
    w=Witness(db,witness,ledger,alg,key)
    try:
        def process(value):
            exact(value,'challenge')
            return w.attest(value['challenge'])
        serve(path,ready,stop,process)
    finally:
        w.close()
