"""Reference external checkpoint witness. Local test files are not independent custody."""
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature
from hs_fabric.qualification import exact, identifier, require


def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')


def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()


def checkpoint(ledger,seq,previous,state):
    identifier(ledger)
    require(type(seq) is int and 0<=seq<2**63,'sequence')
    for v in (previous,state):
        require(type(v) is str and re.fullmatch('[a-f0-9]{64}',v) is not None,'digest')
    return dict(ledger=ledger,seq=seq,previous=previous,state=state)


def validate(c):
    exact(c,'ledger seq previous state')
    return checkpoint(**c)


def algorithm(name):
    if name=='ed25519': return ed25519.Ed25519PrivateKey,ed25519.Ed25519PublicKey
    if name=='ml-dsa-44':
        from cryptography.hazmat.primitives.asymmetric import mldsa
        return mldsa.MLDSA44PrivateKey,mldsa.MLDSA44PublicKey
    raise ValueError('algorithm')


def payload(witness,nonce,alg,c):
    identifier(witness)
    require(type(nonce) is str and re.fullmatch('[a-f0-9]{64}',nonce) is not None,'challenge')
    return canonical(dict(protocol='hs.anchor.v1',witness=witness,challenge=nonce,algorithm=alg,checkpoint=validate(c)))


class Witness:
    """Trusted update interface; no network or caller authorization implemented."""
    def __init__(self,path,witness,ledger,alg,key,*,create=False):
        self.witness=identifier(witness); self.ledger=identifier(ledger); self.alg=alg
        require(isinstance(key,algorithm(alg)[0]),'key_algorithm')
        self.key=key
        self.binding=canonical([witness,ledger,alg,key.public_key().public_bytes_raw().hex()]).decode()
        path=Path(path).absolute()
        if create:
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600); os.close(fd)
        require(path.is_file(),'missing_witness')
        self.db=sqlite3.connect(path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=5)
        try:
            self.db.execute('PRAGMA journal_mode=WAL'); self.db.execute('PRAGMA synchronous=FULL')
            if create:
                self.db.execute('CREATE TABLE anchor(id INTEGER PRIMARY KEY CHECK(id=1),binding TEXT NOT NULL,head TEXT)')
                self.db.execute('INSERT INTO anchor VALUES(1,?,NULL)',(self.binding,))
            self.head()
        except BaseException:
            self.db.close(); raise

    def close(self): self.db.close()

    def head(self):
        row=self.db.execute('SELECT binding,head FROM anchor WHERE id=1').fetchone()
        require(row is not None and row[0]==self.binding,'witness_binding')
        return None if row[1] is None else validate(json.loads(row[1]))

    def advance(self,c):
        c=validate(c); require(c['ledger']==self.ledger,'ledger_scope')
        self.db.execute('BEGIN IMMEDIATE')
        try:
            old=self.head()
            require((c['seq'],c['previous'])==((0,'0'*64) if old is None else (old['seq']+1,digest(old))),'checkpoint_conflict')
            self.db.execute('UPDATE anchor SET head=? WHERE id=1',(canonical(c).decode(),))
            self.db.execute('COMMIT')
        except BaseException:
            if self.db.in_transaction: self.db.execute('ROLLBACK')
            raise

    def attest(self,nonce):
        c=self.head(); require(c is not None,'uninitialized')
        return dict(witness=self.witness,algorithm=self.alg,checkpoint=c,signature=self.key.sign(payload(self.witness,nonce,self.alg,c)).hex())


def verify_latest(receipt,*,witness,nonce,alg,public,local):
    exact(receipt,'witness algorithm checkpoint signature')
    require((receipt['witness'],receipt['algorithm'])==(witness,alg),'witness_scope')
    require(isinstance(public,algorithm(alg)[1]),'key_algorithm')
    sig=receipt['signature']
    size=64 if alg=='ed25519' else 2420
    require(type(sig) is str and len(sig)==2*size and re.fullmatch('[a-f0-9]+',sig) is not None,'signature_encoding')
    try: public.verify(bytes.fromhex(sig),payload(witness,nonce,alg,receipt['checkpoint']))
    except InvalidSignature as e: raise ValueError('signature_invalid') from e
    require(validate(receipt['checkpoint'])==validate(local),'rollback_or_divergence')
    return True


def checkpoint_for_state(ledger,seq,previous,state):
    return checkpoint(ledger,seq,previous,digest(state))


def verify_state(receipt,*,witness,nonce,alg,public,local,state):
    require(validate(local)['state']==digest(state),'local_state_mismatch')
    return verify_latest(receipt,witness=witness,nonce=nonce,alg=alg,public=public,local=local)


def verify_pair(proofs,*,pins,nonce,local,state):
    require(type(proofs) is list and len(proofs)==2 and type(pins) is list and len(pins)==2,'witness_count')
    for p in pins: exact(p,'witness alg public')
    require(len({p['witness'] for p in pins})==2 and {p['alg'] for p in pins}=={'ed25519','ml-dsa-44'},'witness_diversity')
    for proof,pin in zip(proofs,pins):
        verify_state(proof,nonce=nonce,local=local,state=state,**pin)
    return True
