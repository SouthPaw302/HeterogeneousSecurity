import copy
import hashlib
import hmac
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import ed25519,mldsa,mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hs_kernel.kernel import State, Invalid
from hs_gateway.protocol import credentials,make_request,grant_envelope
from hs_gateway.demo import serving,post
from hs_gateway.origin import Origin,send
from hs_crypto.adapters import generate,validate_registry,kem_roundtrip,b64
from hs_crypto.policy import build,slot,observe
from hs_crypto.gateway import AgileGateway,envelope

class Primitives(unittest.TestCase):
    def test_ed25519_rfc8032_vector(self):
        seed=bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        public=bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig=bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                          "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        key=ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        self.assertEqual(key.public_key().public_bytes_raw(),public)
        self.assertEqual(key.sign(b""),sig)
        key.public_key().verify(sig,b"")
    def test_hmac_rfc4231_vector(self):
        self.assertEqual(hmac.digest(b"\x0b"*20,b"Hi There","sha256").hex(),
                         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    def test_aes256_gcm_vector(self):
        a=AESGCM(bytes(32))
        ct=a.encrypt(bytes(12),b"",None)
        self.assertEqual(ct.hex(),"530f8afbc74536b9a963b4f1c4cb738b")
        self.assertEqual(a.decrypt(bytes(12),ct,None),b"")
        with self.assertRaises(InvalidTag): a.decrypt(bytes(12),ct[:-1]+bytes([ct[-1]^1]),None)
    def test_mldsa_real_roundtrip(self):
        k=mldsa.MLDSA44PrivateKey.generate(); s=k.sign(b"synthetic")
        self.assertEqual((len(k.public_key().public_bytes_raw()),len(s)),(1312,2420))
        p=mldsa.MLDSA44PublicKey.from_public_bytes(k.public_key().public_bytes_raw())
        p.verify(s,b"synthetic")
        with self.assertRaises(InvalidSignature): p.verify(s,b"other")
        with self.assertRaises(ValueError): mldsa.MLDSA44PublicKey.from_public_bytes(b"x")
    def test_mlkem_real_roundtrip_and_implicit_rejection(self):
        self.assertEqual(kem_roundtrip(),(32,1088,True))
        k=mlkem.MLKEM768PrivateKey.generate()
        secret,ct=k.public_key().encapsulate()
        self.assertEqual(secret,k.decapsulate(ct))
        with self.assertRaises(ValueError): k.decapsulate(ct[:-1])
        # Correct-length altered ciphertext invokes implicit rejection, not necessarily exception.
        self.assertNotEqual(secret,k.decapsulate(bytes([ct[0]^1])+ct[1:]))

class Agility(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="hs5-"); self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"state.db"; self.path=os.path.join(self.tmp.name,"origin.sock")
        self.private,self.public=generate(); self.keys=credentials()
        self.now=5000; self.clock=lambda:self.now
        self.g=AgileGateway(self.keys,self.public,self.db,self.path,self.clock)
        self.o=Origin(self.path,self.keys,self.db,self.g.policy,self.clock)
        for server in (self.o,self.g):
            ctx=serving(server); ctx.__enter__(); self.addCleanup(ctx.__exit__,None,None,None)
    def q(self,t="alpha",e=0): return make_request(t,e,self.now)
    def call(self,q,profile=None): return self.send(envelope(q,self.private,profile))
    def send(self,env): return post(self.g.server_port,env)[0]
    def count(self):
        with closing(sqlite3.connect(self.db)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='effects'").fetchone(): return 0
            return db.execute("SELECT count(*) FROM effects").fetchone()[0]
    def fault(self,n):
        s=State(self.db,self.g.policy)
        try:return s.quarantine(n,now=self.now,permanent=True)
        finally:s.close()
    def single(self,alg): return [(r,alg) for r in ("endpoint","approval")]
    def test_dual_real_gateway(self):
        q=self.q(); self.assertEqual(self.call(q),200); self.assertEqual(self.call(q),403); self.assertEqual(self.count(),1)
    def test_no_client_downgrade(self):
        for alg in ("ed25519","ml-dsa-44"): self.assertEqual(self.call(self.q(),self.single(alg)),403)
        self.assertEqual(self.count(),0)
    def test_classical_loss(self):
        old=self.q(); e=self.fault("classical_ec")
        self.assertEqual(self.call(old),403)
        self.assertEqual(self.call(self.q(e=e)),403)
        self.assertEqual(self.call(self.q(e=e),self.single("ed25519")),403)
        self.assertEqual(self.call(self.q(e=e),self.single("ml-dsa-44")),200)
        self.assertEqual(self.count(),1)
    def test_lattice_loss(self):
        e=self.fault("module_lattice")
        self.assertEqual(self.call(self.q(e=e),self.single("ed25519")),200)
        self.assertEqual(self.call(self.q(e=e),self.single("ml-dsa-44")),403)
    def test_both_signatures_lost(self):
        self.fault("classical_ec"); e=self.fault("module_lattice")
        self.assertEqual(self.call(self.q(e=e)),403); self.assertEqual(self.count(),0)
    def test_hmac_origin_dependency_loss(self):
        e=self.fault("hmac_sha256")
        self.assertEqual(self.call(self.q(e=e)),403); self.assertEqual(self.count(),0)
    def test_shared_backend_loss(self):
        e=self.fault("crypto_backend")
        self.assertEqual(self.call(self.q(e=e)),403)
    def test_hash_dependency(self):
        e=self.fault("shake")
        self.assertEqual(self.call(self.q(e=e),self.single("ed25519")),200)
    def test_scope_revocation(self):
        e=self.fault(slot("alpha","endpoint","ed25519"))
        profile=[("endpoint","ml-dsa-44"),("approval","ed25519"),("approval","ml-dsa-44")]
        self.assertEqual(self.call(self.q(e=e),profile),200)
        self.assertEqual(self.call(self.q("beta",e)),200)
    def test_tamper_algorithm_key_role_and_message(self):
        env=envelope(self.q(),self.private)
        for field,value in (("algorithm","unknown"),("algorithm","ed25519"),("role","endpoint"),("key_id","0"*64),("signature",b64(bytes(64)))):
            bad=copy.deepcopy(env); bad["signatures"][1][field]=value
            if bad!=env: self.assertEqual(self.send(bad),403)
        self.assertEqual(self.send(env|{"request":env["request"]|{"nonce":"tampered"}}),403)
        self.assertEqual(self.count(),0)
    def test_duplicate_and_malformed_signatures(self):
        env=envelope(self.q(),self.private)
        for value in ("!",None,[],{"tag":"bad"}):
            bad=copy.deepcopy(env); bad["signatures"][0]["signature"]=value
            self.assertEqual(self.send(bad),403)
        bad=copy.deepcopy(env); bad["signatures"][-1]=bad["signatures"][0]
        self.assertEqual(self.send(bad),403)
    def test_cross_tenant_and_cross_role(self):
        env=envelope(self.q(),self.private)
        self.assertEqual(self.send(env|{"request":env["request"]|{"tenant":"beta"}}),403)
        self.assertEqual(self.send(env|{"evidence":[]}),403)
    def test_registry_cannot_change_without_policy(self):
        _,new=generate()
        with self.assertRaises(Invalid): State(self.db,build(new))
        wrong=dict(self.public); wrong[("alpha","endpoint","ed25519")]=b"bad"
        with self.assertRaises(Invalid): validate_registry(wrong)
    def test_revocation_after_reservation(self):
        q=self.q(); env=envelope(q,self.private)
        rq,ev=observe(env,self.g.registry,self.g.policy,self.db,self.now)
        s=State(self.db,self.g.policy)
        try: self.assertTrue(s.reserve(rq,ev,now=self.now)["allowed"])
        finally:s.close()
        self.fault("classical_ec")
        self.assertFalse(send(self.path,grant_envelope(q,self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),0)
    def test_direct_origin_still_denied(self):
        self.assertFalse(send(self.path,grant_envelope(self.q(),self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),0)
