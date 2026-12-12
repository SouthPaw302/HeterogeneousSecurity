"""Verify that the Phase 8.5 replay watermarks are covered by witnesses."""
import secrets
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from hs_intelligence.durable import DurableIngestion,sign_sequenced
from hs_fabric.anchor import Witness,checkpoint_for_state,digest,verify_pair


class EvidenceAnchorTests(unittest.TestCase):
    def test_same_epoch_watermark_rollback_detected(self):
        sensor=ed25519.Ed25519PrivateKey.generate()
        registry=[dict(source="sensor",features=["auth_failures"],domains=["sensor-admin"],
                       algorithm="ed25519",public_key=sensor.public_key().public_bytes_raw())]
        keys=[ed25519.Ed25519PrivateKey.generate(),mldsa.MLDSA44PrivateKey.generate()]
        algs=["ed25519","ml-dsa-44"]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            store=DurableIngestion(root/"evidence.sqlite","lab","alpha",1,registry,create=True)
            witnesses=[]
            try:
                for i in range(2):
                    witnesses.append(Witness(root/f"w{i}.sqlite",f"w{i}","evidence",algs[i],keys[i],create=True))
                pins=[dict(witness=f"w{i}",alg=algs[i],public=keys[i].public_key()) for i in range(2)]
                old=store.checkpoint_state()
                c0=checkpoint_for_state("evidence",0,"0"*64,old)
                for w in witnesses: w.advance(c0)
                row=dict(source="sensor",tenant="alpha",feature="auth_failures",epoch=0,start=100,end=160,state="observed",value=3)
                proof=sign_sequenced("lab",1,"ed25519",1,row,sensor)
                result=store.evaluate([proof],start=100,end=160,now=161,model=None)
                self.assertEqual(result["disposition"],"abstain")
                state=store.checkpoint_state()
                self.assertEqual(state["epoch"],old["epoch"])
                self.assertEqual(state["streams"],[["sensor","auth_failures",1,160]])
                c1=checkpoint_for_state("evidence",1,digest(c0),state)
                for w in witnesses: w.advance(c1)
                nonce=secrets.token_hex(32); receipts=[w.attest(nonce) for w in witnesses]
                self.assertTrue(verify_pair(receipts,pins=pins,nonce=nonce,local=c1,state=state))
                with self.assertRaises(ValueError):
                    verify_pair(receipts,pins=pins,nonce=nonce,local=c0,state=old)
            finally:
                store.close()
                for w in witnesses: w.close()
