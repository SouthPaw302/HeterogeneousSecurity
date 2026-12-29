"""Real age+dual signature+witness tests, using only synthetic disposable keys."""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from hs_crypto.adapters import ALGORITHMS
from hs_fabric import anchor
from hs_storage.vault import AgeVault, VaultError, parse_json, SCHEMA, _open_regular
from hs_storage import signed_manifest as sm


@unittest.skipUnless(os.environ.get("HS_AGE_BIN"), "official age toolchain required")
class SignedVaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = Path(os.environ["HS_AGE_BIN"]).absolute()
        cls.v = AgeVault(cls.bin)

    def key(self, name):
        p = self.root / name
        subprocess.run([self.bin/"age-keygen","-pq","-o",p],check=True,capture_output=True)
        recipient = subprocess.check_output([self.bin/"age-keygen","-y",p]).decode().strip()
        return p, recipient

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hs-signed-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.identity, recipient = self.key("owner.key")
        self.signers = {a: ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
        self.wkeys = {a: ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
        self.t = sm.Trust("nexus", "synthetic-model", 1, recipient,
                          tuple((a,k.public_key().public_bytes_raw()) for a,k in self.signers.items()),
                          tuple(("w"+str(i),a,k.public_key().public_bytes_raw())
                                for i,(a,k) in enumerate(self.wkeys.items())))
        self.ws = self.open_witnesses(create=True)
        self.payload = self.root/"model"; self.payload.write_bytes(b"synthetic model data\0"*10000)
        self.cipher = self.root/"opaque.age"
        self.receipt = self.v.seal(self.payload,self.cipher,recipient)
        self.e = sm.sign(self.receipt,self.t,self.signers)
        sm.advance_local_witnesses(self.e,self.t,self.ws)

    def open_witnesses(self, create):
        ws=[]
        for i,(a,key) in enumerate(self.wkeys.items()):
            w=anchor.Witness(self.root/f"w{i}.db",f"w{i}",self.t.ledger,a,key,create=create)
            ws.append(w)
            self.addCleanup(w.close)
        return ws

    def attest(self, nonce):
        return [w.attest(nonce) for w in self.ws]

    def reject_restore(self, envelope=None, trust=None, cipher=None, identity=None, attest=None):
        out=self.root/"rejected-output"
        with self.assertRaises((ValueError,OSError)):
            sm.restore(self.v,envelope if envelope is not None else self.e,
                       trust or self.t,cipher or self.cipher,out,identity or self.identity,
                       attest or self.attest)
        self.assertFalse(out.exists())
        self.assertFalse(list(self.root.glob(".hs-restore-*")))
        self.assertFalse(list(self.root.glob(".hs-identity-*")))

    def next_record(self):
        p=self.root/"next";p.write_bytes(b"another synthetic checkpoint")
        c=self.root/"next.age"
        r=self.v.seal(p,c,self.t.recipient)
        return p,c,sm.sign(r,self.t,self.signers,self.e)

    def test_real_signed_roundtrip(self):
        out=self.root/"out"
        expected=hashlib.sha256(self.payload.read_bytes()).hexdigest()
        result=sm.restore(self.v,self.e,self.t,self.cipher,out,self.identity,self.attest,plaintext_sha256=expected)
        self.assertEqual(result["plaintext_sha256"],expected)
        self.assertEqual(out.read_bytes(),self.payload.read_bytes())

    def test_project_object_generation_scope(self):
        for t in (replace(self.t,project="other"),replace(self.t,object_id="other"),
                  replace(self.t,generation=2)):
            self.reject_restore(trust=t)

    def test_recipient_binding(self):
        key, recipient=self.key("other.key")
        self.reject_restore(trust=replace(self.t,recipient=recipient))
        self.reject_restore(identity=key)

    def test_signed_field_mutations(self):
        for k,value in (("ciphertext_bytes",self.receipt["ciphertext_bytes"]+1),
                        ("ciphertext_sha256","f"*64),("sequence",1),
                        ("algorithm","x25519"),("age_version","v0.0.0"),
                        ("recipient_sha256","e"*64)):
            env=copy.deepcopy(self.e);env["body"][k]=value
            self.reject_restore(envelope=env)

    def test_both_signatures_required_and_ordered(self):
        for transform in (lambda a:a[:1],lambda a:list(reversed(a)),lambda a:a+[a[0]]):
            env=copy.deepcopy(self.e);env["proofs"]=transform(env["proofs"])
            self.reject_restore(envelope=env)
        env=copy.deepcopy(self.e);sig=env["proofs"][1]["signature"]
        env["proofs"][1]["signature"]=("A" if sig[0]!="A" else "B")+sig[1:]
        self.reject_restore(envelope=env)

    def test_substituted_valid_ciphertext_fails(self):
        p,c,e=self.next_record()
        self.reject_restore(cipher=c)
        self.reject_restore(envelope=e,cipher=c) # signed but not witnessed
        sm.advance_local_witnesses(e,self.t,self.ws)
        self.reject_restore() # old valid signed ciphertext now stale

    def test_rollback_and_fork(self):
        p,c,e=self.next_record();sm.advance_local_witnesses(e,self.t,self.ws)
        self.reject_restore()
        fork=sm.sign(self.receipt,self.t,self.signers,self.e)
        with self.assertRaises(ValueError): sm.advance_local_witnesses(fork,self.t,self.ws)
        with self.assertRaises(ValueError): sm.advance_local_witnesses(e,self.t,self.ws)
        out=self.root/"latest"
        sm.restore(self.v,e,self.t,c,out,self.identity,self.attest)
        self.assertEqual(out.read_bytes(),p.read_bytes())

    def test_witness_replay_and_missing(self):
        old=self.attest("1"*64)
        self.reject_restore(attest=lambda nonce:old)
        self.reject_restore(attest=lambda nonce:self.attest(nonce)[:1])
        self.reject_restore(attest=lambda nonce:[self.ws[0].attest(nonce)]*2)

    def test_witness_divergence_fails_closed(self):
        p,c,e=self.next_record()
        self.ws[0].advance(sm.checkpoint_for(e,self.t))
        self.reject_restore()
        self.reject_restore(envelope=e,cipher=c)
        with self.assertRaises(ValueError): sm.advance_local_witnesses(e,self.t,self.ws)

    def test_fresh_second_challenge_before_publication(self):
        p,c,e=self.next_record();calls=[]
        def attest(nonce):
            calls.append(nonce)
            if len(calls)==2: sm.advance_local_witnesses(e,self.t,self.ws)
            return self.attest(nonce)
        self.reject_restore(attest=attest)
        self.assertEqual(len(calls),2);self.assertNotEqual(*calls)

    def test_witness_restart(self):
        # A separate connection reloads the existing durable state and keys.
        ws=self.open_witnesses(create=False)
        out=self.root/"restart"
        sm.restore(self.v,self.e,self.t,self.cipher,out,self.identity,lambda n:[w.attest(n) for w in ws])
        self.assertEqual(out.read_bytes(),self.payload.read_bytes())

    def test_malformed_receipt_json(self):
        for raw in (b'{"a":1,"a":2}',b'{"a":1.0}',b'{"a":NaN}',b' ' * 16385,b'\xff'):
            with self.assertRaises(ValueError):parse_json(raw)

    def test_duplicate_receipt_cli_rejected(self):
        p=self.root/"receipt.json"
        p.write_text('{"algorithm":"invalid",'+json.dumps(self.receipt)[1:])
        out=self.root/"cli-out"
        result=subprocess.run([sys.executable,"-m","hs_storage.vault","--bin-dir",self.bin,
                               "restore",self.cipher,out,"--identity",self.identity,"--receipt",p],
                              capture_output=True)
        self.assertNotEqual(result.returncode,0);self.assertFalse(out.exists())

    def test_custody_and_pin_separation(self):
        pins=list(self.t.witness_pins);pins[0]=(pins[0][0],pins[0][1],self.t.signing_pins[0][1])
        with self.assertRaises(ValueError):replace(self.t,witness_pins=tuple(pins))
        self.identity.chmod(0o644);self.reject_restore()
        self.identity.chmod(0o600)
        link=self.root/"linked-key";link.symlink_to(self.identity);self.reject_restore(identity=link)

    def test_no_overwrite_and_mutated_ciphertext(self):
        c=self.root/"corrupted";data=bytearray(self.cipher.read_bytes());data[-1]^=1;c.write_bytes(data)
        self.reject_restore(cipher=c)
        out=self.root/"existing";out.write_bytes(b"preserved")
        with self.assertRaises(ValueError):sm.restore(self.v,self.e,self.t,self.cipher,out,self.identity,self.attest)
        self.assertEqual(out.read_bytes(),b"preserved")

    def test_verify_bounded_deep_and_oversized_envelope(self):
        deep=[]
        for _ in range(2000):deep=[deep]
        for bad in (deep,"x"*100000):
            env=copy.deepcopy(self.e);env["body"]["ciphertext_sha256"]=bad
            with self.assertRaises(ValueError):sm.verify(env,self.t)
        with self.assertRaises(ValueError):parse_json(b"["*2000+b"]"*2000)

    def test_verify_latest_standalone_checks_owner_signatures(self):
        env=copy.deepcopy(self.e);env["proofs"]=[]
        with self.assertRaises(ValueError):sm.verify_latest(env,self.t,self.attest)

    def test_ciphertext_and_key_fifo_and_link_rejected(self):
        for name in ("cipher-fifo","key-fifo"):
            os.mkfifo(self.root/name)
        self.reject_restore(cipher=self.root/"cipher-fifo")
        self.reject_restore(identity=self.root/"key-fifo")
        oversized=self.root/"oversized-key";oversized.write_bytes(b"x"*16385);oversized.chmod(0o600)
        self.reject_restore(identity=oversized)
        link=self.root/"cipher-link";link.symlink_to(self.cipher)
        self.reject_restore(cipher=link)

    def test_regular_descriptor_rejects_postcheck_fifo_and_symlink(self):
        # Simulate only the validation/open gap within the disposable fixture.
        for kind in ("fifo","symlink"):
            slot=self.root/f"slot-{kind}";slot.write_bytes(b"fixture")
            def replace_after_check(path):
                slot.unlink()
                if kind=="fifo":os.mkfifo(slot)
                else:slot.symlink_to(self.cipher)
                return slot
            with patch("hs_storage.vault._source",side_effect=replace_after_check):
                with self.assertRaises((ValueError,OSError)):
                    with _open_regular(slot): pass

    def test_plaintext_digest_mismatch_fails_closed(self):
        out=self.root/"bad-plaintext"
        with self.assertRaises(ValueError):
            sm.restore(self.v,self.e,self.t,self.cipher,out,self.identity,self.attest,plaintext_sha256="f"*64)
        self.assertFalse(out.exists());self.assertFalse(list(self.root.glob(".hs-restore-*")))
        self.assertFalse(list(self.root.glob(".hs-identity-*")))

    def test_signer_and_previous_scope_and_pin_shape(self):
        other=dict(self.signers);other["ed25519"]=ALGORITHMS["ed25519"][2].generate()
        with self.assertRaises(ValueError):sm.sign(self.receipt,self.t,other)
        with self.assertRaises(ValueError):
            sm.sign(self.receipt,replace(self.t,object_id="other"),self.signers,self.e)
        pins=list(self.t.witness_pins);pins[1]=(pins[0][0],pins[1][1],pins[1][2])
        with self.assertRaises(ValueError):replace(self.t,witness_pins=tuple(pins))
        with self.assertRaises(ValueError):replace(self.t,signing_pins=tuple(reversed(self.t.signing_pins)))

if __name__=="__main__":unittest.main()

