"""Disposable owner key ceremony tests. No real owner material."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from hs_storage.vault import AgeVault, read_json
from hs_storage import owner_kit as kit
from hs_storage import signed_manifest as sm
from hs_crypto.adapters import ALGORITHMS
from hs_product.guard import witness_private_key

@unittest.skipUnless(os.environ.get("HS_AGE_BIN"),"real age binaries required")
class OwnerKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin=Path(os.environ["HS_AGE_BIN"]).absolute();cls.v=AgeVault(cls.bin)
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="hs-owner-kit-fixture-")
        self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
    def test_recovery_init_and_backup_real_challenge(self):
        p=self.root/"key1";b=self.root/"key2"
        a=kit.recovery_init(self.v,p)
        result=kit.recovery_backup(self.v,p,b,qualification_only=True)
        self.assertTrue(a["challenge_verified"] and result["challenge_verified"])
        self.assertFalse(result["different_filesystem"])
        self.assertFalse(result["physical_independence_verified"])
        self.assertEqual((p/"recovery.key").read_bytes(),(b/"recovery.key").read_bytes())
        self.assertEqual((p/"recovery.key").stat().st_mode & 0o077,0)
        pin=read_json(p/"public-recipient.json")
        self.assertNotIn("AGE-SECRET",json.dumps(pin))
    def test_backup_cli_requires_different_filesystem(self):
        p=self.root/"key1";b=self.root/"same-disk"
        kit.recovery_init(self.v,p)
        result=subprocess.run([sys.executable,"-m","hs_storage.owner_kit","recovery-backup","--bin-dir",self.bin,p,b],capture_output=True)
        self.assertNotEqual(result.returncode,0);self.assertFalse(b.exists())
        self.assertNotIn(b"AGE-SECRET",result.stdout+result.stderr)
    def test_never_overwrites_private_directory(self):
        p=self.root/"key1";kit.recovery_init(self.v,p)
        key=(p/"recovery.key").read_bytes()
        with self.assertRaises(FileExistsError):kit.recovery_init(self.v,p)
        self.assertEqual((p/"recovery.key").read_bytes(),key)
    def test_recovery_wrong_pin_rejected(self):
        p=self.root/"key1";other=self.root/"key2";b=self.root/"backup"
        kit.recovery_init(self.v,p);kit.recovery_init(self.v,other)
        (p/"public-recipient.json").write_bytes((other/"public-recipient.json").read_bytes())
        with self.assertRaises(ValueError):kit.recovery_backup(self.v,p,b,qualification_only=True)
        self.assertFalse(b.exists())
    def test_recovery_corrupted_challenge_rejected(self):
        p=self.root/"key1";b=self.root/"backup";kit.recovery_init(self.v,p)
        c=p/"recovery-check.age";raw=bytearray(c.read_bytes());raw[-1]^=1;c.write_bytes(raw)
        with self.assertRaises(ValueError):kit.recovery_backup(self.v,p,b,qualification_only=True)
        self.assertFalse(b.exists())
    def test_private_permission_boundary(self):
        p=self.root/"key1";b=self.root/"backup";kit.recovery_init(self.v,p)
        (p/"recovery.key").chmod(0o644)
        with self.assertRaises(ValueError):kit.recovery_backup(self.v,p,b,qualification_only=True)
        self.assertFalse(b.exists())
        parent=self.root/"unsafe";parent.mkdir(mode=0o777);parent.chmod(0o777)
        with self.assertRaises(ValueError):kit.recovery_init(self.v,parent/"new")
    def test_one_signature_key_per_invocation_and_backup(self):
        ids=[]
        for alg in ALGORITHMS:
            for role in ("manifest_signer","checkpoint_witness"):
                p=self.root/f"{alg}-{role}";b=self.root/f"backup-{alg}-{role}"
                r=kit.signature_init(p,role=role,algorithm=alg,scope="nexus",generation=1)
                self.assertTrue(r["challenge_verified"])
                self.assertEqual(len((p/"private.seed").read_bytes()),32)
                q=kit.signature_backup(p,b,qualification_only=True)
                self.assertEqual(q["key_id"],r["key_id"])
                self.assertTrue(q["challenge_verified"]);self.assertFalse(q["different_filesystem"])
                self.assertEqual((p/"private.seed").read_bytes(),(b/"private.seed").read_bytes())
                self.assertNotIn("private",json.dumps(read_json(p/"public-pin.json")))
                ids.append(r["key_id"])
        self.assertEqual(len(set(ids)),4)
    def test_signature_wrong_pin_and_same_filesystem_refuse(self):
        p=self.root/"a";q=self.root/"b";out=self.root/"backup"
        kit.signature_init(p,role="manifest_signer",algorithm="ed25519",scope="nexus",generation=1)
        kit.signature_init(q,role="manifest_signer",algorithm="ed25519",scope="nexus",generation=1)
        with self.assertRaises(ValueError):kit.signature_backup(p,out)
        self.assertFalse(out.exists())
        (p/"public-pin.json").write_bytes((q/"public-pin.json").read_bytes())
        with self.assertRaises(ValueError):kit.signature_backup(p,out,qualification_only=True)
        self.assertFalse(out.exists())
    def test_detached_signers_public_combiner(self):
        rec=self.root/"rec";kit.recovery_init(self.v,rec)
        recipient=read_json(rec/"public-recipient.json")["recipient"]
        lookup={}
        for a in sm.SIGNERS:
            for role in ("manifest_signer","checkpoint_witness"):
                p=self.root/(a+"-"+role)
                kit.signature_init(p,role=role,algorithm=a,scope="nexus",generation=1)
                lookup[(a,role)]=p
        sp=tuple((a,bytes.fromhex(read_json(lookup[(a,"manifest_signer")]/"public-pin.json")["public_key_hex"])) for a in sm.SIGNERS)
        wp=tuple(("w"+str(i),a,bytes.fromhex(read_json(lookup[(a,"checkpoint_witness")]/"public-pin.json")["public_key_hex"])) for i,a in enumerate(sm.SIGNERS))
        trust=sm.Trust("nexus","fixture",1,recipient,sp,wp)
        receipt=read_json(rec/"public-recipient.json")["challenge_receipt"]
        body=sm.prepare_body(receipt,trust)
        proofs=[]
        for a in sm.SIGNERS:
            # Each signer obtains only its own private seed and the public proposal.
            key=witness_private_key(a,(lookup[(a,"manifest_signer")]/"private.seed").read_bytes())
            proofs.append(sm.sign_one(body,trust,a,key))
        combined=sm.combine(body,trust,list(reversed(proofs)))
        self.assertEqual(sm.verify(combined,trust)["body"],body)
        with self.assertRaises(ValueError):sm.combine(body,trust,proofs[:1])
        wrong=dict(body);wrong["ciphertext_sha256"]="f"*64
        with self.assertRaises(ValueError):sm.combine(wrong,trust,proofs)
        with self.assertRaises(ValueError):sm.combine(body,trust,[proofs[0],proofs[0]])

if __name__=="__main__":unittest.main()
