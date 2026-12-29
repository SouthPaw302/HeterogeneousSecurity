"""CLI-level owner ceremony with disposable keys and separate local processes."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from hs_storage.vault import AgeVault, read_json

@unittest.skipUnless(os.environ.get("HS_AGE_BIN"),"real age binary required")
class OwnerWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="hs-owner-cli-fixture-");self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.bin=Path(os.environ["HS_AGE_BIN"]).absolute()
        self.run_kit("recovery-init","--bin-dir",self.bin,self.root/"recovery")
        for role in ("manifest_signer","checkpoint_witness"):
            for alg in ("ed25519","ml-dsa-44"):
                self.run_kit("signature-init",self.root/(role+"-"+alg),"--role",role,
                             "--algorithm",alg,"--scope","nexus","--generation","1")
        self.trust=self.root/"pins.json"
        r=self.run_flow("trust-init","--project","nexus","--object","fixture","--generation","1",
                        "--recipient",self.root/"recovery/public-recipient.json",
                        "--signer-ed",self.root/"manifest_signer-ed25519/public-pin.json",
                        "--signer-pq",self.root/"manifest_signer-ml-dsa-44/public-pin.json",
                        "--witness-ed",self.root/"checkpoint_witness-ed25519/public-pin.json",
                        "--witness-pq",self.root/"checkpoint_witness-ml-dsa-44/public-pin.json",
                        "--out",self.trust)
        self.pin=r["trust_sha256"]
        self.args=["--trust",self.trust,"--trust-sha256",self.pin]
        self.initial=self.make_record("first")
        for alg in ("ed25519","ml-dsa-44"):
            self.run_flow("witness-init",*self.args,"--algorithm",alg,"--key-dir",self.root/("checkpoint_witness-"+alg))
        self.advance(self.initial)

    def cmd(self,module,*args,ok=True):
        cp=subprocess.run([sys.executable,"-m",module,*map(str,args)],capture_output=True,timeout=15)
        self.assertNotIn(b"AGE-SECRET-KEY",cp.stdout+cp.stderr)
        if not ok:
            self.assertNotEqual(cp.returncode,0);return None
        self.assertEqual(cp.returncode,0,cp.stderr.decode())
        return json.loads(cp.stdout)
    def run_kit(self,*a,**kw):return self.cmd("hs_storage.owner_kit",*a,**kw)
    def run_flow(self,*a,**kw):return self.cmd("hs_storage.owner_workflow",*a,**kw)

    def make_record(self,name,previous=None):
        p=self.root/(name+".bin");p.write_bytes((name+" synthetic checkpoint").encode()*128)
        c=self.root/(name+".age");rec=self.root/(name+".receipt.json")
        public=read_json(self.root/"recovery/public-recipient.json")
        receipt=AgeVault(self.bin).seal(p,c,public["recipient"]);rec.write_text(json.dumps(receipt))
        body=self.root/(name+".body.json");a=["prepare",*self.args,"--receipt",rec,"--ciphertext",c,"--out",body]
        if previous:a+=["--previous",previous["manifest"]]
        r=self.run_flow(*a);bh=r["body_sha256"]
        proofs=[]
        for alg in ("ed25519","ml-dsa-44"):
            out=self.root/(name+"-"+alg+".proof.json");proofs.append(out)
            self.run_flow("sign-one",*self.args,"--body",body,"--body-sha256",bh,"--algorithm",alg,
                          "--key-dir",self.root/("manifest_signer-"+alg),"--out",out)
        m=self.root/(name+".manifest.json")
        r=self.run_flow("combine",*self.args,"--body",body,"--body-sha256",bh,
                        "--proof-ed",proofs[0],"--proof-pq",proofs[1],"--out",m)
        return dict(plain=p,cipher=c,body=body,body_hash=bh,manifest=m,manifest_hash=r["manifest_sha256"])

    def advance(self,record):
        for alg in ("ed25519","ml-dsa-44"):
            self.run_flow("witness-advance",*self.args,"--algorithm",alg,"--key-dir",self.root/("checkpoint_witness-"+alg),
                          "--manifest",record["manifest"],"--manifest-sha256",record["manifest_hash"])

    def recover(self,record,name,expect_success=True,replay=False):
        out=self.root/(name+".restored");root=self.root/(name+"-proofs");root.mkdir(mode=0o700)
        args=["recover",*self.args,"--bin-dir",self.bin,"--manifest",record["manifest"],
              "--ciphertext",record["cipher"],"--identity",self.root/"recovery/recovery.key",
              "--proof-root",root,"--destination",out]
        with subprocess.Popen([sys.executable,"-m","hs_storage.owner_workflow",*map(str,args)],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as p:
            nonces=[];first_proofs=[]
            try:
                for _ in range(2):
                    line=p.stdout.readline()
                    if not line:break
                    request=json.loads(line);cp=Path(request["challenge_file"])
                    nonces.append(read_json(cp)["nonce"])
                    self.assertFalse(list((self.root/"recovery").glob(".hs-identity-*")))
                    for i,(alg,dest) in enumerate(zip(("ed25519","ml-dsa-44"),request["expected_proofs"])):
                        if replay and len(nonces)==2:
                            Path(dest).write_bytes(first_proofs[i])
                        else:
                            self.run_flow("witness-attest",*self.args,"--algorithm",alg,
                              "--key-dir",self.root/("checkpoint_witness-"+alg),"--challenge",cp,"--out",dest)
                            if len(nonces)==1:first_proofs.append(Path(dest).read_bytes())
                    p.stdin.write("\n");p.stdin.flush()
                    p.stdout.readline() # interactive prompt only
                out_rest,err=p.communicate(timeout=15)
                self.assertNotIn("AGE-SECRET-KEY",out_rest+err)
                if expect_success:
                    self.assertEqual(p.returncode,0,err);self.assertEqual(len(nonces),2)
                    self.assertNotEqual(nonces[0],nonces[1]);self.assertEqual(out.read_bytes(),record["plain"].read_bytes())
                else:
                    self.assertNotEqual(p.returncode,0);self.assertFalse(out.exists())
            finally:
                if p.poll() is None:p.kill();p.communicate(timeout=5)

    def test_real_cli_ceremony_and_two_fresh_offline_challenges(self):
        verification=self.run_flow("verify",*self.args,"--manifest",self.initial["manifest"]); self.assertTrue(verification["signature_verified"]);self.assertFalse(verification["latest_witness_verified"])
        self.recover(self.initial,"roundtrip")
    def test_offline_witness_rejects_old_signed_checkpoint(self):
        new=self.make_record("second",self.initial);self.advance(new)
        self.recover(self.initial,"stale",expect_success=False)
        self.recover(new,"latest")
    def test_wrong_trust_or_body_pin_rejected(self):
        bad=self.root/"bad-proof"
        self.run_flow("sign-one",*self.args,"--body",self.initial["body"],"--body-sha256","0"*64,
                      "--algorithm","ed25519","--key-dir",self.root/"manifest_signer-ed25519","--out",bad,ok=False)
        self.assertFalse(bad.exists())
        self.run_flow("verify","--trust",self.trust,"--trust-sha256","f"*64,
                      "--manifest",self.initial["manifest"],ok=False)
        self.run_flow("sign-one",*self.args,"--body",self.initial["body"],"--body-sha256",self.initial["body_hash"],
                      "--algorithm","ed25519","--key-dir",self.root/"checkpoint_witness-ed25519","--out",bad,ok=False)
        self.assertFalse(bad.exists())

    def test_second_round_replayed_proofs_rejected(self):
        self.recover(self.initial,"replay",expect_success=False,replay=True)

    def test_witness_skip_and_fork_rejected(self):
        second=self.make_record("second",self.initial)
        third=self.make_record("third",second)
        fork=self.make_record("fork",self.initial)
        def reject(r):
            self.run_flow("witness-advance",*self.args,"--algorithm","ed25519",
                "--key-dir",self.root/"checkpoint_witness-ed25519",
                "--manifest",r["manifest"],"--manifest-sha256",r["manifest_hash"],ok=False)
        reject(third);self.advance(second);reject(fork)

    def test_tampered_manifest_and_wrong_challenge_scope(self):
        bad=self.root/"bad-manifest";data=read_json(self.initial["manifest"])
        data["body"]["ciphertext_sha256"]="f"*64;bad.write_text(json.dumps(data))
        self.recover(self.initial|{"manifest":bad},"bad-manifest-recovery",expect_success=False)
        for field,value in (("trust_sha256","f"*64),("ledger","not-this-ledger")):
            ch=self.root/(field+".json")
            ledger=self.run_flow("verify",*self.args,"--manifest",self.initial["manifest"])["checkpoint"]["ledger"]
            data={"schema":"hs.owner.witness-challenge.v1","trust_sha256":self.pin,"ledger":ledger,"nonce":"1"*64}
            data[field]=value;ch.write_text(json.dumps(data))
            out=self.root/"bad-witness-proof"
            self.run_flow("witness-attest",*self.args,"--algorithm","ed25519",
                "--key-dir",self.root/"checkpoint_witness-ed25519","--challenge",ch,"--out",out,ok=False)
            self.assertFalse(out.exists())

if __name__=="__main__":unittest.main()

