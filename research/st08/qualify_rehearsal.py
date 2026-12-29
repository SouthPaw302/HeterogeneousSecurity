"""Disposable synthetic rehearsal; never consumes owner data or credentials."""
import argparse
import hashlib
import json
import os
import platform
import secrets
import shutil
import tempfile
from pathlib import Path
from datetime import datetime, timezone
from hs_storage import signed_manifest as sm, owner_kit as kit
from hs_storage.owner_workflow import make_trust, load_trust, _witness, advance_witness, _emit
from hs_storage.vault import AgeVault, read_json
from hs_product.guard import witness_private_key
from hs_fabric import anchor
from research.st08.witness_index import build_index, search

def run(bin_dir, output):
    if os.name != "posix": raise ValueError("owner toolkit requires POSIX; Windows not qualified")
    output = Path(output).absolute()
    output.mkdir(mode=0o700)  # fresh output only
    evidence = output / "evidence"; evidence.mkdir(mode=0o700)
    checks = []
    def check(name, value):
        checks.append({"check":name,"pass":bool(value),"observed_utc":datetime.now(timezone.utc).isoformat()})
        if not value: raise RuntimeError(name)
    def reject(name, fn):
        try: fn()
        except (ValueError, OSError, TypeError, KeyError):
            check(name, True)
        else: check(name, False)
    v = AgeVault(bin_dir)
    with tempfile.TemporaryDirectory(prefix="hs-st08-synthetic-") as tmp:
        root = Path(tmp)
        recovery = root/"recovery"; recovery_backup = root/"recovery-backup"
        kit.recovery_init(v,recovery)
        r=kit.recovery_backup(v,recovery,recovery_backup,qualification_only=True)
        check("recovery_key_backup_real_challenge",r["challenge_verified"])
        check("same_host_not_physical_independence",not r["physical_independence_verified"] and not r["different_filesystem"])
        dirs={}
        for role in ("manifest_signer","checkpoint_witness"):
            for alg in sm.SIGNERS:
                d=root/(role+"-"+alg); dirs[(role,alg)]=d
                kit.signature_init(d,role=role,algorithm=alg,scope="nexus-lab",generation=1)
                b=root/("backup-"+d.name)
                rr=kit.signature_backup(d,b,qualification_only=True)
                check("backup_"+d.name,rr["challenge_verified"] and not rr["physical_independence_verified"])
        tfile=evidence/"trust.json"
        tvalue=make_trust("nexus-lab","synthetic-vault",1,recovery/"public-recipient.json",
                          [dirs[("manifest_signer",a)]/"public-pin.json" for a in sm.SIGNERS],
                          [dirs[("checkpoint_witness",a)]/"public-pin.json" for a in sm.SIGNERS])
        pin=_emit(tfile,tvalue); t=load_trust(tfile,pin)
        ws=[_witness(dirs[("checkpoint_witness",a)],t,a,create=True) for a in sm.SIGNERS]
        envs=[]; callbacks=[]
        try:
            for seq in range(2):
                d=evidence/f"{seq:06d}"; d.mkdir(mode=0o700)
                src=root/f"synthetic-{seq}"; src.write_bytes(secrets.token_bytes(1024*1024))
                c=d/"data.age"; rec=v.seal(src,c,t.recipient)
                body=sm.prepare_body(rec,t,envs[-1] if envs else None)
                proofs=[]
                for a in sm.SIGNERS:
                    seed=kit._private_bytes(dirs[("manifest_signer",a)]/"private.seed",32)
                    proofs.append(sm.sign_one(body,t,a,witness_private_key(a,seed)))
                env=sm.combine(body,t,proofs); envs.append(env); _emit(d/"manifest.json",env)
                for w in ws: advance_witness(w,env,t)
                nonce=secrets.token_hex(32)
                _emit(d/"challenge.json",dict(schema="hs.owner.witness-challenge.v1",trust_sha256=pin,ledger=t.ledger,nonce=nonce))
                for a,w in zip(sm.SIGNERS,ws): _emit(d/("proof-"+a+".json"),w.attest(nonce))
                if seq==1: expected=hashlib.sha256(src.read_bytes()).hexdigest()
                src.unlink()
            head=anchor.digest(envs[-1])
            for w in ws: w.close()
            ws=[]
            for a in sm.SIGNERS: ws.append(_witness(dirs[("checkpoint_witness",a)],t,a))
            check("reopened_witness_heads",all(w.head()==sm.checkpoint_for(envs[-1],t) for w in ws))
            replica=root/"replica"; replica.mkdir(mode=0o700)
            shutil.copyfile(evidence/"000001/data.age",replica/"data.age")
            shutil.copyfile(evidence/"000001/manifest.json",replica/"manifest.json")
            # Restore from backup only, no access to original recovery key or primary ciphertext.
            (recovery/"recovery.key").unlink()
            (evidence/"000001/data.age").unlink()
            def attest(nonce):
                callbacks.append(nonce)
                return [w.attest(nonce) for w in ws]
            out=root/"restored"
            sm.restore(v,read_json(replica/"manifest.json"),t,replica/"data.age",out,
                       recovery_backup/"recovery.key",attest,plaintext_sha256=expected)
            check("restore_from_replica_and_backup_key_exact",hashlib.sha256(out.read_bytes()).hexdigest()==expected)
            check("two_unique_live_challenges",len(callbacks)==len(set(callbacks))==2)
            reject("rollback_old_manifest",lambda: sm.restore(v,envs[0],t,evidence/"000000/data.age",
                    root/"rollback",recovery_backup/"recovery.key",attest))
            check("rollback_no_plaintext",not (root/"rollback").exists())
            reject("missing_witness",lambda: sm.restore(v,envs[1],t,replica/"data.age",root/"missing",
                    recovery_backup/"recovery.key",lambda n:[ws[0].attest(n)]))
            check("missing_witness_no_plaintext",not (root/"missing").exists())
            bad=root/"bad.age"; shutil.copyfile(replica/"data.age",bad)
            with bad.open("r+b") as f: f.seek(-1,2); z=f.read(1); f.seek(-1,2); f.write(bytes([z[0]^1]))
            reject("tampered_replica",lambda: sm.restore(v,envs[1],t,bad,root/"tamper",
                    recovery_backup/"recovery.key",attest))
            check("tamper_no_plaintext",not (root/"tamper").exists())
        finally:
            for w in ws:w.close()
        # Public evidence excludes ciphertext and all private seeds; historical only.
        (evidence/"000000/data.age").unlink()
        rows=build_index(evidence,tfile,pin,head,2)
        check("8_verified_search_rows",len(rows)==8)
        check("search_witness",len(search(rows,role="checkpoint_witness",sequence=1))==2)
        check("search_scope_hash",len(search(rows,project="nexus-lab",manifest_sha256=head))==4)
        check("search_empty",not search(rows,object_id="nonexistent"))
        check("historical_not_live",all(r["historical_only"] and not r["live_latest_verified"] for r in rows))
        reject("truncated_history",lambda:build_index(evidence,tfile,pin,head,1))
        reject("wrong_trust_pin",lambda:build_index(evidence,tfile,"f"*64,head,2))
        path=evidence/"000001/proof-ed25519.json"
        original=path.read_bytes(); altered=read_json(path)
        altered["signature"]=("0" if altered["signature"][0]!="0" else "1")+altered["signature"][1:]
        path.write_text(json.dumps(altered))
        reject("forged_archived_witness",lambda:build_index(evidence,tfile,pin,head,2))
        path.write_bytes(original)
        path=evidence/"000001/challenge.json"
        original=path.read_bytes(); path.write_bytes((evidence/"000000/challenge.json").read_bytes())
        reject("archived_challenge_replay",lambda:build_index(evidence,tfile,pin,head,2))
        path.write_bytes(original)
        check("revalidated_restored_evidence",rows==build_index(evidence,tfile,pin,head,2))
    receipt={"schema":"hs.st08.lab-rehearsal.v1","observed_utc":datetime.now(timezone.utc).isoformat(),"timestamps_authenticated":False,"platform":platform.system(),"scope":"synthetic_same_host_only",
             "owner_keys_generated":False,"physical_independence_verified":False,"windows_qualified":False,
             "live_owner_genesis_encrypted":False,"trust_sha256":pin,"head_sha256":head,"manifest_count":2,
             "checks":checks,"passed":sum(x["pass"] for x in checks),"total":len(checks)}
    (output/"qualification.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    (output/"search-example.json").write_text(json.dumps(rows,indent=2,sort_keys=True)+"\n")
    print(json.dumps(receipt,sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bin-dir",required=True);p.add_argument("--output",required=True)
    a=p.parse_args();run(a.bin_dir,a.output)
