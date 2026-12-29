"""Offline file-handoff CLI for HS. No network or credential export.
Run role commands on their separately controlled hosts; the test fixture
simulates them on one Linux host. Trust digests must be exchanged out of band.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
from hs_fabric import anchor
from hs_kernel.kernel import canonical, exact, require, ident, number
from hs_crypto.adapters import ALGORITHMS, key_id
from hs_product.guard import witness_private_key
from hs_storage import signed_manifest as sm
from hs_storage.vault import (AgeVault, _source, _receipt, _destination,
                              _open_regular, _path, parse_json, read_json, MAX_JSON_BYTES)
from hs_storage.owner_kit import (SIGNING, _recovery_record, _private_bytes,
                                  _write_record, _fresh_private_dir)

TRUST_SCHEMA="hs.owner.trust.v1"
CHALLENGE_SCHEMA="hs.owner.witness-challenge.v1"


def _hash(raw):return hashlib.sha256(raw).hexdigest()


def _pinned(path, expected):
    sm.hex_digest(expected)
    with _open_regular(path) as f:raw=f.read(MAX_JSON_BYTES+1)
    require(len(raw)<=MAX_JSON_BYTES and _hash(raw)==expected,"trusted_file_digest_mismatch")
    return parse_json(raw)


def _emit(path, value):
    _write_record(_destination(path),value)
    return _hash(canonical(value).encode("ascii"))


def _pin(record, role, project, generation, alg):
    exact(record,"schema role algorithm scope generation public_key_hex key_id")
    require(record["schema"]==SIGNING and record["role"]==role and
            record["algorithm"]==alg and record["scope"]==project and
            type(record["generation"]) is int and record["generation"]==generation,"pin_scope")
    require(type(record["public_key_hex"]) is str and
            len(record["public_key_hex"])==2*ALGORITHMS[alg][4],"pin_size")
    pub=bytes.fromhex(record["public_key_hex"])
    require(pub.hex()==record["public_key_hex"] and key_id(pub)==record["key_id"],"pin_fingerprint")
    return pub


def make_trust(project, object_id, generation, recipient_path, signer_paths, witness_paths):
    recipient=_recovery_record(read_json(recipient_path))["recipient"]
    sp=tuple((alg,_pin(read_json(path),"manifest_signer",project,generation,alg))
             for alg,path in zip(sm.SIGNERS,signer_paths))
    wp=tuple(("w-"+alg,alg,_pin(read_json(path),"checkpoint_witness",project,generation,alg))
             for alg,path in zip(sm.SIGNERS,witness_paths))
    t=sm.Trust(project,object_id,generation,recipient,sp,wp)
    return {"schema":TRUST_SCHEMA,"project":t.project,"object_id":t.object_id,
            "generation":t.generation,"recipient":t.recipient,
            "signers":[[a,p.hex()] for a,p in t.signing_pins],
            "witnesses":[[w,a,p.hex()] for w,a,p in t.witness_pins]}


def load_trust(path, expected):
    data=_pinned(path,expected)
    exact(data,"schema project object_id generation recipient signers witnesses")
    require(data["schema"]==TRUST_SCHEMA and type(data["signers"]) is list
            and type(data["witnesses"]) is list and len(data["signers"])==len(data["witnesses"])==2,
            "trust_schema")
    sp=[];wp=[]
    for row in data["signers"]:
        require(type(row) is list and len(row)==2 and type(row[1]) is str,"signer_pin")
        sp.append((row[0],bytes.fromhex(row[1])))
        require(sp[-1][1].hex()==row[1],"signer_encoding")
    for row in data["witnesses"]:
        require(type(row) is list and len(row)==3 and type(row[2]) is str,"witness_pin")
        wp.append((row[0],row[1],bytes.fromhex(row[2])))
        require(wp[-1][2].hex()==row[2],"witness_encoding")
    return sm.Trust(data["project"],data["object_id"],data["generation"],data["recipient"],tuple(sp),tuple(wp))


def _role_key(directory,t,role,alg):
    d=_path(directory)
    record=read_json(d/"public-pin.json")
    pub=_pin(record,role,t.project,t.generation,alg)
    expected=dict(t.signing_pins)[alg] if role=="manifest_signer" else {
        a:p for _,a,p in t.witness_pins}[alg]
    require(pub==expected,"unpinned_role_key")
    key=witness_private_key(alg,_private_bytes(d/"private.seed",32))
    require(key.public_key().public_bytes_raw()==pub,"seed_pin_mismatch")
    return key


def _witness(directory,t,alg,*,create=False):
    key=_role_key(directory,t,"checkpoint_witness",alg)
    wid=next(w for w,a,_ in t.witness_pins if a==alg)
    return anchor.Witness(_path(directory)/("head-"+t.ledger+".db"),wid,t.ledger,alg,key,create=create)


def advance_witness(w,env,t):
    e=sm.verify(env,t);b=e["body"];old=w.head()
    expected=(0,sm.ZERO,sm.ZERO) if old is None else (old["seq"]+1,old["state"],anchor.digest(old))
    require((b["sequence"],b["previous_manifest_sha256"],b["previous_checkpoint_sha256"])==expected,
            "stale_or_forked_manifest")
    w.advance(sm.checkpoint_for(e,t))
    return w.head()


def _trust_args(p):
    p.add_argument("--trust",required=True);p.add_argument("--trust-sha256",required=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("trust-init");a.add_argument("--project",required=True);a.add_argument("--object",required=True);a.add_argument("--generation",type=int,required=True)
    a.add_argument("--recipient",required=True);a.add_argument("--signer-ed",required=True);a.add_argument("--signer-pq",required=True)
    a.add_argument("--witness-ed",required=True);a.add_argument("--witness-pq",required=True);a.add_argument("--out",required=True)
    a=sub.add_parser("prepare");_trust_args(a);a.add_argument("--receipt",required=True);a.add_argument("--ciphertext",required=True);a.add_argument("--previous");a.add_argument("--out",required=True)
    a=sub.add_parser("sign-one");_trust_args(a);a.add_argument("--body",required=True);a.add_argument("--body-sha256",required=True);a.add_argument("--algorithm",choices=sm.SIGNERS,required=True);a.add_argument("--key-dir",required=True);a.add_argument("--out",required=True)
    a=sub.add_parser("combine");_trust_args(a);a.add_argument("--body",required=True);a.add_argument("--body-sha256",required=True);a.add_argument("--proof-ed",required=True);a.add_argument("--proof-pq",required=True);a.add_argument("--out",required=True)
    a=sub.add_parser("verify");_trust_args(a);a.add_argument("--manifest",required=True)
    for command in ("witness-init","witness-advance","witness-attest"):
        a=sub.add_parser(command);_trust_args(a);a.add_argument("--algorithm",choices=sm.SIGNERS,required=True);a.add_argument("--key-dir",required=True)
        if command=="witness-advance":
            a.add_argument("--manifest",required=True);a.add_argument("--manifest-sha256",required=True)
        if command=="witness-attest":
            a.add_argument("--challenge",required=True);a.add_argument("--out",required=True)
    a=sub.add_parser("recover");_trust_args(a);a.add_argument("--bin-dir",required=True);a.add_argument("--manifest",required=True);a.add_argument("--ciphertext",required=True);a.add_argument("--identity",required=True);a.add_argument("--proof-root",required=True);a.add_argument("--destination",required=True)
    args=p.parse_args()
    try:
        require(os.name=="posix","posix_owner_workflow_only")
        if args.command=="trust-init":
            value=make_trust(args.project,args.object,args.generation,args.recipient,
                [args.signer_ed,args.signer_pq],[args.witness_ed,args.witness_pq])
            result={"trust_sha256":_emit(args.out,value),"public_only":True}
        else:
            t=load_trust(args.trust,args.trust_sha256)
            if args.command=="prepare":
                receipt=read_json(args.receipt)
                require(_receipt(_source(args.ciphertext))==receipt,"ciphertext_receipt_mismatch")
                body=sm.prepare_body(receipt,t,read_json(args.previous) if args.previous else None)
                result={"body_sha256":_emit(args.out,body),"sequence":body["sequence"]}
            elif args.command=="sign-one":
                b=_pinned(args.body,args.body_sha256)
                key=_role_key(args.key_dir,t,"manifest_signer",args.algorithm)
                result={"proof_sha256":_emit(args.out,sm.sign_one(b,t,args.algorithm,key)),"algorithm":args.algorithm}
            elif args.command=="combine":
                b=_pinned(args.body,args.body_sha256)
                value=sm.combine(b,t,[read_json(args.proof_ed),read_json(args.proof_pq)])
                result={"manifest_sha256":_emit(args.out,value),"checkpoint":sm.checkpoint_for(value,t)}
            elif args.command=="verify":
                e=sm.verify(read_json(args.manifest),t);result={"signature_verified":True,"latest_witness_verified":False,"checkpoint":sm.checkpoint_for(e,t)}
            elif args.command.startswith("witness-"):
                w=_witness(args.key_dir,t,args.algorithm,create=args.command=="witness-init")
                try:
                    if args.command=="witness-init":result={"initialized":True,"witness":w.witness}
                    elif args.command=="witness-advance":
                        e=_pinned(args.manifest,args.manifest_sha256)
                        result={"head":advance_witness(w,e,t),"witness":w.witness}
                    else:
                        ch=read_json(args.challenge)
                        exact(ch,"schema trust_sha256 ledger nonce")
                        require(ch["schema"]==CHALLENGE_SCHEMA and ch["ledger"]==t.ledger
                                and ch["trust_sha256"]==args.trust_sha256,"challenge_scope")
                        sm.hex_digest(ch["nonce"])
                        result={"proof_sha256":_emit(args.out,w.attest(ch["nonce"])),"witness":w.witness}
                finally:w.close()
            else:
                env=sm.verify(read_json(args.manifest),t)
                proof_root=_path(args.proof_root)
                def attest(nonce):
                    directory=_fresh_private_dir(proof_root/("challenge-"+nonce))
                    challenge=dict(schema=CHALLENGE_SCHEMA,trust_sha256=args.trust_sha256,ledger=t.ledger,nonce=nonce)
                    _emit(directory/"challenge.json",challenge)
                    # One live process retains a fresh random challenge; no precomputed proof path.
                    print(json.dumps({"challenge_file":str(directory/"challenge.json"),
                                      "expected_proofs":[str(directory/("proof-"+a+".json")) for a in sm.SIGNERS]}),flush=True)
                    input("Place both freshly generated proofs in this challenge folder, then press Enter.\n")
                    return [read_json(directory/("proof-"+a+".json")) for a in sm.SIGNERS]
                result=sm.restore(AgeVault(args.bin_dir),env,t,args.ciphertext,args.destination,args.identity,attest)
        print(json.dumps(result,sort_keys=True))
    except (ValueError,OSError,EOFError,KeyError,TypeError):
        p.exit(1,"HS owner workflow refused. No private key material is printed. Check authenticated input, custody and witness state.\n")

if __name__=="__main__":main()
