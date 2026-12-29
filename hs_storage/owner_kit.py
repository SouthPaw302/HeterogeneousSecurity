"""Offline, POSIX owner-controlled key provisioning research toolkit.

No network, upload, automatic key deletion, or automatic physical-custody
claims. Run on owner hardware, never on an inference or shared cloud worker.
A backup on another filesystem is required by CLI; owner must verify that
it is actually independently controlled physical storage.
"""
import argparse
import hashlib
import json
import os
import secrets
import stat
import tempfile
from pathlib import Path

from hs_crypto.adapters import ALGORITHMS, key_id
from hs_kernel.kernel import canonical, exact, ident, number, require
from hs_product.guard import witness_private_key
from hs_storage.vault import (AgeVault, _path, _source, _open_regular, _receipt,
                              _check_receipt, _recipient, read_json)

RECOVERY = "hs.owner.recovery.v1"
SIGNING = "hs.owner.signature-pin.v1"


def _fresh_private_dir(path):
    require(os.name == "posix", "owner_kit_posix_only")
    p=_path(path); parent=p.parent
    st=parent.stat()
    require(parent.is_dir() and st.st_uid==os.getuid() and st.st_mode & 0o022==0,
            "owner_controlled_parent_required")
    p.mkdir(mode=0o700)
    require(p.stat().st_mode & 0o077==0, "private_directory_permissions")
    return p


def _private_bytes(path, cap):
    require(os.name=="posix","owner_kit_posix_only")
    with _open_regular(path) as f:
        st=os.fstat(f.fileno())
        require(st.st_uid==os.getuid() and st.st_mode & 0o077==0,"private_file_permissions")
        require(0<st.st_size<=cap,"private_file_size")
        raw=f.read(cap+1)
    require(0<len(raw)<=cap,"private_file_size")
    return raw


def _write_private(path, raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw);f.flush();os.fsync(f.fileno())


def _write_record(path, value):
    _write_private(path,canonical(value).encode("ascii"))


def _is_different_filesystem(source, backup):
    return _source(source).stat().st_dev != _path(backup).parent.stat().st_dev


def _require_backup(source, destination, *, qualification_only):
    different=_is_different_filesystem(source,destination)
    require(different or qualification_only,"different_backup_filesystem_required")
    return different


def _recovery_record(raw):
    exact(raw,"schema recipient recipient_sha256 challenge_receipt challenge_sha256")
    require(raw["schema"]==RECOVERY,"recovery_schema")
    recipient=_recipient(raw["recipient"])
    require(raw["recipient_sha256"]==hashlib.sha256(recipient.encode("ascii")).hexdigest(),
            "recipient_fingerprint")
    _check_receipt(raw["challenge_receipt"])
    require(type(raw["challenge_sha256"]) is str and len(raw["challenge_sha256"])==64
            and all(x in "0123456789abcdef" for x in raw["challenge_sha256"]),"challenge_digest")
    return raw


def recovery_init(vault, directory):
    """Generate an age recovery identity and a random encrypted challenge."""
    d=_fresh_private_dir(directory)
    identity=d/"recovery.key"
    vault._call("age-keygen",["-pq","-o",identity])
    _private_bytes(identity,16384)
    _,recipient=vault._identity_details(identity)
    with tempfile.TemporaryDirectory(prefix=".owner-challenge-",dir=d) as tmp:
        source=Path(tmp)/"challenge";source.write_bytes(secrets.token_bytes(128));source.chmod(0o600)
        expected=hashlib.sha256(source.read_bytes()).hexdigest()
        challenge=d/"recovery-check.age"
        receipt=vault.seal(source,challenge,recipient)
        output=Path(tmp)/"restore"
        vault.restore(challenge,output,identity,receipt,plaintext_sha256=expected)
        require(output.read_bytes()==source.read_bytes(),"challenge_mismatch")
    record=dict(schema=RECOVERY,recipient=recipient,
                recipient_sha256=hashlib.sha256(recipient.encode("ascii")).hexdigest(),
                challenge_receipt=receipt,challenge_sha256=expected)
    _write_record(d/"public-recipient.json",record)
    return {"recipient_sha256":record["recipient_sha256"],"challenge_verified":True}


def recovery_backup(vault, source_dir, backup_dir, *, qualification_only=False):
    """Copy only from an explicitly chosen trusted owner recovery directory."""
    source_dir=_path(source_dir)
    identity=source_dir/"recovery.key"
    raw=_private_bytes(identity,16384)
    record=_recovery_record(read_json(source_dir/"public-recipient.json"))
    _,recipient=vault._identity_details(identity)
    require(recipient==record["recipient"],"recovery_pin_mismatch")
    cipher=_source(source_dir/"recovery-check.age")
    require(_receipt(cipher)==record["challenge_receipt"],"challenge_receipt_mismatch")
    different=_require_backup(identity,backup_dir,qualification_only=qualification_only)
    d=_fresh_private_dir(backup_dir)
    copied=d/"recovery.key";_write_private(copied,raw)
    _write_record(d/"public-recipient.json",record)
    # Challenge is deliberately small, random, and encrypted. Nothing from owner data.
    with _open_regular(cipher) as f:
        data=f.read(32769)
    require(len(data)<=32768,"challenge_budget")
    _write_private(d/"recovery-check.age",data)
    require(_private_bytes(copied,16384)==raw,"backup_byte_mismatch")
    with tempfile.TemporaryDirectory(prefix=".owner-backup-check-",dir=d) as tmp:
        output=Path(tmp)/"challenge"
        vault.restore(d/"recovery-check.age",output,copied,record["challenge_receipt"],
                      plaintext_sha256=record["challenge_sha256"])
    return {"recipient_sha256":record["recipient_sha256"],"challenge_verified":True,
            "different_filesystem":different,"qualification_only":qualification_only,
            "physical_independence_verified":False}


def signature_init(directory, *, role, algorithm, scope, generation):
    """One key per invocation, one role per owner custody location."""
    require(role in ("manifest_signer","checkpoint_witness") and algorithm in ALGORITHMS,
            "signature_scope")
    ident(scope);number(generation)
    d=_fresh_private_dir(directory)
    key=ALGORITHMS[algorithm][2].generate()
    raw=key.private_bytes_raw()
    require(len(raw)==32,"unexpected_seed_length")
    _write_private(d/"private.seed",raw)
    public=key.public_key().public_bytes_raw()
    restored=witness_private_key(algorithm,_private_bytes(d/"private.seed",32))
    probe=secrets.token_bytes(32)
    require(restored.public_key().public_bytes_raw()==public,"seed_roundtrip")
    key.public_key().verify(restored.sign(probe),probe)
    record=dict(schema=SIGNING,role=role,algorithm=algorithm,scope=scope,
                generation=generation,public_key_hex=public.hex(),key_id=key_id(public))
    _write_record(d/"public-pin.json",record)
    return {"role":role,"algorithm":algorithm,"key_id":record["key_id"],"challenge_verified":True}


def signature_backup(source_dir, backup_dir, *, qualification_only=False):
    s=_path(source_dir);identity=s/"private.seed";raw=_private_bytes(identity,32)
    record=read_json(s/"public-pin.json")
    exact(record,"schema role algorithm scope generation public_key_hex key_id")
    require(record["schema"]==SIGNING and record["role"] in ("manifest_signer","checkpoint_witness")
            and record["algorithm"] in ALGORITHMS,"signing_pin_schema")
    ident(record["scope"]);number(record["generation"])
    key=witness_private_key(record["algorithm"],raw)
    public=key.public_key().public_bytes_raw()
    require(record["public_key_hex"]==public.hex() and record["key_id"]==key_id(public),"signature_pin_mismatch")
    different=_require_backup(identity,backup_dir,qualification_only=qualification_only)
    d=_fresh_private_dir(backup_dir)
    _write_private(d/"private.seed",raw);_write_record(d/"public-pin.json",record)
    recovered=witness_private_key(record["algorithm"],_private_bytes(d/"private.seed",32))
    probe=secrets.token_bytes(32)
    require(recovered.public_key().public_bytes_raw()==public,"signature_backup_mismatch")
    key.public_key().verify(recovered.sign(probe),probe)
    return {"key_id":record["key_id"],"challenge_verified":True,
            "different_filesystem":different,"qualification_only":qualification_only,
            "physical_independence_verified":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("recovery-init");a.add_argument("--bin-dir",required=True);a.add_argument("directory")
    a=sub.add_parser("recovery-backup");a.add_argument("--bin-dir",required=True)
    a.add_argument("source_dir");a.add_argument("backup_dir")
    a=sub.add_parser("signature-init");a.add_argument("directory");a.add_argument("--role",required=True,choices=("manifest_signer","checkpoint_witness"))
    a.add_argument("--algorithm",required=True,choices=tuple(ALGORITHMS));a.add_argument("--scope",required=True);a.add_argument("--generation",type=int,required=True)
    a=sub.add_parser("signature-backup");a.add_argument("source_dir");a.add_argument("backup_dir")
    args=p.parse_args()
    try:
        require(os.name=="posix","owner_kit_posix_only")
        if args.command=="recovery-init":result=recovery_init(AgeVault(args.bin_dir),args.directory)
        elif args.command=="recovery-backup":result=recovery_backup(AgeVault(args.bin_dir),args.source_dir,args.backup_dir)
        elif args.command=="signature-init":result=signature_init(args.directory,role=args.role,algorithm=args.algorithm,scope=args.scope,generation=args.generation)
        else:result=signature_backup(args.source_dir,args.backup_dir)
        print(json.dumps(result,sort_keys=True))
    except (ValueError,OSError) as e:
        p.exit(1,"HS owner operation refused; verify directories, permissions, pins and separate media. Existing data is not overwritten. Partial new key directories may require local operator review.\n")

if __name__=="__main__":main()
