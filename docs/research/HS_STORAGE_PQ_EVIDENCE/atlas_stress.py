import concurrent.futures as cf, hashlib, json, os, random, shutil, subprocess, tempfile, time, threading
from pathlib import Path
from hs_storage.vault import AgeVault, VaultError, _receipt

BIN=Path(os.environ["HS_AGE_BIN"]).absolute()
v=AgeVault(BIN)
checks=[]
def record(label, ok, **kw):
    checks.append({"test":label,"pass":bool(ok),**kw})
def makekey(path):
    subprocess.run([BIN/"age-keygen","-pq","-o",path],capture_output=True,check=True)
    return subprocess.check_output([BIN/"age-keygen","-y",path]).decode().strip()
def reject(fn, dest):
    try: fn()
    except (VaultError,OSError): return not dest.exists()
    return False
def digest(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda:f.read(1024*1024),b""): h.update(c)
    return h.hexdigest()
with tempfile.TemporaryDirectory(prefix="hs-stress-") as td:
    root=Path(td)
    key=root/"key";recipient=makekey(key)
    other=root/"wrong";makekey(other)
    # Test sizes near age chunk and wrapper's 1 MiB boundary with parallel seal/restore.
    sizes=[0,1,15,16,17,63,64,65,1023,1024,1025,65535,65536,65537,131071,131072,131073,1048575,1048576,1048577]*3
    def cycle(i,s):
        d=root/f"cycle-{i}";d.mkdir()
        p=d/"plain";p.write_bytes(random.Random(i).randbytes(s))
        c=d/"cipher";o=d/"out";start=time.monotonic()
        r=v.seal(p,c,recipient);v.restore(c,o,key,r,plaintext_sha256=digest(p))
        return {"test":f"parallel_roundtrip_{i}","pass":digest(p)==digest(o) and not list(d.glob(".hs-stage-*")),"bytes":s,"elapsed_s":round(time.monotonic()-start,4)}
    start=time.monotonic()
    with cf.ThreadPoolExecutor(max_workers=8) as executor:
        checks.extend(executor.map(lambda x:cycle(*x),enumerate(sizes)))
    parallel_s=time.monotonic()-start
    p=root/"large";c=root/"large.age";o=root/"large-restored"
    block=random.Random(2016).randbytes(1024*1024)
    with p.open("wb") as f:
        for _ in range(256): f.write(block)
    start=time.monotonic();r=v.seal(p,c,recipient);seal_s=time.monotonic()-start
    start=time.monotonic();v.restore(c,o,key,r,plaintext_sha256=digest(p));restore_s=time.monotonic()-start
    record("256MiB_exact_roundtrip",digest(p)==digest(o),bytes=p.stat().st_size,seal_seconds=seal_s,restore_seconds=restore_s,overhead=c.stat().st_size-p.stat().st_size)
    o.unlink();p.unlink();c.unlink()
    p=root/"fixture";p.write_bytes(random.Random(3).randbytes(150000));c=root/"fixture.age";r=v.seal(p,c,recipient);data=c.read_bytes()
    record("wrong_receiver_rejected",reject(lambda:v.restore(c,root/"no-output",other,r),root/"no-output"))
    # Mutate authenticated ciphertext including header, body, footer, and chunks.
    offsets={0,1,10,100,1000,len(data)-1,len(data)-2,len(data)//2,65536,131072}
    rng=random.Random(4);offsets.update(rng.sample(range(len(data)),90))
    for i,offset in enumerate(sorted(offsets)):
        corrupt=root/f"corrupt-{i}";d=bytearray(data);d[offset]^=1;corrupt.write_bytes(d);out=root/f"reject-{i}"
        record(f"tamper_rehashed_{offset}",reject(lambda:v.restore(corrupt,out,key,_receipt(corrupt)),out))
        corrupt.unlink()
    for n in [1,16,128,65536,len(data)-1]:
        bad=root/"truncated";bad.write_bytes(data[:-n]);out=root/"truncated-out"
        record(f"truncation_rehashed_{n}",reject(lambda:v.restore(bad,out,key,_receipt(bad)),out))
        bad.unlink()
    # Concurrent destination collisions. All contenders use the same bytes and one fresh destination.
    d=root/"race.age";barrier=threading.Barrier(8)
    def race_seal(i):
        barrier.wait()
        try:return v.seal(p,d,recipient)
        except (OSError,VaultError):return None
    with cf.ThreadPoolExecutor(max_workers=8) as x:results=list(x.map(race_seal,range(8)))
    winners=[i for i in results if i]
    record("concurrent_seal_no_overwrite",len(winners)==1 and _receipt(d)==winners[0] if len(winners)==1 else False,winners=len(winners))
    out=root/"race-out";barrier=threading.Barrier(8)
    def race_restore(i):
        barrier.wait()
        try:return v.restore(c,out,key,r)
        except (OSError,VaultError):return None
    with cf.ThreadPoolExecutor(max_workers=8) as x:results=list(x.map(race_restore,range(8)))
    winners=[i for i in results if i]
    record("concurrent_restore_no_overwrite",len(winners)==1 and digest(out)==digest(p),winners=len(winners))
    # Known authenticity boundary: the public recipient lets anyone encrypt a different valid payload.
    otherp=root/"substitution";otherp.write_bytes(b"synthetic unrelated content");otherc=root/"substitution.age";otherr=v.seal(otherp,otherc,recipient)
    out=root/"substitution-reject"
    record("trusted_original_receipt_rejects_valid_substitution",reject(lambda:v.restore(otherc,out,key,r),out))
    out=root/"authenticated_plaintext_hash_rejects_substitution"
    record("trusted_plaintext_digest_rejects_replaced_receipt",reject(lambda:v.restore(otherc,out,key,otherr,plaintext_sha256=digest(p)),out))
    out=root/"untrusted_receipt_limit"
    v.restore(otherc,out,key,otherr)
    record("known_limitation_untrusted_receipt_accepts_valid_replacement",out.read_bytes()==otherp.read_bytes(),classification="expected threat-model limitation, not evidence of origin authentication")
    # Timeout should never publish.
    v.timeout=0.00001;out=root/"timeout-age"
    record("subprocess_timeout_fails_closed",reject(lambda:v.seal(p,out,recipient),out));v.timeout=1800
    record("no_temp_stage_leaks_after_handled_errors",not list(root.rglob(".hs-stage-*")))
result={"version":"HS-ST01","source_commit":"9c07aa27bb9fd7118c81c3dee66bca842cf3a3a4","synthetic_only":True,"age_version":"v1.4.0","max_concurrency":8,"parallel_wall_s":round(parallel_s,4),"passed":sum(x["pass"] for x in checks),"total":len(checks),"checks":checks}
Path("atlas-stress-result.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps({k:v for k,v in result.items() if k!="checks"},indent=2))
print("failures", [x for x in checks if not x["pass"]])
print("large", next(c for c in checks if c["test"]=="256MiB_exact_roundtrip"))
assert result["passed"]==result["total"]
