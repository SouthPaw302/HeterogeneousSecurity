"""Actual HS witness/policy connection with only disposable local fixtures."""
import copy,json,os,subprocess,tempfile,hashlib
from pathlib import Path
from hs_crypto.adapters import ALGORITHMS
from hs_fabric import anchor
from hs_storage import signed_manifest as sm
from hs_storage.vault import AgeVault
from hs_kernel.kernel import canonical
from hs_lab.model import build
from shadow_adapter import protocol_observe,policy_observe,anomaly_observe
from advisory_runtime import load
from atlas_correction import OUT
from st07_protocol import flip_b64_char
def model(name):
 p=OUT/name;return load(p,hashlib.sha256(p.read_bytes()).hexdigest())
proto=model("protocol.final.weights.json");review=model("reviewer.weights.json");anomaly=model("anomaly.weights.json")
checks=[]
def ck(name,ok):
 checks.append({"test":name,"pass":bool(ok)});assert ok,name
with tempfile.TemporaryDirectory(prefix="hs-shadow-interface-") as tmp:
 d=Path(tmp);b=Path(os.environ["HS_AGE_BIN"]).absolute()
 subprocess.run([b/"age-keygen","-pq","-o",d/"test.key"],check=True,capture_output=True)
 rcpt=subprocess.check_output([b/"age-keygen","-y",d/"test.key"]).decode().strip()
 vault=AgeVault(b);f=d/"data";f.write_bytes(b"synthetic protocol interface")
 receipt=vault.seal(f,d/"opaque.age",rcpt)
 keys={a:ALGORITHMS[a][2].generate() for a in sm.SIGNERS};wk={a:ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
 trust=sm.Trust("shadow","synthetic",1,rcpt,tuple((a,k.public_key().public_bytes_raw()) for a,k in keys.items()),
       tuple(("w"+str(i),a,k.public_key().public_bytes_raw()) for i,(a,k) in enumerate(wk.items())))
 ws=[anchor.Witness(d/f"w{i}.db",f"w{i}",trust.ledger,a,k,create=True) for i,(a,k) in enumerate(wk.items())]
 def att(n):return [w.attest(n) for w in ws]
 first=sm.sign(receipt,trust,keys);sm.advance_local_witnesses(first,trust,ws)
 latest=sm.sign(receipt,trust,keys,first);sm.advance_local_witnesses(latest,trust,ws)
 for name,e,lab,good in (("current",latest,"normal",True),("stale_signed",first,"stale",False)):
  val=protocol_observe(canonical(e).encode(),trust,1,att,proto)
  ck(name,val["latest_witness_verified"]==good and val["diagnostic"]["label"]==lab and val["permission_decision"] is None)
 bad=copy.deepcopy(latest);bad["proofs"][0]["signature"]=flip_b64_char(bad["proofs"][0]["signature"])
 val=protocol_observe(canonical(bad).encode(),trust,1,att,proto)
 ck("forged_signature",not val["signature_verified"] and val["diagnostic"]["label"]=="signature" and val["permission_decision"] is None)
 val=protocol_observe(canonical(latest).encode(),trust,1,lambda nonce:[],proto)
 ck("witness_loss",val["diagnostic"]["label"]=="abstain_witness_unavailable_or_divergent" and not val["latest_witness_verified"])
 for w in ws:w.close()
base=build();p=policy_observe(base,review)
ck("actual_policy_parser_valid",p["parser_valid"] and p["permission_decision"] is None)
bad=build();bad["nodes"].append(copy.deepcopy(bad["nodes"][0]))
p=policy_observe(bad,review)
ck("actual_policy_parser_invalid",not p["parser_valid"] and p["diagnostic"]["label"]=="deterministic_parser_rejected")
a=anomaly_observe([[3,0,0,0,0] for _ in range(32)],anomaly)
ck("numeric_telemetry",a["diagnostic"]["authority"]=="advisory_only" and a["diagnostic"]["negative_assurance"] is False and a["permission_decision"] is None)
try:anomaly_observe([[True,0,0,0,0] for _ in range(32)],anomaly)
except ValueError:ck("malformed_telemetry_refused",True)
else:raise AssertionError("invalid telemetry accepted")
report={"schema":"HS-ST07/actual-shadow-interface/v1","checks":checks,"total":len(checks),
        "passed":sum(x["pass"] for x in checks),"live_integration":False}
(OUT/"shadow-interface-qualification.json").write_text(json.dumps(report,indent=2)+"\n")
print(json.dumps(report,indent=2))
