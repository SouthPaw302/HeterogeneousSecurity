import json,hashlib
from pathlib import Path
import numpy as np
from advisory_runtime import load,protocol,reviewer,anomaly,permission,linear
from atlas_correction import P,R,A,sm,factor,protocol_new,windows,stats,OUT,FIRST
root=Path(__file__).parent
# Export unchanged corrected Gemi reviewer binary weights separately.
r=json.loads((FIRST/"st07_reviewer_corrected.json").read_text())
rp=OUT/"reviewer.weights.json";rp.write_text(json.dumps(r["portable_model_weights"],sort_keys=True,separators=(",",":"))+"\n")
def read_model(p):
    digest=hashlib.sha256(p.read_bytes()).hexdigest();return load(p,digest),digest,p.stat().st_size
p,p_sha,p_bytes=read_model(OUT/"protocol.final.weights.json")
r,r_sha,r_bytes=read_model(rp)
a,a_sha,a_bytes=read_model(OUT/"anomaly.weights.json")
receipt,recipient,src=P._make_receipt_and_recipient();assert src=="age_vault"
rows=protocol_new(receipt,recipient,seed=1027)
clear=0;compound=0
for row in rows:
    out=protocol(p,factor(row["x"]),row["root_allow"])
    assert out["authority"]=="advisory_only"
    if row["label"]=="compound":assert out["label"]=="abstain_compound";compound+=1
    else:assert out["label"]==row["label"];clear+=1
# Reproduce corrected Gemi reviewer inference on exact holdout.
rv,meta=R.generate_split("holdout",120);pred,conf=R.predict(r,rv)
for row,label,c in zip(rv,pred,conf):
    label2,c2,_=linear(r,row["x"])
    assert label==label2 and abs(c-c2)<1e-8
    assert reviewer(r,row["x"],True)["authority"]=="advisory_only"
assert reviewer(r,[],False)["label"]=="deterministic_parser_rejected"
# Reproduce alert-only fresh anomaly evaluation, no normal assurances.
av=windows(1105,180,True);pred=[];conf=[];accepted=[]
for row in av:
    z=anomaly(a,row["x"]);assert not z["negative_assurance"] and z["authority"]=="advisory_only"
    pred.append(z["model_label"]);conf.append(z["confidence"]);accepted.append(z["label"]!="abstain")
am=stats(av,pred,conf,tuple(a["classes"]),"normal",accepted=accepted)
expected=json.loads((OUT/"anomaly.final.json").read_text())["alert_only"]
assert am["selected"]==expected["selected"] and am["selective_correct"]==expected["selective_correct"] and am["high_confidence_false_safe"]==0
denied=0
for root in (False,None,0,1,"true",{},[]):
    assert permission(root) is False;denied+=1
assert permission(True)
report={"schema":"HS-ST07/portable-advisory-qualification/v1","protocol_clear":clear,"compound_abstentions":compound,
        "reviewer_score_parity_rows":len(rv),"reviewer_invalid_gate":meta["invalid_rejected_by_parser"],
        "anomaly_rows":len(av),"alert_precision":am["selective_accuracy"],"alert_coverage":am["coverage"],
        "permission_boundary_denied_contexts":denied,"portable_stdlib_only":True,
        "weights":{"protocol":{"sha256":p_sha,"bytes":p_bytes},"reviewer":{"sha256":r_sha,"bytes":r_bytes},"anomaly":{"sha256":a_sha,"bytes":a_bytes}},
        "production":False}
(OUT/"portable-qualification.json").write_text(json.dumps(report,indent=2)+"\n")
print(json.dumps(report,indent=2))
