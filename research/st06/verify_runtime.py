"""Reproduce portable inference parity using all frozen holdout rows."""
import copy,hashlib,json,math,time
from pathlib import Path
from verifier_batch import PROTOCOL_FEATURES,ANOMALY_FEATURES,REVIEW_FEATURES,PC,AC,RC
from verifier_runtime import load,score,advise,validate

root=Path(__file__).parent/"output"
specs={"protocol":(PROTOCOL_FEATURES,PC,"normal"),"anomaly":(ANOMALY_FEATURES,AC,"normal"),
       "reviewer":(REVIEW_FEATURES,RC,"no_new_allow_on_probe")}
report={"schema":"HS-ST06/portable-runtime/v1","runtime":"Python stdlib","models":{},"negative_checks":0}
for name,(f,l,safe) in specs.items():
    p=root/f"{name}.weights.json";digest=hashlib.sha256(p.read_bytes()).hexdigest()
    mdl=load(p,digest,f,l)
    rows=[json.loads(line) for line in (root/f"{name}.holdout.jsonl").read_text().splitlines()]
    start=time.perf_counter();pred=[score(mdl,r["x"]) for r in rows];ms=(time.perf_counter()-start)*1000
    parity=sum((a==r["prediction"] and abs(b-r["confidence"])<1e-7) for (a,b),r in zip(pred,rows))
    assert parity==len(rows)
    for row in rows:
        assert advise(mdl,row["x"],safe)["authority"]=="advisory_only"
    for bad in ([0]*(len(f)+1),[float("nan")]+[0]*(len(f)-1),[True]+[0]*(len(f)-1)):
        try:score(mdl,bad)
        except ValueError:report["negative_checks"]+=1
        else:raise AssertionError("accepted invalid input")
    for bad in ({"scale":[0]*len(f)},{"classes":["foreign"]*len(l)},{"coef":[[]]}, {"confidence_threshold":0}):
        try:validate(mdl|bad,f,l)
        except ValueError:report["negative_checks"]+=1
        else:raise AssertionError("accepted invalid model")
    try:load(p,"0"*64,f,l)
    except ValueError:report["negative_checks"]+=1
    else:raise AssertionError("accepted wrong hash")
    report["models"][name]={"weights_sha256":digest,"bytes":p.stat().st_size,"rows":len(rows),
                              "prediction_and_confidence_parity":parity,"inference_total_ms":round(ms,4)}
(root/"runtime-qualification.json").write_text(json.dumps(report,indent=2)+"\n")
print(json.dumps(report,indent=2))
