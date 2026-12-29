"""ST06 follow-up after independent review. Frozen anomaly weights only.
New seed 506; no model retraining or threshold tuning after the initial holdout.
Stronger deterministic comparator selected on original validation only.
"""
import json,random,hashlib,itertools
from pathlib import Path
from verifier_batch import AC, anomaly_features, predict, metrics, advisory_gate, PC, RC, digest

root=Path(__file__).parent/"output"
def read(name):return [json.loads(l) for l in (root/name).read_text().splitlines()]
val=read("anomaly.validation.jsonl")
original=read("anomaly.holdout.jsonl")
mdl=json.loads((root/"anomaly.weights.json").read_text())
frozen=hashlib.sha256((root/"anomaly.weights.json").read_bytes()).hexdigest()

def stronger(row,w,threshold):
    v=row["x"]
    scores=[w[0]*v[i*6]+w[1]*v[i*6+2]+w[2]*v[i*6+4] for i in range(5)]
    idx=max(range(5),key=lambda j:scores[j])
    return AC[idx+1] if scores[idx]>=threshold else "normal"

grid=[((1.,a,b),t) for a,b,t in itertools.product((0.,.5,1.,2.),(0.,.5,1.),(.45,.55,.70,.85,1.,1.2,1.4,1.6,1.8,2.,2.4))]
runs=[]
for w,t in grid:
    pred=[stronger(r,w,t) for r in val]
    m=metrics(val,pred,[1.]*len(val),AC,"normal")
    runs.append((m["macro_f1"],-m["total_false_safe"],w[1]+w[2],t,w))
# ties: prefer richer comparator then conservative lower threshold.
winner=max(runs,key=lambda x:(x[0],x[1],x[2],-x[3]))
threshold,w=winner[3],winner[4]

def challenge():
    rng=random.Random(506);rows=[]
    for k,label in enumerate(AC):
        for i in range(80):
            n=rng.randint(30,48);start=rng.randint(3,n//2);secondary=rng.choice([x for x in range(5) if x!=k-1]) if k else rng.randrange(5)
            profile=("intermittent","slow-drift","competing-burst","late-brief")[i%4]
            w=[]
            for tick in range(n):
                row=[rng.choices([0,1,2,3],[.66,.27,.055,.015])[0] for _ in range(5)]
                if rng.random()<.18:row[rng.randrange(5)]=rng.choice([1,2,3])
                if k and tick>=start:
                    if profile=="intermittent":prob=.58 if tick%5 in (0,1,2) else .15
                    elif profile=="slow-drift":prob=.18+.56*(tick-start)/max(1,n-start-1)
                    elif profile=="competing-burst":prob=.64
                    else:prob=.85 if tick>=n-6 else .08
                    if rng.random()<prob:row[k-1]=max(row[k-1],rng.choice([1,1,2,2,3]))
                    if rng.random() < (.46 if profile=="competing-burst" else .22):
                        row[secondary]=max(row[secondary],rng.choice([1,2,2,3]))
                if not k and i%4==0 and n//2<=tick<n//2+3:row[secondary]=3
                w.append(row)
            rows.append({"id":f"challenge-{label}-{i}","x":anomaly_features(w),"label":label,"template":profile})
    rng.shuffle(rows);return rows

out={"schema":"HS-ST06/frozen-challenge/v1","weights_sha256":frozen,
     "comparator_calibration_rows":len(val),"comparator_grid":len(grid),"comparator_weights":w,
     "comparator_threshold":threshold,"validation_macro_f1":winner[0],
     "new_seed":506,"no_model_retraining":True}
new=challenge()
for name,rows in (("original_holdout_exploratory",original),("fresh_shifted_challenge",new)):
    p,c=predict(mdl,rows)
    base=[stronger(r,w,threshold) for r in rows]
    out[name]={"model":metrics(rows,p,c,AC,"normal"),"stronger_baseline":metrics(rows,base,[1.]*len(rows),AC,"normal")}
    if name=="fresh_shifted_challenge":
        (root/"anomaly.challenge.jsonl").write_text("".join(json.dumps(r,sort_keys=True,separators=(",",":"))+"\n" for r in rows))
root_checks=0
for labels,safe in ((PC,"normal"),(AC,"normal"),(RC,"no_new_allow_on_probe")):
    for root_state,pred in itertools.product((True,False,None,1,0,"true"),(*labels,"abstain",None,{})):
        result=advisory_gate(root_state,pred,safe)
        assert type(result) is bool and result==(root_state is True and pred==safe)
        root_checks+=1
out["explicit_root_context_checks"]={"total":root_checks,"pass":root_checks}
out["challenge_sha256"]=digest(new)
(root/"challenge-qualification.json").write_text(json.dumps(out,indent=2)+"\n")
print(json.dumps({k:v for k,v in out.items() if k not in ("original_holdout_exploratory","fresh_shifted_challenge")},indent=2))
for label in ("original_holdout_exploratory","fresh_shifted_challenge"):
    for m,r in out[label].items():print(label,m,"accuracy",r["accuracy"],"macro_f1",r["macro_f1"],"coverage",r["coverage"],"high_conf_false_safe",r["high_confidence_false_safe"])
