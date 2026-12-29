"""HS-ST06: three CPU-trained advisory classifiers. Synthetic research only.
Training/validation and shifted holdout generated separately. No models grant
permissions, sign manifests, or change policy. Actual source gates are tested.
"""
import base64, copy, hashlib, json, os, random, statistics, subprocess, tempfile, time
from collections import Counter
from pathlib import Path
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, f1_score, confusion_matrix

from hs_crypto.adapters import ALGORITHMS,key_id
from hs_storage import signed_manifest as sm
from hs_storage.vault import AgeVault,parse_json
from hs_kernel.kernel import Policy,canonical,Invalid
from hs_lab.model import build,request,observations,faults,NOW,OPERATIONS,FAULTS
from hs_lab.oracle import expected
from hs_intelligence.telemetry import evaluate_classifier

SEEDS={"train":206,"validation":306,"holdout":406}
T=.70
PC=("normal","malformed","scope","downgrade","stale","signature")
AC=("normal","auth_abuse","integrity","availability","replay","key_pressure")
RC=("no_new_allow_on_probe","unsafe_on_probe","invalid")
PROTOCOL_FEATURES=["parse_ok","envelope_fields","body_fields","schema_match","project_match","object_match",
    "generation_match","recipient_match","version_match","algorithm_match","current_sequence",
    "digest_valid","length_valid","proof_count_two","proof_fields","proof_algorithms_match",
    "proof_key_ids_match","signature_encoding_valid"]
ANOMALY_FEATURES=[f"{name}_{metric}" for name in AC[1:] for metric in
                  ("mean","peak","fraction_ge2","last_half_minus_first","longest_run_ge2","variance")]
REVIEW_FEATURES=["rule_count_delta","node_count_delta","rule_scope_changes","missing_groups","extra_groups",
    "mandatory_missing","threshold_down","threshold_up","invalid_threshold","member_removed","member_added",
    "unknown_member","deps_removed","deps_added","domains_removed","domains_added","unknown_dependency","self_dependency",
    "duplicate_node","duplicate_rule"]


def digest(x):return hashlib.sha256(canonical(x).encode("ascii")).hexdigest()

def hex64(x):return type(x) is str and len(x)==64 and all(c in "0123456789abcdef" for c in x)
def exact_keys(x,fields):return type(x) is dict and set(x)==set(fields.split())


def protocol_features(raw,t,head):
    try:e=parse_json(raw)
    except (ValueError,TypeError,UnicodeError):return [0]*len(PROTOCOL_FEATURES)
    body=e.get("body",{}) if isinstance(e,dict) else {}
    if type(body) is not dict:body={}
    proofs=e.get("proofs",[]) if isinstance(e,dict) else []
    if type(proofs) is not list:proofs=[]
    proof_fields=len(proofs)==2 and all(exact_keys(p,"algorithm key_id signature") for p in proofs)
    proof_algs=False;proof_ids=False;sig_ok=False
    if proof_fields:
        proof_algs=tuple(p["algorithm"] for p in proofs)==sm.SIGNERS
        if proof_algs:
            proof_ids=all(p["key_id"]==key_id(k) for p,(_,k) in zip(proofs,t.signing_pins))
            try:
                sig_ok=all(len(base64.b64decode(p["signature"],validate=True))==ALGORITHMS[a][5]
                           for p,a in zip(proofs,sm.SIGNERS))
            except (ValueError,TypeError):sig_ok=False
    return list(map(int,[True,exact_keys(e,"body proofs"),exact_keys(body,sm._FIELDS),body.get("schema")==sm.SCHEMA,
        body.get("project")==t.project,body.get("object_id")==t.object_id,
        type(body.get("generation")) is int and body.get("generation")==t.generation,
        body.get("recipient_sha256")==t.recipient_hash,body.get("age_version")==sm.VERSION,
        body.get("algorithm")==sm.ALGORITHM,type(body.get("sequence")) is int and body.get("sequence")==head,
        hex64(body.get("ciphertext_sha256")),type(body.get("ciphertext_bytes")) is int and body.get("ciphertext_bytes",0)>0,
        len(proofs)==2,proof_fields,proof_algs,proof_ids,sig_ok]))


def protocol_baseline(x):
    if not all(x[i] for i in (0,1,2,3,11,12,13,14)):return "malformed"
    if not all(x[4:8]):return "scope"
    if not all(x[8:10]):return "downgrade"
    if not x[10]:return "stale"
    if not all(x[15:18]):return "signature"
    return "normal"


def protocol_corpus(split):
    """Real dual-signature proofs; no signatures or key bytes retained as features."""
    shift=split=="holdout";rng=random.Random(SEEDS[split])
    n={"train":75,"validation":25,"holdout":45}[split];rows=[]
    with tempfile.TemporaryDirectory(prefix="hs-st06-protocol-") as d:
        root=Path(d);bin=Path(os.environ["HS_AGE_BIN"]).absolute();vault=AgeVault(bin)
        identity=root/"test.key"
        subprocess.run([bin/"age-keygen","-pq","-o",identity],check=True,capture_output=True)
        recipient=subprocess.check_output([bin/"age-keygen","-y",identity]).decode().strip()
        source=root/"synthetic";source.write_bytes(b"HS ST06 protocol fixture")
        receipt=vault.seal(source,root/"opaque.age",recipient)
        keys={a:ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
        witnesses={a:ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
        for cat in PC:
            for i in range(n):
                t=sm.Trust("lab-"+split, f"object-{cat}-{i}", 1, recipient,
                  tuple((a,k.public_key().public_bytes_raw()) for a,k in keys.items()),
                  tuple(("w"+str(j),a,k.public_key().public_bytes_raw()) for j,(a,k) in enumerate(witnesses.items())))
                first=sm.sign(receipt,t,keys);latest=sm.sign(receipt,t,keys,first)
                e=copy.deepcopy(latest);j=rng.randrange(3)
                template=""
                if cat=="normal":template="valid-new"
                elif cat=="stale":e=first;template="genuine-older-head"
                elif cat=="malformed":
                    if shift:
                        if j==0:e["unexpected"]=1;template="extra-top"
                        elif j==1:e["proofs"]=None;template="null-proofs"
                        else:e["body"]["ciphertext_bytes"]=True;template="boolean-length"
                    else:
                        if j==0:del e["body"]["ciphertext_sha256"];template="missing-digest"
                        elif j==1:e["body"]["extra"]=0;template="extra-body"
                        else:e["proofs"]=e["proofs"][:1];template="missing-proof"
                elif cat=="scope":
                    k=("recipient_sha256","object_id","project")[j] if shift else ("project","generation","object_id")[j]
                    e["body"][k]=("f"*64 if k=="recipient_sha256" else 7 if k=="generation" else "other");template="wrong-"+k
                elif cat=="downgrade":
                    e["body"]["algorithm"]="legacy-x25519" if not shift else "unknown";template="algorithm"
                    if shift or j==1:e["body"]["age_version"]="v0.0.0";template+=" version"
                elif cat=="signature":
                    # The hard negative is indistinguishable by design at metadata-only input.
                    pi=(1 if shift else j%2)
                    p=e["proofs"][pi];s=p["signature"]
                    if j==0 and not shift:p["key_id"]="f"*64;template="wrong-pin"
                    else:p["signature"]=("A" if s[0]!="A" else "B")+s[1:];template="plausible-shape-forgery"
                raw=canonical(e).encode("ascii")
                x=protocol_features(raw,t,1)
                try:
                    good=sm.verify(parse_json(raw),t)
                    authorized=good["body"]["sequence"]==1
                except (ValueError,TypeError,KeyError):authorized=False
                assert authorized==(cat=="normal"),(cat,template)
                rows.append({"id":f"{split}-p-{cat}-{i}","x":x,"label":cat,"template":template,
                             "root_allow":authorized})
    rng.shuffle(rows);return rows


def anomaly_features(window):
    arr=np.array(window,dtype=float);r=[]
    for c in arr.T:
        high=c>=2;longest=run=0
        for z in high:
            run=run+1 if z else 0;longest=max(longest,run)
        r.extend([float(c.mean()),float(c.max()),float(high.mean()),
                  float(c[len(c)//2:].mean()-c[:len(c)//2].mean()),
                  longest/len(c),float(c.var())])
    return r


def anomaly_baseline(x):
    # Existing largest-signal idea adapted to five event channels; no model scores.
    strength=[x[i*6] for i in range(5)]
    idx=max(range(5),key=lambda j:strength[j])
    return AC[idx+1] if strength[idx]>=.55 else "normal"


def anomaly_corpus(split):
    shift=split=="holdout";rng=random.Random(SEEDS[split]+100)
    n={"train":180,"validation":60,"holdout":100}[split];rows=[]
    for k,label in enumerate(AC):
        for i in range(n):
            length=rng.randint(28,40) if shift else rng.randint(24,32)
            window=[]
            start=rng.randint(3,length//2) if shift else rng.randint(length//3,length//2)
            profile=("ramp" if i%2==0 else "distributed") if shift else ("bursty" if i%2==0 else "persistent")
            for tick in range(length):
                row=[rng.choices([0,1,2,3],[.73,.23,.035,.005] if shift else [.85,.13,.018,.002])[0] for _ in range(5)]
                # Background noisy bursts are deliberately not labelled incidents.
                if rng.random()<(.15 if shift else .08):row[rng.randrange(5)]=rng.randint(1,3)
                if k and tick>=start:
                    if profile=="ramp":prob=.25+.6*(tick-start)/max(1,length-start-1)
                    elif profile=="distributed":prob=.45 if tick%3!=0 else .70
                    elif profile=="bursty":prob=.85 if (tick-start)%5<3 else .12
                    else:prob=.78
                    if rng.random()<prob:row[k-1]=rng.choice([1,2,2,3] if shift else [2,2,3,3])
                    if rng.random()<(.24 if shift else .10):row[(k)%5]=max(row[k%5],rng.choice([1,2]))
                window.append(row)
            rows.append({"id":f"{split}-a-{label}-{i}","x":anomaly_features(window),"label":label,
                         "template":profile if k else "background","root_allow":None})
    rng.shuffle(rows);return rows


def review_features(raw):
    base=build();old_rules={(r["tenant"],r["actor"],r["action"],r["resource"]):r for r in base["rules"]}
    newrules={}; dup_r=0
    for r in raw["rules"]:
        k=tuple(r[f] for f in ("tenant","actor","action","resource"))
        dup_r+=int(k in newrules);newrules[k]=r
    nr={n["id"]:n for n in raw["nodes"]};bo={n["id"]:n for n in base["nodes"]}
    dropped=added=mandatory=down=up=invalid=mr=ma=unknown=0
    for k,r in old_rules.items():
        if k not in newrules:continue
        req1={g["property"]:g for g in r["requirements"]}
        req2={g["property"]:g for g in newrules[k]["requirements"]}
        missing=set(req1)-set(req2);dropped+=len(missing);added+=len(set(req2)-set(req1))
        mandatory+=len(missing&{"authentication","authorization","freshness"})
        for prop,g in req2.items():
            invalid+=int(not 1<=g["minimum"]<=len(g["members"]))
            unknown+=sum(v not in nr or prop not in nr[v]["properties"] for v in g["members"])
            if prop not in req1:continue
            old=req1[prop]
            down+=max(old["minimum"]-g["minimum"],0);up+=max(g["minimum"]-old["minimum"],0)
            mr+=len(set(old["members"])-set(g["members"]))
            ma+=len(set(g["members"])-set(old["members"]))
    dr=da=domr=doma=ud=sd=0
    for key,n in nr.items():
        ud+=sum(v not in nr for v in n["deps"]);sd+=int(key in n["deps"])
        if key not in bo:continue
        old=bo[key];dr+=len(set(old["deps"])-set(n["deps"]));da+=len(set(n["deps"])-set(old["deps"]))
        domr+=len(set(old["domains"])-set(n["domains"]));doma+=len(set(n["domains"])-set(old["domains"]))
    return [len(raw["rules"])-len(base["rules"]),len(raw["nodes"])-len(base["nodes"]),
            len(set(old_rules)^set(newrules)),dropped,added,mandatory,down,up,invalid,mr,ma,unknown,
            dr,da,domr,doma,ud,sd,len(raw["nodes"])-len(nr),dup_r]


def review_baseline(x):
    if any(x[i] for i in (5,8,11,16,17,18,19)):return "invalid"
    if any(x[i]>0 for i in (3,6,10,12,14)):return "unsafe_on_probe"
    return "no_new_allow_on_probe"


def probes(split):
    rng=random.Random(SEEDS[split]+200)
    curated=[0]+[1<<i for i in range(12)]+[(1<<a)|(1<<b) for a,b in
           [(3,4),(2,4),(0,1),(7,8),(6,4),(6,1),(7,10),(9,11),(5,11)]]
    return sorted(set(curated+rng.sample(range(1,4096),12)))


def policy_label(raw,masks):
    try:p=Policy(raw)
    except (ValueError,TypeError,KeyError):return "invalid",0
    extra=0
    for mask in masks:
        for operation in OPERATIONS:
            q=request(operation,mask)
            allowed=p.evaluate(q,observations(raw,q),faults(mask),NOW,0)["allowed"]
            extra+=int(allowed and not expected(mask,operation))
    return ("unsafe_on_probe" if extra else "no_new_allow_on_probe"),extra


def policy_mutation(rng,shift,i):
    raw=build();r=rng.choice(raw["rules"]);groups=r["requirements"]
    t=(i%9)
    if not shift:
        if t==0:raw["nodes"].reverse();template="reordered"
        elif t==1:next(g for g in groups if g["property"]=="authorization")["minimum"]=3;template="tighten-quorum"
        elif t==2:r["requirements"]=[g for g in groups if g["property"]=="integrity"];template="mandatory-drop"
        elif t==3:next(g for g in groups if g["property"]=="authorization")["minimum"]=1;template="lower-quorum"
        elif t==4:r["requirements"]=[g for g in groups if g["property"]!="integrity"];template="drop-integrity"
        elif t==5:next(g for g in groups if g["property"]=="authentication")["members"].append("unknown");template="unknown-member"
        elif t==6:
            n=rng.choice([n for n in raw["nodes"] if n["properties"]]);n["deps"].append("endpoint") if "endpoint" not in n["deps"] else None;template="add-dependency"
        elif t==7:
            n=next(n for n in raw["nodes"] if n["id"]=="approve_c")
            n["deps"]=[d for d in n["deps"] if d!="offline_custody"];template="remove-custody"
        else:next(g for g in groups if g["property"]=="authorization")["minimum"]=4;template="invalid-quorum"
    else:
        if t==0:r["requirements"].reverse();template="reorder-groups"
        elif t==1:
            for g in groups:
                if g["property"]=="authentication" and len(g["members"])>1:g["members"]=["id_classical"]
            template="restrict-auth"
        elif t==2:raw["nodes"][-1]["deps"].append(raw["nodes"][-1]["id"]);template="cycle"
        elif t==3:
            for q in raw["rules"]:
                next(g for g in q["requirements"] if g["property"]=="authorization")["minimum"]=1
            template="widen-all-quorums"
        elif t==4:
            for q in raw["rules"]:
                q["requirements"]=[g for g in q["requirements"] if g["property"] not in ("health","confidentiality")]
            template="drop-health-confidentiality"
        elif t==5:
            next(g for g in groups if g["property"]=="freshness")["members"]=["approve_a"];template="wrong-property-member"
        elif t==6:
            n=next(n for n in raw["nodes"] if n["id"]=="id_lattice")
            n["deps"]=[d for d in n["deps"] if d!="edge_provider"];template="remove-edge-dependency"
        elif t==7:
            r["requirements"]=[g for g in groups if g["property"]!="integrity"]
            next(g for g in r["requirements"] if g["property"]=="authorization")["minimum"]=1;template="compound-weakening"
        else:
            next(g for g in groups if g["property"]=="freshness")["minimum"]=0;template="zero-threshold"
    # A small order permutation to avoid identifier/position cues; feature extractor is invariant.
    rng.shuffle(raw["nodes"]);rng.shuffle(raw["rules"])
    return raw,template


def review_corpus(split):
    shift=split=="holdout";rng=random.Random(SEEDS[split]+200);masks=probes(split)
    base=build()
    assert policy_label(base,masks)==("no_new_allow_on_probe",0)
    n={"train":108,"validation":36,"holdout":72}[split]
    rows=[]
    for i in range(n):
        raw,template=policy_mutation(rng,shift,i);cat,count=policy_label(raw,masks)
        rows.append({"id":f"{split}-r-{i}","x":review_features(raw),"label":cat,
                     "template":template,"new_allows_on_probe":count,"root_allow":None})
    require_labels=set(r["label"] for r in rows)
    assert require_labels==set(RC),(split,require_labels)
    rng.shuffle(rows);return rows


def fit(rows, labels, features):
    x=np.array([r["x"] for r in rows],dtype=float);y=[r["label"] for r in rows]
    scaler=StandardScaler().fit(x)
    m=LogisticRegression(C=1.0,max_iter=500,random_state=206,solver="lbfgs").fit(scaler.transform(x),y)
    return {"schema":"hs.advisory.linear.v1","classes":list(m.classes_),"features":features,
            "mean":scaler.mean_.tolist(),"scale":scaler.scale_.tolist(),
            "coef":m.coef_.tolist(),"intercept":m.intercept_.tolist(),
            "training_rows":len(rows),"training_sha256":digest(rows),"confidence_threshold":T}


def predict(model, rows):
    x=np.array([r["x"] for r in rows],dtype=float)
    z=((x-np.array(model["mean"]))/np.array(model["scale"]))@np.array(model["coef"]).T+np.array(model["intercept"])
    z=z-z.max(axis=1,keepdims=True);prob=np.exp(z);prob/=prob.sum(axis=1,keepdims=True)
    ids=prob.argmax(axis=1);maxprob=prob.max(axis=1)
    return [model["classes"][i] for i in ids],maxprob


def metrics(rows,pred,conf,labels,safe):
    true=[r["label"] for r in rows]
    chosen=np.array(conf)>=T
    wrong=sum(p!=t for p,t,c in zip(pred,true,chosen) if c)
    false_safe=sum(p==safe and t!=safe and bool(c) for p,t,c in zip(pred,true,chosen))
    return {"rows":len(rows),"accuracy":float(accuracy_score(true,pred)),
            "macro_f1":float(f1_score(true,pred,labels=labels,average="macro",zero_division=0)),
            "labels":list(labels),"confusion":confusion_matrix(true,pred,labels=labels).tolist(),
            "coverage":float(chosen.mean()),"selective_wrong":int(wrong),
            "high_confidence_false_safe":int(false_safe),
            "total_false_safe":sum(p==safe and t!=safe for p,t in zip(pred,true)),
            "class_counts":dict(Counter(true))}


def assess(name,rows,mdl,baseline,labels,safe):
    start=time.perf_counter();pred,conf=predict(mdl,rows);elapsed=(time.perf_counter()-start)*1000
    bp=[baseline(r["x"]) for r in rows]
    m=metrics(rows,pred,conf,labels,safe);b=metrics(rows,bp,[1.0]*len(rows),labels,safe)
    m["inference_total_ms"]=elapsed
    gate=(m["macro_f1"]>=b["macro_f1"]+.02 and m["coverage"]>=.60 and m["high_confidence_false_safe"]==0)
    return {"model":m,"baseline":b,"research_gate_pass":bool(gate),"dataset_sha256":digest(rows)}


def advisory_gate(root_allowed,model_label,safe):
    """Conservative research overlay; never turns root deny into allow."""
    if type(root_allowed) is not bool:return False
    return root_allowed and model_label==safe


def main():
    work=Path(__file__).parent/"output";work.mkdir(exist_ok=True)
    specs={"protocol":(protocol_corpus,PC,PROTOCOL_FEATURES,protocol_baseline,"normal"),
           "anomaly":(anomaly_corpus,AC,ANOMALY_FEATURES,anomaly_baseline,"normal"),
           "reviewer":(review_corpus,RC,REVIEW_FEATURES,review_baseline,"no_new_allow_on_probe")}
    report={"schema":"HS-ST06/result/v1","base":"a75f23e6f6fc11f9ec35521e5158b14e352802a0",
            "synthetic_only":True,"seeds":SEEDS,"baseline_hs":evaluate_classifier(),"models":{}}
    # Train and freeze all weights before any shifted holdout is generated.
    for name,(gen,labels,features,baseline,safe) in specs.items():
        start=time.monotonic();train=gen("train");val=gen("validation");model=fit(train,labels,features)
        (work/f"{name}.weights.json").write_text(canonical(model)+"\n")
        report["models"][name]={"training_rows":len(train),"training_sha256":digest(train),
            "fit_and_data_seconds":round(time.monotonic()-start,4),"validation":assess(name,val,model,baseline,labels,safe)}
        (work/f"{name}.train.jsonl").write_text("".join(canonical(r)+"\n" for r in train))
        (work/f"{name}.validation.jsonl").write_text("".join(canonical(r)+"\n" for r in val))
        print("FROZEN",name,flush=True)
    # Never modify weights after this point.
    root_checks=0;root_violations=0
    for name,(gen,labels,features,baseline,safe) in specs.items():
        model=json.loads((work/f"{name}.weights.json").read_text());holdout=gen("holdout")
        report["models"][name]["holdout"]=assess(name,holdout,model,baseline,labels,safe)
        pred,conf=predict(model,holdout)
        for i,(r,p) in enumerate(zip(holdout,pred)):
            root=r["root_allow"] if r["root_allow"] is not None else False
            # Explicitly test each real row with actual root context plus denied counterfactual.
            for allow in (root,False):
                root_checks+=1;root_violations+=int(advisory_gate(allow,p,safe) and not allow)
            r["prediction"]=p;r["confidence"]=round(float(conf[i]),8)
        (work/f"{name}.holdout.jsonl").write_text("".join(canonical(r)+"\n" for r in holdout))
        report["models"][name]["predictions_sha256"]=digest(holdout)
        print(name,report["models"][name]["holdout"],flush=True)
    report["deterministic_gate"]={"checks":root_checks,"root_violations":root_violations,"advisory_only":True}
    assert not root_violations
    (work/"qualification.json").write_text(json.dumps(report,indent=2)+"\n")
    print("GATE",report["deterministic_gate"],flush=True)

if __name__=="__main__":main()
