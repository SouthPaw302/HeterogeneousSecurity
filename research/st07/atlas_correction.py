"""Independent correction of Gemi ST07: factor protocol evidence, verify reviewer
binary inference, and train explicit mixed-event anomaly classifier.
No model is permission or evidence authority. Synthetic research only.
"""
import copy,hashlib,json,os,random,tempfile,time
from collections import Counter
from dataclasses import replace
from pathlib import Path
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score,f1_score,confusion_matrix
import st07_protocol as P
import st07_anomaly as A
import st07_reviewer as R
from hs_storage import signed_manifest as sm
from hs_storage.vault import parse_json
from hs_crypto.adapters import ALGORITHMS
from hs_kernel.kernel import canonical,Policy
from hs_lab.model import build,OPERATIONS,faults,observations,request,NOW
from hs_lab.oracle import expected

OUT=Path(__file__).parent/"output-atlas";OUT.mkdir(exist_ok=True)
FIRST=Path(__file__).parent/"output-first"
def sha(x):return hashlib.sha256(canonical(x).encode("ascii")).hexdigest()
def result(name,x): (OUT/(name+".json")).write_text(json.dumps(x,indent=2)+"\n")
def stats(rows,pred,conf,labels,safe,threshold=.70,accepted=None):
    labels=list(labels); true=[r["label"] for r in rows]
    a=np.array(conf)>=threshold if accepted is None else np.array(accepted,dtype=bool)
    n=int(a.sum());wrong=int(sum(p!=t for p,t,q in zip(pred,true,a) if q))
    return {"rows":len(rows),"accuracy":float(accuracy_score(true,pred)),
        "macro_f1":float(f1_score(true,pred,labels=labels,average="macro",zero_division=0)),
        "selected":n,"coverage":float(a.mean()),"selective_correct":n-wrong,
        "selective_accuracy":float((n-wrong)/n) if n else 0.,
        "high_confidence_false_safe":int(sum(p==safe and t!=safe and q for p,t,q in zip(pred,true,a))),
        "total_false_safe":int(sum(p==safe and t!=safe for p,t in zip(pred,true))),
        "labels":labels,"confusion":confusion_matrix(true,pred,labels=labels).tolist(),
        "class_counts":dict(Counter(true))}

# Evidence factorization conveys the existing deterministic observations, not labels.
def factor(x):
    return [int(all(x[i] for i in (0,1,2,3,11,12,13,14,15,16,17))),
        int(all(x[4:8])),int(all(x[8:10])),int(bool(x[10])),int(all(x[18:24]))]

def protocol_new(receipt,recipient,seed=1007):
    rng=random.Random(seed);keys={a:ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
    wit={a:ALGORITHMS[a][2].generate() for a in sm.SIGNERS};rows=[]
    pins=tuple((a,k.public_key().public_bytes_raw()) for a,k in keys.items())
    wp=tuple((f"atlas-w{i}",a,k.public_key().public_bytes_raw()) for i,(a,k) in enumerate(wit.items()))
    for cat in (*P.LABELS,"compound"):
        for i in range(60 if cat!="compound" else 30):
            t=sm.Trust(f"atlas-clear-{seed}",f"case-{cat}-{i}",7,recipient,pins,wp)
            first=sm.sign(receipt,t,keys);latest=sm.sign(receipt,t,keys,first)
            e=copy.deepcopy(latest);j=(rng.randrange(3) if seed!=1007 else i%3);template=""
            if cat=="normal":template="new-valid-dual-proof"
            elif cat=="stale":e=first;template="new-valid-older"
            elif cat=="scope":
                # Genuine signature from a different object/project/generation, not only a tampered signature.
                other=replace(t,object_id="unrelated") if j==0 else replace(t,project="foreign") if j==1 else replace(t,generation=8)
                prior=sm.sign(receipt,other,keys);e=sm.sign(receipt,other,keys,prior);template="valid-signed-other-scope"
            elif cat=="malformed":
                if j==0:e["body"]["previous_checkpoint_sha256"]=None;template="nonstring-link"
                elif j==1:e["proofs"].append(copy.deepcopy(e["proofs"][0]));template="extra-proof"
                else:e["body"]["schema"]="hs.unknown.manifest.v2";template="schema-replacement"
            elif cat=="downgrade":
                if j==0:e["body"]["algorithm"]="classic";template="alternate-algorithm"
                elif j==1:e["body"]["age_version"]="v1.3.0";template="older-version"
                else:e["body"]["algorithm"]="x25519";e["body"]["age_version"]="v1.2.0";template="both-downgraded"
            elif cat=="signature":
                p=e["proofs"][j%2];p["signature"]=P.flip_b64_char(p["signature"],rng.randint(4,30));template="new-shaped-forgery"
            else:
                e["body"]["object_id"]="foreign";e["body"]["algorithm"]="classic";template="multiple-primary-gates"
            raw=canonical(e).encode("ascii");x=P.observe_protocol_gates(raw,t,1)
            try:root=sm.verify(parse_json(raw),t)["body"]["sequence"]==1
            except (ValueError,TypeError,KeyError):root=False
            assert root==(cat=="normal")
            rows.append(dict(id=f"atlas-p-{cat}-{i}",x=x,label=cat,template=template,root_allow=root))
    rng.shuffle(rows);return rows

def protocol():
    receipt,recipient,source=P._make_receipt_and_recipient();assert source=="age_vault"
    train=P.build_corpus("train",receipt,recipient)+P.build_corpus("validation",receipt,recipient)
    model=DecisionTreeClassifier(max_depth=5,min_samples_leaf=2,random_state=1007)
    model.fit([factor(r["x"]) for r in train],[r["label"] for r in train])
    tree=model.tree_
    weights={"schema":"hs.advisory.factor-tree.v1","classes":list(model.classes_),
             "features":["format","scope","version_algorithm","freshness","signature"],"children_left":tree.children_left.tolist(),
             "children_right":tree.children_right.tolist(),"feature":tree.feature.tolist(),"threshold":tree.threshold.tolist(),
             "leaf_values":tree.value.reshape(tree.node_count,-1).tolist(),"training_rows":len(train)}
    result("protocol.weights",weights)
    hold=protocol_new(receipt,recipient);clear=[r for r in hold if r["label"]!="compound"]
    pred=list(model.predict([factor(r["x"]) for r in clear]));conf=model.predict_proba([factor(r["x"]) for r in clear]).max(axis=1)
    baseline=[P.evidence_aware_baseline(r["x"]) for r in clear]
    m=stats(clear,pred,conf,P.LABELS,"normal");b=stats(clear,baseline,[1]*len(clear),P.LABELS,"normal")
    compounds=[r for r in hold if r["label"]=="compound"]
    # Scope and version both fail; cryptographic mismatch is downstream, not an independent cause.
    abstained=sum(sum(1-i for i in factor(r["x"])[:4])>1 and not r["root_allow"] for r in compounds)
    out={"training_rows":len(train),"new_seed":1007,"clear":m,"same_evidence_baseline":b,"compound_cases":len(compounds),
         "compound_abstained":abstained,"actual_root_false_allows":sum(r["root_allow"] and r["label"]!="normal" for r in hold),
         "evidence_digest":sha(hold),"interpretation":"learned diagnostic parity only, independent verifier mandatory"}
    result("protocol",out);print("protocol",m["accuracy"],m["selective_accuracy"],m["coverage"],abstained,flush=True)

def reviewer():
    model=json.loads((FIRST/"st07_reviewer_corrected.json").read_text())["portable_model_weights"]
    rng=random.Random(1009);base=build();base_p=Policy(base)
    masks=R.build_label_probes(1009,random_samples=64)
    rows=[];invalid=0
    for i in range(100):
        raw=build();q=rng.choice(raw["rules"]);j=i%10
        if j==0:
            # Safe: reduce auth alternatives and add conservative dependency.
            g=next(g for g in q["requirements"] if g["property"]=="authentication")
            g["members"]=["id_lattice"]
        elif j==1:
            next(g for g in q["requirements"] if g["property"]=="authorization")["minimum"]=3
        elif j==2:
            # Unsafe: remove integrity from all rules with a small unrelated restriction.
            for r in raw["rules"]:r["requirements"]=[g for g in r["requirements"] if g["property"]!="integrity"]
            next(g for g in q["requirements"] if g["property"]=="authentication")["members"]=["id_local"]
        elif j==3:
            next(g for g in q["requirements"] if g["property"]=="authorization")["minimum"]=1
        elif j==4:
            n=next(n for n in raw["nodes"] if n["id"]=="approve_c");n["deps"]=[d for d in n["deps"] if d!="offline_custody"]
        elif j==5:
            # Invalid: duplicate node.
            raw["nodes"].append(copy.deepcopy(raw["nodes"][0]))
        elif j==6:
            # Invalid: property mismatch.
            next(g for g in q["requirements"] if g["property"]=="freshness")["members"]=["id_local"]
        elif j==7:
            n=next(n for n in raw["nodes"] if n["id"]=="approve_a")
            n["deps"].append("endpoint") if "endpoint" not in n["deps"] else None
        elif j==8:
            raw["rules"].reverse();raw["nodes"].reverse()
        else:
            for r in raw["rules"]:
                if r["action"]=="admin_change":r["requirements"]=[g for g in r["requirements"] if g["property"]!="health"]
        p,err=R.validate_policy(raw)
        if p is None:invalid+=1;continue
        x=R.extract_features(raw,p,base,base_p);lab,extra=R.oracle_label(raw,p,masks)
        rows.append({"id":f"atlas-review-{i}","x":x,"label":lab,"extra":extra})
    pred,conf=R.predict(model,rows);baseline=[R.rule_baseline(r["x"]) for r in rows]
    m=stats(rows,pred,conf,R.VALID_CLASSES,R.SAFE_CLASS)
    b=stats(rows,baseline,[1]*len(rows),R.VALID_CLASSES,R.SAFE_CLASS)
    # Operational invariant: invalid parser cases never reach ML; "safe" is only a finite probe conclusion.
    out={"new_seed":1009,"total_candidates":100,"invalid_rejected":invalid,"valid":m,
         "same_evidence_baseline":b,"label_probe_count":len(masks),"weights_unchanged":True,
         "evidence_digest":sha(rows),"interpretation":"only advisory selected predictions; actual graph parser and probe oracle decide"}
    result("reviewer",out);print("reviewer",m["accuracy"],m["selective_accuracy"],m["coverage"],m["high_confidence_false_safe"],flush=True)

# Temporal curriculum: Gemi's features and validation-only calibrated linear model,
# add explicit mixed source class and nonstationary windows; preserve ambiguous cases.
MIX_CLASSES=(*A.CLASSES,"mixed")
def windows(seed,n,held):
    rng=random.Random(seed);rows=[]
    for k,label in enumerate(MIX_CLASSES):
        for i in range(n):
            length=rng.randint(30,48);start=rng.randint(3,length//2)
            primary=(k-1)%5 if 0<k<6 else rng.randrange(5)
            secondary=rng.choice([c for c in range(5) if c!=primary])
            profile=(("step-pulse","slow-ramp","persistent-low","late-spike") if not held
                     else ("interrupted-signal","changing-strength","plateau","short-late"))[i%4]
            window=[]
            for tick in range(length):
                row=[rng.choices([0,1,2,3],[.73,.22,.045,.005] if not held else [.69,.25,.05,.01])[0] for _ in range(5)]
                if rng.random()<.14:row[rng.randrange(5)]=rng.choice([1,2,3])
                if label=="normal" and i%4==0 and length//2<=tick<length//2+3:row[secondary]=3
                if label!="normal" and tick>=start:
                    progress=(tick-start)/max(1,length-start-1)
                    if i%4==0:strength=.85 if (tick-start)%6<4 else .22
                    elif i%4==1:strength=.45+.45*progress
                    elif i%4==2:strength=.72
                    else:strength=.88 if progress>.45 else .24
                    if held:strength=max(.2,strength-.06)
                    if rng.random()<strength:row[primary]=max(row[primary],rng.choice([1,2,2,3]))
                    other_prob=strength if label=="mixed" else .17 if not held else .22
                    if rng.random()<other_prob:row[secondary]=max(row[secondary],rng.choice([1,2,2,3] if label=="mixed" else [1,1,2]))
                window.append(row)
            rows.append({"id":f"{seed}-a-{label}-{i}","x":A.extract_features(window),"label":label,"template":profile})
    rng.shuffle(rows);return rows

def softmax(z):
    z=z-z.max(axis=1,keepdims=True);p=np.exp(z);return p/p.sum(axis=1,keepdims=True)
def anomaly():
    train=windows(1101,240,False)+windows(1102,120,False)
    val=windows(1103,80,False)
    x=np.array([r["x"] for r in train]);y=[r["label"] for r in train]
    scaler=StandardScaler().fit(x);clf=LogisticRegression(C=.75,max_iter=700,random_state=1101).fit(scaler.transform(x),y)
    # Thresholds selected only on new validation, not final heldout.
    def distribution(rows):
        z=scaler.transform(np.array([r["x"] for r in rows]))@clf.coef_.T+clf.intercept_;p=softmax(z)
        order=np.sort(p,axis=1);return [clf.classes_[i] for i in p.argmax(axis=1)],order[:,-1],order[:,-1]-order[:,-2]
    pred,conf,margin=distribution(val)
    candidates=[]
    for t in (.70,.75,.80,.85,.90,.95):
        for mg in (.10,.15,.20,.30):
            accepted=(conf>=t)&(margin>=mg)
            a=stats(val,pred,conf,MIX_CLASSES,"normal",accepted=accepted)
            if a["high_confidence_false_safe"]==0 and a["selective_accuracy"]>=.95:
                candidates.append((a["coverage"],-t,-mg,a))
    if candidates:
        winner=max(candidates,key=lambda x:x[:3]);th=-winner[1];mg=-winner[2]
    else:th=.95;mg=.30
    # Strong deterministic comparator: score from multiple channel metrics, mixed based on both strongest channels.
    def baseline(rows,threshold,ratio):
        out=[]
        for r in rows:
            v=r["x"];scores=[v[i*9]+2*v[i*9+2]+v[i*9+5] for i in range(5)]
            a,b=sorted(range(5),key=lambda i:scores[i],reverse=True)[:2]
            out.append("normal" if scores[a]<threshold else "mixed" if scores[b]>=threshold and scores[b]>=ratio*scores[a] else A.CLASSES[a+1])
        return out
    search=[]
    for t in (.7,.85,1.,1.2,1.4,1.6,1.8):
        for ratio in (.45,.55,.65,.75,.85,.95):
            bp=baseline(val,t,ratio);b=stats(val,bp,[1]*len(val),MIX_CLASSES,"normal")
            search.append((b["macro_f1"],-b["total_false_safe"],t,ratio))
    winner=max(search);bt,br=winner[2:]
    weights={"schema":"hs.advisory.linear.calibrated.v1","classes":list(clf.classes_),"features":list(A.FEATURE_NAMES),
             "mean":scaler.mean_.tolist(),"scale":scaler.scale_.tolist(),"coef":clf.coef_.tolist(),"intercept":clf.intercept_.tolist(),
             "confidence_threshold":th,"margin":mg,"training_rows":len(train),"training_sha256":sha(train)}
    result("anomaly.weights",weights)
    # Freeze weights/decision thresholds before new challenge generation.
    hold=windows(1104,120,True)
    pred,conf,margin=distribution(hold);accepted=(conf>=th)&(margin>=mg)
    a=stats(hold,pred,conf,MIX_CLASSES,"normal",accepted=accepted)
    b=stats(hold,baseline(hold,bt,br),[1]*len(hold),MIX_CLASSES,"normal")
    out={"new_seed":1104,"training_rows":len(train),"validation_rows":len(val),"confidence_threshold":th,"margin":mg,
         "stronger_rule_threshold":bt,"stronger_rule_ratio":br,
         "model":a,"same_evidence_baseline":b,"mixed_class_explicit":True,"evidence_digest":sha(hold),
         "research_gate":a["macro_f1"]>=b["macro_f1"]+.02 and a["coverage"]>=.60 and a["high_confidence_false_safe"]==0,
         "functional_gate":a["selective_accuracy"]>=.95 and a["coverage"]>=.60 and a["high_confidence_false_safe"]==0}
    result("anomaly",out);print("anomaly",a["accuracy"],a["selective_accuracy"],a["coverage"],a["high_confidence_false_safe"],out["research_gate"],flush=True)

if __name__=="__main__":
    protocol();reviewer();anomaly()
