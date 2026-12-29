"""ST07 corrective qualification round 2. New seeds; observed failures retained.
Protocol root evidence is categorical triage, not independent authority.
Anomaly model is frozen and explicitly alert-only, never a normal/safe verdict.
"""
import json,hashlib
from pathlib import Path
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from atlas_correction import (P,R,A,sm,MIX_CLASSES,factor,protocol_new,windows,stats,result,sha,softmax,OUT)

ROOT=Path(__file__).parent
def protocol_final():
    receipt,recipient,source=P._make_receipt_and_recipient();assert source=="age_vault"
    train=P.build_corpus("train",receipt,recipient)+P.build_corpus("validation",receipt,recipient)
    # Explicitly train on genuinely signed foreign scopes missing from the Gemi corpus.
    train+= [r for r in protocol_new(receipt,recipient,seed=1017) if r["label"]!="compound"]
    clf=DecisionTreeClassifier(max_depth=6,min_samples_leaf=2,random_state=1017)
    def x(row):
        # This verified root bit is evidence, not the fault-family label.
        return factor(row["x"])+[int(row["root_allow"])]
    clf.fit([x(r) for r in train],[r["label"] for r in train])
    tree=clf.tree_
    weight={"schema":"hs.advisory.factor-tree.v2","classes":list(clf.classes_),"features":["format","scope","version_algorithm","freshness","signature","verified_root"],
        "children_left":tree.children_left.tolist(),"children_right":tree.children_right.tolist(),
        "feature":tree.feature.tolist(),"threshold":tree.threshold.tolist(),
        "leaf_values":tree.value.reshape(tree.node_count,-1).tolist(),"training_rows":len(train),"train_digest":sha(train)}
    result("protocol.final.weights",weight)
    new=protocol_new(receipt,recipient,seed=1027)
    clear=[r for r in new if r["label"]!="compound"]
    pred=list(clf.predict([x(r) for r in clear]));conf=clf.predict_proba([x(r) for r in clear]).max(axis=1)
    a=stats(clear,pred,conf,P.LABELS,"normal")
    b=stats(clear,[P.evidence_aware_baseline(r["x"]) for r in clear],[1]*len(clear),P.LABELS,"normal")
    compound=[r for r in new if r["label"]=="compound"]
    uncertain=sum(sum(1-v for v in factor(r["x"])[:4])>1 and not r["root_allow"] for r in compound)
    out={"seed_train_extra":1017,"seed_test_new":1027,"train_rows":len(train),"model":a,"baseline":b,
         "compound_cases":len(compound),"compound_abstained":uncertain,
         "actual_root_false_allows":sum(r["root_allow"] and r["label"]!="normal" for r in new),
         "data_digest":sha(new),"scientific_superiority_claim":False}
    result("protocol.final",out);print("protocol.final",a["accuracy"],a["selective_accuracy"],a["coverage"],a["high_confidence_false_safe"],uncertain)

def anomaly_final():
    path=OUT/"anomaly.weights.json";model=json.loads(path.read_text())
    frozen=hashlib.sha256(path.read_bytes()).hexdigest()
    # Same frozen model; declare alert-only policy before generating new seed 1105.
    hold=windows(1105,180,True)
    X=np.array([r["x"] for r in hold],dtype=float)
    z=((X-np.array(model["mean"]))/np.array(model["scale"]))@np.array(model["coef"]).T+np.array(model["intercept"])
    p=softmax(z);sorted_p=np.sort(p,axis=1);conf=sorted_p[:,-1];margin=sorted_p[:,-1]-sorted_p[:,-2]
    pred=[model["classes"][i] for i in p.argmax(axis=1)]
    raw_accept=(conf>=model["confidence_threshold"])&(margin>=model["margin"])
    raw=stats(hold,pred,conf,MIX_CLASSES,"normal",accepted=raw_accept)
    alert_accept=raw_accept & np.array([label!="normal" for label in pred],dtype=bool)
    alert=stats(hold,pred,conf,MIX_CLASSES,"normal",accepted=alert_accept)
    # Model never issues a negative assurance; deterministic controls unaffected. A true
    # incident predicted normal remains an undetected/abstained incident, counted explicitly.
    incidents=sum(r["label"]!="normal" for r in hold)
    incident_alerts=sum(r["label"]!="normal" and a for r,a in zip(hold,alert_accept))
    incident_correct=sum(r["label"]!="normal" and a and t==r["label"] for r,t,a in zip(hold,pred,alert_accept))
    out={"weights_sha256":frozen,"new_seed":1105,"model_observations":raw,"alert_only":alert,
        "incident_rows":incidents,"incident_alerts":int(incident_alerts),"incident_correct_alerts":int(incident_correct),
        "missed_or_abstained_incidents":int(incidents-incident_alerts),
        "incident_correct_recall":float(incident_correct/incidents),
        "no_model_retraining":True,"negative_assurance_prohibited":True,
        "functional_alert_gate":alert["coverage"]>=.60 and alert["selective_accuracy"]>=.95 and alert["high_confidence_false_safe"]==0,
        "data_digest":sha(hold)}
    result("anomaly.final",out);print("anomaly.final",raw["accuracy"],alert["selective_accuracy"],alert["coverage"],alert["high_confidence_false_safe"],out["functional_alert_gate"],out["missed_or_abstained_incidents"])
if __name__=="__main__":
    protocol_final();anomaly_final()
