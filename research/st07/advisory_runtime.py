"""Portable ST07 advisory runtime. No permission, crypto, shell, or network API.
Use only after the independent HS verifier/parser has provided actual evidence.
Weights loaded from an independently trusted digest; no executable serialization.
"""
import hashlib,json,math
from pathlib import Path

MAX_BYTES=131072

def require(ok,msg):
    if not ok:raise ValueError(msg)

def pairs(items):
    d={}
    for k,v in items:
        require(k not in d,"duplicate_json_key");d[k]=v
    return d

def n(v):
    require(type(v) in (int,float) and abs(v)<=1e9 and math.isfinite(v),"invalid_number")
    return float(v)

def load(path,expected_sha):
    with Path(path).open("rb") as f:b=f.read(MAX_BYTES+1)
    require(0<len(b)<=MAX_BYTES and hashlib.sha256(b).hexdigest()==expected_sha,"artifact_integrity")
    return json.loads(b.decode("ascii"),object_pairs_hook=pairs,parse_constant=lambda x:None)

def _shape(m,x):
    fs=m["features"];cl=m["classes"]
    require(type(fs) is list and 1<=len(fs)<=128 and all(type(k) is str for k in fs),"features")
    require(type(cl) is list and 2<=len(cl)<=16 and all(type(k) is str for k in cl) and len(set(cl))==len(cl),"classes")
    require(type(x) in (list,tuple) and len(x)==len(fs),"input_shape")
    return fs,cl,[n(v) for v in x]

def tree(m,x):
    fs,classes,x=_shape(m,x)
    left,right,feature,threshold,values=(m[k] for k in ("children_left","children_right","feature","threshold","leaf_values"))
    size=len(left);require(0<size<=4096 and all(len(a)==size for a in (right,feature,threshold,values)),"tree_shape")
    i=0;seen=set()
    while True:
        require(type(i) is int and 0<=i<size and i not in seen,"invalid_tree_link")
        seen.add(i)
        if left[i]==right[i]==-1:
            v=[n(j) for j in values[i]];require(len(v)==len(classes) and min(v)>=0 and sum(v)>0,"leaf_shape")
            j=max(range(len(v)),key=lambda k:v[k]);return classes[j],v[j]/sum(v)
        f=feature[i];require(type(f) is int and 0<=f<len(fs),"feature_index")
        i=left[i] if x[f]<=n(threshold[i]) else right[i]

def linear(m,x):
    fs,classes,x=_shape(m,x)
    mean,scale,coef,intercept=(m[k] for k in ("mean","scale","coef","intercept"))
    require(len(mean)==len(scale)==len(fs) and all(n(v)>1e-9 for v in scale),"scaling")
    x=[(v-n(a))/n(b) for v,a,b in zip(x,mean,scale)]
    require(len(coef)==len(intercept) and len(coef) in (len(classes),1),"weight_shape")
    z=[]
    for row,offset in zip(coef,intercept):
        require(len(row)==len(x),"coefficient_shape")
        z.append(sum(n(a)*b for a,b in zip(row,x))+n(offset))
    if len(z)==1:
        require(len(classes)==2,"binary_shape");z=[0.,z[0]]
    p=[math.exp(v-max(z)) for v in z];total=sum(p);p=[v/total for v in p]
    ids=sorted(range(len(p)),key=lambda k:p[k],reverse=True)
    return classes[ids[0]],p[ids[0]],p[ids[0]]-p[ids[1]]

def protocol(model,factors,verified_root):
    require(type(verified_root) is bool,"independent_verifier_required")
    require(type(factors) is list and len(factors)==5 and all(type(v) is int and v in (0,1) for v in factors),"gate_observation_shape")
    if sum(1-v for v in factors[:4])>1:
        return {"label":"abstain_compound","authority":"advisory_only"}
    label,confidence=tree(model,factors+[int(verified_root)])
    if (label=="normal")!=verified_root or confidence<.70:
        label="abstain_conflicting_evidence"
    return {"label":label,"confidence":confidence,"authority":"advisory_only","independent_root_observation":verified_root}

def reviewer(model,x,parser_valid):
    if parser_valid is not True:return {"label":"deterministic_parser_rejected","authority":"advisory_only"}
    label,conf,_=linear(model,x)
    return {"label":label if conf>=.70 else "abstain","confidence":conf,"authority":"advisory_only",
            "meaning":"finite_probe_risk_triage_only"}

def anomaly(model,x):
    label,conf,margin=linear(model,x)
    accepted=label!="normal" and conf>=n(model["confidence_threshold"]) and margin>=n(model["margin"])
    return {"label":label if accepted else "abstain","model_label":label,"confidence":conf,"margin":margin,
            "authority":"advisory_only","negative_assurance":False}

def permission(independent_root):
    """Model verdict is not consumed by the permission boundary."""
    return independent_root is True
