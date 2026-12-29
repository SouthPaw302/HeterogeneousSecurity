"""Portable, bounded, read-only inference for HS-ST06 research weights.
No sklearn, NumPy, executable serialization, network, or policy authority.
"""
import hashlib, json, math
from pathlib import Path

FIELDS={"schema","classes","features","mean","scale","coef","intercept","training_rows","training_sha256","confidence_threshold"}
MAX_BYTES=65536


def require(ok, reason):
    if not ok:raise ValueError(reason)


def pairs(rows):
    d={}
    for k,v in rows:
        require(k not in d,"duplicate_field")
        d[k]=v
    return d


def number(x):
    require(type(x) in (int,float) and abs(x)<=1e6 and math.isfinite(x),"finite_bounded_number")
    return float(x)


def validate(model,features,labels):
    require(type(model) is dict and set(model)==FIELDS and model["schema"]=="hs.advisory.linear.v1","schema")
    require(type(features) in (tuple,list) and 1<=len(features)<=64 and all(type(x) is str and 0<len(x)<=128 for x in features) and len(set(features))==len(features),"feature_schema")
    require(model["features"]==list(features),"feature_binding")
    classes=model["classes"]
    require(type(classes) is list and 2<=len(classes)<=8 and all(type(c) is str and 0<len(c)<=128 for c in classes) and set(classes)==set(labels) and len(set(classes))==len(classes),"label_binding")
    n=len(features);k=len(classes)
    for key,size in (("mean",n),("scale",n),("intercept",k)):
        row=model[key]
        require(type(row) is list and len(row)==size,"vector_shape")
        for v in row:number(v)
    require(all(v>1e-9 for v in model["scale"]),"invalid_scale")
    mat=model["coef"];require(type(mat) is list and len(mat)==k,"matrix_shape")
    for row in mat:
        require(type(row) is list and len(row)==n,"matrix_shape")
        for v in row:number(v)
    require(type(model["training_rows"]) is int and 0<model["training_rows"]<=1000000,"training_rows")
    d=model["training_sha256"];require(type(d) is str and len(d)==64 and all(c in "0123456789abcdef" for c in d),"training_digest")
    require(type(model["confidence_threshold"]) in (int,float) and model["confidence_threshold"]==.70,"threshold_binding")
    return model


def load(path,sha256,features,labels):
    require(type(sha256) is str and len(sha256)==64,"model_digest")
    with Path(path).open("rb") as f:raw=f.read(MAX_BYTES+1)
    require(0<len(raw)<=MAX_BYTES and hashlib.sha256(raw).hexdigest()==sha256,"model_integrity")
    try:
        model=json.loads(raw.decode("ascii"),object_pairs_hook=pairs,parse_constant=lambda x:None)
    except (ValueError,RecursionError,UnicodeError) as e:
        raise ValueError("model_encoding") from e
    return validate(model,features,labels)


def score(model,row):
    require(type(row) in (list,tuple) and len(row)==len(model["features"]),"feature_shape")
    x=[(number(v)-m)/s for v,m,s in zip(row,model["mean"],model["scale"])]
    z=[sum(w*v for w,v in zip(weights,x))+bias for weights,bias in zip(model["coef"],model["intercept"])]
    require(all(math.isfinite(v) for v in z),"nonfinite_score")
    m=max(z);p=[math.exp(v-m) for v in z];total=sum(p)
    idx=max(range(len(p)),key=lambda i:p[i]);return model["classes"][idx],p[idx]/total


def advise(model,row,safe_label):
    label,confidence=score(model,row)
    classified=confidence>=model["confidence_threshold"]
    return {"label":label if classified else "abstain","model_label":label,"confidence":confidence,
            "disposition":"classified" if classified else "uncertain",
            "proposal":"no_change" if classified and label==safe_label else "review",
            "authority":"advisory_only"}
