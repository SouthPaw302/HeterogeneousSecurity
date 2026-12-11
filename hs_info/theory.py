"""Exhaustive finite mathematical experiments. Not usable protocol implementations."""
from itertools import combinations,product
from collections import Counter
import json

def otp_table():
    # For any plaintext byte and ciphertext byte exactly one of 256 uniform pads.
    count=Counter((m,m^k) for m in range(256) for k in range(256))
    return {"pairs":sum(count.values()),"distinct_message_ciphertext_pairs":len(count),
            "min_count":min(count.values()),"max_count":max(count.values()),
            "accepted":len(count)==65536 and set(count.values())=={1}}

def authentication_table():
    # One field symbol ONLY, fresh uniform (a,b) per message, affine tag ax+b mod 17.
    # Full key enumeration, all ordered distinct symbols. This is NOT a deployed MAC.
    p=17;keys=list(product(range(p),repeat=2));n=0;bad=0
    for x,y in product(range(p),repeat=2):
        if x==y:continue
        c=Counter(((a*x+b)%p,(a*y+b)%p) for a,b in keys)
        n+=sum(c.values())
        if len(c)!=p*p or set(c.values())!={1}:bad+=1
    return {"field":p,"ordered_distinct_message_pairs":p*(p-1),"key_trials":n,
            "nonuniform_tables":bad,"conditional_forgery_probability":"1/17",
            "accepted":bad==0}

def threshold_table():
    # Toy degree-2 polynomials over F17, independent uniform coefficients.
    # All 10 pairs of share locations have identical distributions for each secret.
    p=17;keys=list(product(range(p),repeat=2));n=0;bad=0
    for x,y in combinations(range(1,6),2):
        for s in range(p):
            c=Counter(((s+a*x+b*x*x)%p,(s+a*y+b*y*y)%p) for a,b in keys)
            n+=sum(c.values())
            if len(c)!=p*p or set(c.values())!={1}:bad+=1
    return {"field":p,"share_pairs":10,"secrets":p,"key_trials":n,
            "nonuniform_tables":bad,"accepted":bad==0}

def main():
    result={"scope":"finite exact mathematics, not measured physical entropy",
            "otp":otp_table(),"authentication":authentication_table(),"threshold":threshold_table()}
    print(json.dumps(result,indent=2))
    if not all(result[k]["accepted"] for k in ("otp","authentication","threshold")):raise SystemExit(1)
if __name__=="__main__":main()
