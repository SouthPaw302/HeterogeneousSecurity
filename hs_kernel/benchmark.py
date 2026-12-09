"""Finite synthetic comparison; oracle independently declared, not derived from evaluator."""
import itertools
import json
import time
from hs_kernel.kernel import Policy
from hs_kernel.fixtures import policy, req, evidence, NOW

def run():
    raw=policy()
    p=Policy(raw)
    # Conventional control: same policy except only its primary channel/identity.
    baseline_raw=policy()
    for r in baseline_raw["rules"]:
        for g in r["requirements"]:
            if g["property"]=="confidentiality": g["members"]=["tls"]
            if g["property"]=="authentication": g["members"]=["login"]
    baseline=Policy(baseline_raw)
    rows=[]
    for cipher,pad,pub,phys,a,b,fresh in itertools.product([False,True],repeat=7):
        roots=["cipher","pad_custody","public_key","physical_root","admin_a","admin_b","issuer_fresh"]
        failed=[k for k,v in zip(roots,(cipher,pad,pub,phys,a,b,fresh)) if v]
        # Closed-form independent oracle for these seven binary faults only.
        common=(not a and not b and not fresh)
        for resource in ("private","public"):
            q=req(resource=resource)
            ev=evidence(raw,q)
            expected=common and (not pub or not phys) and (resource=="public" or not cipher or not pad)
            expected_base=common and not pub and (resource=="public" or not cipher)
            start=time.perf_counter_ns()
            got=p.evaluate(q,ev,failed,NOW,0)["allowed"]
            ns=time.perf_counter_ns()-start
            old=baseline.evaluate(q,ev,failed,NOW,0)["allowed"]
            rows.append(dict(failed=failed,resource=resource,expected=expected,allowed=got,
                             baseline_expected=expected_base,baseline_allowed=old,evaluator_ns=ns))
    result=dict(scope="synthetic capability failures, not broken cryptography",
                cases=len(rows),heterogeneous_allowed=sum(r["allowed"] for r in rows),
                baseline_allowed=sum(r["baseline_allowed"] for r in rows),
                false_allows=sum(r["allowed"] and not r["expected"] for r in rows),
                false_denies=sum(r["expected"] and not r["allowed"] for r in rows),
                baseline_mismatches=sum(r["baseline_allowed"]!=r["baseline_expected"] for r in rows),
                evaluator_median_ns=sorted(r["evaluator_ns"] for r in rows)[len(rows)//2],rows=rows)
    print(json.dumps(result,indent=2))
    if result["false_allows"] or result["false_denies"] or result["baseline_mismatches"]:
        raise SystemExit(1)
if __name__=="__main__": run()
