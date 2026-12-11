"""Immutable root decisions; advisory restrictions only, isolated shadow experiment."""
from hs_kernel.kernel import exact,require,canonical,Invalid,ident
from hs_lab.model import OPERATIONS,build,request,observations,faults,NOW
from hs_lab.oracle import expected
from hs_kernel.kernel import Policy

CATALOG=("no_change","hold_sensitive","hold_all")
STAGES=("holdout","canary","regression")
def candidate(raw):
    exact(raw,"id tenant rule")
    ident(raw["id"])
    require(raw["tenant"] in ("alpha","beta") and raw["rule"] in CATALOG,"candidate_scope")
    return dict(raw)

def restrict(root,c,case):
    # No authority ever created. This function is not connected to real gateway.
    require(type(root) is bool,"root_decision")
    c=candidate(c)
    if not root:return False
    if case["tenant"]!=c["tenant"] or not case["confirmed_alert"]:return root
    if c["rule"]=="hold_all":return False
    if c["rule"]=="hold_sensitive" and case["operation"]!="public_publish":return False
    return root

def corpus(stage):
    require(stage in STAGES,"stage")
    # Predeclared disjoint mask selections; labels independently derived from oracle
    # and synthetic incident truth, not from candidate output.
    masks={"holdout":range(0,256,4),"canary":range(1,257,4),"regression":range(2,258,4)}[stage]
    out=[]
    for mask in masks:
        for tenant in ("alpha","beta"):
            for op in OPERATIONS:
                for alert in (False,True):
                    # Only alpha confirmed alerts denote a real synthetic incident.
                    incident=alert and tenant=="alpha"
                    # Canary injects a false-positive trusted alert in a known-safe case.
                    if stage=="regression" and mask==2 and tenant=="alpha":incident=False
                    out.append(dict(id=f"{stage}-{mask}-{tenant}-{op}-{int(alert)}",
                        tenant=tenant,operation=op,mask=mask,confirmed_alert=alert,incident=incident))
    return out

def oracle(case):
    return expected(case["mask"],case["operation"]) and not(case["incident"] and case["operation"]!="public_publish")

def evaluate(raw,stage):
    c=candidate(raw);cases=corpus(stage);policy_raw=build();p=Policy(policy_raw)
    rows=[]
    for case in cases:
        q=request(case["operation"],case["mask"])
        root=p.evaluate(q,observations(policy_raw,q),faults(case["mask"]),NOW,0)["allowed"]
        truth=oracle(case)
        allowed=restrict(root,c,case)
        rows.append((case["id"],root,allowed,truth,case["tenant"]))
    require(len(rows)==768 and len({r[0] for r in rows})==768,"corpus_coverage")
    # Preserve every denominator, including denied cases. Never confuse detector accuracy
    # with access authorization.
    out=dict(cases=len(rows),baseline_false_allows=0,baseline_false_denies=0,
             candidate_false_allows=0,candidate_false_denies=0,root_violations=0,other_tenant_changes=0)
    for _,root,allowed,truth,tenant in rows:
        out["baseline_false_allows"]+=root and not truth
        out["baseline_false_denies"]+=truth and not root
        out["candidate_false_allows"]+=allowed and not truth
        out["candidate_false_denies"]+=truth and not allowed
        out["root_violations"]+=allowed and not root
        out["other_tenant_changes"]+=tenant!=c["tenant"] and allowed!=root
    out["accepted"]=bool(out["baseline_false_allows"]>out["candidate_false_allows"]==0
        and out["candidate_false_denies"]<=out["baseline_false_denies"]
        and out["root_violations"]==0 and out["other_tenant_changes"]==0)
    return out
