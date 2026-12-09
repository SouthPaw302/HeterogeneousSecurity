"""Focused fault and trust-boundary experiments. No actual crypto attacks."""
import json
import tempfile
from pathlib import Path
from hs_kernel.kernel import Policy,State
from hs_kernel.fixtures import policy as recovery_policy, req, evidence, NOW as RECOVERY_NOW
from .model import build,request,observations,NOW

def run():
    raw=build(); p=Policy(raw); q=request("private_read"); ev=observations(raw,q)
    def drop(*names): return [e for e in ev if e["mechanism"] not in names]
    def alter(name,**changes): return [e|changes if e["mechanism"]==name else e for e in ev]
    rows=[]
    def record(name,actual,expected,kind="invariant"):
        rows.append(dict(name=name,actual=actual,expected=expected,kind=kind,pass_=actual==expected))
    def case(name,expected,*,failed=(),evidence_rows=None,query=None,kind="invariant"):
        actual=p.evaluate(q if query is None else query,ev if evidence_rows is None else evidence_rows,
                          failed,NOW,0)["allowed"]
        record(name,actual,expected,kind)
    case("normal",True)
    case("public_key_and_lattice_declared_lost",True,failed=["classical","lattice"])
    case("symmetric_and_hash_declared_lost",True,failed=["symmetric","hashes"])
    case("edge_provider_declared_lost",True,failed=["edge_provider"])
    case("all_confidentiality_lost",False,failed=["symmetric","pad_custody"])
    case("all_integrity_lost",False,failed=["hashes","pad_custody"])
    case("shared_admin_loss",False,failed=["shared_admin"])
    case("endpoint_loss",False,failed=["endpoint"])
    case("same_domain_votes_only",False,evidence_rows=drop("approve_c"))
    case("unavailable_independent_evaluator",False,failed=["issuer_approve_c"])
    case("missing_evidence",False,evidence_rows=[])
    case("wrong_issuer",False,evidence_rows=alter("approve_c",issuer="unknown"))
    case("stale_evidence",False,evidence_rows=alter("fresh",observed=NOW-61))
    case("expired_evidence",False,evidence_rows=alter("fresh",expires=NOW))
    case("future_evidence",False,evidence_rows=alter("fresh",observed=NOW+1))
    case("conflicting_evidence",False,evidence_rows=ev+[next(e for e in ev if e["mechanism"]=="approve_c")|{"id":"conflict","status":"fail"}])
    case("duplicate_evidence",False,evidence_rows=ev+[ev[0]])
    case("cross_tenant",False,query=q|{"tenant":"other"})
    case("request_parameter_tampering",False,query=q|{"params":{"change":"unauthorized"}})
    case("self_asserted_verified",False,evidence_rows=alter("approve_c",verified=True))
    case("unknown_fault",False,failed=["not_in_graph"])
    # Negative controls: known trust-boundary limitations. The expected allow is NOT safe
    # in the hypothetical ground truth; it demonstrates the inability to detect a lie.
    # Kernel is not told the endpoint failed.
    case("undisclosed_endpoint_compromise",True,kind="known_unsafe_boundary")
    # Trusted adapter labels maliciously fabricate required evidence. Caller-visible schema
    # cannot establish provenance; this data is intentionally indistinguishable from normal.
    fabricated=[dict(e) for e in ev]
    case("lying_trusted_adapter",True,evidence_rows=fabricated,kind="known_unsafe_boundary")
    # Denominator and outcomes separate expected boundary failures from validated invariants.
    return rows

def lifecycle():
    raw=recovery_policy(); p=Policy(raw); rows=[]
    def record(name,actual,expected):
        rows.append(dict(name=name,actual=actual,expected=expected,kind="lifecycle",pass_=actual==expected))
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"local.sqlite"
        s=State(path,p)
        try:
            q=req("original"); ev=evidence(raw,q)
            record("first_reservation",s.reserve(q,ev,now=RECOVERY_NOW)["reason"],"reserved_not_executed")
            record("replayed_request",s.reserve(q,ev,now=RECOVERY_NOW)["reason"],"replay")
            record("quarantine_epoch",s.quarantine("cipher",now=RECOVERY_NOW+1),1)
            record("old_epoch_rejected",s.reserve(q,ev,now=RECOVERY_NOW+1)["reason"],"stale_epoch")
            t=RECOVERY_NOW+2
            q=req("release",1,actor="recovery",action="release",resource="cipher",now=t)
            fresh=evidence(raw,q,t)
            old=evidence(raw,q,RECOVERY_NOW)
            record("pre_quarantine_health_denied",s.reserve(q,old,now=t)["allowed"],False)
            record("missing_health_denied",s.reserve(q,[e for e in fresh if e["mechanism"]!="health_check"],now=t)["allowed"],False)
            record("single_domain_recovery_denied",s.reserve(q,[e for e in fresh if e["mechanism"]!="approve_b"],now=t)["allowed"],False)
            record("authorized_release",s.reserve(q,fresh,now=t)["reason"],"quarantine_released")
            record("released_epoch",s.snapshot()[0],2)
            record("released_fault_removed","cipher" not in s.snapshot()[2],True)
            s.quarantine("cipher",now=t,permanent=True)
            q=req("release-permanent",3,actor="recovery",action="release",resource="cipher",now=t)
            record("permanent_revocation",s.reserve(q,evidence(raw,q,t),now=t)["reason"],"release_not_permitted")
        finally: s.close()
        s=State(path,p)
        try:
            record("restart_retains_fault",s.snapshot()[2].get("cipher"),1)
            record("restart_retains_epoch",s.snapshot()[0],3)
            q=req("new",3,now=t)
            record("clock_rollback_denied",s.reserve(q,evidence(raw,q,t),now=t-1)["reason"],"clock_rollback")
        finally: s.close()
    return rows

def main():
    rows=run()+lifecycle()
    out=dict(invariants=sum(r["kind"]=="invariant" for r in rows),
             lifecycle=sum(r["kind"]=="lifecycle" for r in rows),
             known_unsafe_boundaries=sum(r["kind"]=="known_unsafe_boundary" for r in rows),
             unexpected=sum(not r["pass_"] for r in rows),rows=rows)
    print(json.dumps(out,indent=2))
    if out["unexpected"]: raise SystemExit(1)

if __name__=="__main__": main()
