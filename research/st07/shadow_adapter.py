"""Read-only HS shadow bridge for the qualified advisory model interfaces.

Protocol: actual pinned owner signatures and challenge-bound witness verification.
Policy: actual deterministic parser and bounded non-authoritative comparison.
Anomaly: bounded numeric telemetry only. No model controls permissions,
credentials, execution, promotion, or policy state.
"""
from hs_storage import signed_manifest as sm
from hs_storage.vault import parse_json
from hs_kernel.kernel import Policy
from hs_lab.model import build
from atlas_correction import factor
import st07_protocol as P
import st07_reviewer as R
import st07_anomaly as A
import advisory_runtime as M

def protocol_observe(raw,trust,expected_head,attest,model):
    # expected_head must come from the separately controlled trusted ledger,
    # never from the incoming envelope.
    M.require(type(expected_head) is int and 0<=expected_head<2**63,"trusted_head_required")
    evidence=P.observe_protocol_gates(raw,trust,expected_head)
    signatures=False;latest=False
    try:
        env=sm.verify(parse_json(raw),trust)
        signatures=True
        if env["body"]["sequence"]==expected_head:
            sm.verify_latest(env,trust,attest);latest=True
    except (ValueError,OSError,TypeError,KeyError):
        pass
    if signatures and evidence[10] and not latest:
        advice={"label":"abstain_witness_unavailable_or_divergent","authority":"advisory_only"}
    else:
        advice=M.protocol(model,factor(evidence),signatures and latest)
    return {"signature_verified":signatures,"latest_witness_verified":latest,
            "diagnostic":advice,"authority":"advisory_only","permission_decision":None}

def policy_observe(candidate,model):
    parsed,err=R.validate_policy(candidate)
    if parsed is None:return {"parser_valid":False,"diagnostic":M.reviewer(model,[],False),"permission_decision":None}
    root=build();base=Policy(root)
    feats=R.extract_features(candidate,parsed,root,base)
    return {"parser_valid":True,"diagnostic":M.reviewer(model,feats,True),
            "permission_decision":None,"policy_promoted":False}

def anomaly_observe(events,model):
    M.require(type(events) is list and 12<=len(events)<=64,"telemetry_window")
    M.require(all(type(row) is list and len(row)==5 and all(type(v) is int and 0<=v<=3 for v in row)
                  for row in events),"telemetry_schema")
    return {"diagnostic":M.anomaly(model,A.extract_features(events)),"permission_decision":None}
