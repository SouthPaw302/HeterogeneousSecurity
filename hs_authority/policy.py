"""Phase 6 policy records common failure domains rather than inventing independence."""
import json
from hs_kernel.kernel import Policy,State,canonical,require
from hs_kernel.fixtures import node,mechanism,group
from hs_crypto.policy import build as phase5,observe as observe5
from hs_crypto.adapters import key_id
from .protocol import DOMAINS,validate_votes

def build(registry,authorities,receipt_public):
    require(set(authorities)==set(DOMAINS),"authority_registry")
    keys=list(authorities.values())+[receipt_public]
    require(all(type(k) is bytes and len(k)==32 for k in keys) and len(set(keys))==len(keys),"authority_key_scope")
    require(not set(keys)&set(registry.values()),"cross_role_key_reuse")
    raw=json.loads(phase5(registry).encoding)
    nodes=raw["nodes"]
    for d in sorted(set(DOMAINS.values())): nodes.append(node(d))
    for a,d in DOMAINS.items():
        fingerprint="authority_fp_"+key_id(authorities[a])
        nodes.extend([node(fingerprint),node("authority_"+a,[d,fingerprint])])
    fingerprint="receipt_fp_"+key_id(receipt_public)
    nodes.extend([node(fingerprint),node("receipt_signer",[fingerprint]),
                  node("issuer_custody_quorum"),
                  mechanism("custody_quorum","authorization",
                            ["host","classical_ec","sha512","crypto_backend","hmac_sha256","origin","receipt_signer"])])
    # A single aggregate witness is honest: the logical-domain threshold is checked
    # separately, while ALL votes share the local host/backend. Never claim a physical quorum.
    for r in raw["rules"]: r["requirements"].append(group("authorization","custody_quorum"))
    return Policy(raw)

def check_bundle(envelope,votes,registry,authorities,policy,db_path,now):
    q,ev=observe5(envelope,registry,policy,db_path,now)
    s=State(db_path,policy)
    try:
        with s.tx():
            epoch,clock,faults=s.snapshot()
            since=s.db.execute("SELECT epoch_since FROM state WHERE singleton=1").fetchone()[0]
            require(q["epoch"]==epoch and now>=clock,"epoch_or_clock")
            disabled=policy.disabled(faults)
            require("custody_quorum" not in disabled,"authority_layer_unavailable")
            domains=validate_votes(q,votes,authorities,disabled,now,since)
    finally:s.close()
    ev.append(dict(id="obs_custody_quorum",mechanism="custody_quorum",issuer="issuer_custody_quorum",
                   binding=canonical(q),observed=now,expires=q["expires"],status="pass"))
    return q,ev,domains
