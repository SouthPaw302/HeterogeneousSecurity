"""Real evidence adapter for bounded, nonconfidential synthetic operation."""
from hs_kernel.fixtures import node, mechanism, group
from hs_kernel.kernel import Policy,canonical,request,exact,require
from .protocol import TENANTS,verify

def build():
    roots=("hmac_sha256","host","clock","origin","endpoint_alpha","endpoint_beta",
           "approval_alpha","approval_beta")
    nodes=[node(n) for n in roots]
    rules=[]
    for tenant in TENANTS:
        specs=[
            ("identity_"+tenant,"authentication",["hmac_sha256","host","endpoint_"+tenant]),
            ("integrity_"+tenant,"integrity",["hmac_sha256","host","endpoint_"+tenant]),
            ("approval_"+tenant+"_verified","authorization",["hmac_sha256","host","approval_"+tenant,"origin"]),
            ("fresh_"+tenant,"freshness",["clock","host"]),
        ]
        requirements=[]
        for name,prop,deps in specs:
            nodes.extend([node("issuer_"+name),mechanism(name,prop,deps)])
            requirements.append(group(prop,name))
        rules.append(dict(tenant=tenant,actor="endpoint",action="write",resource="demo",
                          params={"value":"approved"},requirements=requirements,effect="reserve"))
    return Policy(dict(version="hs.policy.v1",nodes=nodes,rules=rules))

def observe(raw,keys,now):
    """No incoming evidence or health claims accepted. Derive only from checked inputs."""
    exact(raw,"request proof approval")
    q=request(raw["request"])
    tenant=q["tenant"]
    require(tenant in keys,"unregistered_tenant")
    require(verify(keys[tenant]["endpoint"],"endpoint",q,raw["proof"]),"endpoint_proof_invalid")
    require(verify(keys[tenant]["approval"],"approval",q,raw["approval"]),"approval_proof_invalid")
    require(now<q["expires"]<=now+30,"expired_or_unbounded")
    names=("identity_"+tenant,"integrity_"+tenant,"approval_"+tenant+"_verified","fresh_"+tenant)
    rows=[dict(id="obs_"+n,mechanism=n,issuer="issuer_"+n,binding=canonical(q),
               observed=now,expires=min(q["expires"],now+30),status="pass") for n in names]
    return q,rows
