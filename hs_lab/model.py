"""Synthetic capability topology, not implemented crypto or authenticated adapters."""
from hs_kernel.fixtures import node, mechanism, group
from hs_kernel.kernel import canonical

FAULTS=("classical","lattice","symmetric","hashes","pad_custody","endpoint",
        "edge_provider","admin_a","admin_b","shared_admin","clock","offline_custody")
OPERATIONS=("private_read","public_publish","admin_change")
SHARDS=4
NOW=2000

def build(primary_only=False):
    nodes=[node(name) for name in FAULTS]
    specs=[
        ("channel_primary","confidentiality",["symmetric","edge_provider","endpoint"]),
        ("channel_alternate","confidentiality",["pad_custody","offline_custody","endpoint"]),
        ("id_classical","authentication",["classical","edge_provider","endpoint"]),
        ("id_lattice","authentication",["lattice","edge_provider","endpoint"]),
        ("id_local","authentication",["offline_custody","endpoint"]),
        ("integrity_hash","integrity",["hashes","edge_provider","endpoint"]),
        ("integrity_alternate","integrity",["pad_custody","offline_custody","endpoint"]),
        ("approve_a","authorization",["admin_a","shared_admin"]),
        ("approve_b","authorization",["admin_b","shared_admin"]),
        ("approve_c","authorization",["offline_custody"]),
        ("fresh","freshness",["clock"]),
        ("health","health",["admin_b","endpoint"]),
    ]
    for name,prop,deps in specs:
        nodes.extend([node("issuer_"+name),mechanism(name,prop,deps)])
    auth=["id_classical"] if primary_only else ["id_classical","id_lattice","id_local"]
    conf=["channel_primary"] if primary_only else ["channel_primary","channel_alternate"]
    integrity=["integrity_hash"] if primary_only else ["integrity_hash","integrity_alternate"]
    core=[group("authentication",*auth),group("authorization","approve_a","approve_b","approve_c",minimum=2),
          group("freshness","fresh"),group("integrity",*integrity)]
    rules=[]
    for operation in OPERATIONS:
        requirements=list(core)
        if operation!="public_publish": requirements.append(group("confidentiality",*conf))
        if operation=="admin_change": requirements.append(group("health","health"))
        rules.append(dict(tenant="lab",actor="operator",action=operation,resource="synthetic",
                          params={},requirements=requirements,effect="reserve"))
    return dict(version="hs.policy.v1",nodes=nodes,rules=rules)

def request(operation,mask=0,epoch=0):
    ident=f"{operation}-{mask}"
    return dict(id=ident,nonce="nonce-"+ident,tenant="lab",actor="operator",action=operation,
                resource="synthetic",params={},epoch=epoch,expires=NOW+30)

def observations(raw,q,now=NOW):
    return [dict(id="obs_"+n["id"],mechanism=n["id"],issuer=n["issuer"],
                 binding=canonical(q),observed=now,expires=now+30,status="pass")
            for n in raw["nodes"] if n["properties"]]

def faults(mask):
    if type(mask) is not int or not 0<=mask<2**len(FAULTS): raise ValueError("invalid_mask")
    return [name for i,name in enumerate(FAULTS) if mask & (1<<i)]
