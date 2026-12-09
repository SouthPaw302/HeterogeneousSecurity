"""Synthetic policy and evidence; nothing here is a cryptographic adapter."""
from .kernel import canonical

NOW=1000
def node(name, deps=(), domains=None, props=(), issuer=None):
    return dict(id=name,family=name,deps=list(deps),domains=list(domains or [name]),
                properties=list(props),issuer=issuer)

def mechanism(name, prop, deps=(), domains=None):
    return node(name,["issuer_"+name,*deps],domains,[prop],"issuer_"+name)

def group(prop, *members, minimum=1):
    return dict(property=prop,members=list(members),minimum=minimum)

def policy():
    mechanisms = [
        ("tls","confidentiality",["cipher","edge"],None),
        ("alternate","confidentiality",["pad_custody","endpoint"],None),
        ("login","authentication",["public_key"],None),
        ("offline_id","authentication",["physical_root"],None),
        ("approve_a","authorization",["admin_a"],None),
        ("approve_b","authorization",["admin_b"],None),
        ("approve_c","authorization",["admin_a"],None),
        ("fresh","freshness",[],None),
        ("health_check","health",[],None),
        ("integrity_check","integrity",[],None),
    ]
    roots = ["cipher","edge","pad_custody","endpoint","public_key","physical_root","admin_a","admin_b"]
    nodes = [node(x) for x in roots]
    for n,p,d,dom in mechanisms:
        nodes.extend([node("issuer_"+n),mechanism(n,p,d,dom)])
    core = [group("authentication","login","offline_id"),
            group("authorization","approve_a","approve_b","approve_c",minimum=2),
            group("freshness","fresh")]
    def rule(actor,action,resource,requirements,effect="reserve"):
        return dict(tenant="demo",actor=actor,action=action,resource=resource,params={},
                    requirements=requirements,effect=effect)
    return dict(version="hs.policy.v1",nodes=nodes,rules=[
        rule("operator","read","private",core+[group("confidentiality","tls","alternate"),group("integrity","integrity_check")]),
        rule("operator","read","public",core+[group("integrity","integrity_check")]),
        rule("recovery","release","cipher",core+[group("health","health_check")],"release")])

def req(i="one", epoch=0, *, actor="operator", action="read", resource="private", now=NOW):
    return dict(id=i,tenant="demo",actor=actor,action=action,resource=resource,params={},
                epoch=epoch,expires=now+30,nonce="nonce-"+i)

def evidence(p,q,now=NOW):
    return [dict(id="obs_"+n["id"],mechanism=n["id"],issuer=n["issuer"],binding=canonical(q),
                 observed=now,expires=now+30,status="pass") for n in p["nodes"] if n["properties"]]
