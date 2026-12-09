"""Trusted epoch-bound profile selection and real signature evidence."""
from hs_kernel.fixtures import node, mechanism, group
from hs_kernel.kernel import Policy, State, request, canonical, exact, require
from .adapters import ALGORITHMS, ROLES, TENANTS, key_id, validate_registry, verify

def label(alg): return alg.replace("-","_")
def slot(t,r,a): return "key_"+t+"_"+r+"_"+label(a)
def evidence_name(t,r,a,p): return p+"_"+t+"_"+r+"_"+label(a)

def build(registry):
    registry=validate_registry(registry)
    roots=("host","clock","origin","hmac_sha256","classical_ec","module_lattice","sha512","shake","crypto_backend")
    nodes=[node(n) for n in roots]; rules=[]
    for t in TENANTS:
        for r in ROLES:
            for a,(family,hashdep,*_) in ALGORITHMS.items():
                # Bind the actual enrolled public key into the persisted policy encoding.
                fingerprint="fingerprint_"+key_id(registry[(t,r,a)])
                nodes.extend([node(fingerprint),node(slot(t,r,a),[fingerprint])])
                for prop in (("authentication","integrity") if r=="endpoint" else ("authorization",)):
                    name=evidence_name(t,r,a,prop)
                    nodes.extend([node("issuer_"+name),mechanism(name,prop,
                        [slot(t,r,a),family,hashdep,"crypto_backend","host","hmac_sha256","origin"])])
        fresh="fresh_"+t
        nodes.extend([node("issuer_"+fresh),mechanism(fresh,"freshness",["clock","host"])])
        groups=[group(p,*[evidence_name(t,r,a,p) for a in ALGORITHMS])
                for p,r in (("authentication","endpoint"),("integrity","endpoint"),("authorization","approval"))]
        groups.append(group("freshness",fresh))
        rules.append(dict(tenant=t,actor="endpoint",action="write",resource="demo",
                          params={"value":"approved"},requirements=groups,effect="reserve"))
    return Policy(dict(version="hs.policy.v1",nodes=nodes,rules=rules))

def active_profile(policy,tenant,faults):
    disabled=policy.disabled(faults)
    profile=[]
    for role in ROLES:
        p="authentication" if role=="endpoint" else "authorization"
        choices=[a for a in ALGORITHMS if evidence_name(tenant,role,a,p) not in disabled]
        require(choices,"no_surviving_algorithm")
        profile.extend((role,a) for a in choices)
    return set(profile)

def observe(raw,registry,policy,db_path,now):
    exact(raw,"request signatures")
    q=request(raw["request"])
    t=q["tenant"]
    require(t in TENANTS and now<q["expires"]<=now+30,"tenant_or_expiry")
    s=State(db_path,policy)
    try:
        with s.tx():
            epoch,clock,faults=s.snapshot()
            require(epoch==q["epoch"] and now>=clock,"epoch_or_clock")
            expected=active_profile(policy,t,faults)
    finally: s.close()
    entries=raw["signatures"]
    require(type(entries) is list and len(entries)==len(expected),"profile_size")
    checked=set()
    for entry in entries:
        role,alg=verify(q,entry,registry)
        require((role,alg) in expected and (role,alg) not in checked,"profile_mismatch")
        checked.add((role,alg))
    require(checked==expected,"profile_incomplete")
    names=["fresh_"+t]
    for role,alg in sorted(checked):
        for p in (("authentication","integrity") if role=="endpoint" else ("authorization",)):
            names.append(evidence_name(t,role,alg,p))
    return q,[dict(id="obs_"+n,mechanism=n,issuer="issuer_"+n,binding=canonical(q),
                   observed=now,expires=q["expires"],status="pass") for n in names]
