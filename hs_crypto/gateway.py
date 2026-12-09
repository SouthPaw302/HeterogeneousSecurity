"""Phase 5 gateway keeps Phase 4 origin and transactional enforcement."""
from hs_gateway.gateway import Gateway
from .adapters import validate_registry, proof, ALGORITHMS, ROLES
from .policy import build, observe

class AgileGateway(Gateway):
    def __init__(self,keys,registry,db_path,origin_path,clock):
        self.registry=validate_registry(registry)
        super().__init__(keys,db_path,origin_path,clock,build(dict(self.registry)))
    def observe_request(self,envelope,now):
        return observe(envelope,self.registry,self.policy,self.db_path,now)

def envelope(q,private,profile=None):
    # Client receives the profile out of band in this local demo. Server determines
    # the permitted exact set from the trusted fault state and request epoch.
    if profile is None: profile=[(r,a) for r in ROLES for a in ALGORITHMS]
    return {"request":q,"signatures":[proof(q,r,a,private) for r,a in sorted(profile)]}
