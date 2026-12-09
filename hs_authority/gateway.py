"""Phase 6 extends the same real HTTP gateway; authority votes never originate in client."""
from hs_kernel.kernel import State,exact,require
from hs_crypto.adapters import validate_registry
from hs_gateway.gateway import Gateway
from hs_gateway.protocol import grant_envelope
from .policy import build,check_bundle
from .protocol import DOMAINS,verify_receipt
from .services import exchange

class AuthorityGateway(Gateway):
    def __init__(self,keys,registry,authorities,receipt_public,paths,db_path,origin_path,clock):
        self.registry=validate_registry(registry)
        self.authorities=dict(authorities);self.receipt_public=receipt_public;self.paths=dict(paths)
        super().__init__(keys,db_path,origin_path,clock,build(dict(self.registry),authorities,receipt_public))
    def collect(self,q):
        s=State(self.db_path,self.policy)
        try:
            with s.tx():
                epoch,_,faults=s.snapshot()
                require(epoch==q["epoch"],"epoch")
                disabled=self.policy.disabled(faults)
                require("custody_quorum" not in disabled,"authority_layer_unavailable")
        finally:s.close()
        votes=[]
        for a in sorted(DOMAINS):
            if "authority_"+a in disabled or DOMAINS[a] in disabled or a not in self.paths:continue
            try: result=exchange(self.paths[a],{"request":q})
            except OSError:continue
            # Refusal/no approval from an available service cannot be treated as a positive vote.
            if result=={"ok":False}: continue
            exact(result,"ok vote");require(result["ok"] is True,"authority_response")
            require(result["vote"]["body"]["authority"]==a,"authority_route_mismatch")
            votes.append(result["vote"])
        return votes
    def observe_request(self,envelope,now):
        # Verify the endpoint before contacting approval services.
        from hs_crypto.policy import observe as observe5
        q,_=observe5(envelope,self.registry,self.policy,self.db_path,now)
        votes=self.collect(q)
        q,ev,_=check_bundle(envelope,votes,self.registry,self.authorities,self.policy,self.db_path,self.clock())
        return q,ev
    def execute_reserved(self,q,envelope):
        votes=self.collect(q)
        _,_,domains=check_bundle(envelope,votes,self.registry,self.authorities,self.policy,self.db_path,self.clock())
        grant=grant_envelope(q,self.keys[q["tenant"]]["origin"])["grant"]
        result=exchange(self.origin_path,{"envelope":envelope,"votes":votes,"grant":grant})
        exact(result,"ok status id receipt")
        require(result["ok"] is True and result["status"]=="synthetic_effect_committed" and result["id"]==q["id"],"origin_denied")
        verify_receipt(q,result["receipt"],self.receipt_public,self.clock(),domains)
        return result
