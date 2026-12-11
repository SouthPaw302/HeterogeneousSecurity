"""Signed evaluator/owner evidence for a shadow-only lifecycle.

Same-host research roles; not independent physical authority. In-memory state:
no restart or rollback resistance. No live gateway or production configuration.
"""
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from hs_kernel.kernel import exact,require,canonical,Invalid
from hs_crypto.adapters import b64,unb64
from .shadow import candidate,evaluate

def digest(x):return hashlib.sha256(canonical(x).encode("ascii")).hexdigest()
def payload(role,body):
    return canonical({"protocol":"hs.phase8.shadow.v1","role":role,"body":body}).encode("ascii")
def sign(role,body,key):
    require(role in ("evaluator","operator"),"role")
    return {"body":body,"signature":b64(key.sign(payload(role,body)))}
def verify(role,entry,public):
    exact(entry,"body signature")
    try:Ed25519PublicKey.from_public_bytes(public).verify(unb64(entry["signature"],64),payload(role,entry["body"]))
    except (InvalidSignature,ValueError) as e:raise Invalid("untrusted_signature") from e
    return entry["body"]
def evaluate_signed(c,stage,epoch,key):
    c=candidate(c)
    return sign("evaluator",dict(candidate=c,stage=stage,epoch=epoch,metrics=evaluate(c,stage)),key)
def authorize(report,epoch,key):
    return sign("operator",dict(report_digest=digest(report),epoch=epoch,action="shadow_only"),key)

class ShadowController:
    def __init__(self,evaluator_public,operator_public):
        require(type(evaluator_public) is bytes and len(evaluator_public)==32 and type(operator_public) is bytes
                and len(operator_public)==32 and evaluator_public!=operator_public,"role_separation")
        self._evaluator=evaluator_public;self._operator=operator_public
        self.epoch=0;self.active=None;self.state="baseline";self.history=[]
    def _report(self,report,stage):
        body=verify("evaluator",report,self._evaluator)
        exact(body,"candidate stage epoch metrics")
        require(type(body["epoch"]) is int and body["epoch"]==self.epoch and body["stage"]==stage,"stale_report")
        c=candidate(body["candidate"])
        # Never accept supplied booleans/denominators instead of recomputing.
        metrics=evaluate(c,stage)
        require(canonical(body["metrics"])==canonical(metrics),"evidence_mismatch")
        return c,metrics
    def promote_shadow(self,report,approval):
        require(self.state=="baseline","invalid_transition")
        c,metrics=self._report(report,"holdout")
        a=verify("operator",approval,self._operator)
        exact(a,"report_digest epoch action")
        require(type(a["epoch"]) is int and a["epoch"]==self.epoch and a["action"]=="shadow_only"
                and a["report_digest"]==digest(report),"approval_scope")
        require(metrics["accepted"],"candidate_rejected")
        self.active=c;self.state="shadow";self.epoch+=1
        self.history.append("shadow_started")
    def canary(self,report,approval):
        require(self.state=="shadow","invalid_transition")
        c,metrics=self._report(report,"canary")
        require(c==self.active,"candidate_changed")
        a=verify("operator",approval,self._operator)
        require(a=={"report_digest":digest(report),"epoch":self.epoch,"action":"shadow_only"},"approval_scope")
        require(metrics["accepted"],"canary_rejected")
        self.state="canary";self.epoch+=1;self.history.append("canary_started")
    def monitor(self,report):
        require(self.state=="canary","invalid_transition")
        c,metrics=self._report(report,"regression")
        require(c==self.active,"candidate_changed")
        if not metrics["accepted"]:
            self.active=None;self.state="baseline";self.epoch+=1;self.history.append("shadow_rollback")
            return "rolled_back"
        return "shadow_only"
