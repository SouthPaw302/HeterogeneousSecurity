"""Scoped signed authority votes and receipts; conventional Ed25519 proof only."""
import json
from types import MappingProxyType
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from hs_kernel.kernel import canonical,exact,request,require,Invalid,number
from hs_crypto.adapters import b64,unb64,key_id

# A and B deliberately share administrative custody. The entire demo shares a host.
DOMAINS=MappingProxyType({"a":"custody_ab","b":"custody_ab","c":"custody_c","d":"custody_d"})
THRESHOLD=2
LIMIT=32768
def new_key():
    k=Ed25519PrivateKey.generate()
    return k.private_bytes_raw(), k.public_key().public_bytes_raw()

def message(kind,body):
    require(kind in ("vote","receipt"),"kind")
    return canonical({"protocol":"hs.phase6.v1","kind":kind,"body":body}).encode("ascii")

def signed(kind,body,private):
    k=Ed25519PrivateKey.from_private_bytes(private)
    return {"body":body,"key_id":key_id(k.public_key().public_bytes_raw()),
            "signature":b64(k.sign(message(kind,body)))}

def verify(kind,entry,public):
    exact(entry,"body key_id signature")
    require(entry["key_id"]==key_id(public),"key_scope")
    try: Ed25519PublicKey.from_public_bytes(public).verify(unb64(entry["signature"],64),message(kind,entry["body"]))
    except (InvalidSignature,ValueError) as e: raise Invalid("signature_invalid") from e
    return entry["body"]

def vote(q,authority,private,now,decision="approve"):
    require(authority in DOMAINS and decision in ("approve","deny"),"vote_scope")
    return signed("vote",dict(request=request(q),authority=authority,domain=DOMAINS[authority],
                             observed=now,decision=decision),private)

def validate_votes(q,votes,registry,disabled,now,epoch_since=0):
    require(type(votes) is list and len(votes)<=len(DOMAINS),"vote_budget")
    require(epoch_since<=now<q["expires"],"vote_time")
    seen=set(); domains=set()
    for entry in votes:
        exact(entry,"body key_id signature")
        body=entry["body"]
        exact(body,"request authority domain observed decision")
        a=body["authority"]
        require(type(a) is str and a in DOMAINS and a not in seen,"duplicate_or_unknown_authority")
        require(a in registry and "authority_"+a not in disabled and DOMAINS[a] not in disabled,"authority_disabled")
        verify("vote",entry,registry[a])
        require(canonical(request(body["request"]))==canonical(q) and body["domain"]==DOMAINS[a],"vote_binding")
        t=number(body["observed"])
        require(epoch_since<=t<=now and now-t<=30 and t<q["expires"],"stale_vote")
        require(body["decision"]=="approve","negative_or_invalid_vote")
        seen.add(a); domains.add(DOMAINS[a])
    require(len(domains)>=THRESHOLD,"insufficient_distinct_custody")
    return sorted(domains)

def receipt(q,private,now,domains):
    return signed("receipt",dict(request=request(q),status="synthetic_effect_committed",
                                 committed=now,domains=domains),private)

def verify_receipt(q,entry,public,now,expected_domains=None):
    body=verify("receipt",entry,public)
    exact(body,"request status committed domains")
    require(canonical(request(body["request"]))==canonical(q),"receipt_binding")
    require(body["status"]=="synthetic_effect_committed","receipt_status")
    t=number(body["committed"])
    require(t<=now and now-t<=30 and t<q["expires"],"receipt_time")
    d=body["domains"]
    require(type(d) is list and all(type(x) is str for x in d),"receipt_domains")
    require(d==sorted(set(d)) and len(d)>=THRESHOLD and set(d)<=set(DOMAINS.values()),"receipt_domains")
    if expected_domains is not None: require(d==expected_domains,"receipt_domain_binding")
    return body

def encode(value):
    b=canonical(value).encode("ascii")
    require(len(b)<=LIMIT,"frame_budget")
    return b+b"\n"

def decode(line):
    require(type(line) is bytes and line.endswith(b"\n") and len(line)<=LIMIT+1,"frame_budget")
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out,"duplicate_key")
            out[k]=v
        return out
    def bad(_): raise Invalid("invalid_number")
    try:return json.loads(line[:-1].decode("utf-8"),object_pairs_hook=pairs,parse_constant=bad,parse_float=bad)
    except (ValueError,UnicodeError,RecursionError) as e: raise Invalid("invalid_frame") from e
