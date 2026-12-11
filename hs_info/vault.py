"""Shamir library wrapper with scoped HMAC share integrity and custody checks."""
import hmac
import secrets
from types import MappingProxyType
from Crypto.Protocol.SecretSharing import Shamir
from hs_kernel.kernel import Invalid,require,exact,canonical,ident

CUSTODY=MappingProxyType({1:"group_a",2:"group_a",3:"group_b",4:"group_c",5:"group_d"})
K=3
N=5

def _tag(body,key):
    require(type(key) is bytes and len(key)==32,"dealer_key")
    return hmac.digest(key,b"hs.phase7.share-lab.v1\x00"+canonical(body).encode("ascii"),"sha256").hex()

def split(secret,tenant,bundle,dealer_key):
    require(type(secret) is bytes and len(secret)==16,"secret_length")
    ident(tenant);ident(bundle)
    out=[]
    for index,share in Shamir.split(K,N,secret):
        body=dict(tenant=tenant,bundle=bundle,index=index,custody=CUSTODY[index],threshold=K,
                  share=share.hex())
        out.append(dict(body=body,tag=_tag(body,dealer_key)))
    return out

def recover(packets,tenant,bundle,dealer_key):
    ident(tenant);ident(bundle)
    require(type(packets) is list and len(packets)==K,"exact_threshold")
    seen=set();domains=set();shares=[]
    for packet in packets:
        exact(packet,"body tag");body=packet["body"]
        exact(body,"tenant bundle index custody threshold share")
        i=body["index"]
        require(type(i) is int and i in CUSTODY and i not in seen,"share_index")
        require(body["tenant"]==tenant and body["bundle"]==bundle and type(body["threshold"]) is int and body["threshold"]==K,"share_scope")
        require(body["custody"]==CUSTODY[i] and CUSTODY[i] not in domains,"shared_custody")
        require(type(body["share"]) is str and len(body["share"])==32,"share_length")
        require(type(packet["tag"]) is str and len(packet["tag"])==64 and all(c in "0123456789abcdef" for c in packet["tag"]),"tag_encoding")
        require(hmac.compare_digest(packet["tag"],_tag(body,dealer_key)),"share_authentication")
        try:share=bytes.fromhex(body["share"])
        except ValueError as e:raise Invalid("share_encoding") from e
        require(share.hex()==body["share"],"share_encoding")
        seen.add(i);domains.add(CUSTODY[i]);shares.append((i,share))
    return Shamir.combine(shares)

def material():
    """Synthetic test dealer; no independently provisioned physical custody."""
    return secrets.token_bytes(16),secrets.token_bytes(32),secrets.token_hex(16)
