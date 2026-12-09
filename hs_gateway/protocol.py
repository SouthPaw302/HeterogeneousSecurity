"""Loopback research protocol. Uses standard HMAC, not an independent crypto family."""
import hmac
import json
import re
import secrets
from hs_kernel.kernel import canonical, exact, request, require, Invalid

MAX_FRAME=8192
TENANTS=("alpha","beta")
TAG=re.compile(r"[0-9a-f]{64}\Z")

def decode(raw):
    require(type(raw) is bytes and 0<len(raw)<=MAX_FRAME,"frame_budget")
    def pairs(items):
        result={}
        for k,v in items:
            require(k not in result,"duplicate_json_key")
            result[k]=v
        return result
    def bad(_): raise Invalid("invalid_json_number")
    try:
        return json.loads(raw.decode("utf-8"),object_pairs_hook=pairs,parse_constant=bad,parse_float=bad)
    except (ValueError,UnicodeError,RecursionError) as e:
        raise Invalid("invalid_json") from e

def encode(obj):
    raw=canonical(obj).encode("ascii")
    require(len(raw)<=MAX_FRAME,"frame_budget")
    return raw

def mac(key,role,q):
    require(type(key) is bytes and len(key)==32,"invalid_key")
    require(role in ("endpoint","approval","origin"),"invalid_role")
    return hmac.digest(key,b"hs.phase4.v1\x00"+role.encode("ascii")+b"\x00"+canonical(request(q)).encode("ascii"),"sha256").hex()

def verify(key,role,q,tag):
    return type(tag) is str and TAG.fullmatch(tag) is not None and hmac.compare_digest(mac(key,role,q),tag)

def credentials():
    """Ephemeral test-only enrollment; distinct keys do not imply distinct trust domains."""
    return {t:{r:secrets.token_bytes(32) for r in ("endpoint","approval","origin")} for t in TENANTS}

def validate_keys(keys):
    require(type(keys) is dict and set(keys)==set(TENANTS),"tenant_configuration")
    all_keys=[]
    for roles in keys.values():
        exact(roles,"endpoint approval origin")
        for k in roles.values():
            require(type(k) is bytes and len(k)==32,"invalid_key")
            all_keys.append(k)
    require(len(set(all_keys))==len(all_keys),"key_reuse")
    return {t:dict(v) for t,v in keys.items()}

def make_request(tenant,epoch,now,*,rid=None):
    rid=rid or secrets.token_hex(16)
    return dict(id=rid,nonce=secrets.token_hex(16),tenant=tenant,actor="endpoint",
                action="write",resource="demo",params={"value":"approved"},epoch=epoch,expires=now+30)

def client_envelope(q,endpoint_key,approval_key):
    return dict(request=q,proof=mac(endpoint_key,"endpoint",q),approval=mac(approval_key,"approval",q))

def grant_envelope(q,origin_key):
    return dict(request=q,grant=mac(origin_key,"origin",q))
