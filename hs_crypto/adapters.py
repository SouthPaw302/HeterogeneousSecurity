"""Standard cryptography library adapters; no custom primitives."""
import base64
import binascii
import hashlib
from types import MappingProxyType
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem
from hs_kernel.kernel import canonical, exact, request, require, Invalid

ALGORITHMS=MappingProxyType({
    "ed25519": ("classical_ec", "sha512", ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey, 32,64),
    "ml-dsa-44": ("module_lattice", "shake", mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312,2420),
})
ROLES=("endpoint","approval")
TENANTS=("alpha","beta")

def b64(raw): return base64.b64encode(raw).decode("ascii")
def unb64(value,size):
    require(type(value) is str and len(value)==4*((size+2)//3),"encoding_length")
    try: raw=base64.b64decode(value,validate=True)
    except (ValueError,binascii.Error) as e: raise Invalid("encoding") from e
    require(len(raw)==size and b64(raw)==value,"noncanonical_encoding")
    return raw

def key_id(public):
    return hashlib.sha256(public).hexdigest()

def generate():
    private={}; public={}
    for tenant in TENANTS:
        for role in ROLES:
            for alg,(_,_,cls,_,_,_) in ALGORITHMS.items():
                scope=(tenant,role,alg)
                private[scope]=cls.generate()
                public[scope]=private[scope].public_key().public_bytes_raw()
    return private,public

def validate_registry(registry):
    expected={(t,r,a) for t in TENANTS for r in ROLES for a in ALGORITHMS}
    require(type(registry) is dict and set(registry)==expected,"registry_scope")
    out={}
    for scope,raw in registry.items():
        alg=scope[2]; _,_,_,cls,size,_=ALGORITHMS[alg]
        require(type(raw) is bytes and len(raw)==size,"public_key_size")
        try: cls.from_public_bytes(raw)
        except (ValueError,UnsupportedAlgorithm) as e: raise Invalid("public_key_unavailable") from e
        out[scope]=raw
    require(len(set(out.values()))==len(out),"public_key_reuse")
    return MappingProxyType(out)

def message(q,role,alg,kid):
    require(role in ROLES and alg in ALGORITHMS,"unknown_algorithm_or_role")
    return canonical({"protocol":"hs.phase5.v1","request":request(q),"role":role,
                      "algorithm":alg,"key_id":kid}).encode("ascii")

def proof(q,role,alg,private):
    require(alg in ALGORITHMS and role in ROLES,"algorithm_or_role")
    key=private[(q["tenant"],role,alg)]
    kid=key_id(key.public_key().public_bytes_raw())
    return {"role":role,"algorithm":alg,"key_id":kid,
            "signature":b64(key.sign(message(q,role,alg,kid)))}

def verify(q,entry,registry):
    exact(entry,"role algorithm key_id signature")
    role,alg=entry["role"],entry["algorithm"]
    require(type(role) is str and role in ROLES and type(alg) is str and alg in ALGORITHMS,"algorithm_or_role")
    raw=registry.get((q["tenant"],role,alg))
    require(raw is not None and entry["key_id"]==key_id(raw),"key_scope")
    _,_,_,cls,_,sigsize=ALGORITHMS[alg]
    sig=unb64(entry["signature"],sigsize)
    try: cls.from_public_bytes(raw).verify(sig,message(q,role,alg,entry["key_id"]))
    except (InvalidSignature,ValueError,UnsupportedAlgorithm) as e: raise Invalid("signature_invalid_or_unavailable") from e
    return role,alg

def kem_roundtrip():
    """Standalone KEM exercise, NOT a peer-authenticated transport."""
    key=mlkem.MLKEM768PrivateKey.generate()
    secret,ct=key.public_key().encapsulate()
    return len(secret),len(ct),secret==key.decapsulate(ct)
