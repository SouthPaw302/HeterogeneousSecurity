"""HS vault manifest research extension, using existing vetted primitives/witnesses.

The caller provisions signing pins, recipient, and witness pins on a trusted
owner-controlled host. Witness callbacks must contact independently protected
authorities in deployment. Local witness instances are qualification fixtures,
not an independent physical quorum. No encryption keys generated here.
"""
import hashlib
import os
import re
import secrets
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from hs_crypto.adapters import ALGORITHMS, b64, unb64, key_id
from hs_fabric import anchor
from hs_kernel.kernel import canonical, exact, require, number, ident
from hs_storage.vault import (AgeVault, VaultError, _recipient, _receipt,
                              _check_receipt, _source, _destination, _publish,
                              VERSION, ALGORITHM, SCHEMA as RECEIPT_SCHEMA,
                              parse_json)

SCHEMA = "hs.vault.manifest.v1"
SIGNERS = ("ed25519", "ml-dsa-44")
ZERO = "0" * 64


def hash_text(s):
    return hashlib.sha256(s.encode("ascii")).hexdigest()


def hex_digest(x):
    require(type(x) is str and re.fullmatch("[0-9a-f]{64}", x) is not None,
            "invalid_digest")
    return x


def _pub(alg, raw):
    require(alg in SIGNERS and type(raw) is bytes and len(raw) == ALGORITHMS[alg][4],
            "public_key_size")
    return ALGORITHMS[alg][3].from_public_bytes(raw)


@dataclass(frozen=True)
class Trust:
    """Pins are operator-supplied configuration, never accepted from an envelope."""
    project: str
    object_id: str
    generation: int
    recipient: str
    signing_pins: tuple  # (algorithm, raw public key) in SIGNERS order
    witness_pins: tuple  # (witness id, algorithm, raw public key), likewise

    def __post_init__(self):
        for v in (self.project, self.object_id):
            ident(v)
        number(self.generation)
        _recipient(self.recipient)
        require(type(self.signing_pins) is tuple and len(self.signing_pins) == 2
                and type(self.witness_pins) is tuple and len(self.witness_pins) == 2,
                "pin_count")
        require(all(type(p) is tuple and len(p) == 2 for p in self.signing_pins)
                and tuple(p[0] for p in self.signing_pins) == SIGNERS, "signer_algorithms")
        require(all(type(p) is tuple and len(p) == 3 for p in self.witness_pins)
                and tuple(p[1] for p in self.witness_pins) == SIGNERS, "witness_algorithms")
        raw_keys = []
        for alg, raw in self.signing_pins:
            _pub(alg, raw); raw_keys.append(raw)
        for wid, alg, raw in self.witness_pins:
            anchor.identifier(wid); _pub(alg, raw); raw_keys.append(raw)
        require(len({p[0] for p in self.witness_pins}) == 2 and len(set(raw_keys)) == 4,
                "key_or_witness_reuse")

    @property
    def ledger(self):
        return "vault-" + hash_text(canonical([self.project, self.object_id, self.generation]))

    @property
    def recipient_hash(self):
        return hash_text(self.recipient)

    def witnesses(self):
        return [dict(witness=w, alg=a, public=_pub(a, p)) for w, a, p in self.witness_pins]


_FIELDS = ("schema project object_id generation recipient_sha256 sequence "
           "previous_manifest_sha256 previous_checkpoint_sha256 "
           "age_version algorithm ciphertext_sha256 ciphertext_bytes")


def validate_body(raw, trust):
    require(type(raw) is dict and len(raw)==len(_FIELDS.split()),"manifest_field_count")
    exact(raw, _FIELDS)
    for field in set(_FIELDS.split()) - {"generation","sequence","ciphertext_bytes"}:
        require(type(raw[field]) is str and 0 < len(raw[field]) <= 128,"manifest_value_budget")
    number(raw["ciphertext_bytes"])
    require(raw["schema"] == SCHEMA and raw["project"] == trust.project and
            raw["object_id"] == trust.object_id and type(raw["generation"]) is int and
            raw["generation"] == trust.generation, "manifest_scope")
    require(raw["recipient_sha256"] == trust.recipient_hash, "recipient_scope")
    require(raw["age_version"] == VERSION and raw["algorithm"] == ALGORITHM,
            "algorithm_downgrade")
    number(raw["sequence"])
    for field in ("previous_manifest_sha256", "previous_checkpoint_sha256",
                  "ciphertext_sha256"):
        hex_digest(raw[field])
    require((raw["previous_manifest_sha256"] == ZERO) == (raw["sequence"] == 0) and
            (raw["previous_checkpoint_sha256"] == ZERO) == (raw["sequence"] == 0),
            "invalid_genesis_link")
    _check_receipt(receipt_from_body(raw))
    return dict(raw)


def receipt_from_body(body):
    return dict(schema=RECEIPT_SCHEMA, algorithm=body["algorithm"],
                ciphertext_sha256=body["ciphertext_sha256"],
                ciphertext_bytes=body["ciphertext_bytes"])


def message(body, alg, kid):
    return canonical(dict(protocol=SCHEMA, algorithm=alg,
                          key_id=kid, manifest=body)).encode("ascii")


def verify(envelope, trust):
    require(type(envelope) is dict and len(envelope)==2,"manifest_envelope")
    exact(envelope, "body proofs")
    b = validate_body(envelope["body"], trust)
    proofs = envelope["proofs"]
    require(type(proofs) is list and len(proofs) == 2, "signature_count")
    verified = []
    for entry, (alg, raw) in zip(proofs, trust.signing_pins):
        require(type(entry) is dict and len(entry)==3,"signature_fields")
        exact(entry, "algorithm key_id signature")
        e = dict(entry)
        require(type(e["algorithm"]) is str and e["algorithm"] == alg and
                type(e["key_id"]) is str and e["key_id"] == key_id(raw),"signer_scope")
        signature = unb64(e["signature"], ALGORITHMS[alg][5])
        try:
            _pub(alg, raw).verify(signature, message(b, alg, e["key_id"]))
        except (InvalidSignature, ValueError, UnsupportedAlgorithm) as exc:
            raise VaultError("manifest_signature_invalid") from exc
        verified.append(e)
    # Only bounded validated scalar values enter serialization.
    return parse_json(canonical(dict(body=b,proofs=verified)).encode("ascii"))


def checkpoint_for(envelope, trust):
    b = envelope["body"]
    return anchor.checkpoint_for_state(trust.ledger, b["sequence"],
                                       b["previous_checkpoint_sha256"], envelope)


def prepare_body(receipt, trust, previous=None):
    """Construct a single unsigned proposal; each independent signer verifies scope."""
    _check_receipt(receipt)
    if previous is None:
        seq, prev_manifest, prev_checkpoint = 0, ZERO, ZERO
    else:
        prev = verify(previous, trust)
        seq = prev["body"]["sequence"] + 1
        prev_manifest = anchor.digest(prev)
        prev_checkpoint = anchor.digest(checkpoint_for(prev, trust))
    return validate_body(dict(schema=SCHEMA, project=trust.project, object_id=trust.object_id,
                              generation=trust.generation, recipient_sha256=trust.recipient_hash,
                              sequence=seq, previous_manifest_sha256=prev_manifest,
                              previous_checkpoint_sha256=prev_checkpoint, age_version=VERSION,
                              algorithm=ALGORITHM, ciphertext_sha256=receipt["ciphertext_sha256"],
                              ciphertext_bytes=receipt["ciphertext_bytes"]), trust)


def sign_one(body, trust, algorithm, key):
    """One signer, one private key; the other private key is never required.
    Operators must independently validate that the proposal is authorized.
    """
    b = validate_body(body, trust)
    require(type(algorithm) is str and algorithm in SIGNERS,"unknown_signer")
    public = dict(trust.signing_pins)[algorithm]
    require(isinstance(key, ALGORITHMS[algorithm][2]) and
            key.public_key().public_bytes_raw()==public,"private_signer_scope")
    kid=key_id(public)
    return dict(algorithm=algorithm,key_id=kid,signature=b64(key.sign(message(b,algorithm,kid))))


def combine(body, trust, proofs):
    """Public-only combiner; checks exact proposal, both pinned signatures."""
    require(type(proofs) is list and len(proofs)==len(SIGNERS),"signature_count")
    # Accept one proof from each signer, in either transport arrival order.
    by_alg={}
    for proof in proofs:
        require(type(proof) is dict and len(proof)==3,"signature_fields")
        exact(proof,"algorithm key_id signature")
        alg=proof["algorithm"]
        require(type(alg) is str and alg in SIGNERS and alg not in by_alg,"signature_scope")
        by_alg[alg]=proof
    return verify(dict(body=body,proofs=[by_alg[a] for a in SIGNERS]),trust)


def sign(receipt, trust, private_keys, previous=None):
    """Convenience only for local synthetic tests; separate owners use sign_one."""
    require(type(private_keys) is dict and set(private_keys)==set(SIGNERS),"signer_count")
    body=prepare_body(receipt,trust,previous)
    return combine(body,trust,[sign_one(body,trust,a,private_keys[a]) for a in SIGNERS])


def advance_local_witnesses(envelope, trust, witnesses):
    """Explicit operator-controlled local adapter; never call from untrusted upload.
    Sequential advancement cannot promise distributed atomic commits. A partial
    update blocks recovery until reconciled by the operator; no silent rollback.
    """
    env = verify(envelope, trust)
    cp = checkpoint_for(env, trust)
    require(type(witnesses) in (tuple, list) and len(witnesses) == 2, "witness_count")
    for witness, (wid, alg, pub) in zip(witnesses, trust.witness_pins):
        require((witness.witness,witness.alg,witness.ledger)==(wid,alg,trust.ledger)
                and witness.key.public_key().public_bytes_raw()==pub, "witness_pin")
    heads = [w.head() for w in witnesses]
    require(heads[0] == heads[1], "witness_divergence")
    old = heads[0]
    expected = (0,ZERO,ZERO) if old is None else (old["seq"]+1,old["state"],anchor.digest(old))
    b = env["body"]
    require((b["sequence"], b["previous_manifest_sha256"], b["previous_checkpoint_sha256"])
            == expected, "stale_or_forked_manifest")
    for w in witnesses:
        w.advance(cp)
    return cp


def verify_latest(envelope, trust, attest):
    """Challenge each pinned witness anew; trusted transport/availability required."""
    env = verify(envelope, trust)
    cp = checkpoint_for(env, trust)
    nonce = secrets.token_hex(32)
    proofs = attest(nonce)
    anchor.verify_pair(proofs, pins=trust.witnesses(), nonce=nonce, local=cp, state=env)
    return cp


@contextmanager
def identity_snapshot(vault, identity, trust):
    """Snapshot one owner-controlled recovery identity in its own private directory.
    No private key in replica storage. POSIX research scope: restrictive permissions
    and no-follow open; hard crash may leave an owner-local private snapshot.
    """
    require(os.name == "posix" and hasattr(os, "O_NOFOLLOW"), "identity_snapshot_unqualified_platform")
    key = _source(identity)
    fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_mode & 0o077 == 0,
                "identity_permissions")
        require(st.st_size <= 16384, "identity_size")
        raw = f.read(16385)
        require(0 < len(raw) <= 16384, "identity_size")
    with tempfile.TemporaryDirectory(prefix=".hs-identity-", dir=key.parent) as d:
        private = Path(d) / "identity"
        fd = os.open(private, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd,"wb") as f:
            f.write(raw); f.flush()
        _,recipient = vault._identity_details(private)
        require(recipient == trust.recipient, "recovery_recipient_mismatch")
        yield private


def restore(vault, envelope, trust, ciphertext, destination, identity, attest,
            *, plaintext_sha256=None):
    """Verify owner signatures, latest checkpoints, key binding, and actual AEAD.
    A fresh witness check before final atomic publication narrows but cannot
    eliminate concurrent remote head advancement; serialize administrative
    publication/recovery in this pilot.
    """
    env = verify(envelope, trust)
    dst = _destination(destination)
    verify_latest(env, trust, attest)
    with tempfile.TemporaryDirectory(prefix=".hs-restore-", dir=dst.parent) as d:
        stage = Path(d) / "plaintext"
        with identity_snapshot(vault, identity, trust) as key:
            result = vault.restore(ciphertext, stage, key, receipt_from_body(env["body"]),
                                   plaintext_sha256=plaintext_sha256)
        # The ephemeral identity snapshot is closed before the next witness wait.
        # Plaintext staging must be on a private owner-controlled encrypted volume.
        verify_latest(env, trust, attest)
        _publish(stage, dst)
    return result
