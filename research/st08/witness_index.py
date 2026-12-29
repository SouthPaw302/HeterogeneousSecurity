"""Research-only read-only index of archived signed HS witness evidence.

A historical proof authenticates a recorded challenge and checkpoint, not
current head, timestamp, physical independence, or authorization. Rebuild
from originals for each search. No keys or private payloads are processed.
"""
import argparse
import json
from pathlib import Path
from hs_storage import signed_manifest as sm
from hs_storage.owner_workflow import load_trust
from hs_storage.vault import read_json, _path
from hs_fabric import anchor
from hs_kernel.kernel import exact, require

MAX_RECORDS = 10000

def build_index(root, trust_path, trust_sha256, expected_head_sha256, count):
    root = _path(root)
    trust = load_trust(trust_path, trust_sha256)
    sm.hex_digest(expected_head_sha256)
    require(type(count) is int and 1 <= count <= MAX_RECORDS, "record_count")
    rows, seen = [], set()
    previous_manifest = previous_checkpoint = sm.ZERO
    for seq in range(count):
        d = root / f"{seq:06d}"
        env = sm.verify(read_json(d / "manifest.json"), trust)
        b = env["body"]
        require((b["sequence"], b["previous_manifest_sha256"], b["previous_checkpoint_sha256"])
                == (seq, previous_manifest, previous_checkpoint), "chain_discontinuity")
        cp = sm.checkpoint_for(env, trust)
        challenge = read_json(d / "challenge.json")
        exact(challenge, "schema trust_sha256 ledger nonce")
        require(challenge["schema"] == "hs.owner.witness-challenge.v1"
                and challenge["trust_sha256"] == trust_sha256
                and challenge["ledger"] == trust.ledger, "challenge_scope")
        nonce = sm.hex_digest(challenge["nonce"])
        require(nonce not in seen, "archived_challenge_reuse")
        seen.add(nonce)
        proofs = [read_json(d / ("proof-" + a + ".json")) for a in sm.SIGNERS]
        anchor.verify_pair(proofs, pins=trust.witnesses(), nonce=nonce, local=cp, state=env)
        previous_manifest, previous_checkpoint = anchor.digest(env), anchor.digest(cp)
        base = dict(project=trust.project, object_id=trust.object_id, generation=trust.generation,
                    sequence=seq, ledger=trust.ledger, manifest_sha256=previous_manifest,
                    checkpoint_sha256=previous_checkpoint, ciphertext_sha256=b["ciphertext_sha256"],
                    previous_manifest_sha256=b["previous_manifest_sha256"],
                    historical_only=True, live_latest_verified=False,
                    timestamp_authenticated=False)
        for p in env["proofs"]:
            rows.append(base | dict(role="manifest_signer", node=p["key_id"], algorithm=p["algorithm"],
                                    status="signature_verified", receipt_sha256=anchor.digest(p)))
        for p in proofs:
            rows.append(base | dict(role="checkpoint_witness", node=p["witness"], algorithm=p["algorithm"],
                                    status="historical_attestation_verified", receipt_sha256=anchor.digest(p),
                                    challenge_sha256=anchor.digest(challenge)))
    require(previous_manifest == expected_head_sha256, "expected_head_mismatch")
    return rows

def search(rows, **filters):
    allowed = {"project", "object_id", "generation", "sequence", "ledger", "role", "node",
               "algorithm", "status", "manifest_sha256", "checkpoint_sha256", "ciphertext_sha256",
               "receipt_sha256", "challenge_sha256"}
    require(set(filters) <= allowed, "unknown_filter")
    return [r for r in rows if all(r.get(k) == v for k, v in filters.items() if v is not None)]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root"); p.add_argument("--trust", required=True); p.add_argument("--trust-sha256", required=True)
    p.add_argument("--head-sha256", required=True); p.add_argument("--count", type=int, required=True)
    for field in ("project", "object_id", "generation", "sequence", "ledger", "role", "node", "algorithm",
                  "status", "manifest_sha256", "checkpoint_sha256", "ciphertext_sha256", "receipt_sha256", "challenge_sha256"):
        p.add_argument("--" + field.replace("_", "-"), type=int if field in ("generation","sequence") else str)
    a = vars(p.parse_args())
    args = [a.pop(k) for k in ("root", "trust", "trust_sha256", "head_sha256", "count")]
    try:
        rows = search(build_index(*args), **a)
    except (ValueError, OSError, TypeError, KeyError):
        p.exit(1, "Archived witness evidence rejected. Check separately trusted digest, sequence and signatures.\n")
    print(json.dumps({"live_latest_verified":False,"records":rows},sort_keys=True))
if __name__ == "__main__": main()
