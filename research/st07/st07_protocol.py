"""HS-ST07: Hybrid diagnostic protocol classifier using independent crypto/format/scope gates.

Synthetic research only. Advisory classifier; never grants permissions, signs
manifests, modifies policy, or deploys itself. The deterministic HS validator
(hs_storage.signed_manifest.verify + sequence check) is always final.

No real keys, no credentials, no network. Uses only stdlib, NumPy, scikit-learn,
and existing HS modules.
"""

import argparse
import base64
import copy
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

import numpy as np
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score
from sklearn.preprocessing import StandardScaler

# Ensure repository root is importable when executed directly.
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from hs_crypto.adapters import ALGORITHMS, b64, key_id, unb64
from hs_kernel.kernel import canonical
from hs_storage import signed_manifest as sm
from hs_storage.vault import ALGORITHM as VAULT_ALG
from hs_storage.vault import SCHEMA as RECEIPT_SCHEMA
from hs_storage.vault import AgeVault, parse_json

SEEDS = {"train": 607, "validation": 617, "holdout": 706}
CONFIDENCE_THRESHOLD = 0.70
LABELS = ("normal", "malformed", "scope", "downgrade", "stale", "signature")
SAFE_LABEL = "normal"

FEATURES = [
    # Format / structural gate observations
    "parse_ok",
    "envelope_fields",
    "body_fields",
    "schema_match",
    # Scope gate observations
    "project_match",
    "object_match",
    "generation_match",
    "recipient_match",
    # Downgrade gate observations
    "version_match",
    "algorithm_match",
    # Freshness / sequence / linkage gate observations
    "current_sequence",
    "genesis_link_valid",
    "prev_manifest_hex64",
    "prev_checkpoint_hex64",
    "ciphertext_digest_hex64",
    "ciphertext_length_valid",
    # Proof structure / key-pin / encoding gate observations
    "proof_count_two",
    "proof_fields",
    "proof_algorithms_match",
    "proof_key_ids_match",
    "signature_encoding_valid",
    # Independent cryptographic verification gate observations
    "ed25519_sig_verified",
    "ml_dsa_44_sig_verified",
    "all_crypto_sigs_verified",
]


def digest(obj):
    return hashlib.sha256(canonical(obj).encode("ascii")).hexdigest()


def hex64(value):
    return (
        type(value) is str
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def exact_keys(obj, fields):
    return type(obj) is dict and set(obj) == set(fields.split())


def flip_b64_char(sig_b64, index=0):
    """Flip one base64 character while keeping valid base64 length/alphabet."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    idx = max(0, min(index, len(sig_b64) - 1))
    if sig_b64[idx] == "=":
        idx = 0
    current = sig_b64[idx]
    replacement = alphabet[(alphabet.index(current) + 1) % len(alphabet)] if current in alphabet else "A"
    return sig_b64[:idx] + replacement + sig_b64[idx + 1 :]


def observe_protocol_gates(raw_bytes, trust, expected_head):
    """Compute independently obtained format/scope/freshness/crypto gate observations.

    Uses only raw envelope bytes, pinned Trust, and expected head sequence.
    Never reads ground-truth labels or mutation templates.
    """
    try:
        env = parse_json(raw_bytes)
    except (ValueError, TypeError, UnicodeError):
        return [0] * len(FEATURES)

    env_ok = exact_keys(env, "body proofs")
    body = env.get("body") if isinstance(env, dict) else None
    body_dict = body if type(body) is dict else {}
    body_ok = exact_keys(body_dict, sm._FIELDS)

    seq = body_dict.get("sequence")
    seq_is_int = type(seq) is int
    prev_m = body_dict.get("previous_manifest_sha256")
    prev_c = body_dict.get("previous_checkpoint_sha256")
    genesis_ok = (
        seq_is_int
        and ((prev_m == sm.ZERO) == (seq == 0))
        and ((prev_c == sm.ZERO) == (seq == 0))
    )

    proofs = env.get("proofs") if isinstance(env, dict) else None
    proofs_list = proofs if type(proofs) is list else []
    proof_count_two = len(proofs_list) == 2
    proof_fields = proof_count_two and all(
        exact_keys(p, "algorithm key_id signature") for p in proofs_list
    )

    proof_algs_ok = False
    proof_ids_ok = False
    sig_enc_ok = False
    ed_ok = False
    mldsa_ok = False

    if proof_fields:
        proof_algs_ok = (
            all(type(p["algorithm"]) is str for p in proofs_list)
            and tuple(p["algorithm"] for p in proofs_list) == sm.SIGNERS
        )
        if proof_algs_ok:
            proof_ids_ok = all(
                type(p["key_id"]) is str and p["key_id"] == key_id(raw_pub)
                for p, (_, raw_pub) in zip(proofs_list, trust.signing_pins)
            )
            decoded_sigs = {}
            enc_flags = []
            for p, (alg, raw_pub) in zip(proofs_list, trust.signing_pins):
                try:
                    sig_bytes = unb64(p["signature"], ALGORITHMS[alg][5])
                    decoded_sigs[alg] = (sig_bytes, raw_pub, p["key_id"])
                    enc_flags.append(True)
                except (ValueError, TypeError):
                    enc_flags.append(False)
            sig_enc_ok = len(enc_flags) == 2 and all(enc_flags)

            # Independent cryptographic verification per signer when body is structurally valid.
            if body_ok:
                for alg in sm.SIGNERS:
                    if alg not in decoded_sigs:
                        continue
                    sig_bytes, raw_pub, kid = decoded_sigs[alg]
                    if kid != key_id(raw_pub):
                        continue
                    try:
                        msg = sm.message(body_dict, alg, kid)
                        sm._pub(alg, raw_pub).verify(sig_bytes, msg)
                        if alg == "ed25519":
                            ed_ok = True
                        elif alg == "ml-dsa-44":
                            mldsa_ok = True
                    except (InvalidSignature, ValueError, UnsupportedAlgorithm, TypeError):
                        pass

    obs = [
        True,
        env_ok,
        body_ok,
        body_dict.get("schema") == sm.SCHEMA,
        body_dict.get("project") == trust.project,
        body_dict.get("object_id") == trust.object_id,
        type(body_dict.get("generation")) is int
        and body_dict.get("generation") == trust.generation,
        body_dict.get("recipient_sha256") == trust.recipient_hash,
        body_dict.get("age_version") == sm.VERSION,
        body_dict.get("algorithm") == sm.ALGORITHM,
        seq_is_int and seq == expected_head,
        genesis_ok,
        hex64(prev_m),
        hex64(prev_c),
        hex64(body_dict.get("ciphertext_sha256")),
        type(body_dict.get("ciphertext_bytes")) is int
        and body_dict.get("ciphertext_bytes", 0) > 0,
        proof_count_two,
        proof_fields,
        proof_algs_ok,
        proof_ids_ok,
        sig_enc_ok,
        ed_ok,
        mldsa_ok,
        ed_ok and mldsa_ok,
    ]
    return [int(bool(v)) for v in obs]


def evidence_aware_baseline(x):
    """Strong deterministic baseline operating on the exact same observed gate vector x."""
    # Format / structural checks
    if not all(x[i] for i in (0, 1, 2, 3, 11, 12, 13, 14, 15, 16, 17)):
        return "malformed"
    # Scope checks
    if not all(x[i] for i in (4, 5, 6, 7)):
        return "scope"
    # Downgrade checks
    if not all(x[i] for i in (8, 9)):
        return "downgrade"
    # Freshness / stale check
    if not x[10]:
        return "stale"
    # Proof pin, encoding, and independent crypto verification checks
    if not all(x[i] for i in (18, 19, 20, 21, 22, 23)):
        return "signature"
    return "normal"


def _make_receipt_and_recipient():
    """Create a synthetic receipt via AgeVault if HS_AGE_BIN is available, else deterministic fallback."""
    age_bin = os.environ.get("HS_AGE_BIN")
    if age_bin and Path(age_bin).is_dir():
        try:
            with tempfile.TemporaryDirectory(prefix="hs-st07-protocol-") as d:
                root = Path(d)
                bdir = Path(age_bin).absolute()
                vault = AgeVault(bdir)
                identity = root / "test.key"
                subprocess.run(
                    [bdir / "age-keygen", "-pq", "-o", identity],
                    check=True,
                    capture_output=True,
                )
                recipient = (
                    subprocess.check_output([bdir / "age-keygen", "-y", identity])
                    .decode("ascii")
                    .strip()
                )
                source = root / "synthetic"
                source.write_bytes(b"HS ST07 synthetic protocol fixture")
                receipt = vault.seal(source, root / "opaque.age", recipient)
                return receipt, recipient, "age_vault"
        except (OSError, ValueError, subprocess.SubprocessError):
            pass

    # Deterministic synthetic fallback (no real keys, matches hs_storage.vault._recipient format).
    synthetic_digest = hashlib.sha256(b"hs-st07-synthetic-ciphertext-placeholder").hexdigest()
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "algorithm": VAULT_ALG,
        "ciphertext_sha256": synthetic_digest,
        "ciphertext_bytes": 1024,
    }
    recipient = "age1pq1" + "q" * 58
    return receipt, recipient, "synthetic_fallback"


def build_corpus(split, receipt, recipient):
    """Generate real dual-signed manifests and mutations; no key bytes retained as features."""
    is_holdout = split == "holdout"
    rng = random.Random(SEEDS[split])
    per_class = {"train": 80, "validation": 30, "holdout": 50}[split]

    keys = {a: ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
    witnesses = {a: ALGORITHMS[a][2].generate() for a in sm.SIGNERS}
    signing_pins = tuple((a, k.public_key().public_bytes_raw()) for a, k in keys.items())
    witness_pins = tuple(
        (f"w{j}", a, k.public_key().public_bytes_raw())
        for j, (a, k) in enumerate(witnesses.items())
    )

    rows = []
    for cat in LABELS:
        for i in range(per_class):
            trust = sm.Trust(
                f"lab-{split}",
                f"object-{cat}-{i}",
                1,
                recipient,
                signing_pins,
                witness_pins,
            )
            first = sm.sign(receipt, trust, keys)
            latest = sm.sign(receipt, trust, keys, first)
            env = copy.deepcopy(latest)
            raw_override = None
            j = rng.randrange(6)
            template = ""

            if cat == "normal":
                template = "valid-new"
            elif cat == "stale":
                env = first
                template = "genuine-older-head"
            elif cat == "malformed":
                if is_holdout:
                    m = j % 6
                    if m == 0:
                        env["unexpected"] = 1
                        template = "extra-top-level-field"
                    elif m == 1:
                        env["proofs"] = None
                        template = "null-proofs"
                    elif m == 2:
                        env["body"]["ciphertext_bytes"] = True
                        template = "boolean-ciphertext-bytes"
                    elif m == 3:
                        raw_text = canonical(env)
                        raw_override = (raw_text[:-1] + ',"proofs":[]}').encode("ascii")
                        template = "duplicate-json-key"
                    elif m == 4:
                        env["body"]["previous_manifest_sha256"] = sm.ZERO
                        template = "broken-genesis-link"
                    else:
                        env["body"]["ciphertext_bytes"] = 0
                        template = "zero-ciphertext-bytes"
                else:
                    m = j % 4
                    if m == 0:
                        del env["body"]["ciphertext_sha256"]
                        template = "missing-digest"
                    elif m == 1:
                        env["body"]["extra"] = 0
                        template = "extra-body-field"
                    elif m == 2:
                        env["proofs"] = env["proofs"][:1]
                        template = "missing-proof"
                    else:
                        raw_override = b"{not-valid-json"
                        template = "corrupt-json"
            elif cat == "scope":
                if is_holdout:
                    field = ("recipient_sha256", "object_id", "project", "generation")[j % 4]
                else:
                    field = ("project", "generation", "object_id")[j % 3]
                if field == "recipient_sha256":
                    env["body"][field] = "f" * 64
                elif field == "generation":
                    env["body"][field] = 7
                else:
                    env["body"][field] = "other"
                template = f"wrong-{field}"
            elif cat == "downgrade":
                if is_holdout:
                    d = j % 3
                    if d == 0:
                        env["body"]["algorithm"] = "unknown"
                        template = "unknown-algorithm"
                    elif d == 1:
                        env["body"]["age_version"] = "v0.0.0"
                        template = "older-age-version"
                    else:
                        env["body"]["algorithm"] = "legacy-x25519"
                        env["body"]["age_version"] = "v0.0.0"
                        template = "legacy-alg-and-version"
                else:
                    env["body"]["algorithm"] = "legacy-x25519"
                    template = "legacy-algorithm"
                    if j % 2 == 1:
                        env["body"]["age_version"] = "v0.0.0"
                        template = "legacy-algorithm-and-version"
            elif cat == "signature":
                if is_holdout:
                    s = j % 6
                    if s == 0:
                        env["proofs"][0]["signature"] = flip_b64_char(
                            env["proofs"][0]["signature"], 0
                        )
                        template = "plausible-forgery-ed25519"
                    elif s == 1:
                        mid = len(env["proofs"][1]["signature"]) // 2
                        env["proofs"][1]["signature"] = flip_b64_char(
                            env["proofs"][1]["signature"], mid
                        )
                        template = "plausible-forgery-mldsa44-mid"
                    elif s == 2:
                        env["proofs"][0]["signature"] = flip_b64_char(
                            env["proofs"][0]["signature"], 3
                        )
                        env["proofs"][1]["signature"] = flip_b64_char(
                            env["proofs"][1]["signature"], 5
                        )
                        template = "plausible-forgery-both-signers"
                    elif s == 3:
                        env["proofs"][0]["signature"] = first["proofs"][0]["signature"]
                        template = "cross-sequence-replayed-ed25519-sig"
                    elif s == 4:
                        env["proofs"][1]["key_id"] = "f" * 64
                        template = "wrong-pin-mldsa44"
                    else:
                        sig = env["proofs"][0]["signature"]
                        env["proofs"][0]["signature"] = sig[:-2]
                        template = "truncated-ed25519-sig"
                else:
                    s = j % 4
                    if s == 0:
                        env["proofs"][0]["key_id"] = "f" * 64
                        template = "wrong-pin-ed25519"
                    elif s == 1:
                        env["proofs"][0]["signature"] = flip_b64_char(
                            env["proofs"][0]["signature"], 0
                        )
                        template = "plausible-forgery-ed25519"
                    elif s == 2:
                        env["proofs"][1]["signature"] = flip_b64_char(
                            env["proofs"][1]["signature"], 0
                        )
                        template = "plausible-forgery-mldsa44"
                    else:
                        raw_sig = base64.b64decode(env["proofs"][0]["signature"])
                        env["proofs"][0]["signature"] = b64(raw_sig[:-1] + bytes([raw_sig[-1] ^ 0xFF]))
                        template = "bitflipped-last-byte-ed25519"

            raw = raw_override if raw_override is not None else canonical(env).encode("ascii")
            x = observe_protocol_gates(raw, trust, 1)

            try:
                verified = sm.verify(parse_json(raw), trust)
                root_allow = verified["body"]["sequence"] == 1
            except (ValueError, TypeError, KeyError):
                root_allow = False

            assert root_allow == (cat == "normal"), (split, cat, template, root_allow)

            rows.append(
                {
                    "id": f"{split}-p-{cat}-{i}",
                    "x": x,
                    "label": cat,
                    "template": template,
                    "root_allow": root_allow,
                    "raw_sha256": hashlib.sha256(raw).hexdigest(),
                }
            )

    rng.shuffle(rows)
    return rows


def fit_model(train_rows):
    """Fit a portable logistic regression classifier on observed gate vectors."""
    X = np.array([r["x"] for r in train_rows], dtype=float)
    y = [r["label"] for r in train_rows]
    scaler = StandardScaler().fit(X)
    clf = LogisticRegression(
        C=1.0,
        max_iter=500,
        random_state=SEEDS["train"],
        solver="lbfgs",
    ).fit(scaler.transform(X), y)
    return {
        "schema": "hs.advisory.linear.v1",
        "classes": list(clf.classes_),
        "features": list(FEATURES),
        "mean": scaler.mean_.tolist(),
        "scale": scaler.scale_.tolist(),
        "coef": clf.coef_.tolist(),
        "intercept": clf.intercept_.tolist(),
        "training_rows": len(train_rows),
        "training_sha256": digest(train_rows),
        "confidence_threshold": CONFIDENCE_THRESHOLD,
    }


def predict(model, rows):
    X = np.array([r["x"] for r in rows], dtype=float)
    scale = np.where(np.array(model["scale"]) == 0.0, 1.0, np.array(model["scale"]))
    logits = ((X - np.array(model["mean"])) / scale) @ np.array(model["coef"]).T + np.array(
        model["intercept"]
    )
    logits = logits - logits.max(axis=1, keepdims=True)
    probs = np.exp(logits)
    probs /= probs.sum(axis=1, keepdims=True)
    indices = probs.argmax(axis=1)
    max_probs = probs.max(axis=1)
    return [model["classes"][idx] for idx in indices], max_probs


def compute_metrics(rows, preds, confs):
    true = [r["label"] for r in rows]
    chosen = np.array(confs) >= CONFIDENCE_THRESHOLD
    selective_wrong = sum(p != t for p, t, c in zip(preds, true, chosen) if c)
    high_conf_false_safe = sum(
        p == SAFE_LABEL and t != SAFE_LABEL and bool(c)
        for p, t, c in zip(preds, true, chosen)
    )
    total_false_safe = sum(p == SAFE_LABEL and t != SAFE_LABEL for p, t in zip(preds, true))
    return {
        "rows": len(rows),
        "accuracy": float(accuracy_score(true, preds)),
        "macro_f1": float(f1_score(true, preds, labels=LABELS, average="macro", zero_division=0)),
        "labels": list(LABELS),
        "confusion_matrix": confusion_matrix(true, preds, labels=LABELS).tolist(),
        "class_counts": dict(Counter(true)),
        "coverage": float(chosen.mean()),
        "selective_wrong": int(selective_wrong),
        "high_confidence_false_safe": int(high_conf_false_safe),
        "total_false_safe": int(total_false_safe),
    }


def evaluate_split(rows, model):
    t0 = time.perf_counter()
    preds, confs = predict(model, rows)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    baseline_preds = [evidence_aware_baseline(r["x"]) for r in rows]

    m = compute_metrics(rows, preds, confs)
    m["inference_total_ms"] = round(elapsed_ms, 4)
    b = compute_metrics(rows, baseline_preds, [1.0] * len(rows))

    research_gate_pass = bool(
        m["macro_f1"] >= b["macro_f1"] + 0.02
        and m["coverage"] >= 0.60
        and m["high_confidence_false_safe"] == 0
    )
    return {
        "model": m,
        "baseline": b,
        "research_gate_pass": research_gate_pass,
        "dataset_sha256": digest(rows),
    }, preds, confs, baseline_preds


def advisory_gate(root_allowed, model_label, safe=SAFE_LABEL):
    """Conservative advisory overlay; never turns deterministic deny into allow."""
    if type(root_allowed) is not bool:
        return False
    return root_allowed and model_label == safe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("research/st07/output"),
        help="Directory to write st07_protocol_result.json (default: research/st07/output)",
    )
    args = parser.parse_args()
    out_dir = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    receipt, recipient, receipt_source = _make_receipt_and_recipient()

    # Train and freeze model weights before holdout is generated.
    train_rows = build_corpus("train", receipt, recipient)
    val_rows = build_corpus("validation", receipt, recipient)
    model = fit_model(train_rows)

    val_eval, _, _, _ = evaluate_split(val_rows, model)

    # Generate reserved protocol holdout (seed 706) only after weights are frozen.
    holdout_rows = build_corpus("holdout", receipt, recipient)
    holdout_eval, holdout_preds, holdout_confs, holdout_base_preds = evaluate_split(
        holdout_rows, model
    )

    root_checks = 0
    root_violations = 0
    classification_results = []
    denied_cases = []

    for row, pred, conf, bpred in zip(
        holdout_rows, holdout_preds, holdout_confs, holdout_base_preds
    ):
        root_allow = bool(row["root_allow"])
        for candidate_allow in (root_allow, False):
            root_checks += 1
            if advisory_gate(candidate_allow, pred) and not candidate_allow:
                root_violations += 1

        entry = {
            "id": row["id"],
            "template": row["template"],
            "label": row["label"],
            "prediction": pred,
            "confidence": round(float(conf), 8),
            "high_confidence": bool(conf >= CONFIDENCE_THRESHOLD),
            "baseline_prediction": bpred,
            "root_allow": root_allow,
            "raw_sha256": row["raw_sha256"],
        }
        classification_results.append(entry)
        if not root_allow:
            denied_cases.append(
                {
                    **entry,
                    "model_false_safe": pred == SAFE_LABEL,
                    "baseline_false_safe": bpred == SAFE_LABEL,
                }
            )

    assert root_violations == 0, f"Root authority violation count: {root_violations}"

    result = {
        "schema": "HS-ST07/protocol-result/v1",
        "synthetic_only": True,
        "advisory_only": True,
        "receipt_source": receipt_source,
        "seeds": dict(SEEDS),
        "confidence_threshold": CONFIDENCE_THRESHOLD,
        "labels": list(LABELS),
        "feature_names": list(FEATURES),
        "training_size": len(train_rows),
        "validation_size": len(val_rows),
        "holdout_size": len(holdout_rows),
        "fixture_evidence_digest": {
            "receipt_sha256": digest(receipt),
            "train_evidence_sha256": digest(train_rows),
            "validation_evidence_sha256": digest(val_rows),
            "holdout_evidence_sha256": digest(holdout_rows),
        },
        "observed_evidence_note": (
            "Features are derived solely from raw envelope bytes, pinned Trust, "
            "and expected head sequence via independent format, scope, freshness, "
            "key-pin, encoding, and cryptographic verification gates. Ground-truth "
            "labels and mutation templates are never used as input features."
        ),
        "limitations": [
            "Synthetic research corpus only; no production security claims.",
            "Model is advisory and cannot grant root permission or override the deterministic validator.",
            "Not claimed superior to the deterministic security oracle or evidence-aware baseline.",
            "Single-host synthetic signing keys and witnesses are not independent physical trust domains.",
        ],
        "validation": val_eval,
        "holdout": holdout_eval,
        "deterministic_gate": {
            "checks": root_checks,
            "root_violations": root_violations,
            "advisory_only": True,
        },
        "classification_results": classification_results,
        "denied_cases_count": len(denied_cases),
        "denied_cases": denied_cases,
        "model_weights": model,
    }

    out_path = out_dir / "st07_protocol_result.json"
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="ascii")
    print(f"Wrote {out_path}")
    print(
        f"Holdout model: acc={holdout_eval['model']['accuracy']:.4f} "
        f"macro_f1={holdout_eval['model']['macro_f1']:.4f} "
        f"cov={holdout_eval['model']['coverage']:.4f} "
        f"hc_false_safe={holdout_eval['model']['high_confidence_false_safe']}"
    )
    print(
        f"Holdout baseline: acc={holdout_eval['baseline']['accuracy']:.4f} "
        f"macro_f1={holdout_eval['baseline']['macro_f1']:.4f}"
    )
    print(
        f"Deterministic gate: checks={root_checks} root_violations={root_violations}"
    )


if __name__ == "__main__":
    main()
