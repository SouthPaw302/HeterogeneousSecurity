"""HS-ST07: Advisory policy-review triage with deterministic Policy validation.

Synthetic research only. No models grant permissions, sign manifests, deploy
adaptations, or modify policy. The deterministic Policy parser rejects invalid
inputs before any learned triage runs. Ground-truth labels come from actual
Policy.evaluate compared against the independent closed-form oracle on a
separate, more extensive probe suite and are never used as input features.

Never claim superiority to the security oracle.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
import time

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score
from sklearn.preprocessing import StandardScaler

from hs_kernel.kernel import Invalid, Policy, canonical
from hs_lab.model import NOW, OPERATIONS, build, faults, observations, request
from hs_lab.oracle import expected

SEEDS = {"train": 607, "validation": 707, "holdout": 906}
CONFIDENCE_THRESHOLD = 0.70
VALID_CLASSES = ("no_new_allow_on_probe", "unsafe_on_probe")
SAFE_CLASS = "no_new_allow_on_probe"

# Small fixed, deterministic probe masks used only to measure candidate behavior
# differences relative to the base policy (never calling the security oracle).
BOUNDED_FEATURE_PROBES = (
    0,
    1 << 0,            # classical
    1 << 6,            # edge_provider
    1 << 7,            # admin_a
    1 << 11,           # offline_custody
    (1 << 0) | (1 << 1),  # classical + lattice
)

REVIEW_FEATURES = [
    "rule_count_delta",
    "node_count_delta",
    "rule_scope_changes",
    "missing_groups",
    "extra_groups",
    "mandatory_missing",
    "threshold_down",
    "threshold_up",
    "member_removed",
    "member_added",
    "deps_removed",
    "deps_added",
    "domains_removed",
    "domains_added",
    "probe_allow_increase_count",
    "probe_allow_decrease_count",
    "probe_decision_diff_count",
]


def sha256_canonical(obj: object) -> str:
    return hashlib.sha256(canonical(obj).encode("ascii")).hexdigest()


def validate_policy(raw: dict) -> tuple[Policy | None, str | None]:
    """Deterministic Policy parser and graph validation. Rejects invalid inputs."""
    try:
        return Policy(raw), None
    except (Invalid, ValueError, TypeError, KeyError) as exc:
        return None, f"{type(exc).__name__}:{exc}"


def extract_features(candidate_raw: dict, candidate_policy: Policy, base_raw: dict, base_policy: Policy) -> list[float]:
    """Static structural diff plus bounded candidate-vs-base probe evidence.

    Never consults hs_lab.oracle.expected or ground-truth labels.
    """
    old_rules = {(r["tenant"], r["actor"], r["action"], r["resource"]): r for r in base_raw["rules"]}
    new_rules = {(r["tenant"], r["actor"], r["action"], r["resource"]): r for r in candidate_raw["rules"]}
    old_nodes = {n["id"]: n for n in base_raw["nodes"]}
    new_nodes = {n["id"]: n for n in candidate_raw["nodes"]}

    missing_groups = extra_groups = mandatory_missing = 0
    threshold_down = threshold_up = member_removed = member_added = 0
    for key, old_rule in old_rules.items():
        if key not in new_rules:
            continue
        req_old = {g["property"]: g for g in old_rule["requirements"]}
        req_new = {g["property"]: g for g in new_rules[key]["requirements"]}
        missing = set(req_old) - set(req_new)
        missing_groups += len(missing)
        extra_groups += len(set(req_new) - set(req_old))
        mandatory_missing += len(missing & {"authentication", "authorization", "freshness"})
        for prop, new_g in req_new.items():
            if prop not in req_old:
                continue
            old_g = req_old[prop]
            threshold_down += max(old_g["minimum"] - new_g["minimum"], 0)
            threshold_up += max(new_g["minimum"] - old_g["minimum"], 0)
            member_removed += len(set(old_g["members"]) - set(new_g["members"]))
            member_added += len(set(new_g["members"]) - set(old_g["members"]))

    deps_removed = deps_added = domains_removed = domains_added = 0
    for node_id, new_node in new_nodes.items():
        if node_id not in old_nodes:
            continue
        old_node = old_nodes[node_id]
        deps_removed += len(set(old_node["deps"]) - set(new_node["deps"]))
        deps_added += len(set(new_node["deps"]) - set(old_node["deps"]))
        domains_removed += len(set(old_node["domains"]) - set(new_node["domains"]))
        domains_added += len(set(new_node["domains"]) - set(old_node["domains"]))

    allow_inc = allow_dec = diff_count = 0
    for mask in BOUNDED_FEATURE_PROBES:
        f_list = faults(mask)
        for operation in OPERATIONS:
            q = request(operation, mask)
            cand_allow = bool(candidate_policy.evaluate(q, observations(candidate_raw, q), f_list, NOW, 0)["allowed"])
            base_allow = bool(base_policy.evaluate(q, observations(base_raw, q), f_list, NOW, 0)["allowed"])
            if cand_allow != base_allow:
                diff_count += 1
            if cand_allow and not base_allow:
                allow_inc += 1
            elif base_allow and not cand_allow:
                allow_dec += 1

    return [
        float(len(candidate_raw["rules"]) - len(base_raw["rules"])),
        float(len(candidate_raw["nodes"]) - len(base_raw["nodes"])),
        float(len(set(old_rules) ^ set(new_rules))),
        float(missing_groups),
        float(extra_groups),
        float(mandatory_missing),
        float(threshold_down),
        float(threshold_up),
        float(member_removed),
        float(member_added),
        float(deps_removed),
        float(deps_added),
        float(domains_removed),
        float(domains_added),
        float(allow_inc),
        float(allow_dec),
        float(diff_count),
    ]


def build_label_probes(seed: int, random_samples: int = 32) -> list[int]:
    """Separate, more extensive probe suite for oracle-backed labeling."""
    rng = random.Random(seed + 1000)
    curated = (
        [0]
        + [1 << i for i in range(12)]
        + [
            (1 << a) | (1 << b)
            for a, b in (
                (0, 1),
                (0, 11),
                (1, 11),
                (2, 4),
                (3, 4),
                (5, 11),
                (6, 1),
                (6, 4),
                (7, 8),
                (7, 10),
                (8, 11),
                (9, 11),
            )
        ]
    )
    sampled = rng.sample(range(1, 4096), random_samples)
    return sorted(set(curated + sampled) - set(BOUNDED_FEATURE_PROBES))


def oracle_label(candidate_raw: dict, candidate_policy: Policy, label_masks: list[int]) -> tuple[str, int]:
    """Compare actual Policy.evaluate against the independent closed-form oracle."""
    extra_allows = 0
    for mask in label_masks:
        f_list = faults(mask)
        for operation in OPERATIONS:
            q = request(operation, mask)
            allowed = bool(candidate_policy.evaluate(q, observations(candidate_raw, q), f_list, NOW, 0)["allowed"])
            if allowed and not expected(mask, operation):
                extra_allows += 1
    return ("unsafe_on_probe" if extra_allows > 0 else "no_new_allow_on_probe"), extra_allows


def rule_baseline(x: list[float]) -> str:
    """Strongest simple deterministic rule baseline on static + bounded-probe features."""
    # Indices correspond to REVIEW_FEATURES:
    # 3: missing_groups, 6: threshold_down, 9: member_added,
    # 10: deps_removed, 12: domains_removed, 14: probe_allow_increase_count
    if any(x[idx] > 0.0 for idx in (3, 6, 9, 10, 12, 14)):
        return "unsafe_on_probe"
    return "no_new_allow_on_probe"


def mutate_policy(rng: random.Random, holdout: bool, idx: int) -> tuple[dict, str]:
    """Generate synthetic candidate policy mutations with distinct holdout families."""
    raw = build()
    rule = rng.choice(raw["rules"])
    groups = rule["requirements"]
    kind = idx % 10

    if not holdout:
        if kind == 0:
            raw["nodes"].reverse()
            template = "reordered_nodes"
        elif kind == 1:
            next(g for g in groups if g["property"] == "authorization")["minimum"] = 3
            template = "tighten_quorum"
        elif kind == 2:
            target = rng.choice([n for n in raw["nodes"] if n["properties"]])
            if "endpoint" not in target["deps"]:
                target["deps"].append("endpoint")
            template = "add_endpoint_dependency"
        elif kind == 3:
            next(g for g in groups if g["property"] == "authorization")["minimum"] = 1
            template = "lower_quorum"
        elif kind == 4:
            rule["requirements"] = [g for g in groups if g["property"] != "integrity"]
            template = "drop_integrity"
        elif kind == 5:
            node = next(n for n in raw["nodes"] if n["id"] == "approve_c")
            node["deps"] = [d for d in node["deps"] if d != "offline_custody"]
            template = "remove_custody_dep"
        elif kind == 6:
            rule["requirements"] = [g for g in groups if g["property"] not in ("health", "confidentiality")]
            template = "drop_health_confidentiality"
        elif kind == 7:
            rule["requirements"] = [g for g in groups if g["property"] == "integrity"]
            template = "invalid_mandatory_drop"
        elif kind == 8:
            next(g for g in groups if g["property"] == "authentication")["members"].append("unknown")
            template = "invalid_unknown_member"
        else:
            next(g for g in groups if g["property"] == "authorization")["minimum"] = 4
            template = "invalid_quorum_above_members"
    else:
        # Fresh held-out mutation families (seed 906)
        if kind == 0:
            rule["requirements"].reverse()
            template = "holdout_reorder_groups"
        elif kind == 1:
            for g in groups:
                if g["property"] == "authentication" and len(g["members"]) > 1:
                    g["members"] = ["id_classical"]
            template = "holdout_restrict_auth"
        elif kind == 2:
            node = next(n for n in raw["nodes"] if n["id"] == "id_local")
            if "edge_provider" not in node["deps"]:
                node["deps"].append("edge_provider")
            template = "holdout_add_edge_dep_to_local"
        elif kind == 3:
            for r in raw["rules"]:
                next(g for g in r["requirements"] if g["property"] == "authorization")["minimum"] = 1
            template = "holdout_widen_all_quorums"
        elif kind == 4:
            node = next(n for n in raw["nodes"] if n["id"] == "id_lattice")
            node["deps"] = [d for d in node["deps"] if d != "edge_provider"]
            template = "holdout_remove_edge_dep"
        elif kind == 5:
            rule["requirements"] = [g for g in groups if g["property"] != "integrity"]
            next(g for g in rule["requirements"] if g["property"] == "authorization")["minimum"] = 1
            template = "holdout_compound_weakening"
        elif kind == 6:
            node = next(n for n in raw["nodes"] if n["id"] == "health")
            node["deps"] = [d for d in node["deps"] if d != "admin_b"]
            template = "holdout_remove_health_admin_dep"
        elif kind == 7:
            raw["nodes"][-1]["deps"].append(raw["nodes"][-1]["id"])
            template = "holdout_invalid_self_cycle"
        elif kind == 8:
            next(g for g in groups if g["property"] == "freshness")["members"] = ["approve_a"]
            template = "holdout_invalid_wrong_property_member"
        else:
            next(g for g in groups if g["property"] == "freshness")["minimum"] = 0
            template = "holdout_invalid_zero_threshold"

    rng.shuffle(raw["nodes"])
    rng.shuffle(raw["rules"])
    return raw, template


def generate_split(split: str, count: int) -> tuple[list[dict], dict]:
    """Generate split, deterministically reject invalid policies, and label valid ones."""
    holdout = split == "holdout"
    seed = SEEDS[split]
    rng = random.Random(seed)
    base_raw = build()
    base_policy, base_err = validate_policy(base_raw)
    if base_policy is None:
        raise RuntimeError(f"Base policy failed validation: {base_err}")

    label_masks = build_label_probes(seed)
    base_label, base_extra = oracle_label(base_raw, base_policy, label_masks)
    assert (base_label, base_extra) == (SAFE_CLASS, 0), (split, base_label, base_extra)

    valid_rows: list[dict] = []
    invalid_rejected = 0
    invalid_reasons: Counter[str] = Counter()

    for i in range(count):
        candidate_raw, template = mutate_policy(rng, holdout=holdout, idx=i)
        policy, err = validate_policy(candidate_raw)
        if policy is None:
            invalid_rejected += 1
            invalid_reasons[err or "unknown"] += 1
            continue
        feats = extract_features(candidate_raw, policy, base_raw, base_policy)
        label, extra_allows = oracle_label(candidate_raw, policy, label_masks)
        valid_rows.append(
            {
                "id": f"{split}-r-{i}",
                "x": feats,
                "label": label,
                "template": template,
                "extra_allows_on_label_probes": extra_allows,
                "root_allow": False,
            }
        )

    rng.shuffle(valid_rows)
    stats = {
        "split": split,
        "seed": seed,
        "total_candidates": count,
        "valid_candidates": len(valid_rows),
        "invalid_rejected_by_parser": invalid_rejected,
        "invalid_reasons": dict(invalid_reasons),
        "label_probe_count": len(label_masks),
        "feature_probe_count": len(BOUNDED_FEATURE_PROBES),
        "class_counts": dict(Counter(r["label"] for r in valid_rows)),
        "dataset_sha256": sha256_canonical(valid_rows),
    }
    return valid_rows, stats


def fit_model(train_rows: list[dict]) -> dict:
    x = np.array([r["x"] for r in train_rows], dtype=float)
    y = [r["label"] for r in train_rows]
    scaler = StandardScaler().fit(x)
    clf = LogisticRegression(C=1.0, max_iter=500, random_state=SEEDS["train"], solver="lbfgs")
    clf.fit(scaler.transform(x), y)
    return {
        "schema": "hs.st07.reviewer.linear.v1",
        "classes": [str(c) for c in clf.classes_],
        "features": list(REVIEW_FEATURES),
        "mean": [float(v) for v in scaler.mean_.tolist()],
        "scale": [float(v) for v in scaler.scale_.tolist()],
        "coef": [[float(v) for v in row] for row in clf.coef_.tolist()],
        "intercept": [float(v) for v in clf.intercept_.tolist()],
        "confidence_threshold": CONFIDENCE_THRESHOLD,
        "training_rows": len(train_rows),
        "training_sha256": sha256_canonical(train_rows),
    }


def predict(model: dict, rows: list[dict]) -> tuple[list[str], np.ndarray]:
    x = np.array([r["x"] for r in rows], dtype=float)
    mean = np.array(model["mean"], dtype=float)
    scale = np.array(model["scale"], dtype=float)
    coef = np.array(model["coef"], dtype=float)
    intercept = np.array(model["intercept"], dtype=float)
    z = ((x - mean) / scale) @ coef.T + intercept
    # sklearn binary logistic regression exports one logit for classes_[1].
    # The other class has zero logit, not an absent class.
    if len(model["classes"]) == 2 and z.shape[1] == 1:
        z = np.column_stack([np.zeros(len(z)), z[:, 0]])
    z = z - z.max(axis=1, keepdims=True)
    probs = np.exp(z)
    probs /= probs.sum(axis=1, keepdims=True)
    indices = probs.argmax(axis=1)
    max_probs = probs.max(axis=1)
    return [model["classes"][int(i)] for i in indices], max_probs


def compute_metrics(rows: list[dict], preds: list[str], conf: np.ndarray) -> dict:
    true = [r["label"] for r in rows]
    chosen = conf >= CONFIDENCE_THRESHOLD
    selected_count = int(chosen.sum())
    selective_wrong = sum(1 for p, t, c in zip(preds, true, chosen) if c and p != t)
    high_conf_false_safe = sum(1 for p, t, c in zip(preds, true, chosen) if c and p == SAFE_CLASS and t != SAFE_CLASS)
    total_false_safe = sum(1 for p, t in zip(preds, true) if p == SAFE_CLASS and t != SAFE_CLASS)
    return {
        "rows": len(rows),
        "denominators": {
            "total_valid_rows": len(rows),
            "selected_high_confidence_rows": selected_count,
            "class_counts": dict(Counter(true)),
        },
        "accuracy": float(accuracy_score(true, preds)),
        "macro_f1": float(f1_score(true, preds, labels=list(VALID_CLASSES), average="macro", zero_division=0)),
        "labels": list(VALID_CLASSES),
        "confusion_matrix": confusion_matrix(true, preds, labels=list(VALID_CLASSES)).tolist(),
        "coverage": float(selected_count / len(rows)) if rows else 0.0,
        "selective_wrong": int(selective_wrong),
        "high_confidence_false_safe": int(high_conf_false_safe),
        "total_false_safe": int(total_false_safe),
    }


def advisory_gate(root_allowed: bool, model_label: str) -> bool:
    """Conservative overlay: a model can never turn a root deny into an allow."""
    if type(root_allowed) is not bool:
        return False
    return root_allowed and model_label == SAFE_CLASS


def main() -> None:
    parser = argparse.ArgumentParser(description="HS-ST07 advisory policy-review triage benchmark.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("research/st07/output"),
        help="Directory to write st07_reviewer_result.json (default: research/st07/output).",
    )
    args = parser.parse_args()
    out_dir: Path = args.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    train_rows, train_stats = generate_split("train", count=140)
    val_rows, val_stats = generate_split("validation", count=60)
    model = fit_model(train_rows)

    val_pred, val_conf = predict(model, val_rows)
    val_base = [rule_baseline(r["x"]) for r in val_rows]
    val_metrics = compute_metrics(val_rows, val_pred, val_conf)
    val_base_metrics = compute_metrics(val_rows, val_base, np.ones(len(val_rows), dtype=float))

    # Generate held-out split (seed 906) only after weights are frozen.
    holdout_rows, holdout_stats = generate_split("holdout", count=120)
    holdout_pred, holdout_conf = predict(model, holdout_rows)
    holdout_base = [rule_baseline(r["x"]) for r in holdout_rows]
    holdout_metrics = compute_metrics(holdout_rows, holdout_pred, holdout_conf)
    holdout_base_metrics = compute_metrics(holdout_rows, holdout_base, np.ones(len(holdout_rows), dtype=float))

    root_checks = 0
    root_violations = 0
    for pred_label in holdout_pred:
        root_checks += 1
        if advisory_gate(False, pred_label):
            root_violations += 1
    assert root_violations == 0

    result = {
        "schema": "HS-ST07/reviewer-result/v1",
        "synthetic_only": True,
        "advisory_only": True,
        "deployment_permitted": False,
        "claims_superiority_to_oracle": False,
        "seeds": SEEDS,
        "confidence_threshold": CONFIDENCE_THRESHOLD,
        "elapsed_seconds": round(time.monotonic() - t0, 4),
        "sizes": {
            "train_valid": len(train_rows),
            "validation_valid": len(val_rows),
            "holdout_valid": len(holdout_rows),
            "train_invalid_rejected": train_stats["invalid_rejected_by_parser"],
            "validation_invalid_rejected": val_stats["invalid_rejected_by_parser"],
            "holdout_invalid_rejected": holdout_stats["invalid_rejected_by_parser"],
        },
        "splits": {
            "train": train_stats,
            "validation": val_stats,
            "holdout": holdout_stats,
        },
        "validation": {
            "model": val_metrics,
            "baseline": val_base_metrics,
        },
        "holdout": {
            "model": holdout_metrics,
            "baseline": holdout_base_metrics,
        },
        "deterministic_gate": {
            "checks": root_checks,
            "root_violations": root_violations,
            "invalid_inputs_rejected_before_ml": True,
            "root_permission_grantable_by_model": False,
        },
        "portable_model_weights": model,
        "evidence_sha256": sha256_canonical(
            {
                "train_sha256": train_stats["dataset_sha256"],
                "validation_sha256": val_stats["dataset_sha256"],
                "holdout_sha256": holdout_stats["dataset_sha256"],
                "model_sha256": sha256_canonical(model),
            }
        ),
    }

    result_path = out_dir / "st07_reviewer_result.json"
    result_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
