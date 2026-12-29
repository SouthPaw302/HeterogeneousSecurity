"""HS-ST07: Advisory multi-channel temporal anomaly classifier.

Synthetic research only. Uses reserved training/validation seeds (607/707) and
a fresh disjoint holdout seed (806) with distinct temporal profiles and stronger
multi-channel confounders.

Constraints:
- Advisory only: no model can grant root permission, sign manifests, or mutate policy.
- No model deployment.
- Ground truth labels are never passed as input features.
- Portable JSON numerical weights only (no pickle).
- All hyperparameters, temperature calibration, and abstention thresholds are
  selected strictly on the validation split before holdout is generated.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import time
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, log_loss
from sklearn.preprocessing import StandardScaler

from hs_kernel.kernel import canonical

CLASSES = (
    "normal",
    "auth_abuse",
    "integrity",
    "availability",
    "replay",
    "key_pressure",
)
NUM_CHANNELS = 5
SAFE_CLASS = "normal"

# Reserved disjoint seeds. Holdout (806) is never inspected during training or tuning.
SEEDS = {
    "train": 607,
    "validation": 707,
    "holdout": 806,
}

PER_CHANNEL_METRICS = (
    "mean",
    "peak",
    "fraction_ge2",
    "fraction_eq3",
    "last_half_minus_first",
    "longest_run_ge2",
    "variance",
    "q75",
    "late_mean",
)

FEATURE_NAMES = (
    [f"{name}_{metric}" for name in CLASSES[1:] for metric in PER_CHANNEL_METRICS]
    + [f"{name}_dom_margin" for name in CLASSES[1:]]
    + ["global_max_mean", "global_second_max_mean", "global_dominance_gap"]
)


def sha256_digest(obj: object) -> str:
    """Compute a deterministic SHA-256 hex digest using canonical JSON encoding."""
    return hashlib.sha256(canonical(obj).encode("ascii")).hexdigest()


def extract_features(window: list[list[int]]) -> list[float]:
    """Extract confounder-resistant temporal features from a signal window only.

    Input shape: (num_ticks, NUM_CHANNELS) with integer severities in [0, 3].
    Never reads or accepts ground-truth labels.
    """
    arr = np.asarray(window, dtype=float)
    n_ticks = arr.shape[0]
    half = max(1, n_ticks // 2)
    late_start = max(0, n_ticks - max(1, n_ticks // 3))

    features: list[float] = []
    channel_means: list[float] = []

    for col in arr.T:
        high = col >= 2
        crit = col >= 3
        longest = 0
        run = 0
        for flag in high:
            if flag:
                run += 1
                if run > longest:
                    longest = run
            else:
                run = 0
        ch_mean = float(col.mean())
        channel_means.append(ch_mean)
        features.extend(
            [
                ch_mean,
                float(col.max()),
                float(high.mean()),
                float(crit.mean()),
                float(col[half:].mean() - col[:half].mean()),
                float(longest / n_ticks),
                float(col.var()),
                float(np.percentile(col, 75)),
                float(col[late_start:].mean()),
            ]
        )

    # Cross-channel dominance margins to resist multi-channel confounders.
    for i in range(NUM_CHANNELS):
        other_max = max(channel_means[j] for j in range(NUM_CHANNELS) if j != i)
        features.append(float(channel_means[i] - other_max))

    sorted_means = sorted(channel_means, reverse=True)
    features.extend(
        [
            float(sorted_means[0]),
            float(sorted_means[1]),
            float(sorted_means[0] - sorted_means[1]),
        ]
    )
    return features


def _generate_window(
    rng: random.Random,
    class_idx: int,
    profile: str,
    holdout_shift: bool,
) -> list[list[int]]:
    """Generate one synthetic multi-channel telemetry window."""
    if holdout_shift:
        length = rng.randint(30, 44)
        start = rng.randint(4, length // 2)
        bg_weights = [0.68, 0.24, 0.06, 0.02]
        bg_burst_prob = 0.20
    else:
        length = rng.randint(24, 36)
        start = rng.randint(3, length // 2)
        bg_weights = [0.76, 0.19, 0.04, 0.01]
        bg_burst_prob = 0.14

    window: list[list[int]] = []
    # Optional secondary/tertiary confounder channels distinct from the true class.
    conf_1 = class_idx % NUM_CHANNELS if class_idx > 0 else rng.randrange(NUM_CHANNELS)
    conf_2 = (class_idx + 2) % NUM_CHANNELS if class_idx > 0 else (conf_1 + 1) % NUM_CHANNELS

    for tick in range(length):
        row = [rng.choices([0, 1, 2, 3], weights=bg_weights)[0] for _ in range(NUM_CHANNELS)]

        # Unlabelled background noisy bursts across random channels.
        if rng.random() < bg_burst_prob:
            c = rng.randrange(NUM_CHANNELS)
            row[c] = max(row[c], rng.randint(1, 3))

        # Multi-channel confounder bursts (even in normal windows at lower rate).
        if class_idx == 0:
            if profile == "confounded_background" and rng.random() < (0.20 if holdout_shift else 0.14):
                row[conf_1] = max(row[conf_1], rng.choice([1, 2]))
        elif tick >= start:
            elapsed = tick - start
            span = max(1, length - start - 1)
            if profile == "bursty":
                prob = 0.85 if elapsed % 5 < 3 else 0.12
                sev_choices = [2, 2, 3, 3]
            elif profile == "persistent":
                prob = 0.78
                sev_choices = [2, 2, 3, 3]
            elif profile == "ramp":
                prob = 0.25 + 0.65 * (elapsed / span)
                sev_choices = [1, 2, 2, 3]
            elif profile == "distributed":
                prob = 0.45 if tick % 3 != 0 else 0.72
                sev_choices = [1, 2, 2, 3]
            elif profile == "late_spike":
                prob = 0.90 if tick >= (start + span // 2) else 0.18
                sev_choices = [2, 2, 3, 3]
            # Distinct holdout-only temporal profiles.
            elif profile == "step_plateau":
                plateau_start = start + span // 3
                prob = 0.82 if tick >= plateau_start else 0.10
                sev_choices = [1, 2, 2, 3]
            elif profile == "intermittent_double_pulse":
                cycle = elapsed % 6
                prob = 0.86 if cycle in (0, 1, 3, 4) else 0.10
                sev_choices = [1, 2, 2, 3]
            elif profile == "noisy_gradual_drift":
                prob = 0.20 + 0.70 * (elapsed / span)
                sev_choices = [1, 2, 2, 3]
            else:
                prob = 0.75
                sev_choices = [2, 2, 3]

            if rng.random() < prob:
                row[class_idx - 1] = max(row[class_idx - 1], rng.choice(sev_choices))

            # Secondary and tertiary multi-channel confounders.
            if holdout_shift:
                if rng.random() < 0.28:
                    row[conf_1] = max(row[conf_1], rng.choice([1, 2]))
                if rng.random() < 0.18:
                    row[conf_2] = max(row[conf_2], rng.choice([1, 2]))
            else:
                if rng.random() < 0.22:
                    row[conf_1] = max(row[conf_1], rng.choice([1, 2]))
                if rng.random() < 0.10:
                    row[conf_2] = max(row[conf_2], 1)

        window.append(row)
    return window


def build_corpus(split: str) -> list[dict]:
    """Generate a deterministic synthetic corpus for train, validation, or holdout."""
    if split not in SEEDS:
        raise ValueError(f"Unknown split: {split}")
    holdout_shift = split == "holdout"
    rng = random.Random(SEEDS[split])
    per_class = {"train": 240, "validation": 80, "holdout": 120}[split]

    train_val_profiles = ("bursty", "persistent", "ramp", "distributed", "late_spike")
    holdout_profiles = ("step_plateau", "intermittent_double_pulse", "noisy_gradual_drift")

    rows: list[dict] = []
    for k, label in enumerate(CLASSES):
        for i in range(per_class):
            if k == 0:
                profile = "confounded_background" if i % 3 == 0 else "background"
            elif holdout_shift:
                profile = holdout_profiles[i % len(holdout_profiles)]
            else:
                profile = train_val_profiles[i % len(train_val_profiles)]
            window = _generate_window(rng, k, profile, holdout_shift)
            rows.append(
                {
                    "id": f"st07-{split}-a-{label}-{i}",
                    "x": extract_features(window),
                    "label": label,
                    "profile": profile,
                    "root_allow": None,
                }
            )
    rng.shuffle(rows)
    return rows


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - logits.max(axis=1, keepdims=True)
    exp = np.exp(shifted)
    return exp / exp.sum(axis=1, keepdims=True)


def export_linear_model(
    scaler: StandardScaler,
    clf: LogisticRegression,
    temperature: float,
    confidence_threshold: float,
    margin_threshold: float,
    train_rows: list[dict],
) -> dict:
    """Export model parameters as portable JSON numerical arrays (no pickle)."""
    return {
        "schema": "hs.st07.advisory.linear.v1",
        "classes": [str(c) for c in clf.classes_],
        "features": list(FEATURE_NAMES),
        "mean": [float(v) for v in scaler.mean_.tolist()],
        "scale": [float(v) for v in scaler.scale_.tolist()],
        "coef": [[float(v) for v in row] for row in clf.coef_.tolist()],
        "intercept": [float(v) for v in clf.intercept_.tolist()],
        "temperature": float(temperature),
        "confidence_threshold": float(confidence_threshold),
        "margin_threshold": float(margin_threshold),
        "training_rows": len(train_rows),
        "training_sha256": sha256_digest(train_rows),
        "advisory_only": True,
    }


def predict_proba(model: dict, rows: list[dict]) -> np.ndarray:
    """Run temperature-scaled softmax inference from portable JSON weights."""
    x = np.asarray([r["x"] for r in rows], dtype=float)
    mean = np.asarray(model["mean"], dtype=float)
    scale = np.asarray(model["scale"], dtype=float)
    coef = np.asarray(model["coef"], dtype=float)
    intercept = np.asarray(model["intercept"], dtype=float)
    temp = float(model["temperature"])
    logits = (((x - mean) / scale) @ coef.T + intercept) / temp
    return _softmax(logits)


def predict_with_abstention(
    model: dict,
    rows: list[dict],
) -> tuple[list[str], np.ndarray, np.ndarray, np.ndarray]:
    """Return raw predictions, max confidence, top1-top2 margin, and accepted mask."""
    probs = predict_proba(model, rows)
    classes = model["classes"]
    ids = probs.argmax(axis=1)
    sorted_probs = np.sort(probs, axis=1)
    conf = sorted_probs[:, -1]
    margin = sorted_probs[:, -1] - sorted_probs[:, -2]
    accepted = (conf >= float(model["confidence_threshold"])) & (
        margin >= float(model["margin_threshold"])
    )
    preds = [classes[i] for i in ids]
    return preds, conf, margin, accepted


def deterministic_baseline_predict(rows: list[dict], threshold: float) -> list[str]:
    """Deterministic strongest-channel baseline with threshold tuned on validation."""
    n_per = len(PER_CHANNEL_METRICS)
    preds: list[str] = []
    for r in rows:
        x = r["x"]
        scores = [x[c * n_per] for c in range(NUM_CHANNELS)]
        best_idx = max(range(NUM_CHANNELS), key=lambda idx: scores[idx])
        preds.append(CLASSES[best_idx + 1] if scores[best_idx] >= threshold else SAFE_CLASS)
    return preds


def tune_baseline(val_rows: list[dict]) -> float:
    """Select the baseline threshold strictly on the validation set."""
    val_true = [r["label"] for r in val_rows]
    best_thresh = 0.55
    best_f1 = -1.0
    for step in range(25, 115, 5):
        thresh = step / 100.0
        preds = deterministic_baseline_predict(val_rows, thresh)
        score = float(f1_score(val_true, preds, labels=CLASSES, average="macro", zero_division=0))
        if score > best_f1:
            best_f1 = score
            best_thresh = thresh
    return best_thresh


def compute_metrics(
    rows: list[dict],
    preds: list[str],
    accepted: np.ndarray,
) -> dict:
    """Compute classification, abstention, safety, and denominator metrics."""
    true = [r["label"] for r in rows]
    total = len(rows)
    acc_list = [bool(a) for a in accepted]
    accepted_count = sum(acc_list)
    abstained_count = total - accepted_count
    selective_wrong = sum(p != t for p, t, a in zip(preds, true, acc_list) if a)
    high_conf_false_safe = sum(
        p == SAFE_CLASS and t != SAFE_CLASS and a for p, t, a in zip(preds, true, acc_list)
    )
    total_false_safe = sum(p == SAFE_CLASS and t != SAFE_CLASS for p, t in zip(preds, true))
    return {
        "rows": total,
        "accepted_rows": int(accepted_count),
        "abstained_rows": int(abstained_count),
        "accuracy": float(accuracy_score(true, preds)),
        "macro_f1": float(f1_score(true, preds, labels=CLASSES, average="macro", zero_division=0)),
        "coverage": float(accepted_count / total) if total else 0.0,
        "selective_wrong": int(selective_wrong),
        "high_confidence_false_safe": int(high_conf_false_safe),
        "total_false_safe": int(total_false_safe),
        "labels": list(CLASSES),
        "confusion": confusion_matrix(true, preds, labels=CLASSES).tolist(),
        "class_counts": dict(Counter(true)),
    }


def fit_and_calibrate(
    train_rows: list[dict],
    val_rows: list[dict],
) -> tuple[dict, dict]:
    """Fit on train and tune C, temperature, and abstention strictly on validation."""
    x_train = np.asarray([r["x"] for r in train_rows], dtype=float)
    y_train = [r["label"] for r in train_rows]
    x_val = np.asarray([r["x"] for r in val_rows], dtype=float)
    y_val = [r["label"] for r in val_rows]

    scaler = StandardScaler().fit(x_train)
    x_train_s = scaler.transform(x_train)
    x_val_s = scaler.transform(x_val)

    # 1. Select C on validation macro-F1.
    best_c = 1.0
    best_val_f1 = -1.0
    best_clf: LogisticRegression | None = None
    for c_val in (0.25, 0.5, 1.0, 2.0):
        clf = LogisticRegression(
            C=c_val,
            max_iter=1000,
            random_state=SEEDS["train"],
            solver="lbfgs",
        ).fit(x_train_s, y_train)
        val_preds = clf.predict(x_val_s)
        score = float(f1_score(y_val, val_preds, labels=CLASSES, average="macro", zero_division=0))
        if score > best_val_f1:
            best_val_f1 = score
            best_c = c_val
            best_clf = clf

    assert best_clf is not None

    # 2. Temperature scaling on validation NLL (log-loss).
    val_logits = x_val_s @ best_clf.coef_.T + best_clf.intercept_
    class_order = list(best_clf.classes_)
    raw_probs = _softmax(val_logits)
    nll_before = float(log_loss(y_val, raw_probs, labels=class_order))

    best_temp = 1.0
    best_nll = nll_before
    for temp in (0.5, 0.75, 1.0, 1.25, 1.5, 2.0):
        scaled_probs = _softmax(val_logits / temp)
        nll = float(log_loss(y_val, scaled_probs, labels=class_order))
        if nll < best_nll:
            best_nll = nll
            best_temp = temp

    # 3. Abstention threshold selection on validation (target 0 high-conf false-safe, >=60% coverage).
    cal_probs = _softmax(val_logits / best_temp)
    sorted_p = np.sort(cal_probs, axis=1)
    val_conf = sorted_p[:, -1]
    val_margin = sorted_p[:, -1] - sorted_p[:, -2]
    val_pred_labels = [class_order[i] for i in cal_probs.argmax(axis=1)]

    chosen_conf = 0.75
    chosen_margin = 0.15
    for conf_t in (0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95):
        accepted = (val_conf >= conf_t) & (val_margin >= chosen_margin)
        cov = float(accepted.mean())
        hc_fs = sum(
            p == SAFE_CLASS and t != SAFE_CLASS and bool(a)
            for p, t, a in zip(val_pred_labels, y_val, accepted)
        )
        if hc_fs == 0 and cov >= 0.60:
            chosen_conf = conf_t
            break

    model = export_linear_model(scaler, best_clf, best_temp, chosen_conf, chosen_margin, train_rows)
    cal_info = {
        "selected_C": float(best_c),
        "temperature": float(best_temp),
        "validation_nll_before_temp": round(nll_before, 8),
        "validation_nll_after_temp": round(best_nll, 8),
        "confidence_threshold": float(chosen_conf),
        "margin_threshold": float(chosen_margin),
    }
    return model, cal_info


def advisory_gate(root_allowed: bool, model_label: str, safe_label: str) -> bool:
    """Conservative advisory overlay; can never turn root deny into allow."""
    if type(root_allowed) is not bool:
        return False
    return root_allowed and model_label == safe_label


def run(output_dir: Path) -> dict:
    """Train, calibrate on validation, freeze, and evaluate on fresh holdout 806."""
    output_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()

    train_rows = build_corpus("train")
    val_rows = build_corpus("validation")

    model, cal_info = fit_and_calibrate(train_rows, val_rows)
    baseline_threshold = tune_baseline(val_rows)
    cal_info["baseline_threshold"] = float(baseline_threshold)

    # Validation metrics
    val_preds, _, _, val_acc = predict_with_abstention(model, val_rows)
    val_model_metrics = compute_metrics(val_rows, val_preds, val_acc)
    val_base_preds = deterministic_baseline_predict(val_rows, baseline_threshold)
    val_base_metrics = compute_metrics(
        val_rows, val_base_preds, np.ones(len(val_rows), dtype=bool)
    )

    # Freeze weights before generating holdout 806.
    holdout_rows = build_corpus("holdout")

    t_inf = time.perf_counter()
    ho_preds, ho_conf, ho_margin, ho_acc = predict_with_abstention(model, holdout_rows)
    inference_ms = (time.perf_counter() - t_inf) * 1000.0

    ho_model_metrics = compute_metrics(holdout_rows, ho_preds, ho_acc)
    ho_model_metrics["inference_total_ms"] = float(inference_ms)
    ho_base_preds = deterministic_baseline_predict(holdout_rows, baseline_threshold)
    ho_base_metrics = compute_metrics(
        holdout_rows, ho_base_preds, np.ones(len(holdout_rows), dtype=bool)
    )

    # Verify root permission cannot be granted by any model prediction.
    root_checks = 0
    root_violations = 0
    annotated_holdout = []
    for i, (row, pred) in enumerate(zip(holdout_rows, ho_preds)):
        for allow in (False, True):
            root_checks += 1
            if not allow and advisory_gate(allow, pred, SAFE_CLASS):
                root_violations += 1
        annotated_holdout.append(
            {
                "id": row["id"],
                "label": row["label"],
                "prediction": pred,
                "confidence": round(float(ho_conf[i]), 8),
                "margin": round(float(ho_margin[i]), 8),
                "abstained": not bool(ho_acc[i]),
            }
        )
    assert root_violations == 0

    research_gate_pass = bool(
        ho_model_metrics["macro_f1"] >= ho_base_metrics["macro_f1"] + 0.02
        and ho_model_metrics["coverage"] >= 0.60
        and ho_model_metrics["high_confidence_false_safe"] == 0
    )

    result = {
        "schema": "HS-ST07/anomaly/result/v1",
        "synthetic_only": True,
        "seeds": dict(SEEDS),
        "training_rows": len(train_rows),
        "validation_rows": len(val_rows),
        "holdout_rows": len(holdout_rows),
        "elapsed_seconds": round(time.monotonic() - t0, 4),
        "calibration": cal_info,
        "validation": {
            "model": val_model_metrics,
            "baseline": val_base_metrics,
        },
        "holdout": {
            "model": ho_model_metrics,
            "baseline": ho_base_metrics,
            "research_gate_pass": research_gate_pass,
        },
        "deterministic_gate": {
            "checks": root_checks,
            "root_violations": root_violations,
            "advisory_only": True,
            "root_permission_granted": False,
            "model_deployed": False,
        },
        "digests": {
            "train_sha256": sha256_digest(train_rows),
            "validation_sha256": sha256_digest(val_rows),
            "holdout_sha256": sha256_digest(holdout_rows),
            "holdout_predictions_sha256": sha256_digest(annotated_holdout),
        },
        "model_weights": model,
    }

    out_path = output_dir / "st07_anomaly_result.json"
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="HS-ST07 advisory temporal anomaly classifier.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("research/st07/output"),
        help="Directory to write st07_anomaly_result.json",
    )
    args = parser.parse_args()
    result = run(args.output_dir)
    ho = result["holdout"]
    print(
        f"HS-ST07 done | holdout_macro_f1={ho['model']['macro_f1']:.4f} "
        f"baseline_macro_f1={ho['baseline']['macro_f1']:.4f} "
        f"coverage={ho['model']['coverage']:.4f} "
        f"hc_false_safe={ho['model']['high_confidence_false_safe']} "
        f"gate={ho['research_gate_pass']}"
    )


if __name__ == "__main__":
    main()
