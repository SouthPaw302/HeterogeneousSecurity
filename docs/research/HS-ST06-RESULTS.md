# HS-ST06 — specialist security verifier research batch

**Engineering completion; no broad promotion.** Base `a75f23e6f6fc11f9ec35521e5158b14e352802a0`, [preregistration](HS-ST06-PREREG.md) committed before fitting. CPU-only local Python 3.12.16, NumPy 2.3.5, scikit-learn 1.8.0. Three actual fitted linear classifiers exported as small JSON numerical weights, all frozen before shifted holdout generation; no external model, no runners, no live system, no owner key or private data. Existing HS classifier independently rerun: 189/200 vs 182/200 simple rules (same-author synthetic benchmark).

## Initial shifted holdout, preregistered gate

| Model | Train / validation / holdout | Accuracy model / rules | Macro-F1 model / rules | Model confidence coverage | High-conf false safe | Gate |
|---|---|---|---|---|---|---|
| Protocol metadata triage | 450 / 150 / 270 | 65.19% / 83.33% | .6174 / .7778 | 48.52% | 0 (94 total) | FAIL |
| Temporal anomaly detector | 1080 / 360 / 600 | 98.00% / 92.83% | .9800 / .9264 | 90.67% | 0 (2 total) | PASS on this narrow holdout |
| Policy mutation reviewer | 108 / 36 / 72 | 66.67% / 88.89% | .6389 / .8857 | 100% | 8 | FAIL |

The protocol dataset actually generates hybrid encrypted disposable fixtures and dual-signed HS manifests. All intended valid vs invalid/stale cases agree with actual `sm.verify` plus the known fixture sequence. It excludes signature contents and verifier verdict from features: all 45 valid-shape signature forgery holdout rows looked normal to a metadata-only classifier and rule baseline. The independent deterministic signature gate rejected the corrupt signatures. This is a deliberate information limitation, not a cryptographic weakness. No model can substitute for it.

Reviewer labels use actual mutated HS `Policy.evaluate` against the existing independently written expected-mask oracle and finite curated/random probe masks. Labels describe new allows on **those probes only**, not exhaustive policy equivalence. Held-out mutation templates intentionally differ. The eight high-confidence false-safe predictions were invalid policies, so the reviewer has no qualification for use. Learned advisory outputs never grant permission.

## Gemi direct independent review + new challenge

Gemi Antigravity CLI returned SUCCESS in 22.213s with read-only analysis of actual source and report. It correctly identified the weak single-feature anomaly baseline, metadata-only signature impossibility, unseen structural policy errors, same-author synthetic label coupling and denied-only counterfactual coverage for two models. No model weights were changed after original holdout.

Added a stronger multi-feature deterministic comparator calibrated **only** on original validation (132 predeclared grid combinations) and a fresh 480-window multi-channel shifted challenge, seed 506. These are explicitly exploratory follow-up tests, not replacements for the preregistered result:
- Original holdout, anomaly learned .9800 macro-F1 vs stronger rule .9585 (both scores from frozen predictors).
- Fresh harder challenge: learned 56.875% accuracy / .5589 macro-F1 vs stronger rule 60.00% / .6007. Confidence coverage 55.42%, no high-confidence false-safe predictions, vs 13 high-confidence false-safes for the always-classified comparator.
- The new challenge fails coverage and F1 criteria; **do not promote anomaly as a general security detector**. It demonstrated narrow useful signal and needs independently labeled, realistic, multichannel evaluation and calibrated abstention.
- Added 144 explicit combinations of root allowed/denied/invalid types and candidate labels; zero authority escalation. The earlier 1,884 synthetic row-context checks also showed zero violations, with real protocol validation in the protocol fixture and denied-context counterfactuals elsewhere. These are research-gate tests, not production enforcement or actual autonomous controls.

## Artifacts and reproducibility
- [Fit and benchmark](../../research/st06/verifier_batch.py), [portable inference](../../research/st06/verifier_runtime.py), [portable parity](../../research/st06/verify_runtime.py), [frozen-weight challenge](../../research/st06/challenge_frozen.py).
- Frozen weights: [protocol](../../research/st06/output/protocol.weights.json) 2,914 bytes, [anomaly](../../research/st06/output/anomaly.weights.json) 6,022 bytes, [reviewer](../../research/st06/output/reviewer.weights.json) 1,769 bytes. Portable standard-library inference reproduced predictions and scores on **942/942** original holdout rows, and rejected 24 malformed-input/model cases. No pickle or arbitrary executable model.
- [Initial qualification](../../research/st06/output/qualification.json), [runtime parity](../../research/st06/output/runtime-qualification.json), [fresh challenge](../../research/st06/output/challenge-qualification.json), [artifact/dataset hashes](../../research/st06/output/dataset-manifest.json).
- Owner checkpoint `HS-ST06-VERIFIER-RESEARCH.zip` contains complete synthetic feature rows, train/validation/holdout/challenge data, exact weights, source and metrics. ZIP SHA-256 `aaf5952c36c68cb00a4f12e5fc8db254e1cd9b49b8ce27ca9faca79b73121d39` (230400 bytes); no private identity keys or raw signatures. Retain archive separately from executable project repository.

Reproduce from checkout root using pinned HS dependencies plus recorded NumPy/sklearn versions; set `PYTHONPATH=.`, `HS_AGE_BIN` to verified age v1.4.0 absolute toolchain, `OPENBLAS_NUM_THREADS=1`. Run `python research/st06/verifier_batch.py`, `python research/st06/verify_runtime.py`, `python research/st06/challenge_frozen.py`. Fresh ephemeral signatures may differ; feature seeds, weights and outputs can be inspected using saved dataset hashes.

## Decision

Keep all three trained artifacts for research. Deterministic protocol and policy gates are stronger and remain uniquely authoritative. Anomaly may be further developed in advisory-only shadow mode with independent adversarial and real redacted telemetry after explicit authorization; no promotion from this result. Current vault implementation and Genesis checkpoint are unchanged. Owner physical recovery/backup ceremony remains separate. Device mesh remains queued.
