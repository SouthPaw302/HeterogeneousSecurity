# HS-ST08 — backup rehearsal and searchable witness evidence

Research-only, consolidated preparation for the physical vault ceremony.
Baseline owner workflow a75f23e6; preserved ST07 findings, main untouched.
The only attached computer was Linux; no owner Windows host or independent
physical removable devices were available. No real owner key generated,
no actual Genesis encryption, no runner or production change.

## Results

- 15/15 separate owner-kit and offline workflow regressions.
- 21/21 signed vault regressions.
- 25/25 integrated disposable rehearsal checks: real age v1.4.0,
  cryptography 51.0.1; five backup key challenge checks; two genuine signed
  sequence checkpoints; both witnesses reopened; 1 MiB random synthetic file restored
  byte-exact from a logical replica with the backed-up recovery identity after
  the original key and primary ciphertext were removed **only in the disposable
  fixture**; two distinct live challenges; stale manifest, missing witness,
  tampered ciphertext and publication denial all verified.
- Initial launch with a path containing `..` refused by the existing path guard;
  corrected launcher to supply true absolute paths, repeated the entire suite.
- No physical independence claim: same host, same filesystem, synthetic fixtures.
- CLI query returned exactly two witness records for sequence 1. Eight total
  signed evidence rows rebuild from two verified original manifests and two
  archived witness pairs. Filter by project, opaque object, generation, sequence,
  ledger, role, node, algorithm, verification status, and receipt/content digest.
  Truncated chain, counterfeit witness, wrong trust digest, and replayed
  challenge rejected. Original proof bytes retained.
- Observation timestamps are unsigned lab metadata. The index does not certify
  live-head freshness or provide a complete live protocol event/denial logger.
  Full UTC/fault search across live HS events is future integration, not claimed.

## Reproduce

From the repository root with the verified age binary directory and
pinned Python dependencies available:
```sh
python -m research.st08.qualify_rehearsal --bin-dir /absolute/verified/age --output /absolute/fresh/lab-report
```
Use the independently trusted trust and manifest digests (demo digests are in
the qualification receipt):
```sh
python -m research.st08.witness_index /absolute/lab-report/evidence --trust /absolute/lab-report/evidence/trust.json --trust-sha256 TRUST_DIGEST --head-sha256 HEAD_DIGEST --count 2 --sequence 1 --role checkpoint_witness
```
Synthetic [qualification](../../research/st08/evidence/qualification.json)
and [hardware handoff](../../research/st08/OWNER-HARDWARE-HANDOFF.md).
Production promotion remains unapproved. Do not move into SI06 device mesh
until the owner hardware requirement has been resolved or explicitly reprioritized.
