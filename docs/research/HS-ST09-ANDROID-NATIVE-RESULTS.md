# HS-ST09 — native Android qualification

Owner-executed native Android ARM64 / Termux qualification, 2026-12-29. Owner pasted the complete successful terminal output in the project conversation; this is owner-observed device evidence, not an independently administered remote attestation. No production keys, no actual Genesis encryption, no runner, no main merge.

Source pinned at `1fc20cde9dd122d85ea6077964c64dfc463107d9`. F-Droid Termux package index offered age 1.4.0 and cryptography 51.0.1; initial package binaries reported `(devel)`, rightly refused. The owner downloaded the official ARM64 age v1.4.0 archive with the documented SHA-256 and the subsequent version gate passed. Original native run reached encryption but Python lacked `os.link`; [ST09 fix](HS-ST09-ANDROID-PUBLISH.md) preserved the no-overwrite requirement using renameat2(NOREPLACE).

## Actual results on the phone

| Suite | Passed | Duration from console |
|---|---:|---|
| Atomic publication and competing publishers | 5/5 | 0.054 s |
| Full disposable vault rehearsal | 25/25 | 10:55:40.722544–10:55:41.346516 UTC observations (not complete run duration) |
| Owner kit and offline CLI | 15/15 | 96.718 s |
| Signed-vault regressions | 21/21 | 3.071 s |
| Total | **66/66** | |

Rehearsal platform Android, `synthetic_same_host_only`, two signed manifest sequences. Fresh backup-key challenge, both manifest signers and both witness key backup checks, reopened witness heads, 1 MiB byte-exact recovery from replica and backup identity, two fresh live challenges, rejection of old manifest, missing witness, tampered ciphertext, wrong trust pin, truncated history, forged proof and archived challenge replay. Eight authenticated historical search rows. The owner-reported synthetic trust digest is `9b5406e0de1359a37d7be29cc96459d75e2671f8a68faa589be6f10a76595d02`; synthetic head `9d971be3e4ec0ac651805224af534de97f61bf03e83ed69d5684bb4fbf70c12e`. Timestamps are observations, not signed. No private key or actual payload exported.

## Qualification boundary

Android private application filesystem passed the disposable same-host exercise. Independent removable media and independent witnesses have NOT been qualified. Android shared media may lack POSIX permission enforcement; do not copy unencrypted secret keys there. Next: identify owner-controlled removable storage and qualify a locally encrypted recovery-key backup handoff plus exact restore from that physical medium. Separate witness custody remains required to claim independent witnesses. Real key generation and Genesis encryption await those prerequisites; do not replace/decommission the preserved Genesis copy.

Main unchanged. SI06 device mesh remains a distinct future task.
