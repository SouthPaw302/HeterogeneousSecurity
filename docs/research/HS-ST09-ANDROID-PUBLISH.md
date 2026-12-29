# HS-ST09 — Android atomic publication candidate

User performed native AArch64 Termux qualification using disposable fixtures.
F-Droid package candidates matched age 1.4.0 and cryptography 51.0.1. Termux
age binaries self-reported `(devel)`, correctly rejected by the pinned
version check. The [official v1.4.0 Linux ARM64 archive](https://github.com/FiloSottile/age/releases/expanded_assets/v1.4.0)
has SHA-256 `2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436`.
Owner's next reported Android execution passed version inspection and reached
real encryption, then failed because Python lacked `os.link`.

Fix: when hardlink support is absent, call libc `renameat2` with
`RENAME_NOREPLACE` using opened parent directories. Bionic introduced the
function at Android API 30 ([header](https://android.googlesource.com/platform/bionic/+/e0848bbf/libc/include/stdio.h)).
Do not fall back to copying, ordinary replacing rename, or a userspace
check-then-rename race. No version guard, key permission check, signature,
witness or ciphertext verification changed. Existing hardlink path preserved.
Missing kernel support fails closed.

Linux actual-kernel tests: 5/5 native no-replace operations and negative
cases (including competing concurrent publishers), 25/25 integrated
rehearsal checks, 15/15 owner CLI and kit regressions, 21/21 signed-vault
regressions with `os.link` removed in every Python subprocess. No native Android
pass is asserted until the owner reruns there. No external storage permission
or real physical custody claim. No real key, main merge, or runner use.
