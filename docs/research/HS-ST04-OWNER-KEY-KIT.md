# HS-ST04 — owner-held provisioning and recovery kit

Tested code: `1bc0f17c500502f1cc60b8b9f364cf148ba68a7d`. Linux POSIX research tool, pinned age v1.4.0, cryptography 51.0.1. No genuine owner keys generated, no secrets included in repository; all tests used automatically removed disposable fixtures.

## Available owner commands

On a **separately controlled POSIX owner computer**, using a verified local age toolchain and the exact HS source with pinned dependencies:

```sh
python -m hs_storage.owner_kit recovery-init --bin-dir /verified/age /owner-controlled/fresh-recovery-folder
python -m hs_storage.owner_kit recovery-backup --bin-dir /verified/age /owner-controlled/fresh-recovery-folder /separate-offline-volume/fresh-recovery-backup
python -m hs_storage.owner_kit signature-init --role manifest_signer --algorithm ed25519 --scope nexus --generation 1 /signer-a/fresh-folder
python -m hs_storage.owner_kit signature-init --role manifest_signer --algorithm ml-dsa-44 --scope nexus --generation 1 /signer-b/fresh-folder
python -m hs_storage.owner_kit signature-init --role checkpoint_witness --algorithm ed25519 --scope nexus --generation 1 /witness-a/fresh-folder
python -m hs_storage.owner_kit signature-init --role checkpoint_witness --algorithm ml-dsa-44 --scope nexus --generation 1 /witness-b/fresh-folder
python -m hs_storage.owner_kit signature-backup /signer-a/fresh-folder /separate-offline-volume/fresh-signer-a-backup
```

Paths are examples, not preexisting folders or commands to execute on a cloud worker. Owners select fresh directories under trusted existing parents. On POSIX, directories are 0700 and private files 0600; reject linked paths, weak permissions, wrong owner, wrong pin, conflicting/existing destinations. CLI requires a different filesystem for backups; this is a necessary check, NOT proof of a different physical disk or admin. Use independently controlled offline encrypted media and verify physical custody. Do not upload entire directories, identity or seed files. The only files intended for handoff are exactly `public-recipient.json` and `public-pin.json` (and deliberately encrypted challenge if needed). Own private material must stay local. Key files themselves are not passphrase-encrypted by this tool; use owner-controlled encrypted storage. A partial newly created directory after an interrupted operation requires operator review and is never silently erased.

The recovery init and backup verify an actual encrypted random challenge with the respective private key. Each signing/witness invocation generates one distinct native key, recovers its seed and verifies a real signature; backup verifies copied seed/public pin and a challenge signature. Detached `prepare_body`, `sign_one` and `combine` allow two separately administered signing keys; public combiner cannot sign. Owner must independently authorize the exact proposed manifest; there is no remote authority service or physical custody assertion.

## Qualification

Nine owner-kit tests passed (real age challenge, disposable seed and signature backup, physical-storage distinction, permission/no-overwrite tests, wrong pin, corrupted challenge, detached dual signing and duplicate proof rejection). Same-filesystem backup permitted only within the programmatic synthetic-test harness; actual CLI refused it. Original 21 signed-vault tests and 9 SI05 integration checks rerun successfully. Linux only; Windows NTFS ACLs and mobile device custody unqualified. No physical-device or real key activation, disconnected external witnesses, or genuine backup ceremony yet.

Production key enrollment and the future HS-governed device mesh require physical owner hardware and distinct trust domains. See NeuralMesh SI06 plan. Nexus Genesis entry not encrypted with temporary fixture keys.
