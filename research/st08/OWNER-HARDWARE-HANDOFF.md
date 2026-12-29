# Owner hardware handoff — HS-ST08

## What is ready

The Linux owner kit and detached signing workflow already passed their own
qualification. ST08 adds a full disposable backup rehearsal and a public-evidence
search tool. No keys or data belonging to the owner are contained here.

## What the owner needs to provide

1. A reachable owner-controlled computer (Windows PC is fine for inventory and
   Windows qualification; Linux on owner-controlled encrypted storage is the
   current qualified key-management platform). No native Windows or Android key
   operation is authorized by this research packet.
2. Two separate physical storage destinations for ciphertext, one disconnected
   for the recovery drill. A folder, partition, or cloud replica alone is not a
   distinct physical backup. Use owner-controlled encrypted volumes for secret
   key files and plaintext restore staging; choose a fresh local folder outside
   automatic cloud synchronization.
3. Separate custody for the recovery identity and the two manifest signer and
   two checkpoint witness identities. Each role has its own key; no shared
   credentials or secret exports. For true independent witnesses, provide
   separately administered hosts or independently protected offline signing
   devices; two folders under one Windows account do not qualify. The owner
   chooses how to assign custodians. Logical-only pilot is not equivalent.
4. Access to the preserved original Genesis file on the owner-controlled machine.
   The owner will compare the previously recorded plaintext SHA-256 privately.

The operator needs device OS/filesystem information and identification of the
chosen *empty or dedicated* storage locations, not passwords or private keys.
Never paste private keys into chat, email, a repo, or a model. Do not format,
erase, or overwrite existing drives for this exercise.

## Windows qualification gate (not run)

The existing owner toolkit checks POSIX ownership, restrictive modes,
no-follow file descriptor access, and filesystem device identity, and rejects
native Windows. Do not disable those guards to get a Windows run to pass.
Before any native Windows key operation, implement and test Windows equivalents:
owner-only NTFS DACLs and owner SID, reparse-point rejection including directory
ancestors, stable opened handles with file/volume identity, no-replace publication,
durable state across filesystem reopen, and independently verified physical
media separation. Tests must exercise permissive ACL denial, inherited ACLs,
reparse points/junctions, conflicting destination, same-volume denial, distinct
volume challenge restore, and Windows crash/restart behavior with disposable
keys. FAT/exFAT media must not be treated as enforcing owner-only ACLs.
A Linux VM/WSL may be evaluated but does not itself establish independent
physical custody. No claim of Windows qualification from a Linux test.

## Actual ceremony after hardware qualification

Follow HS-ST04 (owner kit) and HS-ST05 (offline workflow) in that order.
Use pinned official age v1.4.0 and cryptography 51.0.1; verify tool provenance.
Each role keeps its key local; share only explicitly intended public pins.
Assemble a pinned trust record for the opaque object. Seal the original locally,
verify the ciphertext hash, get independent signature approvals, and advance
both independent witnesses. Copy ciphertext and public signed evidence to the
separate medium. Keep the recovery-key backup in separately protected custody.
Disconnect the primary store, use the backup ciphertext and the recovered
key, collect two fresh pairs of witness attestations, verify exact recovered
bytes, and repeat the stale/altered/missing-witness denial cases. No primary
deletion or migration is part of the initial ceremony. Preserve original until
the owner has separately verified backup integrity and authorized migration.

Only public, non-sensitive receipts and authorized opaque identifiers may
be exported. Keep the signed manifests and challenge/response originals.
The index is regenerated from pinned originals. Archived proofs are historical;
they do not assert a live head or authenticate an observation timestamp.
