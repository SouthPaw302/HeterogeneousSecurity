# HS portable post-quantum encrypted-storage pilot (research only)

Base: product/steps12-15 `cadbdbfc9ff1b48e3e334569adc81cafe8f823ec`. No product deployment, production promotion, paid runner, cloud access, user data or owner key was used.

## Verified cryptographic tool
- Official age [v1.4.0 release](https://github.com/FiloSottile/age/releases/tag/v1.4.0), Linux AMD64 release asset SHA-256 from GitHub release metadata: `63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd`. Downloaded asset matched digest. Version exactly v1.4.0; artifact and key materials are not committed. This is digest pinning, not an independent cryptographic audit or separate release-signature attestation.
- Official native hybrid recipient: X25519 + ML-KEM-768, stanza `mlkem768x25519`, metadata `postquantum=yes`. No homemade cryptography. The wrapper rejects legacy recipients, unknown/multiple stanzas and downgrade attempts; it delegates authenticated encryption to age.
- Python 3.12.16; existing dependency pins cryptography 51.0.1, cffi 2.1.1, pycparser 3.12, pycryptodome 4.7.0 installed; pip check passed.

## Entry points
Provision a verified age v1.4.0 toolchain locally (age, age-keygen, age-inspect together), using its **absolute canonical directory**, no symlinks. Generate the real recovery identity directly on separately controlled owner hardware, protect it (POSIX 0600; restrictive Windows ACL), back up offline and verify recovery. For the pilot tests only, use disposable synthetic keys. Keep private keys out of GitHub, Drive, prompts, logs, and runtime workers which merely upload.

```sh
age-keygen -pq -o offline.key
age-keygen -y offline.key > recipient.txt
python -m hs_storage.vault --bin-dir /absolute/path/to/age seal fixture.bin opaque.age --recipient <public-recipient> > receipt.json
python -m hs_storage.vault --bin-dir /absolute/path/to/age inspect opaque.age
python -m hs_storage.vault --bin-dir /absolute/path/to/age restore opaque.age fresh.bin --identity offline.key --receipt receipt.json
```

Shell example placeholders are not commands to run on owner data. Treat source and destination paths as operator-selected private local paths. Never auto-delete plaintext originals. **Important:** a ciphertext SHA-256 receipt is an integrity reference, not sender authentication. The expected receipt must arrive via a separate authenticated channel or an appropriately verified signed manifest. Anyone with the public recipient can encrypt another file to it. Publish only encrypted manifests/opaque identifiers to cloud; the wrapper returns ciphertext-only metadata for seal. Restore returns private plaintext metadata; do not publish it. Metadata such as ciphertext size/upload/access timing remains visible to a storage provider.

Implementation streams source data through official age, verifies exact hybrid stanza, writes private temporary same-filesystem parts, refuses overwrite using atomic hardlink publication, and verifies ciphertext receipt before restoring. Optional expected plaintext SHA-256. On restore ciphertext is copied into a private staging file while hashing, then decrypted only after verification: additional disk space is required for staged ciphertext and plaintext. Failure paths remove temporary parts, but secure deletion/power-loss recovery are not guaranteed; a hard crash can leave private parts. Local trusted storage roots required; static symlinks/reparse points rejected, hostile path replacement races outside threat model. Windows executable path selection included but Windows/NTFS and FAT/exFAT are not qualified; unsupported hardlinks fail closed. No key custody service, authenticated manifest signatures, resumable transfer, multi-GB weights, physical independent backup, or Google integration implemented. Not a production release.

## Product guard fix
Existing witness worker called the same `from_private_bytes()` constructor for both Ed25519 and ML-DSA-44; the pinned ML-DSA class lacks it. Its `private_bytes_raw()` returns a 32-byte seed, reconstructed with `from_seed_bytes()`. Add explicit algorithm dispatch and seed type/length check. Actual pinned-library regression verifies matching public key and signature for both algorithms, and malformed/unsupported seed cases.

Previous hosted product branch run failed four integrated guard tests. In this sandbox, full unmodified 253-test baseline ran twice and failed 56 tests due to forbidden local sockets (39 PermissionError, 17 local_service_not_ready), not an assessment of product correctness. Root independently observed the same witness socket restriction on patched tests; do not claim four end-to-end tests now pass. No environment restriction bypass attempted. Full integration remains a release blocker for subsequent authorized socket-capable host.

## Real local results
- 188/188 selected preexisting nonsocket tests, including actual cryptographic primitive/ledger/authorization regressions, passed on patched checkout. Tests omitted from selection are unqualified here.
- 11/11 new tests passed (9 official age integration, 2 witness seed/API regressions). Actual wrong key, corruption, truncation, downgrade, symlink, bad receipts and no replacement checked. Failed operations do not publish plaintext. No fake crypto.
- CLI demo: 33,554,432 synthetic bytes sealed and restored exact hash; ciphertext 33,564,267 bytes (9,835 byte overhead); 0.534s seal / 0.631s restore in this isolated Linux environment, not a throughput guarantee.
- Reproduce tests from repo root: `HS_AGE_BIN=/absolute/toolchain python -m unittest discover -s tests -p test_storage_pq.py -v`. Without HS_AGE_BIN age tests are skipped, not a qualification pass.
- [Test logs and receipt](HS_STORAGE_PQ_EVIDENCE/). The selected existing suite command:
```sh
PYTHONPATH=tests:. python -m unittest -v test_authority.VoteTests test_crypto.Primitives test_durable test_evidence test_evidence_anchor test_fabric test_fabric_receipts test_incidents test_info test_ingestion test_intelligence test_kernel test_lab test_phase9_integration test_product_policy test_qualification test_release_assessment test_resources
```
No runner dispatch or main merge. Integration with Nexus SI04 remains a follow-up using separately pinned source and independently verified encrypted bytes.
