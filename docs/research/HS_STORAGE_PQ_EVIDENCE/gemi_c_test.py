"""Stress tests for Worker C: trust boundaries and receipt substitution.

Uses synthetic data only, disposable age PQ keys, and the real age binary
supplied via the HS_AGE_BIN environment variable.
"""
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from hs_storage.vault import AgeVault, ALGORITHM, SCHEMA, VaultError, _check_receipt, _receipt


@unittest.skipUnless(
    os.getenv('HS_AGE_BIN'),
    'set HS_AGE_BIN to verified age v1.4.0 distribution',
)
class TrustBoundaryAndReceiptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = Path(os.environ['HS_AGE_BIN']).absolute()
        cls.vault = AgeVault(cls.bin)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='hs-gemi-c-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

        # Two separate "vault" directories to test cross-vault isolation.
        self.vault_a = self.root / 'vault-a'
        self.vault_b = self.root / 'vault-b'
        self.vault_a.mkdir()
        self.vault_b.mkdir()

        self.key_a, self.rec_a = self._new_key(self.vault_a / 'id-a', pq=True)
        self.key_b, self.rec_b = self._new_key(self.vault_b / 'id-b', pq=True)

        self.src_a = self.vault_a / 'src-a'
        self.src_b = self.vault_b / 'src-b'
        self.src_a.write_bytes(b'synthetic-payload-alpha\x00' * 128)
        self.src_b.write_bytes(b'synthetic-payload-bravo\x00' * 128)

        self.sha_a = hashlib.sha256(self.src_a.read_bytes()).hexdigest()
        self.sha_b = hashlib.sha256(self.src_b.read_bytes()).hexdigest()

        self.cipher_a = self.vault_a / 'obj-a'
        self.cipher_b = self.vault_b / 'obj-b'
        self.receipt_a = self.vault.seal(self.src_a, self.cipher_a, self.rec_a)
        self.receipt_b = self.vault.seal(self.src_b, self.cipher_b, self.rec_b)

    def _new_key(self, path, pq=True):
        cmd = [
            str(self.bin / 'age-keygen'),
            '-pq' if pq else '-pq=false',
            '-o',
            str(path),
        ]
        subprocess.run(cmd, check=True, capture_output=True)
        pub = subprocess.check_output(
            [str(self.bin / 'age-keygen'), '-y', str(path)]
        ).decode('ascii').strip()
        return path, pub

    def _assert_rejected(self, fn, dest=None):
        with self.assertRaises((VaultError, OSError)):
            fn()
        if dest is not None:
            self.assertFalse(dest.exists())
        for folder in (self.root, self.vault_a, self.vault_b):
            self.assertFalse(list(folder.glob('.hs-stage-*')))

    # --- 1. Receipt substitution & swapping ---

    def test_cross_object_receipt_swap_rejected(self):
        dest = self.vault_a / 'restored'
        self._assert_rejected(
            lambda: self.vault.restore(self.cipher_a, dest, self.key_a, self.receipt_b),
            dest,
        )
        self._assert_rejected(
            lambda: self.vault.restore(self.cipher_b, dest, self.key_b, self.receipt_a),
            dest,
        )

    def test_cross_vault_identity_and_receipt_confusion_rejected(self):
        dest = self.vault_a / 'restored'
        # Vault A key with Vault B cipher + Vault B receipt.
        self._assert_rejected(
            lambda: self.vault.restore(self.cipher_b, dest, self.key_a, self.receipt_b),
            dest,
        )
        # Vault B key with Vault A cipher + Vault A receipt.
        self._assert_rejected(
            lambda: self.vault.restore(self.cipher_a, dest, self.key_b, self.receipt_a),
            dest,
        )

    def test_same_key_receipt_substitution_caught_only_with_plaintext_sha256(self):
        """Demonstrates that receipts carry no object/vault/recipient binding."""
        cipher_a2 = self.vault_a / 'obj-a2'
        receipt_a2 = self.vault.seal(self.src_b, cipher_a2, self.rec_a)

        # With expected plaintext_sha256 for A, substituting (cipher_a2, receipt_a2) fails.
        dest_checked = self.vault_a / 'restored-checked'
        self._assert_rejected(
            lambda: self.vault.restore(
                cipher_a2, dest_checked, self.key_a, receipt_a2, plaintext_sha256=self.sha_a
            ),
            dest_checked,
        )

        # Without plaintext_sha256, AgeVault accepts the substituted pair because
        # the receipt schema does not bind object ID, vault ID, or recipient.
        dest_unchecked = self.vault_a / 'restored-unchecked'
        result = self.vault.restore(cipher_a2, dest_unchecked, self.key_a, receipt_a2)
        self.assertEqual(result['plaintext_sha256'], self.sha_b)
        self.assertEqual(dest_unchecked.read_bytes(), self.src_b.read_bytes())

    def test_forged_and_mutated_receipt_fields_rejected(self):
        class ReceiptDict(dict):
            pass

        bad_receipts = [
            ReceiptDict(self.receipt_a),  # dict subclass
            self.receipt_a | {'extra': 'field'},  # extra unexpected field
            {k: v for k, v in self.receipt_a.items() if k != 'schema'},
            self.receipt_a | {'schema': 'hs.storage.age-pq.v2'},
            self.receipt_a | {'algorithm': 'x25519'},
            self.receipt_a | {'ciphertext_sha256': self.receipt_a['ciphertext_sha256'].upper()},
            self.receipt_a | {'ciphertext_sha256': self.receipt_a['ciphertext_sha256'][:-1]},
            self.receipt_a | {'ciphertext_bytes': 0},
            self.receipt_a | {'ciphertext_bytes': -1},
            self.receipt_a | {'ciphertext_bytes': float(self.receipt_a['ciphertext_bytes'])},
            self.receipt_a | {'ciphertext_bytes': str(self.receipt_a['ciphertext_bytes'])},
        ]
        for idx, bad in enumerate(bad_receipts):
            with self.subTest(case=idx):
                dest = self.vault_a / f'restored-{idx}'
                self._assert_rejected(
                    lambda b=bad, d=dest: self.vault.restore(self.cipher_a, d, self.key_a, b),
                    dest,
                )

    def test_receipt_check_rejects_uppercase_plaintext_digest(self):
        dest = self.vault_a / 'restored-upper-sha'
        self._assert_rejected(
            lambda: self.vault.restore(
                self.cipher_a,
                dest,
                self.key_a,
                self.receipt_a,
                plaintext_sha256=self.sha_a.upper(),
            ),
            dest,
        )

    def test_recomputed_receipt_for_wrong_size_rejected(self):
        # Appending a single trailing byte changes size & digest.
        tampered = self.vault_a / 'obj-a-appended'
        tampered.write_bytes(self.cipher_a.read_bytes() + b'\x00')
        dest = self.vault_a / 'restored-appended'
        # With original receipt: size mismatch.
        self._assert_rejected(
            lambda: self.vault.restore(tampered, dest, self.key_a, self.receipt_a),
            dest,
        )
        # With forged/recomputed receipt: AEAD/integrity fails.
        self._assert_rejected(
            lambda: self.vault.restore(tampered, dest, self.key_a, _receipt(tampered)),
            dest,
        )

    # --- 2. Trust boundaries: recipients, identities, and headers ---

    def test_multi_recipient_ciphertext_rejected(self):
        multi = self.vault_a / 'multi-recipient'
        subprocess.run(
            [
                str(self.bin / 'age'),
                '-r', self.rec_a,
                '-r', self.rec_b,
                '-o', str(multi),
                str(self.src_a),
            ],
            check=True,
            capture_output=True,
        )
        with self.assertRaises(VaultError):
            self.vault.inspect(multi)
        dest = self.vault_a / 'restored-multi'
        self._assert_rejected(
            lambda: self.vault.restore(multi, dest, self.key_a, _receipt(multi)),
            dest,
        )

    def test_armored_ciphertext_rejected(self):
        armored = self.vault_a / 'armored'
        subprocess.run(
            [
                str(self.bin / 'age'),
                '-a',
                '-r', self.rec_a,
                '-o', str(armored),
                str(self.src_a),
            ],
            check=True,
            capture_output=True,
        )
        with self.assertRaises(VaultError):
            self.vault.inspect(armored)
        dest = self.vault_a / 'restored-armored'
        self._assert_rejected(
            lambda: self.vault.restore(armored, dest, self.key_a, _receipt(armored)),
            dest,
        )

    def test_multi_identity_file_rejected(self):
        combined = self.vault_a / 'combined-id'
        combined.write_text(
            self.key_a.read_text(encoding='ascii')
            + '\n'
            + self.key_b.read_text(encoding='ascii'),
            encoding='ascii',
        )
        if os.name == 'posix':
            combined.chmod(0o600)
        dest = self.vault_a / 'restored-multi-id'
        self._assert_rejected(
            lambda: self.vault.restore(self.cipher_a, dest, combined, self.receipt_a),
            dest,
        )

    def test_header_tampering_rejected_even_with_recomputed_receipt(self):
        raw = bytearray(self.cipher_a.read_bytes())
        # Flip a byte inside the age header version line.
        header_idx = raw.index(b'age-encryption.org/v1')
        raw[header_idx + len(b'age-encryption.org/v')] ^= 1
        tampered = self.vault_a / 'tampered-header'
        tampered.write_bytes(raw)
        with self.assertRaises(VaultError):
            self.vault.inspect(tampered)
        dest = self.vault_a / 'restored-header'
        self._assert_rejected(
            lambda: self.vault.restore(tampered, dest, self.key_a, _receipt(tampered)),
            dest,
        )

    def test_receipt_constants_match_contract(self):
        self.assertEqual(self.receipt_a['schema'], SCHEMA)
        self.assertEqual(self.receipt_a['algorithm'], ALGORITHM)
        _check_receipt(self.receipt_a)
        # Ensure receipt is JSON-serializable and round-trips identically.
        roundtrip = json.loads(json.dumps(self.receipt_a))
        _check_receipt(roundtrip)
        self.assertEqual(roundtrip, self.receipt_a)


if __name__ == '__main__':
    unittest.main()
