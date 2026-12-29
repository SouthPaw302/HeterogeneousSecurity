"""Stress tests for cryptographic integration and malformed/tampered inputs.

Worker A scope: real official age binary (via HS_AGE_BIN), disposable PQ/classic
keys, synthetic payloads only, and malformed/tampered inputs (bit flips,
truncation, trailing garbage, wrong keys, invalid recipients/identities,
empty/large payloads, bad headers, armored and multi-recipient ciphertexts).
"""
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from hs_storage.vault import AgeVault, VaultError, CHUNK, _receipt


@unittest.skipUnless(
    os.getenv('HS_AGE_BIN'),
    'set HS_AGE_BIN to verified age v1.4.0 distribution',
)
class AgeCryptoAndTamperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = Path(os.environ['HS_AGE_BIN']).absolute()
        cls.v = AgeVault(cls.bin)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='hs-gemi-a-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key, self.recipient = self.new_key('pq-primary', True)
        self.source = self.root / 'source.bin'
        self.source.write_bytes(b'synthetic-payload-alpha\x00' * 1024)
        self.cipher = self.root / 'sealed.age'
        self.receipt = self.v.seal(self.source, self.cipher, self.recipient)

    def new_key(self, name, pq=True):
        path = self.root / name
        cmd = [
            str(self.bin / 'age-keygen'),
            '-pq' if pq else '-pq=false',
            '-o',
            str(path),
        ]
        subprocess.run(cmd, check=True, capture_output=True)
        recipient = subprocess.check_output(
            [str(self.bin / 'age-keygen'), '-y', str(path)]
        ).decode('ascii').strip()
        return path, recipient

    def assert_rejected(self, fn, dest=None):
        with self.assertRaises((VaultError, OSError)):
            fn()
        if dest is not None:
            self.assertFalse(dest.exists())
        self.assertFalse(list(self.root.glob('.hs-stage-*')))

    # --- Payload boundary tests ---

    def test_empty_payload_roundtrip(self):
        empty = self.root / 'empty.bin'
        empty.write_bytes(b'')
        sealed = self.root / 'empty.age'
        receipt = self.v.seal(empty, sealed, self.recipient)
        self.assertGreater(receipt['ciphertext_bytes'], 0)
        dest = self.root / 'empty-restored.bin'
        digest = hashlib.sha256(b'').hexdigest()
        result = self.v.restore(
            sealed, dest, self.key, receipt, plaintext_sha256=digest
        )
        self.assertEqual(dest.read_bytes(), b'')
        self.assertEqual(result['plaintext_bytes'], 0)
        self.assertEqual(result['plaintext_sha256'], digest)

    def test_large_multichunk_payload_roundtrip(self):
        payload = (os.urandom(1024) * ((CHUNK // 1024) * 2 + 513))
        large = self.root / 'large.bin'
        large.write_bytes(payload)
        sealed = self.root / 'large.age'
        receipt = self.v.seal(large, sealed, self.recipient)
        self.assertGreater(receipt['ciphertext_bytes'], len(payload))
        dest = self.root / 'large-restored.bin'
        digest = hashlib.sha256(payload).hexdigest()
        result = self.v.restore(
            sealed, dest, self.key, receipt, plaintext_sha256=digest
        )
        self.assertEqual(dest.read_bytes(), payload)
        self.assertEqual(result['plaintext_bytes'], len(payload))
        self.assertEqual(result['plaintext_sha256'], digest)

    # --- Bit flips and tampering across ciphertext regions ---

    def test_bit_flips_at_multiple_offsets_rejected(self):
        original = self.cipher.read_bytes()
        length = len(original)
        offsets = sorted({0, 1, 16, length // 4, length // 2, length - 17, length - 1})
        for idx in offsets:
            with self.subTest(offset=idx):
                mutated = bytearray(original)
                mutated[idx] ^= 0x01
                bad_cipher = self.root / f'flip-{idx}.age'
                bad_cipher.write_bytes(mutated)
                dest = self.root / f'flip-{idx}-out'
                # Trusted receipt must reject.
                self.assert_rejected(
                    lambda c=bad_cipher, d=dest: self.v.restore(
                        c, d, self.key, self.receipt
                    ),
                    dest,
                )
                # Even a recomputed receipt must fail inspect or AEAD decrypt.
                self.assert_rejected(
                    lambda c=bad_cipher, d=dest: self.v.restore(
                        c, d, self.key, _receipt(c)
                    ),
                    dest,
                )

    def test_trailing_garbage_appended_rejected(self):
        original = self.cipher.read_bytes()
        for suffix in (b'\x00', b'\n', b'trailing-garbage' * 8):
            with self.subTest(suffix_len=len(suffix)):
                bad_cipher = self.root / f'trail-{len(suffix)}.age'
                bad_cipher.write_bytes(original + suffix)
                dest = self.root / f'trail-{len(suffix)}-out'
                self.assert_rejected(
                    lambda c=bad_cipher, d=dest: self.v.restore(
                        c, d, self.key, self.receipt
                    ),
                    dest,
                )
                self.assert_rejected(
                    lambda c=bad_cipher, d=dest: self.v.restore(
                        c, d, self.key, _receipt(c)
                    ),
                    dest,
                )

    # --- Truncation and bad headers ---

    def test_truncations_rejected(self):
        original = self.cipher.read_bytes()
        cuts = (0, 1, 16, len(original) // 3, len(original) // 2, len(original) - 16, len(original) - 1)
        for cut in cuts:
            with self.subTest(cut=cut):
                bad_cipher = self.root / f'trunc-{cut}.age'
                bad_cipher.write_bytes(original[:cut])
                dest = self.root / f'trunc-{cut}-out'
                self.assert_rejected(
                    lambda c=bad_cipher, d=dest: self.v.inspect(c),
                )
                self.assert_rejected(
                    lambda c=bad_cipher, d=dest: self.v.restore(
                        c, d, self.key, self.receipt
                    ),
                    dest,
                )
                if cut > 0:
                    self.assert_rejected(
                        lambda c=bad_cipher, d=dest: self.v.restore(
                            c, d, self.key, _receipt(c)
                        ),
                        dest,
                    )

    def test_bad_headers_and_random_inputs_rejected(self):
        samples = {
            'empty': b'',
            'whitespace': b'   \n\t\r\n',
            'wrong-version': b'age-encryption.org/v2\n-> mlkem768x25519 abc\n---\n',
            'nul-bytes': b'\x00' * 256,
            'random': os.urandom(512),
            'json-spoof': b'{"version":"age-encryption.org/v1","postquantum":"yes"}',
        }
        for name, content in samples.items():
            with self.subTest(sample=name):
                bad = self.root / f'bad-{name}.age'
                bad.write_bytes(content)
                dest = self.root / f'bad-{name}-out'
                self.assert_rejected(lambda c=bad: self.v.inspect(c))
                if content:
                    self.assert_rejected(
                        lambda c=bad, d=dest: self.v.restore(
                            c, d, self.key, _receipt(c)
                        ),
                        dest,
                    )

    # --- Armored and multi-recipient ciphertexts ---

    def test_armored_pq_ciphertext_rejected(self):
        armored = self.root / 'armored.age'
        subprocess.run(
            [str(self.bin / 'age'), '-a', '-r', self.recipient, '-o', str(armored), str(self.source)],
            check=True,
            capture_output=True,
        )
        dest = self.root / 'armored-out'
        self.assert_rejected(lambda: self.v.inspect(armored))
        self.assert_rejected(
            lambda: self.v.restore(armored, dest, self.key, _receipt(armored)),
            dest,
        )

    def test_multi_recipient_pq_ciphertext_rejected(self):
        other_key, other_recipient = self.new_key('pq-secondary', True)
        multi = self.root / 'multi.age'
        subprocess.run(
            [
                str(self.bin / 'age'),
                '-r', self.recipient,
                '-r', other_recipient,
                '-o', str(multi),
                str(self.source),
            ],
            check=True,
            capture_output=True,
        )
        dest = self.root / 'multi-out'
        self.assert_rejected(lambda: self.v.inspect(multi))
        self.assert_rejected(
            lambda: self.v.restore(multi, dest, self.key, _receipt(multi)),
            dest,
        )
        self.assert_rejected(
            lambda: self.v.restore(multi, dest, other_key, _receipt(multi)),
            dest,
        )

    # --- Invalid recipients ---

    def test_invalid_recipients_rejected(self):
        bad_recipients = [
            '',
            '   ',
            None,
            12345,
            self.recipient.upper(),
            self.recipient + ' ',
            ' ' + self.recipient,
            self.recipient + '\n',
            self.recipient[:-4],
            self.recipient + 'a',
            'age1pq1' + 'z' * 4097,
            'age1' + 'q' * 58,
            f'{self.recipient},{self.recipient}',
        ]
        for idx, rec in enumerate(bad_recipients):
            with self.subTest(idx=idx):
                dest = self.root / f'bad-rec-{idx}.age'
                self.assert_rejected(
                    lambda r=rec, d=dest: self.v.seal(self.source, d, r),
                    dest,
                )

    # --- Wrong and malformed identities ---

    def test_wrong_and_malformed_identities_rejected(self):
        raw_key = self.key.read_text(encoding='ascii')
        other_key, _ = self.new_key('pq-wrong', True)
        raw_other = other_key.read_text(encoding='ascii')
        classic_key, _ = self.new_key('classic', False)

        # Flip one character in the secret key line.
        lines = raw_key.splitlines()
        secret_idx = next(
            i for i, line in enumerate(lines) if line.startswith('AGE-SECRET-KEY-PQ-1')
        )
        flipped_char = 'A' if lines[secret_idx][-1] != 'A' else 'B'
        flipped_lines = list(lines)
        flipped_lines[secret_idx] = lines[secret_idx][:-1] + flipped_char

        bad_identities = {
            'empty': b'',
            'comment-only': b'# created: 2026-01-01\n',
            'two-pq-keys': (raw_key + '\n' + raw_other).encode('ascii'),
            'corrupted-char': ('\n'.join(flipped_lines) + '\n').encode('ascii'),
            'lowercase-key': raw_key.lower().encode('ascii'),
            'non-ascii': b'\xff\xfeAGE-SECRET-KEY-PQ-1ABC',
            'oversized': (raw_key + '# ' + ('x' * 20000)).encode('ascii'),
            'plugin-like': b'AGE-PLUGIN-FOO-1ABCDEF\n',
        }
        for name, data in bad_identities.items():
            with self.subTest(identity=name):
                bad_key = self.root / f'id-{name}'
                bad_key.write_bytes(data)
                if os.name == 'posix':
                    bad_key.chmod(0o600)
                dest = self.root / f'id-{name}-out'
                self.assert_rejected(
                    lambda k=bad_key, d=dest: self.v.restore(
                        self.cipher, d, k, self.receipt
                    ),
                    dest,
                )

        # Classic identity and valid wrong PQ identity.
        for name, k in (('classic', classic_key), ('wrong-pq', other_key)):
            with self.subTest(identity=name):
                dest = self.root / f'id-{name}-out'
                self.assert_rejected(
                    lambda key=k, d=dest: self.v.restore(
                        self.cipher, d, key, self.receipt
                    ),
                    dest,
                )

    def test_wrong_plaintext_digest_leaves_no_output(self):
        dest = self.root / 'bad-digest-out'
        self.assert_rejected(
            lambda: self.v.restore(
                self.cipher, dest, self.key, self.receipt, plaintext_sha256='a' * 64
            ),
            dest,
        )
        for bad_digest in ('', '0' * 63, '0' * 65, 'G' * 64, '0' * 64 + '\n'):
            with self.subTest(bad_digest=bad_digest):
                self.assert_rejected(
                    lambda d=bad_digest: self.v.restore(
                        self.cipher, dest, self.key, self.receipt, plaintext_sha256=d
                    ),
                    dest,
                )


if __name__ == '__main__':
    unittest.main()
