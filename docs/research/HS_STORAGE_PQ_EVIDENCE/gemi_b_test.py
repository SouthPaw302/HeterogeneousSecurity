"""Concurrency, staging, failure recovery, and path safety stress tests for hs_storage.vault.

Uses synthetic data, disposable keys, and the real age binary via HS_AGE_BIN.
"""
import concurrent.futures
import hashlib
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from hs_storage.vault import AgeVault, VaultError, _publish, _receipt


@unittest.skipUnless(
    os.getenv("HS_AGE_BIN"),
    "set HS_AGE_BIN to verified age v1.4.0 distribution",
)
class VaultConcurrencyAndSafetyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin = Path(os.environ["HS_AGE_BIN"]).absolute()
        cls.v = AgeVault(cls.bin)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hs-gemi-b-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key, self.recipient = self._new_key("key")
        self.payload = b"gemi-b synthetic payload\0" * 2048
        self.payload_sha256 = hashlib.sha256(self.payload).hexdigest()
        self.source = self.root / "source.bin"
        self.source.write_bytes(self.payload)
        self.cipher = self.root / "sealed.age"
        self.receipt = self.v.seal(self.source, self.cipher, self.recipient)

    def _new_key(self, name):
        path = self.root / name
        subprocess.run(
            [str(self.bin / "age-keygen"), "-pq", "-o", str(path)],
            check=True,
            capture_output=True,
        )
        pub = (
            subprocess.check_output([str(self.bin / "age-keygen"), "-y", str(path)])
            .decode("ascii")
            .strip()
        )
        return path, pub

    def _stage_files(self, directory=None):
        target = self.root if directory is None else directory
        return list(target.glob(".hs-stage-*"))

    def _assert_no_stage_files(self, directory=None):
        self.assertEqual(self._stage_files(directory), [])

    # ------------------------------------------------------------------
    # Concurrency
    # ------------------------------------------------------------------

    def test_concurrent_seal_distinct_destinations(self):
        count = 6
        dests = [self.root / f"seal-{i}.age" for i in range(count)]

        def worker(dst):
            return dst, self.v.seal(self.source, dst, self.recipient)

        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(worker, dests))

        for dst, rcpt in results:
            self.assertTrue(dst.is_file())
            self.assertEqual(rcpt, _receipt(dst))
            self.assertEqual(self.v.inspect(dst)["stanza_types"], ["mlkem768x25519"])
        self._assert_no_stage_files()

    def test_concurrent_restore_distinct_destinations(self):
        count = 6
        dests = [self.root / f"restore-{i}.bin" for i in range(count)]

        def worker(dst):
            return dst, self.v.restore(
                self.cipher,
                dst,
                self.key,
                self.receipt,
                plaintext_sha256=self.payload_sha256,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(worker, dests))

        for dst, meta in results:
            self.assertEqual(dst.read_bytes(), self.payload)
            self.assertEqual(meta["plaintext_sha256"], self.payload_sha256)
            self.assertEqual(meta["plaintext_bytes"], len(self.payload))
        self._assert_no_stage_files()

    def test_concurrent_seal_same_destination_exactly_one_wins(self):
        workers = 6
        dst = self.root / "race-seal.age"
        barrier = threading.Barrier(workers)
        outcomes = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            try:
                rcpt = self.v.seal(self.source, dst, self.recipient)
                with lock:
                    outcomes.append(("ok", rcpt))
            except (VaultError, OSError) as exc:
                with lock:
                    outcomes.append(("err", exc))

        threads = [threading.Thread(target=worker) for _ in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        successes = [val for kind, val in outcomes if kind == "ok"]
        failures = [val for kind, val in outcomes if kind == "err"]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), workers - 1)
        self.assertEqual(successes[0], _receipt(dst))
        self._assert_no_stage_files()

    def test_concurrent_restore_same_destination_exactly_one_wins(self):
        workers = 6
        dst = self.root / "race-restore.bin"
        barrier = threading.Barrier(workers)
        outcomes = []
        lock = threading.Lock()

        def worker():
            barrier.wait()
            try:
                meta = self.v.restore(
                    self.cipher,
                    dst,
                    self.key,
                    self.receipt,
                    plaintext_sha256=self.payload_sha256,
                )
                with lock:
                    outcomes.append(("ok", meta))
            except (VaultError, OSError) as exc:
                with lock:
                    outcomes.append(("err", exc))

        threads = [threading.Thread(target=worker) for _ in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        successes = [val for kind, val in outcomes if kind == "ok"]
        failures = [val for kind, val in outcomes if kind == "err"]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), workers - 1)
        self.assertEqual(dst.read_bytes(), self.payload)
        self._assert_no_stage_files()

    def test_concurrent_mixed_inspect_seal_restore(self):
        def do_inspect(_):
            return self.v.inspect(self.cipher)["stanza_types"]

        def do_seal(i):
            dst = self.root / f"mix-seal-{i}.age"
            return self.v.seal(self.source, dst, self.recipient)

        def do_restore(i):
            dst = self.root / f"mix-restore-{i}.bin"
            return self.v.restore(self.cipher, dst, self.key, self.receipt)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            f_insp = [pool.submit(do_inspect, i) for i in range(4)]
            f_seal = [pool.submit(do_seal, i) for i in range(3)]
            f_rest = [pool.submit(do_restore, i) for i in range(3)]
            for f in f_insp:
                self.assertEqual(f.result(), ["mlkem768x25519"])
            for f in f_seal:
                self.assertEqual(f.result()["algorithm"], "mlkem768x25519")
            for f in f_rest:
                self.assertEqual(f.result()["plaintext_sha256"], self.payload_sha256)
        self._assert_no_stage_files()

    # ------------------------------------------------------------------
    # Staging cleanup and atomicity
    # ------------------------------------------------------------------

    def test_publish_refuses_to_overwrite_existing_file(self):
        stage = self.root / "stage-src"
        stage.write_bytes(b"new-content")
        target = self.root / "existing-target"
        target.write_bytes(b"original-content")
        with self.assertRaises(FileExistsError):
            _publish(stage, target)
        self.assertEqual(target.read_bytes(), b"original-content")

    def test_seal_cleans_stage_when_destination_appears_mid_flight(self):
        dst = self.root / "midflight-seal.age"
        sentinel = b"pre-existing sentinel"
        real_inspect = self.v.inspect

        def inspect_and_create(path):
            dst.write_bytes(sentinel)
            return real_inspect(path)

        with mock.patch.object(self.v, "inspect", side_effect=inspect_and_create):
            with self.assertRaises(FileExistsError):
                self.v.seal(self.source, dst, self.recipient)

        self.assertEqual(dst.read_bytes(), sentinel)
        self._assert_no_stage_files()

    def test_restore_cleans_both_stages_on_plaintext_digest_mismatch(self):
        dst = self.root / "digest-mismatch.bin"
        with self.assertRaises(VaultError):
            self.v.restore(
                self.cipher,
                dst,
                self.key,
                self.receipt,
                plaintext_sha256="f" * 64,
            )
        self.assertFalse(dst.exists())
        self._assert_no_stage_files()

    # ------------------------------------------------------------------
    # Failure recovery
    # ------------------------------------------------------------------

    def test_missing_bin_dir_and_missing_binary_rejected(self):
        with self.assertRaises(VaultError):
            AgeVault(self.root / "does-not-exist")

        empty_bin = self.root / "empty-bin"
        empty_bin.mkdir()
        with self.assertRaises(VaultError):
            AgeVault(empty_bin)

    def test_partial_write_from_failing_age_subprocess_cleans_stage(self):
        dst = self.root / "partial-seal.age"

        def fake_run(cmd, *, stdin=None, stdout=None, stderr=None, check=False, timeout=None):
            if stdout is not None and stdout != subprocess.PIPE:
                stdout.write(b"partial-unauthenticated-bytes")
                stdout.flush()
            return subprocess.CompletedProcess(cmd, returncode=1, stdout=b"", stderr=b"boom")

        with mock.patch("hs_storage.vault.subprocess.run", side_effect=fake_run):
            with self.assertRaises(VaultError):
                self.v.seal(self.source, dst, self.recipient)

        self.assertFalse(dst.exists())
        self._assert_no_stage_files()

    def test_timeout_expired_cleans_stage(self):
        dst = self.root / "timeout-seal.age"

        def fake_timeout(cmd, *, stdin=None, stdout=None, stderr=None, check=False, timeout=None):
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout or 0)

        with mock.patch("hs_storage.vault.subprocess.run", side_effect=fake_timeout):
            with self.assertRaises(VaultError):
                self.v.seal(self.source, dst, self.recipient)

        self.assertFalse(dst.exists())
        self._assert_no_stage_files()

    def test_truncated_or_expanded_ciphertext_rejected_before_publish(self):
        dst = self.root / "bad-size.bin"
        short_cipher = self.root / "short.age"
        short_cipher.write_bytes(self.cipher.read_bytes()[:-32])
        with self.assertRaises(VaultError):
            self.v.restore(short_cipher, dst, self.key, self.receipt)
        self.assertFalse(dst.exists())
        self._assert_no_stage_files()

        long_cipher = self.root / "long.age"
        long_cipher.write_bytes(self.cipher.read_bytes() + b"\x00")
        with self.assertRaises(VaultError):
            self.v.restore(long_cipher, dst, self.key, self.receipt)
        self.assertFalse(dst.exists())
        self._assert_no_stage_files()

    def test_directory_rejected_as_source_and_destination(self):
        subdir = self.root / "subdir"
        subdir.mkdir()
        with self.assertRaises(VaultError):
            self.v.seal(subdir, self.root / "out.age", self.recipient)
        with self.assertRaises(VaultError):
            self.v.seal(self.source, subdir, self.recipient)
        with self.assertRaises(VaultError):
            self.v.restore(subdir, self.root / "out.bin", self.key, self.receipt)
        with self.assertRaises(VaultError):
            self.v.restore(self.cipher, subdir, self.key, self.receipt)
        self._assert_no_stage_files()

    # ------------------------------------------------------------------
    # Path safety
    # ------------------------------------------------------------------

    def test_parent_traversal_rejected(self):
        sub = self.root / "nested"
        sub.mkdir()
        with self.assertRaises(VaultError):
            self.v.seal(sub / ".." / "source.bin", self.root / "t1.age", self.recipient)
        with self.assertRaises(VaultError):
            self.v.seal(self.source, sub / ".." / "t2.age", self.recipient)
        with self.assertRaises(VaultError):
            self.v.restore(
                sub / ".." / "sealed.age",
                self.root / "t3.bin",
                self.key,
                self.receipt,
            )
        with self.assertRaises(VaultError):
            self.v.restore(
                self.cipher,
                self.root / "t4.bin",
                sub / ".." / "key",
                self.receipt,
            )
        with self.assertRaises(VaultError):
            AgeVault(sub / "..")
        self._assert_no_stage_files()

    def test_symlink_source_dest_parent_key_and_dangling_rejected(self):
        if os.name != "posix":
            self.skipTest("symlink semantics differ on non-POSIX")

        real_dir = self.root / "real_dir"
        real_dir.mkdir()
        link_dir = self.root / "link_dir"
        link_dir.symlink_to(real_dir)

        link_src = self.root / "link_src"
        link_src.symlink_to(self.source)

        link_key = self.root / "link_key"
        link_key.symlink_to(self.key)

        dangling_dst = self.root / "dangling_dst"
        dangling_dst.symlink_to(self.root / "nonexistent-target")

        with self.assertRaises(VaultError):
            self.v.seal(link_src, self.root / "s1.age", self.recipient)
        with self.assertRaises(VaultError):
            self.v.seal(self.source, link_dir / "s2.age", self.recipient)
        with self.assertRaises(VaultError):
            self.v.seal(self.source, dangling_dst, self.recipient)
        with self.assertRaises(VaultError):
            self.v.restore(self.cipher, self.root / "r1.bin", link_key, self.receipt)
        with self.assertRaises(VaultError):
            self.v.restore(self.cipher, link_dir / "r2.bin", self.key, self.receipt)
        self._assert_no_stage_files()
        self._assert_no_stage_files(real_dir)

    def test_relative_paths_work_without_traversal(self):
        cwd = os.getcwd()
        os.chdir(self.root)
        try:
            rel_cipher = Path("rel-sealed.age")
            rel_plain = Path("rel-restored.bin")
            rcpt = self.v.seal(Path("source.bin"), rel_cipher, self.recipient)
            self.assertEqual(rcpt, _receipt(rel_cipher))
            meta = self.v.restore(
                rel_cipher,
                rel_plain,
                Path("key"),
                rcpt,
                plaintext_sha256=self.payload_sha256,
            )
            self.assertEqual(meta["plaintext_sha256"], self.payload_sha256)
            self.assertEqual(rel_plain.read_bytes(), self.payload)
        finally:
            os.chdir(cwd)
        self._assert_no_stage_files()

    def test_special_characters_in_paths(self):
        special_dir = self.root / "dir with spaces; $(echo nope) 'q'"
        special_dir.mkdir()
        src = special_dir / "-leading-dash & unicode-\u00e9.bin"
        src.write_bytes(self.payload)
        dst_cipher = special_dir / "opaque (1) [2].age"
        dst_plain = special_dir / "restored 'file' ; true.bin"

        rcpt = self.v.seal(src, dst_cipher, self.recipient)
        self.assertEqual(rcpt, _receipt(dst_cipher))
        meta = self.v.restore(
            dst_cipher,
            dst_plain,
            self.key,
            rcpt,
            plaintext_sha256=self.payload_sha256,
        )
        self.assertEqual(meta["plaintext_bytes"], len(self.payload))
        self.assertEqual(dst_plain.read_bytes(), self.payload)
        self._assert_no_stage_files(special_dir)


if __name__ == "__main__":
    unittest.main()
