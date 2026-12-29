"""Native atomic no-replace kernel path: disposable, no real owner material."""
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from pathlib import Path
from unittest.mock import patch
from hs_storage.vault import _publish, _rename_noreplace, VaultError

class AndroidPublicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
    def test_cross_dir_atomic_publish(self):
        d=self.root/"stage"; d.mkdir()
        s=d/"file"; s.write_bytes(b"synthetic")
        dst=self.root/"output"
        with patch.object(os,"link",None,create=True): _publish(s,dst)
        self.assertEqual(dst.read_bytes(),b"synthetic")
        self.assertFalse(s.exists())

    def test_existing_destination_never_replaced(self):
        s=self.root/"stage"; s.write_bytes(b"new")
        dst=self.root/"output"; dst.write_bytes(b"old")
        with patch.object(os,"link",None,create=True):
            with self.assertRaises(FileExistsError): _publish(s,dst)
        self.assertEqual(dst.read_bytes(),b"old")
        self.assertEqual(s.read_bytes(),b"new")

    def test_link_destination_never_followed(self):
        s=self.root/"stage"; s.write_bytes(b"new")
        target=self.root/"target"; target.write_bytes(b"old")
        dst=self.root/"link"; dst.symlink_to(target)
        with self.assertRaises(FileExistsError): _rename_noreplace(s,dst)
        self.assertEqual(target.read_bytes(),b"old")
        self.assertTrue(dst.is_symlink())
        self.assertTrue(s.exists())

    def test_competing_publishers_exactly_one_wins(self):
        a,b=self.root/"a",self.root/"b"
        a.write_bytes(b"a"); b.write_bytes(b"b")
        dst=self.root/"output"
        barrier=Barrier(2)
        def publish(src):
            barrier.wait(timeout=5)
            try: _rename_noreplace(src,dst); return src.name
            except FileExistsError: return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(publish,(a,b)))
        winners=[v for v in outcomes if v is not None]
        self.assertEqual(len(winners),1)
        self.assertEqual(dst.read_bytes(),winners[0].encode("ascii"))
        self.assertEqual(sum(p.exists() for p in (a,b)),1)

    def test_missing_primitive_fails_closed(self):
        s=self.root/"stage"; s.write_bytes(b"new")
        dst=self.root/"output"
        with patch("ctypes.CDLL",return_value=object()):
            with self.assertRaises(VaultError): _rename_noreplace(s,dst)
        self.assertFalse(dst.exists())
        self.assertEqual(s.read_bytes(),b"new")

if __name__=="__main__": unittest.main()
