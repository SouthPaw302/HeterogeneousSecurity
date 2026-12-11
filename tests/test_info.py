import copy
import itertools
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from Crypto.Protocol.SecretSharing import Shamir
from hs_kernel.kernel import Invalid
from hs_info.pad import PadSession,AUTH_BYTES
from hs_info.vault import split,recover,material,CUSTODY
from hs_info.theory import otp_table,authentication_table,threshold_table

class PadTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="hs7-");self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"pad.db"
        self.s=PadSession(self.path,"alpha","outbound",512);self.addCleanup(self.s.close)
    def test_roundtrip_and_budget(self):
        packet=self.s.seal(b"hello")
        self.assertEqual(self.s.stats()["allocated"],5+AUTH_BYTES)
        self.assertEqual(self.s.open_once(packet),b"hello")
        self.assertEqual(self.s.stats()["pending"],0)
        with self.assertRaises(Invalid):self.s.open_once(packet)
    def test_distinct_disjoint_ranges(self):
        packets=[self.s.seal(b"x"*8) for _ in range(5)]
        self.assertEqual([p["header"]["start"] for p in packets],[0,40,80,120,160])
        for p in reversed(packets):self.assertEqual(self.s.open_once(p),b"x"*8)
    def test_exhaustion(self):
        p=self.s.seal(b"x"*480)
        self.assertEqual(self.s.stats()["remaining"],0)
        with self.assertRaises(Invalid):self.s.seal(b"x")
        self.assertEqual(self.s.open_once(p),b"x"*480)
    def test_failed_reservation_does_not_advance_cursor(self):
        before=self.s.stats()
        for message in (b"",b"x"*1025,b"x"*481):
            with self.assertRaises(Invalid):self.s.seal(message)
        self.assertEqual(self.s.stats(),before)
        self.assertEqual(self.s.open_once(self.s.seal(b"valid")),b"valid")
    def test_tampered_tag_burns_range(self):
        p=self.s.seal(b"abc")
        with self.assertRaises(Invalid):self.s.open_once(p|{"tag":"0"*64})
        with self.assertRaises(Invalid):self.s.open_once(p)
        self.assertEqual(self.s.stats()["allocated"],35)
    def test_tampered_ciphertext_burns_range(self):
        p=self.s.seal(b"abc");v=bytes.fromhex(p["ciphertext"])
        with self.assertRaises(Invalid):self.s.open_once(p|{"ciphertext":(bytes([v[0]^1])+v[1:]).hex()})
        with self.assertRaises(Invalid):self.s.open_once(p)
    def test_scope(self):
        p=self.s.seal(b"abc")
        for key,val in (("tenant","beta"),("direction","inbound"),("session","other")):
            with self.assertRaises(Invalid):self.s.open_once(p|{"header":p["header"]|{key:val}})
        self.assertEqual(self.s.open_once(p),b"abc")
    def test_abandoned_range_never_reused(self):
        self.assertEqual(self.s.abandon(20),0)
        p=self.s.seal(b"x");self.assertEqual(p["header"]["start"],52)
        self.assertEqual(self.s.open_once(p),b"x")
    def test_concurrent_allocations(self):
        with ThreadPoolExecutor(max_workers=4) as ex:
            packets=list(ex.map(lambda _:self.s.seal(b"abc"),range(12)))
        self.assertEqual(sorted(p["header"]["start"] for p in packets),list(range(0,420,35)))
        self.assertEqual(self.s.stats()["allocated"],420)
    def test_concurrent_receive(self):
        p=self.s.seal(b"abc")
        def attempt(_):
            try:return self.s.open_once(p)==b"abc"
            except Invalid:return False
        with ThreadPoolExecutor(max_workers=4) as ex:self.assertEqual(sum(ex.map(attempt,range(8))),1)
    def test_ledger_rollback_poison(self):
        backup=self.path.with_suffix(".old");shutil.copyfile(self.path,backup)
        p=self.s.seal(b"abc");os.replace(backup,self.path)
        with self.assertRaises(Invalid):self.s.open_once(p)
        self.assertTrue(self.s.stats()["closed"])
        with self.assertRaises(Invalid):self.s.seal(b"x")
    def test_ledger_missing_poison(self):
        self.path.unlink()
        with self.assertRaises(Invalid):self.s.seal(b"x")
        self.assertTrue(self.s.stats()["closed"])
    def test_crash_restart_no_resume(self):
        path=self.path.with_name("crashed.db")
        code="import os,sys; from hs_info.pad import PadSession; s=PadSession(sys.argv[1],'alpha','outbound',256); s.seal(b'crash'); os._exit(9)"
        r=subprocess.run([sys.executable,"-c",code,str(path)],timeout=10)
        self.assertEqual(r.returncode,9)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("SELECT cursor FROM state").fetchone()[0],37)
            self.assertEqual(db.execute("SELECT status FROM allocations").fetchone()[0],"reserved")
        with self.assertRaises(Invalid):PadSession(path,"alpha","outbound",256)
        with PadSession(self.path.with_name("fresh.db"),"alpha","outbound",256) as fresh:
            self.assertNotEqual(fresh.session,self.s.session)
            self.assertEqual(fresh.stats()["allocated"],0)
    def test_no_copy_or_resume(self):
        with self.assertRaises(Invalid):copy.copy(self.s)
        with self.assertRaises(Invalid):copy.deepcopy(self.s)
        with self.assertRaises(Invalid):PadSession(self.path,"alpha","outbound",512)
        self.s.close()
        with self.assertRaises(Invalid):self.s.seal(b"x")

class VaultTests(unittest.TestCase):
    def setUp(self):
        self.secret,self.key,self.bundle=material()
        self.p=split(self.secret,"alpha",self.bundle,self.key)
    def test_all_mathematical_triples(self):
        for combo in itertools.combinations(self.p,3):
            raw=[(p["body"]["index"],bytes.fromhex(p["body"]["share"])) for p in combo]
            self.assertEqual(Shamir.combine(raw),self.secret)
    def test_custody_threshold(self):
        good=bad=0
        for combo in itertools.combinations(self.p,3):
            if len({p["body"]["custody"] for p in combo})==3:
                self.assertEqual(recover(list(combo),"alpha",self.bundle,self.key),self.secret);good+=1
            else:
                with self.assertRaises(Invalid):recover(list(combo),"alpha",self.bundle,self.key)
                bad+=1
        self.assertEqual((good,bad),(7,3))
    def test_fewer_or_duplicate(self):
        for v in (self.p[:2],[self.p[0],self.p[0],self.p[2]],self.p):
            with self.assertRaises(Invalid):recover(v,"alpha",self.bundle,self.key)
    def test_corrupt_share_and_scope(self):
        combo=[self.p[i] for i in (0,2,3)]
        for tenant,bundle,key in (("beta",self.bundle,self.key),("alpha","other",self.key),("alpha",self.bundle,bytes(32))):
            with self.assertRaises(Invalid):recover(combo,tenant,bundle,key)
        bad=copy.deepcopy(combo);raw=bytes.fromhex(bad[0]["body"]["share"])
        bad[0]["body"]["share"]=(bytes([raw[0]^1])+raw[1:]).hex()
        with self.assertRaises(Invalid):recover(bad,"alpha",self.bundle,self.key)
        # Negative control: library interpolation alone may silently return wrong secret.
        self.assertNotEqual(Shamir.combine([(p["body"]["index"],bytes.fromhex(p["body"]["share"])) for p in bad]),self.secret)
    def test_malformed_share_tag_fails_closed(self):
        combo=[self.p[i] for i in (0,2,3)]
        for tag in ("é"*64,"!"*64,"A"*64,None):
            bad=copy.deepcopy(combo);bad[0]["tag"]=tag
            with self.assertRaises(Invalid):recover(bad,"alpha",self.bundle,self.key)
    def test_mixed_bundle(self):
        other=split(self.secret,"alpha","other",self.key)
        with self.assertRaises(Invalid):recover([self.p[0],self.p[2],other[3]],"alpha",self.bundle,self.key)

class TheoryTests(unittest.TestCase):
    def test_otp_exact(self):
        x=otp_table();self.assertTrue(x["accepted"]);self.assertEqual(x["pairs"],65536)
    def test_one_symbol_auth_exact(self):
        x=authentication_table();self.assertTrue(x["accepted"]);self.assertEqual(x["key_trials"],78608)
    def test_two_share_secrecy_exact(self):
        x=threshold_table();self.assertTrue(x["accepted"]);self.assertEqual(x["key_trials"],49130)
