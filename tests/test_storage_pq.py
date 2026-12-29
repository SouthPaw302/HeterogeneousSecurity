"""Real official age integration with synthetic files; skip only if tool not supplied."""
import hashlib
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from hs_storage.vault import AgeVault,VaultError,_receipt
from hs_product.guard import algorithm,witness_private_key

class WitnessSeedTests(unittest.TestCase):
    def test_native_seed_roundtrip(self):
        for alg in ('ed25519','ml-dsa-44'):
            with self.subTest(alg=alg):
                key=algorithm(alg)[0].generate()
                other=witness_private_key(alg,key.private_bytes_raw())
                self.assertEqual(other.public_key().public_bytes_raw(),
                                 key.public_key().public_bytes_raw())
                key.public_key().verify(other.sign(b'fixture'),b'fixture')

    def test_malformed_seed_and_algorithm(self):
        for alg in ('ed25519','ml-dsa-44'):
            with self.assertRaises(ValueError):
                witness_private_key(alg,b'wrong')
        with self.assertRaises(ValueError):
            witness_private_key('unknown',bytes(32))


@unittest.skipUnless(os.getenv('HS_AGE_BIN'),'set HS_AGE_BIN to verified age v1.4.0 distribution')
class AgeStorageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bin=Path(os.environ['HS_AGE_BIN']).absolute()
        cls.v=AgeVault(cls.bin)

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='hs-storage-test-')
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.key,self.recipient=self.new_key('key',True)
        self.source=self.root/'source';self.source.write_bytes(b'nexus synthetic fixture\0' * 12000)
        self.cipher=self.root/'opaque-object'
        self.receipt=self.v.seal(self.source,self.cipher,self.recipient)

    def new_key(self,name,pq):
        path=self.root/name
        cmd=[str(self.bin/'age-keygen'),'-pq' if pq else '-pq=false','-o',str(path)]
        subprocess.run(cmd,check=True,capture_output=True)
        return path,subprocess.check_output([str(self.bin/'age-keygen'),'-y',str(path)]).decode().strip()

    def reject(self, callable_, dest=None):
        with self.assertRaises((VaultError,OSError)):
            callable_()
        if dest is not None:self.assertFalse(dest.exists())
        self.assertFalse(list(self.root.glob('.hs-stage-*')))

    def test_pq_roundtrip_and_official_interop(self):
        self.assertEqual(self.v.inspect(self.cipher)['stanza_types'],['mlkem768x25519'])
        self.assertNotIn(b'nexus synthetic fixture',self.cipher.read_bytes())
        dest=self.root/'restored'
        digest=hashlib.sha256(self.source.read_bytes()).hexdigest()
        result=self.v.restore(self.cipher,dest,self.key,self.receipt,plaintext_sha256=digest)
        self.assertEqual(dest.read_bytes(),self.source.read_bytes())
        self.assertEqual(result['plaintext_sha256'],digest)
        raw=subprocess.check_output([str(self.bin/'age'),'-d','-i',str(self.key),str(self.cipher)])
        self.assertEqual(raw,self.source.read_bytes())

    def test_wrong_key_no_plaintext(self):
        other,_=self.new_key('wrong',True); dest=self.root/'restored'
        self.reject(lambda:self.v.restore(self.cipher,dest,other,self.receipt),dest)

    def test_tamper_trusted_receipt_rejected(self):
        data=bytearray(self.cipher.read_bytes());data[-1]^=1;self.cipher.write_bytes(data)
        dest=self.root/'restored'
        self.reject(lambda:self.v.restore(self.cipher,dest,self.key,self.receipt),dest)

    def test_tamper_recomputed_receipt_aead_rejected(self):
        data=bytearray(self.cipher.read_bytes());data[-1]^=1;self.cipher.write_bytes(data)
        dest=self.root/'restored'
        self.reject(lambda:self.v.restore(self.cipher,dest,self.key,_receipt(self.cipher)),dest)

    def test_truncation_rejected_even_rehashed(self):
        self.cipher.write_bytes(self.cipher.read_bytes()[:-16]);dest=self.root/'restored'
        self.reject(lambda:self.v.restore(self.cipher,dest,self.key,_receipt(self.cipher)),dest)

    def test_legacy_rejected(self):
        legacy,recipient=self.new_key('legacy',False); dest=self.root/'legacy-cipher'
        self.reject(lambda:self.v.seal(self.source,dest,recipient),dest)
        subprocess.run([str(self.bin/'age'),'-r',recipient,'-o',str(dest),str(self.source)],
                       check=True,capture_output=True)
        with self.assertRaises(VaultError):self.v.inspect(dest)
        restored=self.root/'restored'
        self.reject(lambda:self.v.restore(dest,restored,self.key,_receipt(dest)),restored)
        self.reject(lambda:self.v.restore(self.cipher,restored,legacy,self.receipt),restored)

    def test_no_overwrite(self):
        old=self.cipher.read_bytes()
        self.reject(lambda:self.v.seal(self.source,self.cipher,self.recipient))
        self.assertEqual(self.cipher.read_bytes(),old)
        self.reject(lambda:self.v.restore(self.cipher,self.source,self.key,self.receipt))
        self.assertTrue(self.source.read_bytes().startswith(b'nexus'))

    def test_wrong_receipt_schema_size_and_digest(self):
        for bad in ({},self.receipt|{'ciphertext_bytes':True},
                    self.receipt|{'algorithm':'x25519'},
                    self.receipt|{'ciphertext_sha256':'0'*64},
                    self.receipt|{'ciphertext_bytes':1}):
            dest=self.root/'restored'
            self.reject(lambda:self.v.restore(self.cipher,dest,self.key,bad),dest)
        self.reject(lambda:self.v.restore(self.cipher,dest,self.key,self.receipt,
                                         plaintext_sha256='0'*64),dest)

    def test_symlink_and_malformed_recipient(self):
        for value in (self.recipient+'\n',self.recipient+','+self.recipient,''):
            self.reject(lambda:self.v.seal(self.source,self.root/'other',value),self.root/'other')
        if os.name=='posix':
            link=self.root/'link';link.symlink_to(self.source)
            self.reject(lambda:self.v.seal(link,self.root/'other',self.recipient),self.root/'other')
            self.key.chmod(0o644)
            self.reject(lambda:self.v.restore(self.cipher,self.root/'other',self.key,self.receipt),self.root/'other')
