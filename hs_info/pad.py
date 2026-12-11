"""Ephemeral one-time material accounting experiment, NOT production encryption.

The OS CSPRNG supplies synthetic material. No unconditional entropy claim.
No persistent pad import/resume interface or network channel.
"""
import hmac
import os
import secrets
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from Crypto.Util.strxor import strxor
from hs_kernel.kernel import Invalid,require,canonical,exact,ident

MAX_POOL=65536
MAX_MESSAGE=1024
AUTH_BYTES=32

class PadSession:
    def __init__(self,path,tenant,direction,capacity):
        ident(tenant);require(direction in ("outbound","inbound"),"direction")
        require(type(capacity) is int and AUTH_BYTES<capacity<=MAX_POOL,"capacity")
        self.path=Path(path); self.tenant=tenant;self.direction=direction
        self.session=secrets.token_hex(16);self.capacity=capacity;self.pid=os.getpid()
        self.lock=threading.RLock();self.dead=False;self.cursor=0;self.revision=0
        self.pending={};self.material=bytearray()
        # Exclusive creation prevents any reuse/resume of a previous ledger.
        require(self.path.parent.stat().st_mode & 0o077==0,"private_directory")
        try: fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        except OSError as e: raise Invalid("fresh_ledger_required") from e
        os.close(fd)
        try:
            with closing(sqlite3.connect(self.path,isolation_level=None)) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("CREATE TABLE state(id INTEGER PRIMARY KEY CHECK(id=1),session TEXT,capacity INTEGER,cursor INTEGER,revision INTEGER)")
                db.execute("CREATE TABLE allocations(start INTEGER PRIMARY KEY,length INTEGER,status TEXT)")
                db.execute("INSERT INTO state VALUES(1,?,?,0,0)",(self.session,capacity))
            self.material=bytearray(secrets.token_bytes(capacity))
        except BaseException:
            self.dead=True
            raise
    def __copy__(self): raise Invalid("session_not_copyable")
    def __deepcopy__(self,memo): raise Invalid("session_not_copyable")
    def __reduce_ex__(self,protocol): raise Invalid("session_not_serializable")
    def _live(self):
        require(not self.dead and os.getpid()==self.pid,"session_unavailable")
    def _erase(self,start,length):
        # Best effort on mutable buffer only. Copies, swapping, media not covered.
        self.material[start:start+length]=bytes(length)
    def close(self):
        with self.lock:
            self.dead=True
            self._erase(0,len(self.material));self.pending.clear()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def _transition(self,start,length,status):
        self._live()
        new_cursor=self.cursor+(length if status=="reserved" else 0)
        try:
            # No implicit recreation of a lost database.
            with closing(sqlite3.connect(self.path.resolve().as_uri()+"?mode=rw",uri=True,isolation_level=None,timeout=2)) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                expected=(self.session,self.capacity,self.cursor,self.revision)
                require(db.execute("SELECT session,capacity,cursor,revision FROM state WHERE id=1").fetchone()==expected,"ledger_divergence")
                if status=="reserved":
                    db.execute("INSERT INTO allocations VALUES(?,?,'reserved')",(start,length))
                else:
                    cur=db.execute("UPDATE allocations SET status=? WHERE start=? AND length=? AND status='reserved'",(status,start,length))
                    require(cur.rowcount==1,"allocation_divergence")
                db.execute("UPDATE state SET cursor=?,revision=? WHERE id=1",(new_cursor,self.revision+1))
                db.execute("COMMIT")
            self.cursor=new_cursor;self.revision+=1
        except BaseException as e:
            # Ambiguous storage state destroys the entire session, never retries.
            self.close()
            if isinstance(e,(Invalid,sqlite3.Error,OSError)):raise Invalid("ledger_unavailable_or_diverged") from e
            raise
    def _reserve(self,length):
        self._live()
        require(type(length) is int and 1<=length<=MAX_MESSAGE,"message_length")
        total=length+AUTH_BYTES;start=self.cursor
        require(total<=self.capacity-start,"material_exhausted")
        self._transition(start,total,"reserved")
        self.pending[start]=length
        return start
    def _header(self,start,length):
        return dict(protocol="hs.phase7.pad-lab.v1",session=self.session,tenant=self.tenant,
                    direction=self.direction,start=start,length=length)
    def _tag(self,header,ciphertext,key):
        # Computational HMAC, separate consumed material, not unconditional authentication.
        return hmac.digest(key,canonical(header).encode("ascii")+b"\x00"+ciphertext,"sha256")
    def seal(self,message):
        with self.lock:
            require(type(message) is bytes,"message_type")
            start=self._reserve(len(message));n=len(message)
            try:
                ciphertext=strxor(message,bytes(self.material[start:start+n]))
                header=self._header(start,n)
                tag=self._tag(header,ciphertext,bytes(self.material[start+n:start+n+AUTH_BYTES]))
                return {"header":header,"ciphertext":ciphertext.hex(),"tag":tag.hex()}
            except BaseException:
                self.close();raise
    def abandon(self,length):
        """Reserve and permanently burn a range without exposing a packet."""
        with self.lock:
            start=self._reserve(length)
            self._transition(start,length+AUTH_BYTES,"abandoned")
            self.pending.pop(start);self._erase(start,length+AUTH_BYTES)
            return start
    def open_once(self,packet):
        with self.lock:
            self._live()
            exact(packet,"header ciphertext tag")
            header=packet["header"];exact(header,"protocol session tenant direction start length")
            require(header["session"]==self.session and header["tenant"]==self.tenant and header["direction"]==self.direction,"session_scope")
            start=header["start"]
            require(type(start) is int and start in self.pending,"unknown_or_consumed_range")
            n=self.pending[start]
            # Consume on FIRST attempt for this enrolled range, including bad tags.
            self._transition(start,n+AUTH_BYTES,"consumed")
            self.pending.pop(start)
            try:
                require(header==self._header(start,n),"header_binding")
                c,t=packet["ciphertext"],packet["tag"]
                require(type(c) is str and len(c)==2*n and type(t) is str and len(t)==64,"encoding_length")
                try: ciphertext=bytes.fromhex(c);tag=bytes.fromhex(t)
                except ValueError as e:raise Invalid("encoding") from e
                require(ciphertext.hex()==c and tag.hex()==t,"noncanonical_encoding")
                require(hmac.compare_digest(tag,self._tag(header,ciphertext,bytes(self.material[start+n:start+n+AUTH_BYTES]))),"authentication_failed")
                return strxor(ciphertext,bytes(self.material[start:start+n]))
            finally:self._erase(start,n+AUTH_BYTES)
    def stats(self):
        with self.lock:
            return {"capacity":self.capacity,"allocated":self.cursor,"remaining":self.capacity-self.cursor,
                    "revision":self.revision,"pending":len(self.pending),"closed":self.dead,
                    "entropy":"os_csprng_test_only","authentication":"hmac_sha256_computational"}
