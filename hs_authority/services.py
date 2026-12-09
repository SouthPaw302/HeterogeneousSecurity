"""Separate spawn-based local processes. No public listener or real credentials."""
import multiprocessing as mp
import os
import socket
import socketserver
import sqlite3
import time
from hs_kernel.kernel import State,canonical,exact,request,require,Invalid
from hs_gateway.origin import apply as commit_effect
from hs_gateway.protocol import grant_envelope
from .protocol import LIMIT,encode,decode,vote,receipt
from .policy import build,check_bundle

def now(): return int(time.time())

def exchange(path,value):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect(path); sock.sendall(encode(value))
        with sock.makefile("rb") as f: return decode(f.readline(LIMIT+2))

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        try:
            value=decode(self.rfile.readline(LIMIT+2))
            out=self.server.process(value)
        except (Invalid,ValueError,TypeError,OverflowError,OSError,sqlite3.Error):
            out={"ok":False}
        try:self.wfile.write(encode(out))
        except OSError:pass

def serve(path,ready,stop,process):
    require(os.stat(os.path.dirname(path)).st_mode&0o077==0,"private_directory")
    with socketserver.UnixStreamServer(path,Handler) as server:
        os.chmod(path,0o600); server.process=process; server.timeout=0.1
        ready.set()
        while not stop.is_set():server.handle_request()

def authority_worker(path,ready,stop,authority,private,approved,decision):
    # Preapproved exact synthetic request provisioned by test parent. No generic signing API.
    binding=canonical(request(approved))
    def process(value):
        exact(value,"request")
        q=request(value["request"]); t=now()
        require(canonical(q)==binding and t<q["expires"],"not_preapproved")
        return {"ok":True,"vote":vote(q,authority,private,t,decision)}
    serve(path,ready,stop,process)

def origin_worker(path,ready,stop,keys,registry,authorities,receipt_key,receipt_public,db_path):
    policy=build(registry,authorities,receipt_public)
    def process(value):
        exact(value,"envelope votes grant")
        t=now()
        q,ev,domains=check_bundle(value["envelope"],value["votes"],registry,authorities,policy,db_path,t)
        # Independently evaluate actual signed evidence, not a gateway-supplied boolean.
        s=State(db_path,policy)
        try:
            with s.tx():
                epoch,clock,faults=s.snapshot()
                since=s.db.execute("SELECT epoch_since FROM state WHERE singleton=1").fetchone()[0]
                require(s.policy.evaluate(q,ev,faults,t,epoch,epoch_since=since)["allowed"],"origin_policy_denied")
        finally:s.close()
        # Phase 4 origin atomically rechecks epoch, reservation, fault status, and expiry.
        result=commit_effect({"request":q,"grant":value["grant"]},keys,db_path,policy,now())
        require(result=={"ok":True,"status":"synthetic_effect_committed","id":q["id"]},"commit_failed")
        return result|{"receipt":receipt(q,receipt_key,now(),domains)}
    serve(path,ready,stop,process)

class Process:
    def __init__(self,path,target,*args):
        self.path=path
        ctx=mp.get_context("spawn")
        self.ready=ctx.Event();self.stop=ctx.Event()
        self.proc=ctx.Process(target=target,args=(path,self.ready,self.stop,*args),daemon=True)
    def start(self):
        self.proc.start()
        if not self.ready.wait(8):
            self.close();raise RuntimeError("local_service_not_ready")
        return self
    def close(self):
        if self.proc.pid is not None:
            self.stop.set();self.proc.join(3)
            if self.proc.is_alive():self.proc.terminate();self.proc.join(3)
            if self.proc.is_alive():self.proc.kill();self.proc.join(3)
            self.proc.close()
        try:os.unlink(self.path)
        except FileNotFoundError:pass
