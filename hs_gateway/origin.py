"""Private Unix-domain origin; only a matching reserved grant may write a synthetic row."""
import itertools
import os
import socket
import socketserver
import sqlite3
from hs_kernel.kernel import State,canonical,request,exact,require,Invalid
from .protocol import MAX_FRAME,decode,encode,verify

def apply(raw,keys,db_path,policy,now,guard=None):
    exact(raw,"request grant")
    q=request(raw["request"])
    require(q["tenant"] in keys,"unknown_tenant")
    require(verify(keys[q["tenant"]],"origin",q,raw["grant"]),"invalid_origin_grant")
    s=State(db_path,policy)
    try:
        with s.tx():
            epoch,clock,faults=s.snapshot()
            require(clock<=now<q["expires"] and q["epoch"]==epoch,"stale_origin_grant")
            rule=policy.rules.get(policy.key(q))
            require(rule is not None and rule["effect"]=="reserve" and canonical(rule["params"])==canonical(q["params"]),"origin_rule")
            # Independent check of current declared dependency loss, not a new evidence source.
            disabled=policy.disabled(faults)
            for g in rule["requirements"]:
                live=sorted(set(g["members"])-disabled)
                require(any(all(not(policy.domains[a]&policy.domains[b]) for a,b in itertools.combinations(combo,2))
                            for combo in itertools.combinations(live,g["minimum"])),"origin_fault")
            row=s.db.execute("SELECT binding,epoch,nonce FROM reservations WHERE tenant=? AND id=?",(q["tenant"],q["id"])).fetchone()
            require(row==(canonical(q),epoch,q["nonce"]),"reservation_missing")
            if guard is not None:
                require(guard(q) is True,"origin_product_guard")
            s.db.execute("CREATE TABLE IF NOT EXISTS effects(tenant TEXT NOT NULL,id TEXT NOT NULL,nonce TEXT NOT NULL,value TEXT NOT NULL,PRIMARY KEY(tenant,id),UNIQUE(tenant,nonce))")
            s.db.execute("INSERT INTO effects VALUES(?,?,?,?)",(q["tenant"],q["id"],q["nonce"],q["params"]["value"]))
            s.db.execute("UPDATE state SET clock=? WHERE singleton=1",(now,))
        return {"ok":True,"status":"synthetic_effect_committed","id":q["id"]}
    finally: s.close()

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        try:
            line=self.rfile.readline(MAX_FRAME+2)
            require(line.endswith(b"\n") and len(line)<=MAX_FRAME+1,"invalid_frame")
            result=apply(decode(line[:-1]),self.server.keys,self.server.db_path,self.server.policy,self.server.clock())
        except (Invalid,ValueError,TypeError,OverflowError,OSError,sqlite3.Error):
            result={"ok":False,"status":"origin_denied"}
        try: self.wfile.write(encode(result)+b"\n")
        except OSError: pass

class Origin(socketserver.UnixStreamServer):
    def __init__(self,path,keys,db_path,policy,clock):
        # Parent is a private temporary directory, not a publicly writable shared path.
        require(os.stat(os.path.dirname(path)).st_mode & 0o077==0,"origin_directory_permissions")
        self.keys={tenant:roles['origin'] for tenant,roles in keys.items()}; self.db_path=db_path; self.policy=policy; self.clock=clock
        super().__init__(path,Handler)
        os.chmod(path,0o600)
        self.path=path
    def server_close(self):
        super().server_close()
        if hasattr(self,"path"):
            try: os.unlink(self.path)
            except FileNotFoundError: pass

def send(path,envelope):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
        sock.settimeout(2)
        sock.connect(path)
        sock.sendall(encode(envelope)+b"\n")
        with sock.makefile("rb") as stream:
            line=stream.readline(MAX_FRAME+2)
        require(line.endswith(b"\n") and len(line)<=MAX_FRAME+1,"origin_response_frame")
        result=decode(line[:-1])
        require(type(result) is dict,"origin_response")
        return result
