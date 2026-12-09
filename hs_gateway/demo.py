"""Start ephemeral loopback services and execute an actual HTTP request."""
import http.client
import json
import os
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from .gateway import Gateway
from .origin import Origin
from .policy import build
from .protocol import credentials,make_request,client_envelope,encode

@contextmanager
def serving(server):
    t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":0.01},daemon=True)
    t.start()
    try: yield server
    finally:
        server.shutdown(); t.join(3); server.server_close()

def post(port,envelope,*,path="/v1/execute",headers=None,raw=None):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=5)
    try:
        conn.request("POST",path,body=encode(envelope) if raw is None else raw,
                     headers={"Content-Type":"application/json"}|(headers or {}))
        response=conn.getresponse()
        return response.status,json.loads(response.read())
    finally: conn.close()

def main():
    keys=credentials(); clock=lambda:int(time.time()); policy=build()
    with tempfile.TemporaryDirectory(prefix="hs4-") as directory:
        db=Path(directory)/"state.db"; sock=os.path.join(directory,"origin.sock")
        gateway=Gateway(keys,db,sock,clock,policy)
        with serving(Origin(sock,keys,db,policy,clock)),serving(gateway):
            q=make_request("alpha",0,clock())
            env=client_envelope(q,keys["alpha"]["endpoint"],keys["alpha"]["approval"])
            good=post(gateway.server_port,env)
            replay=post(gateway.server_port,env)
            bad=post(gateway.server_port,env|{"approval":"0"*64})
            print(json.dumps({"scope":"ephemeral loopback synthetic operation","first":good,"replay":replay,"invalid_approval":bad},indent=2))
            if [good[0],replay[0],bad[0]]!=[200,403,403]: raise SystemExit(1)

if __name__=="__main__": main()
