"""Local HTTP gateway, no production listener, proxying or confidential payloads."""
import http.server
import sqlite3
from hs_kernel.kernel import State,Invalid,require
from .protocol import MAX_FRAME,decode,encode,validate_keys,grant_envelope
from .policy import observe,build
from .origin import send

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.0"
    def setup(self):
        super().setup()
        self.connection.settimeout(2)
    def log_message(self,*args): pass
    def answer(self,status,result):
        try:
            data=encode(result)
            self.send_response(status)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.send_header("Cache-Control","no-store")
            self.send_header("Connection","close")
            self.end_headers()
            self.wfile.write(data)
        except OSError: pass
        self.close_connection=True
    def do_POST(self):
        self.close_connection=True
        if self.path!="/v1/execute" or self.requestline not in ("POST /v1/execute HTTP/1.0","POST /v1/execute HTTP/1.1"):
            return self.answer(404,{"ok":False,"status":"route_denied"})
        try:
            require(self.headers.get_all("Host")==[f"127.0.0.1:{self.server.server_port}"],"host")
            require(not self.headers.get_all("Transfer-Encoding") and not self.headers.get_all("Expect"),"framing")
            require(not any(k.lower().startswith("x-forwarded-") or k.lower()=="forwarded" for k in self.headers.keys()),"proxy_headers")
            require(self.headers.get_all("Content-Type")==["application/json"],"content_type")
            lengths=self.headers.get_all("Content-Length") or []
            require(len(lengths)==1 and lengths[0].isascii() and lengths[0].isdigit() and len(lengths[0])<=5,"length")
            length=int(lengths[0])
            require(0<length<=MAX_FRAME,"body_budget")
            raw=self.rfile.read(length)
            require(len(raw)==length,"short_body")
            envelope=decode(raw)
            q,ev=self.server.observe_request(envelope,self.server.clock())
        except (Invalid,ValueError,TypeError,OverflowError,OSError):
            return self.answer(403,{"ok":False,"status":"request_denied"})
        try:
            s=State(self.server.db_path,self.server.policy)
            try: decision=s.reserve(q,ev,now=self.server.clock())
            finally: s.close()
            if not decision["allowed"]:
                return self.answer(403,{"ok":False,"status":"policy_denied"})
            # Reservation is burned on uncertain delivery; no automatic retry or downgrade.
            result=self.server.execute_reserved(q,envelope)
            return self.answer(200,result)
        except (Invalid,ValueError,TypeError,OverflowError,OSError,sqlite3.Error):
            return self.answer(503,{"ok":False,"status":"effect_unconfirmed"})
    def do_GET(self): self.answer(405,{"ok":False,"status":"method_denied"})
    def do_PUT(self): self.do_GET()
    def do_DELETE(self): self.do_GET()
    def do_OPTIONS(self): self.do_GET()

class Gateway(http.server.HTTPServer):
    """Intentionally single-threaded, bounded local proof, not an Internet server."""
    def execute_reserved(self,q,envelope):
        result=send(self.origin_path,grant_envelope(q,self.keys[q["tenant"]]["origin"]))
        require(result=={"ok":True,"status":"synthetic_effect_committed","id":q["id"]},"origin_denied")
        return result
    def observe_request(self,envelope,now):
        return observe(envelope,self.keys,now)
    def __init__(self,keys,db_path,origin_path,clock,policy=None):
        self.keys=validate_keys(keys); self.db_path=db_path; self.origin_path=origin_path
        self.clock=clock; self.policy=policy or build()
        State(db_path,self.policy).close()
        super().__init__(("127.0.0.1",0),Handler)
