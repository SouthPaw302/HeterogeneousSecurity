import http.client
from contextlib import closing
import os
import socket
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from hs_kernel.kernel import State
from hs_gateway.protocol import credentials,make_request,client_envelope,grant_envelope,encode,mac,MAX_FRAME
from hs_gateway.policy import build
from hs_gateway.gateway import Gateway
from hs_gateway.origin import Origin,send
from hs_gateway.demo import serving,post

class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="hs4-")
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"state.db"
        self.path=os.path.join(self.tmp.name,"origin.sock")
        self.keys=credentials()
        self.now=3000
        self.clock=lambda:self.now
        self.policy=build()
        self.g=Gateway(self.keys,self.db,self.path,self.clock,self.policy)
        self.o=Origin(self.path,self.keys,self.db,self.policy,self.clock)
        self.gctx=serving(self.g); self.gctx.__enter__()
        self.addCleanup(self.gctx.__exit__,None,None,None)
        self.octx=serving(self.o); self.octx.__enter__()
        self.origin_live=True
        self.addCleanup(self.stop_origin)
    def stop_origin(self):
        if self.origin_live:
            self.octx.__exit__(None,None,None); self.origin_live=False
    def envelope(self,tenant="alpha",epoch=0,**changes):
        q=make_request(tenant,epoch,self.now)|changes
        k=self.keys[tenant]
        return client_envelope(q,k["endpoint"],k["approval"])
    def call(self,env,**kw):
        return post(self.g.server_port,env,**kw)
    def count(self):
        with closing(sqlite3.connect(self.db)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='effects'").fetchone(): return 0
            return db.execute("SELECT count(*) FROM effects").fetchone()[0]
    def fault(self,node):
        s=State(self.db,self.policy)
        try: return s.quarantine(node,now=self.now,permanent=True)
        finally: s.close()
    def test_real_request(self):
        env=self.envelope()
        code,body=self.call(env)
        self.assertEqual((code,body["status"],self.count()),(200,"synthetic_effect_committed",1))
        self.assertEqual(body["id"],env["request"]["id"])
    def test_loopback_and_private_socket(self):
        self.assertEqual(self.g.server_address[0],"127.0.0.1")
        self.assertEqual(os.stat(self.path).st_mode & 0o777,0o600)
        self.assertEqual(os.stat(self.tmp.name).st_mode & 0o777,0o700)
    def test_replay_and_nonce_reuse(self):
        env=self.envelope()
        self.assertEqual(self.call(env)[0],200)
        self.assertEqual(self.call(env)[0],403)
        self.assertEqual(self.call(self.envelope(nonce=env["request"]["nonce"]))[0],403)
        self.assertEqual(self.count(),1)
    def test_endpoint_and_approval_both_required(self):
        env=self.envelope()
        for bad in (env|{"proof":"0"*64},env|{"approval":"0"*64},env|{"approval":env["proof"]},
                    {"request":env["request"],"proof":env["proof"]}):
            self.assertEqual(self.call(bad)[0],403)
        self.assertEqual(self.count(),0)
    def test_request_tampering(self):
        env=self.envelope()
        for change in ({"params":{"value":"other"}},{"actor":"admin"},{"nonce":"changed"},{"epoch":1},{"resource":"other"}):
            self.assertEqual(self.call(env|{"request":env["request"]|change})[0],403)
        self.assertEqual(self.call(self.envelope(params={"value":"other"}))[0],403)
        self.assertEqual(self.count(),0)
    def test_cross_tenant(self):
        env=self.envelope("alpha")
        q=env["request"]|{"tenant":"beta"}
        wrong=client_envelope(q,self.keys["alpha"]["endpoint"],self.keys["alpha"]["approval"])
        self.assertEqual(self.call(wrong)[0],403)
        self.assertEqual(self.call(self.envelope("beta"))[0],200)
        self.assertEqual(self.count(),1)
    def test_unknown_fields_and_evidence_injection(self):
        env=self.envelope()
        for bad in (env|{"verified":True},env|{"evidence":[]},env|{"faults":[]},env|{"request":env["request"]|{"requirements":[]}}):
            self.assertEqual(self.call(bad)[0],403)
        self.assertEqual(self.count(),0)
    def test_malformed_and_oversize(self):
        for raw in (b"{",b'{"request":{},"request":{}}',b'{"x":NaN}',b"x"*(MAX_FRAME+1),b"["*2000):
            self.assertEqual(self.call({},raw=raw)[0],403)
        self.assertEqual(self.count(),0)
    def test_route_host_and_headers(self):
        env=self.envelope()
        self.assertEqual(self.call(env,path="/v1/execute?x=1")[0],404)
        self.assertEqual(self.call(env,path="//v1/execute")[0],404)
        self.assertEqual(self.call(env,headers={"Host":"evil.invalid"})[0],403)
        self.assertEqual(self.call(env,headers={"X-Forwarded-For":"127.0.0.1"})[0],403)
        self.assertEqual(self.call(env,headers={"Content-Type":"text/plain"})[0],403)
        self.assertEqual(self.count(),0)
    def test_duplicate_length_and_transfer_encoding(self):
        def raw_http(headers):
            with socket.create_connection(("127.0.0.1",self.g.server_port),timeout=4) as s:
                s.sendall((f"POST /v1/execute HTTP/1.1\r\nHost: 127.0.0.1:{self.g.server_port}\r\nContent-Type: application/json\r\n"+headers+"\r\n").encode())
                return s.recv(1024)
        self.assertIn(b"403",raw_http("Content-Length: 2\r\nContent-Length: 2\r\n"))
        self.assertIn(b"403",raw_http("Transfer-Encoding: chunked\r\nContent-Length: 2\r\n"))
        self.assertEqual(self.count(),0)
    def test_expiry_and_epoch(self):
        for env in (self.envelope(expires=self.now),self.envelope(expires=self.now+31),self.envelope(epoch=1)):
            self.assertEqual(self.call(env)[0],403)
        self.assertEqual(self.count(),0)
    def test_origin_bypass_and_role_separation(self):
        env=self.envelope(); q=env["request"]
        self.assertFalse(send(self.path,env)["ok"])
        self.assertFalse(send(self.path,grant_envelope(q,self.keys["alpha"]["endpoint"]))["ok"])
        # Even a correctly MACed grant without a reservation cannot execute.
        self.assertFalse(send(self.path,grant_envelope(q,self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),0)
    def test_origin_replay(self):
        env=self.envelope(); q=env["request"]
        self.assertEqual(self.call(env)[0],200)
        self.assertFalse(send(self.path,grant_envelope(q,self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),1)
    def test_hash_loss_is_not_silent_downgrade(self):
        epoch=self.fault("hmac_sha256")
        self.assertEqual(self.call(self.envelope(epoch=epoch))[0],403)
        self.assertEqual(self.call(self.envelope("beta",epoch=epoch))[0],403)
        self.assertEqual(self.count(),0)
    def test_endpoint_quarantine_and_tenant_isolation(self):
        stale=self.envelope()
        epoch=self.fault("endpoint_alpha")
        self.assertEqual(self.call(stale)[0],403)
        self.assertEqual(self.call(self.envelope(epoch=epoch))[0],403)
        self.assertEqual(self.call(self.envelope("beta",epoch=epoch))[0],200)
        self.assertEqual(self.count(),1)
    def test_origin_down_burns_reservation(self):
        env=self.envelope()
        self.stop_origin()
        self.assertEqual(self.call(env)[0],503)
        self.assertEqual(self.call(env)[0],403)
        self.assertEqual(self.count(),0)
    def test_restart_replay_state(self):
        env=self.envelope(); self.assertEqual(self.call(env)[0],200)
        # Reopen the actual shared state DB; no replay survives a state-object restart.
        s=State(self.db,self.policy)
        try:
            self.assertEqual(s.db.execute("SELECT count(*) FROM reservations").fetchone()[0],1)
        finally: s.close()
        self.assertEqual(self.call(env)[0],403)
        self.assertEqual(self.count(),1)
    def test_concurrent_duplicate(self):
        env=self.envelope()
        with ThreadPoolExecutor(max_workers=4) as ex:
            codes=list(ex.map(lambda _:self.call(env)[0],range(4)))
        self.assertEqual(sorted(codes),[200,403,403,403])
        self.assertEqual(self.count(),1)
    def test_clock_loss_and_rollback(self):
        self.assertEqual(self.call(self.envelope())[0],200)
        self.now-=1
        self.assertEqual(self.call(self.envelope())[0],403)
        self.assertEqual(self.count(),1)
    def test_quarantine_between_reservation_and_effect(self):
        from hs_gateway.policy import observe
        env=self.envelope(); q,ev=observe(env,self.keys,self.now)
        s=State(self.db,self.policy)
        try:
            self.assertTrue(s.reserve(q,ev,now=self.now)["allowed"])
            s.quarantine("origin",now=self.now,permanent=True)
        finally: s.close()
        self.assertFalse(send(self.path,grant_envelope(q,self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),0)
    def test_lying_trusted_keys_remain_limitation(self):
        # Negative control: possession of both valid keys is indistinguishable from authorized use.
        env=self.envelope()
        self.assertEqual(self.call(env)[0],200)
        self.assertEqual(self.count(),1)

    def test_reserved_origin_requires_correct_grant(self):
        from hs_gateway.policy import observe
        env=self.envelope(); q,ev=observe(env,self.keys,self.now)
        s=State(self.db,self.policy)
        try: self.assertTrue(s.reserve(q,ev,now=self.now)["allowed"])
        finally: s.close()
        self.assertFalse(send(self.path,grant_envelope(q,self.keys["beta"]["origin"]))["ok"])
        self.assertFalse(send(self.path,grant_envelope(q|{"params":{"value":"different"}},self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),0)
        self.assertTrue(send(self.path,grant_envelope(q,self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),1)

    def test_origin_grant_expiry_after_reservation(self):
        from hs_gateway.policy import observe
        env=self.envelope(); q,ev=observe(env,self.keys,self.now)
        s=State(self.db,self.policy)
        try: self.assertTrue(s.reserve(q,ev,now=self.now)["allowed"])
        finally: s.close()
        self.now=q["expires"]
        self.assertFalse(send(self.path,grant_envelope(q,self.keys["alpha"]["origin"]))["ok"])
        self.assertEqual(self.count(),0)
