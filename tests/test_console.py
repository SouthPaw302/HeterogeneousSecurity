import http.client
import json
import threading
import unittest
from hs_console.server import Console,validate_snapshot


def sample(n):
    return dict(attempts=n,expected_denials=1,observed_denials=1,committed=n-1,unexpected=0,elapsed_ms=12)

class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.rows={'alpha':sample(3),'beta':sample(5)}
        self.s=Console(self.rows)
        self.t=threading.Thread(target=self.s.serve_forever,kwargs={'poll_interval':.01},daemon=True);self.t.start()
        self.addCleanup(self.stop)
    def stop(self):
        self.s.shutdown();self.t.join(3);self.s.server_close()
    def request(self,path='/api/snapshot',token=None,method='GET',headers=None):
        h=dict(headers or {})
        if token is not None:h['Authorization']='Bearer '+token
        c=http.client.HTTPConnection('127.0.0.1',self.s.server_port,timeout=3)
        try:
            c.request(method,path,headers=h);r=c.getresponse();return r.status,r.read(),dict(r.getheaders())
        finally:c.close()
    def test_tenant_isolation(self):
        for t in ('alpha','beta'):
            code,raw,_=self.request(token=self.s.tokens[t]);a=json.loads(raw)
            self.assertEqual(code,200);self.assertEqual(a['tenant'],t);self.assertEqual(a['metrics'],self.rows[t]);self.assertFalse(a['production_ready']);self.assertFalse(a['policy_mutation'])
            self.assertNotIn(self.s.tokens[t].encode(),raw)
    def test_no_query_or_tenant_override(self):
        self.assertEqual(self.request('/api/snapshot?tenant=beta',self.s.tokens['alpha'])[0],404)
        self.assertEqual(self.request('/api/beta',self.s.tokens['alpha'])[0],404)
    def test_unauthenticated(self):
        for token in (None,'x'*64,'0'*64,'é'*64):
            self.assertEqual(self.request(token=token)[0],401)
    def test_host_origin_proxy_rejection(self):
        for headers in ({'Host':'evil.example'},{'Origin':'https://example.com'},{'X-Forwarded-Host':'127.0.0.1'}):
            self.assertEqual(self.request(token=self.s.tokens['alpha'],headers=headers)[0],403)
    def test_read_only(self):
        for method in ('POST','PUT','PATCH','DELETE','OPTIONS'):
            self.assertEqual(self.request(token=self.s.tokens['alpha'],method=method)[0],405)
    def test_static_and_headers(self):
        for p in ('/','/app.js','/style.css'):
            code,body,h=self.request(p);self.assertEqual(code,200);self.assertEqual(h['Cache-Control'],'no-store');self.assertIn("frame-ancestors 'none'",h['Content-Security-Policy']);self.assertTrue(body)
    def test_snapshot_validation_and_copy(self):
        self.rows['alpha']['committed']=0
        self.assertEqual(json.loads(self.request(token=self.s.tokens['alpha'])[1])['metrics']['committed'],2)
        with self.assertRaises(ValueError):validate_snapshot({'alpha':sample(3)})
        with self.assertRaises(ValueError):validate_snapshot({'alpha':sample(3)|{'secret':'bad'},'beta':sample(5)})
