import http.client
import json
import threading
import unittest
from hs_console.server import Console
from hs_release.assessment import GATES

class ReadinessTests(unittest.TestCase):
    def setUp(self):
        row=dict(attempts=1,expected_denials=0,observed_denials=0,committed=1,unexpected=0,elapsed_ms=1)
        self.s=Console({'alpha':row,'beta':row})
        self.t=threading.Thread(target=self.s.serve_forever,kwargs={'poll_interval':.01},daemon=True)
        self.t.start();self.addCleanup(self.stop)
    def stop(self):
        self.s.shutdown();self.t.join(3);self.s.server_close()
    def get(self,path,token=None,method='GET'):
        h={} if token is None else {'Authorization':'Bearer '+token}
        c=http.client.HTTPConnection('127.0.0.1',self.s.server_port,timeout=3)
        try:
            c.request(method,path,headers=h);r=c.getresponse()
            return r.status,json.loads(r.read())
        finally:c.close()
    def test_readiness_is_tenant_scoped_and_all_gates_open(self):
        for t in ('alpha','beta'):
            code,body=self.get('/api/readiness',self.s.tokens[t])
            self.assertEqual(code,200);self.assertEqual(body['tenant'],t)
            self.assertEqual(len(body['gates']),len(GATES))
            self.assertTrue(all(g['status']=='open' for g in body['gates']))
            for k in ('independent_assessment','commercial_ready','deployment_authorized','policy_mutation'):
                self.assertIs(body[k],False)
    def test_no_unauthenticated_or_mutating_access(self):
        self.assertEqual(self.get('/api/readiness')[0],401)
        self.assertEqual(self.get('/api/readiness?tenant=beta',self.s.tokens['alpha'])[0],404)
        self.assertEqual(self.get('/api/readiness',self.s.tokens['alpha'],'POST')[0],405)
