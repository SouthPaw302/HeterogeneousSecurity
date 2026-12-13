"""Loopback-only, read-only synthetic pilot console. No customer onboarding."""
import hmac
import http.server
import json
import secrets
from pathlib import Path
from hs_release.assessment import GATES

TENANTS = ('alpha', 'beta')
FIELDS = ('attempts','expected_denials','observed_denials','committed','unexpected','elapsed_ms')
ROOT = Path(__file__).resolve().parent


def validate_snapshot(rows):
    if type(rows) is not dict or set(rows) != set(TENANTS):
        raise ValueError('tenant_scope')
    out = {}
    for tenant, row in rows.items():
        if type(row) is not dict or set(row) != set(FIELDS):
            raise ValueError('snapshot_fields')
        if any(type(v) is not int or not 0 <= v <= 10**9 for v in row.values()):
            raise ValueError('snapshot_value')
        if row['committed'] + row['observed_denials'] > row['attempts'] or any(row[k] > row['attempts'] for k in ('expected_denials','unexpected')):
            raise ValueError('snapshot_counts')
        out[tenant] = dict(row)
    return out


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'

    def setup(self):
        super().setup()
        self.connection.settimeout(2)

    def log_message(self, *args):
        pass

    def answer(self, code, data, mime='application/json'):
        if isinstance(data, dict):
            data = json.dumps(data, separators=(',',':')).encode('ascii')
        self.send_response(code)
        for name,value in {
            'Content-Type':mime, 'Content-Length':str(len(data)), 'Cache-Control':'no-store',
            'X-Content-Type-Options':'nosniff', 'Referrer-Policy':'no-referrer',
            'X-Frame-Options':'DENY', 'Connection':'close',
            'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        }.items():
            self.send_header(name,value)
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def do_GET(self):
        self.close_connection = True
        if self.headers.get_all('Host') != [f'127.0.0.1:{self.server.server_port}'] or self.headers.get_all('Origin') or any(k.lower().startswith('x-forwarded-') or k.lower()=='forwarded' for k in self.headers.keys()):
            return self.answer(403,{'error':'denied'})
        if self.headers.get_all('Transfer-Encoding') or self.headers.get_all('Expect') or self.headers.get_all('Content-Length'):
            return self.answer(400,{'error':'framing'})
        if self.path in ('/','/app.js','/style.css'):
            name,mime = {'/':('index.html','text/html; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8')}[self.path]
            return self.answer(200,(ROOT/name).read_bytes(),mime)
        if self.path not in ('/api/snapshot','/api/readiness'):
            return self.answer(404,{'error':'not_found'})
        headers = self.headers.get_all('Authorization') or []
        if len(headers)!=1 or not headers[0].startswith('Bearer ') or len(headers[0])!=71 or not headers[0].isascii():
            return self.answer(401,{'error':'unauthorized'})
        token = headers[0][7:]
        tenant = None
        for name,expected in self.server.tokens.items():
            if hmac.compare_digest(token,expected):
                tenant = name
        if tenant is None:
            return self.answer(401,{'error':'unauthorized'})
        if self.path == '/api/readiness':
            return self.answer(200,dict(tenant=tenant,scope='qualification_checklist',
                gates=[dict(id=k,requirement=v,status='open') for k,v in GATES],
                independent_assessment=False,commercial_ready=False,
                deployment_authorized=False,policy_mutation=False))
        return self.answer(200,dict(tenant=tenant,scope='synthetic_pilot',metrics=self.server.rows[tenant],production_ready=False,independent_authority=False,policy_mutation=False))

    def do_POST(self):
        self.answer(405,{'error':'read_only'})
    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = do_POST


class Console(http.server.HTTPServer):
    def __init__(self, rows):
        self.rows = validate_snapshot(rows)
        self.tokens = {t:secrets.token_hex(32) for t in TENANTS}
        super().__init__(('127.0.0.1',0),Handler)
