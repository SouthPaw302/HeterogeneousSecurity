"""Operator-invoked, fixed isolated pilot; no public listener or external targets."""
import argparse
import json
import tempfile
import time
from pathlib import Path
from hs_gateway.demo import serving, post
from hs_gateway.gateway import Gateway
from hs_gateway.origin import Origin
from hs_gateway.policy import build
from hs_gateway.protocol import credentials, make_request, client_envelope
from hs_kernel.kernel import State, require
from hs_lab.targeted import lifecycle
from hs_console.server import Console, validate_snapshot


def exercise():
    keys = credentials()
    policy = build()
    now = 1000
    clock = lambda: now
    rows = {t:dict(attempts=0, expected_denials=0, observed_denials=0,
                   committed=0, unexpected=0, elapsed_ms=0) for t in keys}
    def envelope(t, epoch):
        q = make_request(t,epoch,clock())
        return client_envelope(q,keys[t]['endpoint'],keys[t]['approval'])
    def check(g,t,e,expected):
        begin = time.monotonic_ns()
        status, body = post(g.server_port,e)
        m=rows[t]; m['attempts']+=1; m['elapsed_ms']+=(time.monotonic_ns()-begin)//1000000
        m['expected_denials']+=int(expected==403)
        m['observed_denials']+=int(status==403)
        good=status==200 and body.get('status')=='synthetic_effect_committed'
        m['committed']+=int(good)
        m['unexpected']+=int(status!=expected or (expected==200 and not good))
    with tempfile.TemporaryDirectory(prefix='hs-pilot-') as d:
        db=Path(d)/'state.sqlite'; sock=str(Path(d)/'origin.sock')
        with serving(Origin(sock,keys,db,policy,clock)), serving(Gateway(keys,db,sock,clock,policy)) as g:
            a=envelope('alpha',0); b=envelope('beta',0)
            check(g,'alpha',a,200);check(g,'beta',b,200)
            check(g,'alpha',a,403);check(g,'beta',b,403)
            check(g,'alpha',envelope('alpha',0)|{'approval':'0'*64},403)
            # Correct alpha proofs cannot be reused for beta.
            cross=envelope('alpha',0);cross['request']['tenant']='beta'
            check(g,'beta',cross,403)
            old=envelope('beta',0)
            now+=1
            s=State(db,policy)
            try: require(s.quarantine('endpoint_alpha',now=now)==1,'epoch')
            finally: s.close()
            check(g,'alpha',envelope('alpha',1),403)
            check(g,'beta',old,403)
            check(g,'beta',envelope('beta',1),200)
        # Restart both local services using existing state; no silent reset.
        now+=1
        with serving(Origin(sock,keys,db,policy,clock)), serving(Gateway(keys,db,sock,clock,policy)) as g:
            check(g,'alpha',envelope('alpha',1),403)
            check(g,'beta',envelope('beta',1),200)
            s=State(db,policy)
            try:
                require(s.snapshot()[0]==1 and 'endpoint_alpha' in s.snapshot()[2],'restart_state')
                effects=dict(s.db.execute('SELECT tenant,COUNT(*) FROM effects GROUP BY tenant'))
                require(effects=={t:m['committed'] for t,m in rows.items()},'effect_reconciliation')
            finally: s.close()
    # Existing separately scoped recovery lifecycle fixture; never release a
    # compromised endpoint through the customer console.
    drills=lifecycle()
    require(all(r['pass_'] for r in drills),'recovery_drill')
    require(all(m['unexpected']==0 for m in rows.values()),'pilot_outcome')
    return validate_snapshot(rows),dict(recovery_checks=len(drills),recovery_passed=sum(r['pass_'] for r in drills))


def main():
    p=argparse.ArgumentParser(description='Synthetic local security pilot')
    p.add_argument('--serve',action='store_true',help='open read-only loopback console')
    args=p.parse_args()
    rows,drills=exercise()
    print(json.dumps(dict(scope='synthetic_loopback',tenants=rows,drills=drills),sort_keys=True),flush=True)
    if args.serve:
        server=Console(rows)
        print(f'Local console: http://127.0.0.1:{server.server_port}/',flush=True)
        print('Ephemeral local access tokens (do not publish):',flush=True)
        for tenant, token in server.tokens.items(): print(tenant,token,flush=True)
        try: server.serve_forever()
        except KeyboardInterrupt: pass
        finally: server.server_close()

if __name__=='__main__': main()
