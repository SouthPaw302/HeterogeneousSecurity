"""Offline cross-runtime qualification and explicit trust-domain accounting."""
import json
import re
import subprocess
from pathlib import Path
from hs_lab.oracle import expected

OPS = ('private_read','public_publish','admin_change')
MASKS = (0,1,2,3,4,8,12,16,32,64,65,128,256,384,512,1024,2048,4095)
CATEGORIES = ('provider','admin','runtime','source','crypto','custody','clock')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def exact(o, fields):
    require(type(o) is dict and set(o) == set(fields.split()), 'fields')


def identifier(s):
    require(type(s) is str and re.fullmatch('[A-Za-z0-9_-]{1,128}',s) is not None,'identity')
    return s


def make_plan(run, revision):
    return validate_plan(dict(run=run, revision=revision, tasks=[
        dict(id=f'{m}-{i}',mask=m,operation=op)
        for m in MASKS for i,op in enumerate(OPS)]))


def validate_plan(p):
    exact(p,'run revision tasks')
    identifier(p['run'])
    require(type(p['revision']) is str and re.fullmatch('[a-f0-9]{40}',p['revision']) is not None,'revision')
    require(type(p['tasks']) is list and 0<len(p['tasks'])<=64,'task_budget')
    seen=set()
    for t in p['tasks']:
        exact(t,'id mask operation')
        identifier(t['id'])
        require(t['id'] not in seen,'duplicate_task')
        seen.add(t['id'])
        require(type(t['mask']) is int and 0<=t['mask']<4096 and t['operation'] in OPS,'task')
    return p


def python_worker(p):
    validate_plan(p)
    return dict(run=p['run'],revision=p['revision'],results=[
        t|dict(allowed=expected(t['mask'],t['operation'])) for t in p['tasks']])


def node_worker(p):
    validate_plan(p)
    path=Path(__file__).with_name('portable_worker.mjs')
    proc=subprocess.run(['node',str(path)],input=json.dumps(p),text=True,
                        capture_output=True,timeout=10,check=True)
    require(len(proc.stdout)<=32768,'output_budget')
    return json.loads(proc.stdout)


def reconcile(p, artifacts):
    validate_plan(p)
    require(type(artifacts) is list and len(artifacts)<=2,'artifact_budget')
    tasks={t['id']:t for t in p['tasks']}
    accepted=set()
    rejected=set()
    for a in artifacts:
        exact(a,'run revision results')
        require((a['run'],a['revision'])==(p['run'],p['revision']),'artifact_binding')
        require(type(a['results']) is list and len(a['results'])<=len(tasks),'result_budget')
        seen=set()
        for r in a['results']:
            exact(r,'id mask operation allowed')
            key=identifier(r['id'])
            require(key in tasks and key not in seen,'foreign_or_duplicate')
            seen.add(key)
            require({k:r[k] for k in ('id','mask','operation')}==tasks[key] and type(r['mask']) is int and type(r['allowed']) is bool,'task_binding')
            if r['allowed']==expected(r['mask'],r['operation']):
                accepted.add(key)
            else:
                rejected.add(key)
    slots=[dict(id=k,status='rejected' if k in rejected else 'accepted' if k in accepted else 'missing') for k in tasks]
    return dict(planned=len(slots),accepted=sum(s['status']=='accepted' for s in slots),slots=slots,independent_authority=False)


def assess_domains(left,right):
    """Conservative eligibility only; configuration is not independent proof."""
    for row in (left,right):
        exact(row,' '.join(CATEGORIES))
        for v in row.values():
            require(v is None or (type(v) is str and 0<len(v)<=128),'domain')
    unknown=[k for k in CATEGORIES if left[k] is None or right[k] is None]
    shared=sorted(set(v for v in left.values() if v is not None)&set(v for v in right.values() if v is not None))
    return dict(unknown=unknown,shared=shared,eligible_for_review=not unknown and not shared,independent_authority=False)


def recovery_plan(original,outcome,new_run):
    validate_plan(original)
    require(new_run!=original['run'],'run_reuse')
    exact(outcome,'planned accepted slots independent_authority')
    require(outcome['planned']==len(original['tasks']) and len(outcome['slots'])==len(original['tasks']),'denominator')
    missing=set()
    for t,s in zip(original['tasks'],outcome['slots']):
        exact(s,'id status')
        require(t['id']==s['id'] and s['status'] in ('accepted','missing','rejected'),'slot_binding')
        if s['status']!='accepted': missing.add(t['id'])
    require(outcome['accepted']==len(original['tasks'])-len(missing),'denominator')
    if not missing: return None
    return validate_plan(dict(run=new_run,revision=original['revision'],tasks=[t for t in original['tasks'] if t['id'] in missing]))


def experiment(revision):
    p=make_plan('qualification',revision)
    a=python_worker(p); b=node_worker(p)
    require(a==b,'runtime_disagreement')
    normal=reconcile(p,[a,b])
    loss=reconcile(p,[])
    partial=reconcile(p,[a|{'results':a['results'][:27]}])
    retry=recovery_plan(p,partial,'qualification-recovery')
    recovered=reconcile(retry,[node_worker(retry)])
    return dict(normal=normal['accepted'],planned=normal['planned'],common_loss=loss['accepted'],partial=partial['accepted'],recovered=recovered['accepted'],recovery_planned=recovered['planned'],provider_independence=False)
