"""Run finite synthetic release checks; no network except owned loopback."""
import json
import os
import platform
import subprocess
from importlib.metadata import version
from hs_console.pilot import exercise
from hs_fabric.qualification import experiment
from hs_release.assessment import report

def main():
    revision = os.environ.get('GITHUB_SHA')
    if revision is None:
        revision = subprocess.check_output(['git','rev-parse','HEAD'],text=True,timeout=5).strip()
    rows, drills = exercise()
    portability = experiment(revision)
    result = report(revision,rows,drills,portability)
    result['environment'] = dict(python=platform.python_version(), packages={
        name:version(name) for name in ('cryptography','cffi','pycparser','pycryptodome')})
    result['evidence'] = dict(tenants=rows,drills=drills,portability=portability)
    print('PHASE11_ASSESSMENT '+json.dumps(result,sort_keys=True),flush=True)
    if not result['internal_checks_pass']:
        raise SystemExit(1)

if __name__=='__main__': main()
