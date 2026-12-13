"""Offline installed-package inventory for review; not a vulnerability scan."""
import json
import re
from importlib.metadata import distribution
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
EXPECTED=('cryptography','cffi','pycparser','pycryptodome')

def inventory():
    pins={}
    for name in ('requirements-phase6.txt','requirements-phase7.txt'):
        for line in (ROOT/name).read_text().splitlines():
            if not line or line.startswith('-r '):continue
            match=re.fullmatch(r'([a-zA-Z0-9_-]+)==([a-zA-Z0-9_.-]+)',line)
            if not match:raise ValueError('unexpected_pin')
            k,v=match.groups()
            if k in pins:raise ValueError('duplicate_pin')
            pins[k]=v
    if set(pins)!=set(EXPECTED):raise ValueError('package_scope')
    rows=[]
    for name in sorted(pins):
        d=distribution(name)
        rows.append(dict(name=name,pinned=pins[name],installed=d.version,
                         matches=d.version==pins[name],license_expression=d.metadata.get('License-Expression'),
                         license_metadata=d.metadata.get('License'),file_count=len(d.files or [])))
    return dict(scope='installed_direct_inventory',packages=rows,
                pins_match=all(r['matches'] for r in rows),
                vulnerability_review='not_performed',license_clearance='not_performed',
                transitive_sbom='not_qualified')

def main():
    result=inventory()
    print('HS_PRODUCT_INVENTORY '+json.dumps(result,sort_keys=True),flush=True)
    if not result['pins_match']:raise SystemExit(1)
if __name__=='__main__':main()
