"""Distributed synthetic experiment with full-denominator evidence reconciliation."""
import argparse
import hashlib
import json
import os
import re
import time
from pathlib import Path
from hs_kernel.kernel import Policy, canonical
from .model import FAULTS, OPERATIONS, SHARDS, NOW, build, faults, request, observations
from .oracle import expected

LIMIT=1<<len(FAULTS)
SCHEMA="hs.lab.shard.v1"

def check(ok,reason):
    if not ok: raise ValueError(reason)

def revision():
    return os.environ.get("GITHUB_SHA","local")

def digest(value):
    # Transport checksum only, not independently authenticated evidence.
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()

def keys_for(index):
    check(type(index) is int and 0<=index<SHARDS,"invalid_shard")
    return [(mask,op) for mask in range(index,LIMIT,SHARDS) for op in OPERATIONS]

def run_shard(index,rev):
    raw=build(); p=Policy(raw); control=Policy(build(True))
    rows=[]
    start=time.perf_counter_ns()
    for mask,op in keys_for(index):
        q=request(op,mask); ev=observations(raw,q); failed=faults(mask)
        h=p.evaluate(q,ev,failed,NOW,0)
        b=control.evaluate(q,ev,failed,NOW,0)
        rows.append(dict(mask=mask,operation=op,heterogeneous=h["allowed"],baseline=b["allowed"],
                         reason=h["reason"],unmet=h["unmet"]))
    return dict(schema=SCHEMA,revision=rev,shard=index,shards=SHARDS,
                rows=rows,rows_sha256=digest(rows),elapsed_ns=time.perf_counter_ns()-start)

def reconcile(shards,rev):
    check(type(shards) is list and len(shards)==SHARDS,"missing_or_extra_shards")
    seen=set(); rows={}; worker_elapsed=[]
    for s in shards:
        check(type(s) is dict and set(s)=={"schema","revision","shard","shards","rows","rows_sha256","elapsed_ns"},"shard_schema")
        check(s["schema"]==SCHEMA and s["revision"]==rev and s["shards"]==SHARDS,"foreign_revision_or_schema")
        index=s["shard"]
        expected_keys=set(keys_for(index))
        check(index not in seen,"duplicate_shard"); seen.add(index)
        check(type(s["elapsed_ns"]) is int and s["elapsed_ns"]>=0,"invalid_elapsed")
        worker_elapsed.append(s["elapsed_ns"])
        check(type(s["rows"]) is list and len(s["rows"])==len(expected_keys),"incomplete_shard")
        check(digest(s["rows"])==s["rows_sha256"],"checksum_mismatch")
        local=set()
        for row in s["rows"]:
            check(type(row) is dict and set(row)=={"mask","operation","heterogeneous","baseline","reason","unmet"},"row_schema")
            check(type(row["mask"]) is int and type(row["operation"]) is str,"row_key_type")
            key=(row["mask"],row["operation"])
            check(key in expected_keys and key not in local and key not in rows,"duplicate_or_foreign_case")
            check(type(row["heterogeneous"]) is bool and type(row["baseline"]) is bool,"non_boolean_decision")
            check(row["reason"]==("policy_satisfied" if row["heterogeneous"] else "required_property_unavailable"),"unexpected_reason")
            check(type(row["unmet"]) is list and all(type(x) is str for x in row["unmet"]) and bool(row["unmet"])!=row["heterogeneous"],"inconsistent_reason")
            local.add(key); rows[key]=row
        check(local==expected_keys,"missing_cases")
    check(seen==set(range(SHARDS)) and len(rows)==LIMIT*len(OPERATIONS),"coverage_failure")
    result=dict(scope="synthetic declared dependency loss",revision=rev,shards=len(seen),
                fault_combinations=LIMIT, cases=len(rows),by_operation={},by_fault_count={},
                worker_elapsed_ns=worker_elapsed,heterogeneous_allowed=0,baseline_allowed=0,
                false_allows=0,false_denies=0,baseline_mismatches=0)
    for (mask,op),row in sorted(rows.items()):
        h,b=row["heterogeneous"],row["baseline"]
        eh,eb=expected(mask,op),expected(mask,op,True)
        result["heterogeneous_allowed"]+=h; result["baseline_allowed"]+=b
        result["false_allows"]+=h and not eh
        result["false_denies"]+=eh and not h
        result["baseline_mismatches"]+=b!=eb
        for name,key in (("by_operation",op),("by_fault_count",str(mask.bit_count()))):
            bucket=result[name].setdefault(key,dict(cases=0,heterogeneous_allowed=0,baseline_allowed=0))
            bucket["cases"]+=1; bucket["heterogeneous_allowed"]+=h; bucket["baseline_allowed"]+=b
    # Stronger than comparing aggregate totals: check monotone loss of authority for each case.
    violations=0
    for (mask,op),row in rows.items():
        if not row["heterogeneous"]:
            violations+=sum(rows[(mask | (1<<i),op)]["heterogeneous"]
                            for i in range(len(FAULTS)) if not mask & (1<<i))
    result["monotonicity_violations"]=violations
    result["accepted"]=not any(result[k] for k in ("false_allows","false_denies","baseline_mismatches","monotonicity_violations"))
    return result

def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="command",required=True)
    shard=sub.add_parser("shard"); shard.add_argument("--index",type=int,required=True); shard.add_argument("--out",type=Path,required=True)
    merge=sub.add_parser("reconcile"); merge.add_argument("--input",type=Path,required=True); merge.add_argument("--out",type=Path,required=True)
    args=p.parse_args()
    if args.command=="shard":
        result=run_shard(args.index,revision())
        args.out.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({k:v for k,v in result.items() if k!="rows"}))
    else:
        paths=sorted(args.input.rglob("shard-*.json"))
        check(len(paths)==SHARDS,"artifact_count")
        for path in paths: check(path.stat().st_size<8_000_000,"artifact_budget")
        result=reconcile([json.loads(path.read_text()) for path in paths],revision())
        args.out.write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps(result,indent=2))
        if not result["accepted"]: raise SystemExit(1)

if __name__=="__main__": main()
