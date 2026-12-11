"""Bounded execution and independent formula checks, not trust delegation."""
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from hs_fabric.contract import job, result, MAX_JOBS, MAX_WORKERS
from hs_fabric.worker import execute
from hs_lab.oracle import expected
from hs_kernel.kernel import exact, require, ident, ids, Invalid

ROOT = Path(__file__).resolve().parents[1]
# This registry is trusted configuration, not supplied by workers.
# Local process and subprocess share host, code, runtime and administration.
LOCAL = [
    dict(id="inline", provider="local", adapter="inline",
         domains=["host", "admin", "source", "python"]),
    dict(id="child", provider="local", adapter="subprocess",
         domains=["host", "admin", "source", "python"]),
]

def registry(rows):
    require(type(rows) is list and 0 < len(rows) <= MAX_WORKERS, "worker_budget")
    out = {}
    for row in rows:
        exact(row, "id provider adapter domains")
        key = ident(row["id"])
        require(key not in out, "duplicate_worker")
        ident(row["provider"])
        require(row["adapter"] in ("inline", "subprocess"), "adapter")
        domains = ids(row["domains"], 32)
        require(bool(domains), "unknown_domains")
        out[key] = row | {"domains": frozenset(domains)}
    return out

def plan(jobs, workers, *, budget=MAX_JOBS):
    require(type(budget) is int and 1 <= budget <= MAX_JOBS, "job_budget")
    require(type(jobs) is list and 0 < len(jobs) <= MAX_JOBS, "job_count")
    out = [job(j) for j in jobs]
    require(len({j["id"] for j in out}) == len(out), "duplicate_job")
    require(len({(j["run"], j["revision"]) for j in out}) == 1, "mixed_run")
    require(all(j["worker"] in workers for j in out), "unknown_worker")
    return out[:budget], out[budget:]

def subprocess_execute(j, timeout):
    # Fixed module, no user command or arbitrary environment inheritance.
    env = {"PATH": os.defpath, "PYTHONIOENCODING": "utf-8"}
    p = subprocess.run([sys.executable, "-m", "hs_fabric.worker"],
                       cwd=ROOT, env=env, input=json.dumps(j), text=True,
                       capture_output=True, timeout=timeout, check=True)
    require(len(p.stdout) <= 4096, "output_budget")
    return result(json.loads(p.stdout))

def reconcile(jobs, replies, workers, *, deferred=(), failures=None):
    """Each original slot survives, even unavailable, rejected or deferred."""
    expected_jobs = {j["id"]: j for j in jobs}
    require(len(expected_jobs) == len(jobs), "duplicate_job")
    deferred_ids = {j["id"] for j in deferred}
    failures = {} if failures is None else failures
    require(not deferred_ids & set(failures), "conflicting_status")
    require((deferred_ids | set(failures)) <= expected_jobs.keys(), "foreign_status")
    observed = {}
    for raw in replies:
        r = result(raw)
        key = r["job"]["id"]
        require(key in expected_jobs and key not in observed, "foreign_or_duplicate_result")
        require(r["job"] == expected_jobs[key], "binding_mismatch")
        require(key not in deferred_ids and key not in failures, "conflicting_status")
        observed[key] = r
    slots = []
    for j in jobs:
        key = j["id"]
        r = observed.get(key)
        if key in deferred_ids:
            status = "deferred"
        elif key in failures:
            status = failures[key]
        elif r is None:
            status = "missing"
        elif r["allowed"] != expected(j["mask"], j["operation"]):
            status = "rejected"
        else:
            status = "accepted"
        slots.append(dict(id=key, worker=j["worker"], status=status))
    accepted_workers = {s["worker"] for s in slots if s["status"] == "accepted"}
    pairs = [(a,b) for a in sorted(accepted_workers) for b in sorted(accepted_workers)
             if a < b and not workers[a]["domains"] & workers[b]["domains"]]
    return dict(planned=len(slots), accepted=sum(s["status"] == "accepted" for s in slots),
                complete=all(s["status"] == "accepted" for s in slots),
                slots=slots, declared_disjoint_pairs=pairs,
                independent_authority=False, deployment_authorized=False)

def run(jobs, *, worker_rows=LOCAL, budget=MAX_JOBS, parallel=2,
        unavailable=(), timeout=5):
    require(type(parallel) is int and 1 <= parallel <= MAX_WORKERS, "parallel_budget")
    require(type(timeout) in (int,float) and 0 < timeout <= 10, "timeout_budget")
    workers = registry(worker_rows)
    admitted, deferred = plan(jobs, workers, budget=budget)
    unavailable = set(unavailable)
    require(unavailable <= {v["provider"] for v in workers.values()}, "unknown_provider")
    replies, failures = [], {}
    def dispatch(j):
        w = workers[j["worker"]]
        if w["provider"] in unavailable:
            return j["id"], None, "unavailable"
        started = time.monotonic()
        try:
            r = execute(j) if w["adapter"] == "inline" else subprocess_execute(j, timeout)
            if time.monotonic() - started > timeout:
                return j["id"], None, "timed_out"
            return j["id"], r, None
        except subprocess.TimeoutExpired:
            return j["id"], None, "timed_out"
        except (OSError, subprocess.CalledProcessError, ValueError):
            return j["id"], None, "failed"
    with ThreadPoolExecutor(max_workers=parallel) as pool:
        for key, reply, failure in pool.map(dispatch, admitted):
            if failure:
                failures[key] = failure
            else:
                replies.append(reply)
    return reconcile(admitted + deferred, replies, workers,
                     deferred=deferred, failures=failures)
