"""One-batch resource-aware wave planning; no arbitrary jobs or privileges."""
from hs_kernel.kernel import exact, require, ident, number
from hs_fabric.coordinator import plan, registry
from hs_fabric.contract import MAX_WORKERS, MAX_JOBS
from hs_fabric.resources import capacity, MIB

# Explicit provisional estimates for the fixed reference workload, not measured
# maxima. CPU is milli-core capacity, memory/disk are bytes; time is seconds.
PROFILE = dict(cpu_millis=1000, ram_bytes=128*MIB, disk_bytes=16*MIB, seconds=5)
RESERVE = dict(cpu_millis=0, ram_bytes=256*MIB, disk_bytes=64*MIB)
FIELDS = ("cpu_millis","ram_bytes","disk_bytes")

def schedule(jobs, worker_rows, assignments, samples, *, now, deadline,
             parallel=MAX_WORKERS, budget=MAX_JOBS):
    number(now)
    number(deadline)
    require(0 < deadline-now <= 300, "lease_duration")
    require(type(parallel) is int and 1 <= parallel <= MAX_WORKERS, "parallel_budget")
    workers = registry(worker_rows)
    admitted, deferred = plan(jobs, workers, budget=budget)
    all_jobs = admitted + deferred
    run, revision = all_jobs[0]["run"], all_jobs[0]["revision"]
    require(type(assignments) is dict and set(assignments) == set(workers), "pool_scope")
    pools = {ident(p) for p in assignments.values()}
    require(type(samples) is list and len(samples) <= MAX_WORKERS, "sample_budget")
    observed = {}
    for raw in samples:
        row = capacity(raw)
        pool = row["pool"]
        require(pool in pools and pool not in observed, "sample_scope")
        require((row["run"],row["revision"]) == (run,revision), "sample_binding")
        require(row["measured"] <= now, "future_measurement")
        observed[pool] = row
    remaining = {}
    for pool in pools:
        row = observed.get(pool)
        if row and row["status"] == "measured" and now-row["measured"] <= 30:
            remaining[pool] = {k:max(0,row[k]-RESERVE[k]) for k in FIELDS}
    reasons = {j["id"]:"job_budget" for j in deferred}
    pending = []
    for j in admitted:
        pool = assignments[j["worker"]]
        if pool not in remaining:
            reasons[j["id"]] = "unverified_capacity"
        elif any(PROFILE[k] > remaining[pool][k] for k in FIELDS):
            reasons[j["id"]] = "insufficient_capacity"
        else:
            pending.append(j)
    waves = []
    max_waves = (deadline-now)//PROFILE["seconds"]
    while pending and len(waves) < max_waves:
        used = {p:{k:0 for k in FIELDS} for p in remaining}
        worker_ids = set()
        wave, later = [], []
        for j in pending:
            w = j["worker"]
            p = assignments[w]
            if len(wave) >= parallel or w in worker_ids or any(
                used[p][k]+PROFILE[k] > remaining[p][k] for k in FIELDS):
                later.append(j)
                continue
            wave.append(j)
            worker_ids.add(w)
            for k in FIELDS:
                used[p][k] += PROFILE[k]
        require(bool(wave), "scheduler_no_progress")
        waves.append([j["id"] for j in wave])
        pending = later
    for j in pending:
        reasons[j["id"]] = "deadline_budget"
    selected = [key for wave in waves for key in wave]
    require(len(selected)+len(reasons)==len(all_jobs), "denominator")
    return dict(run=run, revision=revision, planned=len(all_jobs), selected=selected,
                waves=waves, deferred=[dict(id=j["id"],reason=reasons[j["id"]])
                                      for j in all_jobs if j["id"] in reasons],
                capacity=remaining, estimated_seconds=len(waves)*PROFILE["seconds"],
                deployment_authorized=False, independent_authority=False)
