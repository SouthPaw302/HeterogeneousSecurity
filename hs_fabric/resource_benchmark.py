"""Hosted resource measurement and actual fixed-workload wave execution."""
import json
import os
import time
import uuid
from pathlib import Path
from hs_fabric.benchmark import jobs
from hs_fabric.coordinator import LOCAL, run
from hs_fabric.resources import capture
from hs_fabric.scheduler import schedule

def main():
    rev = os.environ.get("GITHUB_SHA","0"*40)
    rid = "resources-" + uuid.uuid4().hex
    batch = jobs(rev,rid)
    sample = capture("local-pool",rid,rev,Path.cwd())
    now = int(time.time())
    p = schedule(batch,LOCAL,{"inline":"local-pool","child":"local-pool"},
                 [sample],now=now,deadline=now+120)
    mapping = {j["id"]:j for j in batch}
    completed = []
    started = time.monotonic()
    for wave in p["waves"]:
        if time.monotonic()-started >= 120:
            break
        outcome = run([mapping[k] for k in wave],parallel=len(wave))
        completed.extend(outcome["slots"])
    report = dict(measurement=sample, schedule=p, executed=len(completed),
                  accepted=sum(s["status"]=="accepted" for s in completed),
                  unexecuted=len(p["selected"])-len(completed),
                  actual_seconds=round(time.monotonic()-started,3))
    print("PHASE9_3_RESOURCES "+json.dumps(report,sort_keys=True))
    if report["accepted"] != len(p["selected"]):
        raise SystemExit(1)

if __name__ == "__main__":
    main()
