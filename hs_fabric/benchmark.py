"""Real local worker execution, with explicitly synthetic outage topology."""
import json
import os
import uuid
from hs_fabric.coordinator import run, LOCAL

def jobs(revision, run_id):
    return [dict(id=f"{w}-{m}-{op}", run=run_id, revision=revision,
                 worker=w, mask=m, operation=op)
            for w in ("inline", "child") for m in (0, 1, 64, 512)
            for op in ("private_read", "public_publish", "admin_change")]

def main():
    revision = os.environ.get("GITHUB_SHA", "0"*40)
    run_id = "ci-" + os.environ.get("GITHUB_RUN_ID", uuid.uuid4().hex) + "-" + os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    batch = jobs(revision, run_id)
    normal = run(batch)
    lost = run(batch, unavailable=["local"])
    # Alternate provider labels are test fixtures, not real external providers.
    synthetic = [LOCAL[0] | {"provider": "fixture-a"},
                 LOCAL[1] | {"provider": "fixture-b"}]
    partial = run(batch, worker_rows=synthetic, unavailable=["fixture-a"])
    print("PHASE9_METRICS " + json.dumps(dict(normal=normal, common_loss=lost,
                                            simulated_provider_loss=partial), sort_keys=True))
    if not normal["complete"] or normal["accepted"] != 24 or lost["accepted"] != 0 or partial["accepted"] != 12:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
