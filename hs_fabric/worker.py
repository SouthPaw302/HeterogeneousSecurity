"""Only the fixed synthetic kernel workload; no shell, credentials or network."""
import json
import sys
from hs_fabric.contract import job
from hs_lab.model import build, request, observations, faults, NOW
from hs_kernel.kernel import Policy

def execute(raw):
    j = job(raw)
    p = build()
    q = request(j["operation"], j["mask"])
    allowed = Policy(p).evaluate(q, observations(p, q), faults(j["mask"]), NOW, 0)["allowed"]
    return dict(job=j, allowed=allowed)

def main():
    data = sys.stdin.buffer.read(4097)
    if len(data) > 4096:
        raise ValueError("input_budget")
    print(json.dumps(execute(json.loads(data)), sort_keys=True))

if __name__ == "__main__":
    main()
