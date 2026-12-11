"""Strict, bounded project-test contracts. No arbitrary commands or code."""
import re
from hs_kernel.kernel import exact, require, ident, number
from hs_lab.model import OPERATIONS

MAX_JOBS = 64
MAX_WORKERS = 4

def job(raw):
    exact(raw, "id run revision worker mask operation")
    for k in ("id", "run", "worker"):
        ident(raw[k])
    require(type(raw["revision"]) is str and
            re.fullmatch(r"[0-9a-f]{40}", raw["revision"]) is not None, "revision")
    number(raw["mask"])
    require(raw["mask"] < 4096, "mask")
    require(raw["operation"] in OPERATIONS, "operation")
    return dict(raw)

def result(raw):
    exact(raw, "job allowed")
    j = job(raw["job"])
    require(type(raw["allowed"]) is bool, "decision_type")
    return dict(job=j, allowed=raw["allowed"])
