"""Conservative Linux resource observation, not reservation or attestation."""
import os
import shutil
import time
from pathlib import Path
from hs_kernel.kernel import exact, require, ident, number

MIB = 1024**2

def capacity(row):
    exact(row, "pool run revision measured cpu_millis ram_bytes disk_bytes status")
    for k in ("pool", "run"):
        ident(row[k])
    require(type(row["revision"]) is str and len(row["revision"]) == 40
            and all(c in "0123456789abcdef" for c in row["revision"]), "revision")
    number(row["measured"])
    require(row["status"] in ("measured","unknown"), "measurement_status")
    for k in ("cpu_millis","ram_bytes","disk_bytes"):
        if row["status"] == "measured":
            number(row[k])
        else:
            require(row[k] is None, "unknown_measurement_has_value")
    return dict(row)

def _linux(directory):
    # Only a clearly mapped cgroup v2 hierarchy is supported. Unknown layout
    # is not treated as unlimited. Read all visible ancestor caps.
    cpus = len(os.sched_getaffinity(0)) * 1000
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, _, value = line.partition(":")
        if name == "MemAvailable":
            mem[name] = int(value.split()[0]) * 1024
    ram = mem["MemAvailable"]
    groups = Path("/proc/self/cgroup").read_text().splitlines()
    unified = [s[3:] for s in groups if s.startswith("0::")]
    if len(unified) != 1 or not unified[0].startswith("/"):
        raise ValueError("unknown_cgroup_layout")
    mounts = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        pre, sep, post = line.partition(" - ")
        if sep and post.split()[0] == "cgroup2":
            fields = pre.split()
            mounts.append((fields[3], fields[4]))
    if mounts != [("/", "/sys/fs/cgroup")]:
        raise ValueError("unknown_cgroup_mount")
    root = Path("/sys/fs/cgroup")
    relative = Path(unified[0].lstrip("/"))
    if ".." in relative.parts:
        raise ValueError("cgroup_path")
    current = root / relative
    if not current.is_dir():
        raise ValueError("cgroup_missing")
    while True:
        cpu = current / "cpu.max"
        limit = current / "memory.max"
        used = current / "memory.current"
        # At the actual cgroup root, controllers may be absent (unlimited).
        if current != root and not (cpu.is_file() and limit.is_file() and used.is_file()):
            raise ValueError("controller_missing")
        if cpu.is_file():
            quota, period = cpu.read_text().split()
            if quota != "max":
                cpus = min(cpus, int(quota) * 1000 // int(period))
        if limit.is_file():
            cap = limit.read_text().strip()
            if cap != "max":
                ram = min(ram, max(0, int(cap) - int(used.read_text())))
        if current == root:
            break
        current = current.parent
    return cpus, ram, shutil.disk_usage(directory).free

def capture(pool, run, revision, directory):
    try:
        cpu, ram, disk = _linux(directory)
        values = dict(cpu_millis=cpu, ram_bytes=ram, disk_bytes=disk, status="measured")
    except (OSError, ValueError, KeyError, IndexError, AttributeError, ZeroDivisionError):
        values = dict(cpu_millis=None, ram_bytes=None, disk_bytes=None, status="unknown")
    return capacity(dict(pool=pool, run=run, revision=revision,
                         measured=int(time.time()), **values))
