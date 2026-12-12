"""Durable local run/receipt ledger. Never authorizes an operation."""
import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from hs_kernel.kernel import canonical, require, ident, number
from hs_fabric.contract import MAX_JOBS
from hs_fabric.coordinator import plan
from hs_fabric.receipts import WorkerKeys, lease
from hs_lab.oracle import expected

MAX_RUNS = 256


class RunLedger:
    def __init__(self, path, audience, generation, registry, *, create=False):
        require(type(create) is bool, "create_flag")
        self._keys = WorkerKeys(audience, generation, registry)
        path = Path(path).absolute()
        if create:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
        require(path.is_file(), "ledger_missing")
        self._db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True,
                                   timeout=5, isolation_level=None)
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA trusted_schema=OFF")
            with self._tx():
                if create:
                    self._db.execute("CREATE TABLE meta(id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL, clock INTEGER NOT NULL)")
                    self._db.execute("CREATE TABLE runs(id TEXT PRIMARY KEY, revision TEXT NOT NULL, issued INTEGER NOT NULL, deadline INTEGER NOT NULL, closed INTEGER NOT NULL)")
                    self._db.execute("CREATE TABLE slots(run TEXT NOT NULL, id TEXT NOT NULL, ordinal INTEGER NOT NULL, lease TEXT NOT NULL, status TEXT NOT NULL, receipt TEXT, PRIMARY KEY(run,id))")
                    self._db.execute("INSERT INTO meta VALUES(1,?,0)", (self._keys.binding,))
                self._clock()
                self._db.execute("SELECT id,revision,issued,deadline,closed FROM runs LIMIT 0")
                self._db.execute("SELECT run,id,ordinal,lease,status,receipt FROM slots LIMIT 0")
        except BaseException:
            self._db.close()
            raise

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def close(self):
        self._db.close()

    def _clock(self):
        row = self._db.execute("SELECT binding,clock FROM meta WHERE id=1").fetchone()
        require(row is not None and row[0] == self._keys.binding, "registry_replacement")
        return row[1]

    def _advance(self, now):
        number(now)
        require(now >= self._clock(), "clock_rollback")
        self._db.execute("UPDATE meta SET clock=? WHERE id=1", (now,))

    def _run(self, run_id):
        ident(run_id)
        row = self._db.execute("SELECT revision,issued,deadline,closed FROM runs WHERE id=?",
                               (run_id,)).fetchone()
        require(row is not None, "unknown_run")
        return row

    def admit(self, jobs, *, now, deadline, budget=MAX_JOBS, selected_ids=None):
        number(now)
        number(deadline)
        require(0 < deadline - now <= 300, "lease_duration")
        admitted, deferred = plan(jobs, self._keys.keys, budget=budget)
        all_jobs = admitted + deferred
        if selected_ids is None:
            selected = {j["id"] for j in admitted}
        else:
            require(type(selected_ids) is list and len(selected_ids) <= budget,
                    "selection_budget")
            for key in selected_ids:
                ident(key)
            selected = set(selected_ids)
            require(len(selected) == len(selected_ids) and
                    selected <= {j["id"] for j in all_jobs}, "selection_scope")
        first = all_jobs[0]
        run_id = first["run"]
        with self._tx():
            self._advance(now)
            require(self._db.execute("SELECT COUNT(*) FROM runs").fetchone()[0] < MAX_RUNS,
                    "ledger_capacity")
            require(self._db.execute("SELECT 1 FROM runs WHERE id=?", (run_id,)).fetchone() is None,
                    "run_replay")
            self._db.execute("INSERT INTO runs VALUES(?,?,?,?,0)",
                             (run_id, first["revision"], now, deadline))
            assigned = []
            for i, j in enumerate(all_jobs):
                l = lease(dict(job=j, issued=now, deadline=deadline))
                status = "pending" if j["id"] in selected else "deferred"
                self._db.execute("INSERT INTO slots VALUES(?,?,?,?,?,NULL)",
                                 (run_id, j["id"], i, canonical(l), status))
                if status == "pending":
                    assigned.append(l)
        return assigned

    def ingest(self, run_id, envelopes, *, now):
        require(type(envelopes) is list and 0 < len(envelopes) <= MAX_JOBS, "receipt_budget")
        number(now)
        # Verify every signature before any state update. Copy canonical envelopes
        # so the stored proof is the same proof that was verified.
        verified = []
        for envelope in envelopes:
            # Verify schema and bounded fields before canonicalizing.
            self._keys.verify(envelope)
            saved = canonical(envelope)
            verified.append((self._keys.verify(json.loads(saved)), saved))
        with self._tx():
            self._advance(now)
            _, issued, deadline, closed = self._run(run_id)
            require(not closed, "run_closed")
            require(issued <= now < deadline, "lease_expired")
            for b, saved in verified:
                l = b["lease"]
                j = l["job"]
                require(j["run"] == run_id, "foreign_run")
                row = self._db.execute("SELECT lease,status FROM slots WHERE run=? AND id=?",
                                       (run_id, j["id"])).fetchone()
                require(row is not None and row[0] == canonical(l), "lease_mismatch")
                require(row[1] == "pending", "receipt_replay_or_not_admitted")
                status = "accepted" if b["allowed"] == expected(j["mask"], j["operation"]) else "rejected"
                self._db.execute("UPDATE slots SET status=?,receipt=? WHERE run=? AND id=?",
                                 (status, saved, run_id, j["id"]))
            return self._snapshot(run_id)

    def finalize(self, run_id, *, now):
        with self._tx():
            self._advance(now)
            _, _, deadline, closed = self._run(run_id)
            require(not closed, "run_closed")
            pending = self._db.execute("SELECT COUNT(*) FROM slots WHERE run=? AND status='pending'",
                                       (run_id,)).fetchone()[0]
            require(not pending or now >= deadline, "run_pending")
            self._db.execute("UPDATE slots SET status='missing' WHERE run=? AND status='pending'",
                             (run_id,))
            self._db.execute("UPDATE runs SET closed=1 WHERE id=?", (run_id,))
            return self._snapshot(run_id)

    def _snapshot(self, run_id):
        revision, issued, deadline, closed = self._run(run_id)
        slots = [dict(id=k, worker=json.loads(l)["job"]["worker"], status=status,
                      receipt_stored=receipt is not None)
                 for k, l, status, receipt in self._db.execute(
                     "SELECT id,lease,status,receipt FROM slots WHERE run=? ORDER BY ordinal", (run_id,))]
        return dict(run=run_id, revision=revision, issued=issued, deadline=deadline,
                    closed=bool(closed), slots=slots, planned=len(slots),
                    accepted=sum(s["status"] == "accepted" for s in slots),
                    complete=all(s["status"] == "accepted" for s in slots),
                    independent_authority=False, deployment_authorized=False)

    def snapshot(self, run_id):
        with self._tx():
            self._clock()
            return self._snapshot(run_id)

    def receipt(self, run_id, job_id):
        ident(job_id)
        with self._tx():
            self._clock()
            self._run(run_id)
            row = self._db.execute("SELECT receipt FROM slots WHERE run=? AND id=?",
                                   (run_id, job_id)).fetchone()
            require(row is not None, "unknown_job")
            return None if row[0] is None else json.loads(row[0])

    def checkpoint_state(self):
        """One consistent trusted local export; does not enforce external verification."""
        with self._tx():
            clock = self._clock()
            runs = [list(row) for row in self._db.execute(
                "SELECT id,revision,issued,deadline,closed FROM runs ORDER BY id")]
            slots = [list(row) for row in self._db.execute(
                "SELECT run,id,ordinal,lease,status,receipt FROM slots ORDER BY run,ordinal")]
            return dict(schema="hs.fabric.checkpoint.v1",binding=self._keys.binding,
                        clock=clock,runs=runs,slots=slots)
