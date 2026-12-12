"""Phase 8.5 durable, local advisory ingestion. No production or remote API."""
import json
import os
import sqlite3
from pathlib import Path
from contextlib import contextmanager
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from hs_crypto.adapters import ALGORITHMS, b64, unb64
from hs_kernel.kernel import canonical, exact, require, ident, number, ids, Invalid, MAX_TIME
from hs_intelligence.evidence import MAX_REPORTS, classify_resolved
from hs_intelligence.ingestion import AuthenticatedIngestion, validated_row


def sequence_message(audience, generation, algorithm, sequence, row):
    ident(audience)
    number(generation)
    number(sequence)
    require(sequence > 0, "sequence_zero")
    require(type(algorithm) is str and algorithm in ALGORITHMS, "unknown_algorithm")
    return canonical(dict(protocol="hs.evidence.sequenced.v2", audience=audience,
                          generation=generation, algorithm=algorithm,
                          sequence=sequence, report=validated_row(row))).encode("ascii")


def sign_sequenced(audience, generation, algorithm, sequence, row, private_key):
    payload = sequence_message(audience, generation, algorithm, sequence, row)
    require(isinstance(private_key, ALGORITHMS[algorithm][2]), "key_algorithm")
    return dict(algorithm=algorithm, sequence=sequence, report=dict(row),
                signature=b64(private_key.sign(payload)))


class DurableIngestion:
    """One trusted database per audience/tenant/registry, explicitly provisioned.

    Monotonic sequence and non-overlapping windows per source/feature across
    epochs. Quarantine only grows; no key rotation or recovery authority here.
    """
    def __init__(self, path, audience, tenant, generation, registry, *,
                 create=False, epoch_floor=0):
        number(epoch_floor)
        require(type(create) is bool, "create_flag")
        self._auth = AuthenticatedIngestion(audience, tenant, generation, registry)
        self._binding = canonical(dict(schema="hs.durable.v1", audience=audience,
            tenant=tenant, generation=generation, sources=sorted([
                dict(source=v["source"], algorithm=v["algorithm"],
                     public_key=b64(v["public_key"]), features=sorted(v["features"]),
                     domains=sorted(v["domains"])) for v in registry],
                key=lambda x: x["source"])))
        path = Path(path).absolute()
        if create:
            # Explicit, exclusive provisioning. Never replace an existing ledger.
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
                    self._db.execute("CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL, epoch INTEGER NOT NULL, clock INTEGER NOT NULL, quarantine TEXT NOT NULL)")
                    self._db.execute("CREATE TABLE stream (source TEXT NOT NULL, feature TEXT NOT NULL, seq INTEGER NOT NULL, end_time INTEGER NOT NULL, PRIMARY KEY(source,feature))")
                    self._db.execute("INSERT INTO meta VALUES(1,?,?,0,'[]')",
                                     (self._binding, epoch_floor))
                row = self._db.execute("SELECT binding,epoch,clock,quarantine FROM meta WHERE id=1").fetchone()
                require(row is not None and row[0] == self._binding, "registry_replacement")
                require(row[1] >= epoch_floor, "epoch_rollback")
                self._db.execute("SELECT source,feature,seq,end_time FROM stream LIMIT 0")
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

    def _state(self):
        row = self._db.execute("SELECT binding,epoch,clock,quarantine FROM meta WHERE id=1").fetchone()
        require(row is not None and row[0] == self._binding, "registry_replacement")
        return row[1], row[2], ids(json.loads(row[3]), 128)

    def snapshot(self):
        epoch, clock, quarantine = self._state()
        return dict(epoch=epoch, clock=clock, quarantine=quarantine)

    def quarantine(self, domain, *, now):
        """Trusted control-plane call, not available to report callers or AI."""
        ident(domain)
        number(now)
        with self._tx():
            epoch, clock, domains = self._state()
            require(now >= clock, "clock_rollback")
            require(epoch < MAX_TIME, "epoch_exhausted")
            domains = sorted(set(domains) | {domain})
            ids(domains, 128)
            self._db.execute("UPDATE meta SET epoch=?,clock=?,quarantine=? WHERE id=1",
                             (epoch + 1, now, canonical(domains)))
            return epoch + 1

    def _authenticate(self, envelopes):
        require(type(envelopes) is list and 0 < len(envelopes) <= MAX_REPORTS,
                "report_budget")
        rows, sequences, seen = [], [], set()
        for entry in envelopes:
            exact(entry, "algorithm sequence report signature")
            row = validated_row(entry["report"])
            seq = entry["sequence"]
            number(seq)
            require(seq > 0, "sequence_zero")
            require(row["tenant"] == self._auth._tenant, "tenant_scope")
            require(row["source"] in self._auth._keys, "unknown_source")
            alg, key, features = self._auth._keys[row["source"]]
            require(entry["algorithm"] == alg, "algorithm_scope")
            require(row["feature"] in features, "feature_scope")
            identity = (row["source"], row["feature"])
            require(identity not in seen, "duplicate_observation")
            seen.add(identity)
            try:
                key.verify(unb64(entry["signature"], ALGORITHMS[alg][5]),
                           sequence_message(self._auth._audience, self._auth._generation,
                                            alg, seq, row))
            except (InvalidSignature, ValueError, UnsupportedAlgorithm) as e:
                raise Invalid("signature_invalid_or_unavailable") from e
            rows.append(row)
            sequences.append(seq)
        return rows, sequences

    def evaluate(self, envelopes, *, start, end, now, model):
        rows, sequences = self._authenticate(envelopes)
        number(now)
        # Serialize all validation and stream updates. No model calls while locked.
        with self._tx():
            epoch, clock, quarantine = self._state()
            require(now >= clock, "clock_rollback")
            result = self._auth._fusion.resolve(rows, epoch=epoch, start=start,
                                                end=end, now=now, compromised=quarantine)
            for row, seq in zip(rows, sequences):
                key = (row["source"], row["feature"])
                last = self._db.execute("SELECT seq,end_time FROM stream WHERE source=? AND feature=?", key).fetchone()
                if last is not None:
                    require(seq > last[0], "sequence_replay")
                    require(row["start"] >= last[1], "historical_window")
                self._db.execute("INSERT INTO stream VALUES(?,?,?,?) ON CONFLICT(source,feature) DO UPDATE SET seq=excluded.seq,end_time=excluded.end_time",
                                 (*key, seq, row["end"]))
            self._db.execute("UPDATE meta SET clock=? WHERE id=1", (now,))
        # Commit precedes inference. If inference fails, evidence stays consumed.
        return classify_resolved(result, model) | dict(
            authenticated_reports=len(rows), durable_acceptance=True,
            registry_generation=self._auth._generation, audience=self._auth._audience)

    def checkpoint_state(self):
        """Consistent local export for an explicitly invoked external witness."""
        with self._tx():
            epoch, clock, quarantine = self._state()
            streams = [list(row) for row in self._db.execute(
                "SELECT source,feature,seq,end_time FROM stream ORDER BY source,feature")]
            return dict(schema="hs.evidence.checkpoint.v1",binding=self._binding,
                        epoch=epoch,clock=clock,quarantine=quarantine,streams=streams)
