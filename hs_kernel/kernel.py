"""Phase 2 reference policy evaluator. No cryptographic or network enforcement."""
import itertools
import json
import re
import sqlite3
from contextlib import contextmanager

PROPERTIES = frozenset(("confidentiality","integrity","authentication","authorization",
                        "freshness","availability","health"))
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z")
MAX_NODES = 128
MAX_TIME = 2**63-1

class Invalid(ValueError):
    pass

def require(ok, reason):
    if not ok:
        raise Invalid(reason)

def exact(obj, keys):
    require(type(obj) is dict and set(obj) == set(keys.split()), "invalid_fields")

def ident(x):
    require(type(x) is str and ID.fullmatch(x) is not None, "invalid_identifier")
    return x

def number(x):
    require(type(x) is int and 0 <= x <= MAX_TIME, "invalid_integer")
    return x

def ids(x, limit=MAX_NODES):
    require(type(x) is list and len(x) <= limit, "invalid_list")
    result = [ident(v) for v in x]
    require(len(result) == len(set(result)), "duplicate_identifier")
    return result

def json_value(x, depth=0):
    require(depth <= 8, "parameter_depth")
    if x is None or type(x) is bool:
        return
    if type(x) is int:
        require(-MAX_TIME <= x <= MAX_TIME, "parameter_integer")
    elif type(x) is str:
        require(len(x) <= 2048, "parameter_string")
    elif type(x) is list:
        require(len(x) <= 64, "parameter_list")
        for item in x:
            json_value(item, depth+1)
    elif type(x) is dict:
        require(len(x) <= 64, "parameter_object")
        for key, value in x.items():
            ident(key)
            json_value(value, depth+1)
    else:
        raise Invalid("unsupported_parameter_type")

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

def parameters(x):
    require(type(x) is dict, "invalid_parameters")
    json_value(x)
    require(len(canonical(x)) <= 16384, "parameter_budget")

def request(raw):
    exact(raw, "id tenant actor action resource params epoch expires nonce")
    for name in ("id","tenant","actor","action","resource","nonce"):
        ident(raw[name])
    number(raw["epoch"])
    number(raw["expires"])
    parameters(raw["params"])
    return json.loads(canonical(raw))

class Policy:
    """Trusted, versioned policy. Request callers cannot supply policy."""
    def __init__(self, raw):
        exact(raw, "version nodes rules")
        require(raw["version"] == "hs.policy.v1", "unsupported_policy")
        require(type(raw["nodes"]) is list and 0 < len(raw["nodes"]) <= MAX_NODES, "node_budget")
        self.nodes = {}
        for n in raw["nodes"]:
            exact(n, "id family deps domains properties issuer")
            key = ident(n["id"])
            require(key not in self.nodes, "duplicate_node")
            ident(n["family"])
            ids(n["deps"])
            require(ids(n["domains"]), "missing_domain")
            props = ids(n["properties"], 8)
            require(set(props) <= PROPERTIES, "unknown_property")
            if props:
                require(ident(n["issuer"]) in n["deps"], "issuer_not_dependency")
                require(n["issuer"] != key, "self_issuer")
            else:
                require(n["issuer"] is None, "unexpected_issuer")
            self.nodes[key] = json.loads(canonical(n))
        self.closure = {}
        def walk(k, stack):
            require(k in self.nodes, "unknown_dependency")
            require(k not in stack, "dependency_cycle")
            if k not in self.closure:
                dep = set(self.nodes[k]["deps"])
                for d in self.nodes[k]["deps"]:
                    dep.update(walk(d, stack | {k}))
                self.closure[k] = frozenset(dep)
            return self.closure[k]
        for key in self.nodes:
            walk(key, set())
        self.domains = {
            k: frozenset(v for n in self.closure[k] | {k} for v in self.nodes[n]["domains"])
            for k in self.nodes
        }
        require(type(raw["rules"]) is list and 0 < len(raw["rules"]) <= 128, "rule_budget")
        self.rules = {}
        for rule in raw["rules"]:
            exact(rule, "tenant actor action resource params requirements effect")
            k = self.key(rule)
            require(k not in self.rules, "duplicate_rule")
            parameters(rule["params"])
            effect = rule["effect"]
            require(effect in ("reserve", "release"), "unknown_effect")
            groups = rule["requirements"]
            require(type(groups) is list and 0 < len(groups) <= 16, "group_budget")
            props = set()
            for group in groups:
                exact(group, "property members minimum")
                prop = ident(group["property"])
                require(prop in PROPERTIES, "unknown_property")
                members = ids(group["members"], 12)
                minimum = number(group["minimum"])
                require(1 <= minimum <= len(members), "invalid_threshold")
                for m in members:
                    require(m in self.nodes and prop in self.nodes[m]["properties"], "property_mismatch")
                props.add(prop)
            require({"authentication","authorization","freshness"} <= props, "mandatory_property_missing")
            if effect == "release":
                require(rule["resource"] in self.nodes and rule["params"] == {}, "invalid_release_target")
                require("health" in props, "recovery_health_missing")
                # At least two independently verified authorization witnesses.
                require(any(g["property"] == "authorization" and g["minimum"] >= 2 for g in groups),
                        "recovery_quorum_missing")
                target = rule["resource"]
                for g in groups:
                    for m in g["members"]:
                        require(target not in self.closure[m] | {m} and
                                not (self.domains[m] & self.domains[target]), "recovery_not_independent")
            self.rules[k] = json.loads(canonical(rule))
        self.encoding = canonical(raw)

    @staticmethod
    def key(r):
        return tuple(ident(r[k]) for k in ("tenant","actor","action","resource"))

    def disabled(self, failed):
        require(set(failed) <= self.nodes.keys(), "unknown_failure")
        return {k for k in self.nodes if (self.closure[k] | {k}) & set(failed)}

    def evaluate(self, req, evidence, failed, now, epoch, *, epoch_since=0):
        result = {"allowed":False,"reason":"denied","epoch":epoch,"disabled":[],
                  "unmet":[],"witnesses":[]}
        try:
            q = request(req)
            number(now); number(epoch); number(epoch_since)
            require(epoch_since <= now, "invalid_epoch_time")
            disabled = self.disabled(failed)
            result["disabled"] = sorted(disabled)
            require(q["epoch"] == epoch, "stale_epoch")
            require(now < q["expires"] <= now+300, "request_expired_or_too_long")
            rule = self.rules.get(self.key(q))
            require(rule is not None and canonical(rule["params"]) == canonical(q["params"]), "no_exact_rule")
            require(type(evidence) is list and len(evidence) <= 512, "evidence_budget")
            observations = {}
            binding = canonical(q)
            for e in evidence:
                exact(e, "id mechanism issuer binding observed expires status")
                ident(e["id"]); ident(e["mechanism"]); ident(e["issuer"])
                number(e["observed"]); number(e["expires"])
                require(e["status"] in ("pass","fail"), "invalid_observation")
                require(type(e["binding"]) is str and len(e["binding"]) <= 32768, "invalid_binding")
                require(e["binding"] == binding, "evidence_scope_mismatch")
                m = self.nodes.get(e["mechanism"])
                require(m is not None and m["issuer"] == e["issuer"], "untrusted_evidence_source")
                require(e["id"] not in observations, "duplicate_evidence_id")
                observations[e["id"]] = e
            by_mechanism = {}
            for e in observations.values():
                by_mechanism.setdefault(e["mechanism"], []).append(e)
            eligible = {}
            for m, rows in by_mechanism.items():
                # Duplicate or contradictory observations are ambiguous, even if one is stale.
                if len(rows) == 1 and m not in disabled:
                    e = rows[0]
                    if e["status"] == "pass" and epoch_since <= e["observed"] <= now < e["expires"] and now-e["observed"] <= 60 and e["expires"]-e["observed"] <= 60:
                        eligible[m] = e["id"]
            for g in rule["requirements"]:
                good = sorted(set(g["members"]) & eligible.keys())
                chosen = None
                for subset in itertools.combinations(good, g["minimum"]):
                    if all(not (self.domains[a] & self.domains[b]) for a,b in itertools.combinations(subset,2)):
                        chosen = subset
                        break
                if chosen is None:
                    result["unmet"].append(g["property"])
                else:
                    result["witnesses"].append({"property":g["property"],"evidence":[eligible[m] for m in chosen]})
            if result["unmet"]:
                result["reason"] = "required_property_unavailable"
            else:
                result["allowed"] = True
                result["reason"] = "policy_satisfied"
        except Invalid as e:
            result["reason"] = str(e)
        return result

class State:
    """Local trusted control plane only. A reservation is NOT an executed action.
    Evidence and clock must be supplied by trusted adapters, not network callers.
    SQLite rollback/snapshot or host compromise is outside this reference boundary.
    """
    def __init__(self, path, policy):
        self.policy = policy
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            with self.tx():
                self.db.execute("CREATE TABLE IF NOT EXISTS state(singleton INTEGER PRIMARY KEY CHECK(singleton=1), policy TEXT NOT NULL, epoch INTEGER NOT NULL, clock INTEGER NOT NULL, epoch_since INTEGER NOT NULL)")
                self.db.execute("CREATE TABLE IF NOT EXISTS faults(node TEXT PRIMARY KEY, permanent INTEGER NOT NULL CHECK(permanent IN (0,1)))")
                self.db.execute("CREATE TABLE IF NOT EXISTS reservations(tenant TEXT, id TEXT, nonce TEXT, binding TEXT NOT NULL, epoch INTEGER NOT NULL, PRIMARY KEY(tenant,id), UNIQUE(tenant,nonce))")
                self.db.execute("INSERT OR IGNORE INTO state VALUES(1,?,0,0,0)", (policy.encoding,))
                require(self.db.execute("SELECT policy FROM state WHERE singleton=1").fetchone()[0] == policy.encoding, "policy_replacement_forbidden")
        except BaseException:
            self.db.close()
            raise

    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def close(self):
        self.db.close()

    def snapshot(self):
        epoch, clock = self.db.execute("SELECT epoch,clock FROM state WHERE singleton=1").fetchone()
        faults = dict(self.db.execute("SELECT node,permanent FROM faults"))
        return epoch, clock, faults

    def quarantine(self, node, *, now, permanent=False):
        """Trusted operator/fault adapter only; never exposed as an untrusted API."""
        require(node in self.policy.nodes and type(permanent) is bool, "invalid_fault")
        number(now)
        with self.tx():
            epoch, clock, faults = self.snapshot()
            require(now >= clock and epoch < MAX_TIME, "clock_or_epoch_invalid")
            self.db.execute("INSERT INTO faults VALUES(?,?) ON CONFLICT(node) DO UPDATE SET permanent=max(permanent,excluded.permanent)", (node,int(permanent)))
            self.db.execute("UPDATE state SET epoch=?,clock=?,epoch_since=? WHERE singleton=1",(epoch+1,now,now))
            return epoch+1

    def reserve(self, raw, trusted_evidence, *, now):
        try:
            q = request(raw); number(now)
            with self.tx():
                epoch, clock, faults = self.snapshot()
                if now < clock:
                    return {"allowed":False,"reason":"clock_rollback","epoch":epoch}
                self.db.execute("UPDATE state SET clock=? WHERE singleton=1",(now,))
                epoch_since = self.db.execute("SELECT epoch_since FROM state WHERE singleton=1").fetchone()[0]
                decision = self.policy.evaluate(q,trusted_evidence,faults,now,epoch,epoch_since=epoch_since)
                if not decision["allowed"]:
                    return decision
                rule = self.policy.rules[self.policy.key(q)]
                if rule["effect"] == "release" and (faults.get(q["resource"]) != 0 or epoch == MAX_TIME):
                    return decision | {"allowed":False,"reason":"release_not_permitted"}
                try:
                    self.db.execute("INSERT INTO reservations VALUES(?,?,?,?,?)",(q["tenant"],q["id"],q["nonce"],canonical(q),epoch))
                except sqlite3.IntegrityError:
                    return decision | {"allowed":False,"reason":"replay"}
                if rule["effect"] == "release":
                    self.db.execute("DELETE FROM faults WHERE node=? AND permanent=0",(q["resource"],))
                    self.db.execute("UPDATE state SET epoch=?,epoch_since=? WHERE singleton=1",(epoch+1,now))
                    return decision | {"reason":"quarantine_released","next_epoch":epoch+1}
                return decision | {"reason":"reserved_not_executed"}
        except (Invalid, sqlite3.Error) as e:
            return {"allowed":False,"reason":str(e) if isinstance(e,Invalid) else "storage_unavailable"}
