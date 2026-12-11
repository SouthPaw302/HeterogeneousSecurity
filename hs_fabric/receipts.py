"""Signed fixed-workload receipts. Worker keys are provisioned out of band."""
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from hs_crypto.adapters import ALGORITHMS, b64, unb64
from hs_kernel.kernel import canonical, exact, require, ident, number, ids, Invalid
from hs_fabric.contract import job, result, MAX_WORKERS
from hs_fabric.worker import execute


def lease(raw):
    exact(raw, "job issued deadline")
    j = job(raw["job"])
    number(raw["issued"])
    number(raw["deadline"])
    require(0 < raw["deadline"] - raw["issued"] <= 300, "lease_duration")
    return dict(job=j, issued=raw["issued"], deadline=raw["deadline"])


def body(raw):
    exact(raw, "lease allowed")
    l = lease(raw["lease"])
    require(type(raw["allowed"]) is bool, "decision_type")
    return dict(lease=l, allowed=raw["allowed"])


def message(audience, generation, algorithm, raw):
    ident(audience)
    number(generation)
    require(type(algorithm) is str and algorithm in ALGORITHMS, "algorithm")
    return canonical(dict(protocol="hs.fabric.receipt.v1", audience=audience,
                          generation=generation, algorithm=algorithm,
                          body=body(raw))).encode("ascii")


def sign_receipt(audience, generation, algorithm, raw, private_key):
    payload = message(audience, generation, algorithm, raw)
    require(isinstance(private_key, ALGORITHMS[algorithm][2]), "key_algorithm")
    return dict(algorithm=algorithm, body=body(raw),
                signature=b64(private_key.sign(payload)))


def execute_signed(audience, generation, algorithm, assigned, private_key):
    l = lease(assigned)
    actual = execute(l["job"])
    return sign_receipt(audience, generation, algorithm,
                        dict(lease=l, allowed=actual["allowed"]), private_key)


class WorkerKeys:
    """Pinned keys and declared dependencies; not attestation or trust delegation."""
    def __init__(self, audience, generation, registry):
        self.audience = ident(audience)
        number(generation)
        self.generation = generation
        require(type(registry) is list and 0 < len(registry) <= MAX_WORKERS,
                "worker_budget")
        self.keys = {}
        public = set()
        config = []
        for item in registry:
            exact(item, "id provider domains algorithm public_key")
            worker = ident(item["id"])
            ident(item["provider"])
            require(worker not in self.keys, "duplicate_worker")
            alg = item["algorithm"]
            require(type(alg) is str and alg in ALGORITHMS, "algorithm")
            family, digest, _, cls, size, _ = ALGORITHMS[alg]
            raw = item["public_key"]
            require(type(raw) is bytes and len(raw) == size, "key_size")
            require(raw not in public, "key_reuse")
            domains = ids(item["domains"], 30)
            require(bool(domains), "unknown_domains")
            domains = sorted(set(domains) | {"crypto:" + family, "digest:" + digest})
            try:
                key = cls.from_public_bytes(raw)
            except (ValueError, UnsupportedAlgorithm) as e:
                raise Invalid("key_unavailable") from e
            public.add(raw)
            self.keys[worker] = (alg, key, frozenset(domains))
            config.append(dict(id=worker, provider=item["provider"], algorithm=alg,
                               public_key=b64(raw), domains=domains))
        self.binding = canonical(dict(schema="hs.fabric.registry.v1", audience=audience,
                                      generation=generation,
                                      workers=sorted(config, key=lambda v: v["id"])))

    def verify(self, envelope):
        exact(envelope, "algorithm body signature")
        b = body(envelope["body"])
        worker = b["lease"]["job"]["worker"]
        require(worker in self.keys, "unknown_worker")
        alg, key, _ = self.keys[worker]
        require(envelope["algorithm"] == alg, "algorithm_scope")
        try:
            key.verify(unb64(envelope["signature"], ALGORITHMS[alg][5]),
                       message(self.audience, self.generation, alg, b))
        except (InvalidSignature, ValueError, UnsupportedAlgorithm) as e:
            raise Invalid("signature_invalid_or_unavailable") from e
        return b
