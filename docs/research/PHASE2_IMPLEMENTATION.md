# Phase 2 reference kernel

Original standard-library Python reference, not a security product. No external or private source copied. No real credentials, cryptography, network requests or customer data. The fixture is synthetic, including its alternate confidentiality capability and its declared independence. The integrity_check fixture is an abstract integrity-check witness; behavioral analysis alone is not integrity evidence.

## Run
From the repository root:
- python3 -m unittest discover -s tests -v
- python3 -m hs_kernel.benchmark

## Boundary
Policy and failure reports are trusted local configuration; evidence is supplied only by a future authenticated adapter, not by the request. The fixture generates synthetic observations, not proofs. The evaluator has no real adapter or listener; do not wire it directly to untrusted input. The request's exact actor/action/resource/tenant/params are matched to a trusted rule. All observations bind the exact request including nonce and epoch, and must have a declared issuer, freshness and a positive result. Identity strings are not authentication. All groups must pass; alternatives and independent thresholds apply only within a property. Unknown and shared dependencies require conservative declaration. The sample assumes correct labels; it does not establish independence in the physical world.

SQLite models one local control-plane trust root, monotonic clock and epoch, permanent revocation, quarantine release under a separately defined exact recovery contract and single-use reservations. A release requires fresh request-scoped health evidence and a two-domain approval threshold; the evidence adapter must actually measure health. Old epoch requests cannot be reserved. Observations predating the start of the current epoch are ineligible. This reference database schema is not a migration contract; use a fresh research database for this revision. A reservation does not execute a command, establish exactly-once external effects, or guarantee security after DB rollback, filesystem corruption, clock manipulation, or host compromise. Policy replacement deliberately unsupported. Permanent revocation cannot be cleared through release. Recovery across nodes, real cryptography, durable evidence custody, independently administered control plane and non-bypassable enforcement remain future work. Inputs to local Python methods are not an authenticated RPC interface.

## Acceptance
Run the test suite and finite 256-case comparison of seven independent abstract fault switches and two operations. Report actual CI outcomes; do not infer a pass from this document. The closed-form oracle is separate code but authored in the same development pass; independent reviewer still required. Baseline is an illustrative primary-path-only policy, not Cloudflare or a market comparison. No real cryptanalysis is performed. The branch is experimental pending review.
