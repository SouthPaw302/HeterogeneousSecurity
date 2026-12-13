# Isolated product operator runbook — Steps 12–15

This is a research checkout, not an Internet-facing gateway. Use owned loopback/private Unix sockets, synthetic inputs and ephemeral test credentials only.

## Reproduce
1. Check out the exact reviewed revision in a clean environment. Install the repository's pinned Phase 7 dependency chain into a disposable venv and ensure Node is available. Do not start an external server.
2. Run python -m pip check and python -m hs_product.inventory. Record version matches and license metadata; these do not establish security or licensing clearance.
3. Run python -m unittest discover -s tests -v; retain full output and exact revision. The new test_product_guard module exercises preapproval, signed sensor batches, persistent watermarks, full signed fabric results, two witness sockets, the origin transaction, replay and actual local SQLite restore. No credentials or databases retained after tests.
4. Run python -m hs_release for the existing release report; all nine external gates remain open even when internal checks pass.
5. Run python -m hs_console.pilot --serve locally if a read-only demonstration is needed. Paste the ephemeral tenant token into the browser page. The dashboard's synthetic pilot metrics exercise the older gateway; the separate commercial qualification checklist is not live telemetry from the new guarded path. Never publish the token, bind publicly, proxy, or run --serve in hosted workflow logs. Stop the process when done.

## Hold / recovery
Unknown health, mismatched task or request, missing witness or old evidence means hold, not downgrade. If effect outcome is uncertain, preserve the reservation and reconcile origin state with the operator; no blind retry. Do not release quarantine, regenerate anchors over stale stores, replace the registry, switch to the basic gateway, or grant a model authority to restore service. New test fixtures are disposable, not recovery instructions for customer systems.

## Independent qualification packet
Exact commit and environment; full test denominators and failures; provider and administrative/custody dependency graph; approved telemetry protocol; current advisory scan and full SBOM/license review; application identity/TLS/abuse and isolation review; actual second-provider outage and independently witnessed restoration; sustained workload measurements; independent reviewer findings and remediation retests; signed scope/consent and acceptance for an isolated design partner. No external party was engaged by this submission. No production release decision.
