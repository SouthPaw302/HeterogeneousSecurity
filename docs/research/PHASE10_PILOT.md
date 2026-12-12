# Phase 10 — Isolated customer-console reference

Parent 1202af331d53e4a13bd9311ed19a0e4fad3aea55. Phase 9 hosted run 49013993405 passed 230/230 tests on both runners (16.058s and 14.095s). Operational Phase 9 gate remains open: independent providers, custody, actual provider outage and automatic checkpoint gating not qualified.

## Scope
10.1 read-only browser console; 10.2 synthetic tenant isolation; 10.3 gateway-driven laboratory pilot; 10.4 operational measurements and recovery drill; 10.5 pilot exit review. Implemented as one reference branch, one ref creation; no production or Vercel action. No dependencies added. No customer data, real targets, external traffic or onboarding. Console is bound to 127.0.0.1 on an ephemeral port; not a production HTTP server, reverse proxy, WAF or identity provider.

## Run locally
From repository checkout, with existing pinned dependencies installed:
  python -m hs_console.pilot
  python -m hs_console.pilot --serve
The first command performs finite synthetic operations and prints only aggregate data. The second opens local read-only UI after successful tests; ephemeral access tokens printed to the operator terminal only; never run --serve in hosted logs or public deployment. Token is entered in password input, sent as Authorization header, not URL or browser storage. Server maps token to tenant, not caller-supplied tenant. No mutation API, browser script uses textContent, no external resources or CORS, restrictive CSP, exact Host, no forwarded headers, no-store responses. Static files are public within loopback; API requires token. Immutable-in-practice copied snapshot, not live telemetry. Same-host plaintext loopback, trusted local operator/process, no TLS, rate limits, enterprise SSO, expiry/revocation other than process shutdown, or independent authentication custody. Browser UI not visually qualified by a real browser; JS syntax checked.

## Pilot
Reuse actual Phase 4 HMAC gateway, Unix origin and transactional state. This explicitly exercises the existing basic gateway, not an end-to-end integration of all Phase 5–9 research mechanisms. Eleven predeclared HTTP cases: each tenant successful synthetic write, replay rejected, invalid approval rejected, cross-tenant proof rejected, declared alpha endpoint quarantine, stale beta epoch rejected, beta continuation, restart preserving quarantine and beta continuation. Expected alpha 1 commit/4 denials; beta 3 commits/3 denials; exact effect reconciliation, no unexpected outcomes. Time measured per request, millisecond truncation; not throughput, SLA or capacity benchmark. Existing separate Phase 3 lifecycle fixture tests authorized recovery and durable state; quarantined pilot endpoint is not released, and recovery is not exposed to console. This is a synthetic drill, not actual provider recovery. Eight new tests expected; 238 total per hosted runner.

## Evidence
Seven standalone HTTP tests and Node JS syntax check passed in local sandbox (0.060 s). Sandbox cannot clone GitHub; full integrated pilot submitted for hosted verification. Prior Phase 9 tests retained. No hosted success claim before logs. Pilot exit remains open pending full run, real browser/accessibility review, actual customer tenant onboarding controls, threat review, sustained benchmarks, independent infrastructure, recovery runbook and authorized isolated customer evaluation. Phase 11 independent assessment is not completed. Main untouched.
