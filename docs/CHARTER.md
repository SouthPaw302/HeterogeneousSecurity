# Project charter

## Mission
Develop a commercially viable security infrastructure platform whose protection is composed from genuinely different mechanisms, with explicit guarantees under degraded trust. Target web applications, APIs, private networks, autonomous agents and infrastructure. No sector-specific dependency.

## Design thesis
A mechanism counts as heterogeneous only when its security assumption or enforcement boundary is meaningfully independent. Multiple algorithms, workers or providers do not automatically imply independence. Availability, confidentiality, integrity, authentication and authorization are separate properties; surviving one does not imply surviving the others.

## Product surfaces
1. Shield: reverse proxy and web/API protection.
2. Tunnel: crypto-agile private transport and pre-provisioned fallback.
3. Vault: compartmentalized, threshold-protected storage.
4. Authority: deterministic, least-privilege execution and independent approval.
5. Sentinel: distributed threat analysis, never an autonomous root of trust.
6. Continuity: explicit degradation and recovery.
7. Laboratory: repeatable adversarial validation and conservative promotion.

## Non-goals
No claim of encryption-free public internet confidentiality. No proprietary cryptographic primitive invention for production. No unsupported claims of a current cryptographic collapse. No offensive operations against external targets. No reliance on CI services for continuous commercial traffic.

## Success criterion
Demonstrate measurable protection and recovery for a specified set of operations under a declared failure model, with baseline comparisons, independent review and no silent downgrade. Commercial claims require independent audit and realistic operational benchmarks.
