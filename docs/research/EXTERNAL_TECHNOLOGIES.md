# External technology selection
Date checked 2026-12-08. Candidate choices, not installed or benchmarked; versions must be pinned to supported, patched releases and exact notices verified.

| Technology | Decision | Dependency and failure concern |
|---|---|---|
| Envoy ext_authz | Preferred gateway evaluation | Mature authorization integration; explicitly deny on unavailable service for protected routes; test route mutations, upgrades, partial bodies, normalization and origin bypass. Do not assume all TLS algorithms supported by its build. |
| OPA / Rego | Preferred policy integration comparison | Apache-2.0 upstream; evaluate policy separately from enforcement. A missing input/undefined result must deny. Keep failure-domain model explicit. |
| Coraza + OWASP CRS | Candidate WAF adapter | Apache-2.0 Coraza; evaluate connector compatibility, rule tuning, false positives, resource costs and license notices. WAF is not cryptographic protection. |
| OpenSSL 3.5 LTS | Preferred PQC reference | Native ML-KEM, ML-DSA, SLH-DSA; release notes showed 3.5.10 patch. Verify current patch and module/configuration separately; FIPS algorithm standard != validated whole product. |
| Open Quantum Safe/liboqs | Research only | Upstream explicitly advises against relying on it for production or sensitive data. Use for comparative experiments only. |
| WireGuard | Ordinary private tunnel candidate | PSK adds independently provisioned secret but Curve25519/ChaCha20-Poly1305/hash dependencies remain. Do not classify as all-cipher fallback. |
| SPIFFE/SPIRE | Ordinary workload identity candidate | X.509/JWT SVID trust domain and issuer dependencies; short-lived identity reduces credential exposure, not signature-collapse immunity. |
| CycloneDX CBOM/IBM CBOMkit | Preferred discovery format | Source discovery can miss dynamically loaded/native/remote primitives. Correlate runtime configuration and manual confirmation; inventory is not proof. |
| TUF | Update framework reference | Threshold roots and expiry/version protection; compromised root threshold requires out-of-band recovery. Test stale signed metadata and rollback. |
| Sigstore/in-toto/SLSA | Supply-chain evidence candidate | Log consistency and signing identity not evidence of benign code; shared root and hash/signature failure remain. Use independent checkpoints. |
| Information-theoretic authentication | Research track | Wegman-Carter family, finite tag forgery bound, key management and replay binding. No bespoke production protocol without specialist review. |
| Shamir sharing | Research vault track | Independent secret shares; fewer-than-threshold secrecy only under assumptions. Reconstruction endpoint, malicious shares and backups matter. |
| Hardware entropy/media | Research track | NIST SP 800-90B entropy modeling and SP 800-88r2 sanitization; ordinary random generator or SSD overwrite not unconditional guarantees. |
| Capability sandbox, OS isolation | Evaluate separate boundaries | Namespaces/seccomp/least privilege/VMs; host/kernel/admin compromise may invalidate all. Compare independently administered deployment. |
| Byzantine protocols, verifiable computation | Research track | Consensus safety/liveness depend on fault thresholds, membership, networking and authentication. Reproduction is useful only within bounded semantics and independence. |
| MPC, TEEs, PUFs, QKD | Deferred comparison | Different assumptions and costs; TEEs depend on hardware/attestation, MPC protocols may depend on cryptography, QKD needs authenticated channel and specialized infrastructure. No default claims. |

## References verified during research
- NIST PQC standards: https://csrc.nist.gov/News/2024/postquantum-cryptography-fips-approved/ ; https://csrc.nist.gov/projects/post-quantum-cryptography/publications
- NIST IR 8547 final (2026-10-27): https://csrc.nist.gov/pubs/ir/8547/final ; NIST crypto-agility publications index includes CSWP 39 update 1 (2026-06-29).
- Envoy: https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ext_authz_filter.html
- OPA: https://www.openpolicyagent.org/docs/policy-language ; https://github.com/open-policy-agent/opa
- Coraza: https://owasp.org/projects/coraza-web-application-firewall
- OpenSSL: https://openssl-library.org/post/2025-04-08-openssl-35-final-release/index.html ; https://www.openssl-library.org/news/openssl-3.5-notes/
- OQS: https://openquantumsafe.org/about/
- WireGuard: https://www.wireguard.com/protocol/
- SPIFFE: https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/
- CBOM: https://github.com/IBM/CBOM ; https://cyclonedx.org/tool-center/
- TUF: https://theupdateframework.io/docs/security/ ; https://theupdateframework.io/docs/faq/
- Sigstore: https://docs.sigstore.dev/about/threat-model/
- Information-theoretic authentication literature: https://ieeexplore.ieee.org/abstract/document/6797875 (abstract only reviewed; full proof review required).
- Entropy and media: https://csrc.nist.gov/pubs/sp/800/90/b/final ; https://csrc.nist.gov/pubs/sp/800/88/r2/final
- CI restrictions: https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features

## Integration selection gates
Exact release hash, supported platforms, security advisories, maintenance window, SPDX/license and transitive notices, protocol interoperability, threat assumptions, resource benchmark, fault tests, rollback plan and independent review. No component is commercially accepted solely from this desk research.
