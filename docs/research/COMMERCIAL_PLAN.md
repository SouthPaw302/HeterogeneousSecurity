# Commercial strategy and validation
Status: hypotheses, not forecast or proof of demand. Do not claim revenue or customer traction.

## Competitors and positioning
Cloudflare already provides global proxy/WAF, tunnels and PQC with a stated 2027 target. Its network scale and commodity pricing are not realistically replicated in a bootstrap MVP. QuSecure offers cryptographic command/control, discovery and migration. SandboxAQ offers cryptography posture and discovery, including non-human identities. PQShield and established crypto vendors provide algorithm implementations/IP. TUF, OPA, CBOM and Sigstore already cover portions of the technical problem. Do not claim category exclusivity. Differentiate by verified per-operation survival maps, independently governed recovery and enforceable property-specific degradation; validate whether buyers value these over migration tooling.

Sources: https://developers.cloudflare.com/ssl/post-quantum-cryptography/ ; https://www.cloudflare.com/plans/ ; https://www.qusecure.com/quprotect/ ; https://www.sandboxaq.com/post/introducing-opencryptography ; https://www.sandboxaq.com/press/sandboxaq-and-dow-cio-partner-to-strengthen-us-defenses-against-quantum-and-ai-driven-cyber-threats ; https://csrc.nist.gov/pubs/ir/8547/final

## Initial customer hypotheses
Small software vendors and MSPs, security-conscious organizations with customer-controlled servers, operators of internal APIs and AI automation. Buyers: technical owner/security lead, CTO, MSP owner. Initial problem: cannot tell which operations depend on a failing certificate, issuer, shared key, library or provider, and cannot safely exercise continuity. Avoid regulated high-risk production pilots until competent independent review.

## Entry product: resilience assessment + local gateway
Start with authorized, read-only inventory and dependency map for one customer application. Report cryptographic migration and continuity gaps; simulate loss of a mechanism with no live disruption. Paid assessment can precede product subscription. Offer a narrow local enforcement pilot for a noncritical administrative workflow after tests. Customers retain data and endpoint ownership. Provide exportable reports and transparent limitations. No compulsory commercial inference API.

## Pricing experiments (illustrative; not market quotes)
- Fixed-scope readiness assessment: test $500–$1,500 for one small application and report.
- Self-hosted monitoring subscription: test $49–$199/month per environment, with limits and no 24/7 response promise.
- Managed pilot with setup and support: test $250–$750/month plus scoped onboarding, only after support-cost measurement.
- MSP multi-tenant channel: research reseller pricing after isolation and billing work.
Interview before choosing price; track sales cycle, conversion, onboarding hours, support load, cloud expenses and retention. Example: 10 customers at $99/month = $990 MRR before costs/taxes; not a prediction. Gross margin depends especially on support and hosting. No unlimited traffic promises.

## Low-cost validation sequence
1. Interview at least 10 target buyers; ask about recent outages, certificate/identity failures, inventory and continuity exercises, existing spend, procurement and willingness to pay. Avoid leading with hypothetical apocalypse.
2. Demonstrate a local synthetic workload: inventory -> declared failure -> surviving operations -> controlled recovery -> audit report.
3. Request three nonbinding design-partner commitments; seek one paid, fixed-scope assessment with clear limitations.
4. Measure onboarding time and recurring operational costs; stop or change direction if no concrete demand.
5. Run externally reviewed isolated enforcement pilot before taking responsibility for customer uptime or sensitive traffic.

## Unit economics / risks
Cost categories: persistent edge/control plane, bandwidth, storage, monitoring, independent audit, incident response, legal/insurance, support and updates. Project CI is permitted for related development/testing; not commercial traffic or unrelated compute. No need to build global network first; deploy alongside existing providers. Public repository publication may affect trade secrets and patent rights; consider a separate reviewed commercial distribution, branding and licensing plan with qualified counsel. Never claim quantum-proof, unhackable, or compliance certification without evidence.
