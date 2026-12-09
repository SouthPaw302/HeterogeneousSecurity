# Threat model and security contracts

Status: initial design, not validated.

## Failure scenarios
| Scenario | Required behavior | Residual limitation |
|---|---|---|
| Classical public-key break | Disable affected authentication and key exchange; require independently provisioned surviving credentials | Legacy clients may be unable to connect |
| Lattice-family break | Retire affected mechanisms; assess remaining algorithms and trust anchors | Hybrid protection depends on the actual combiner and authentication |
| Symmetric-cipher break | Stop confidential traffic over affected channels; allow only separately validated protection | Ordinary TLS/WireGuard cannot be assumed confidential |
| Hash/MAC/signature break | Disable affected verification paths; consult independently established evidence and physical authority | Audit hashes are not inherently immutable |
| Provider or worker compromise | Quarantine affected workers; require independently administered verification | Shared source, credentials and administration cause correlated failure |
| Authority compromise | Revoke authority, restrict operations, require independently provisioned approval | Quorum does not protect against threshold compromise |
| Endpoint compromise | Isolate endpoint, revoke capabilities, require clean recovery | Plaintext on a compromised endpoint is not protected by transport |
| Combined failure | Deny operations without sufficient surviving guarantees; use restricted offline recovery | Availability may be deliberately sacrificed |

## Operating regimes
Normal; affected public-key family disabled; broad computational cryptography degraded; offline/restricted operation. Regimes are policy-defined per operation, not an automatic score or global toggle. Missing evidence defaults to denial. Downgrade and recovery require independent authorization and fresh validation.

## Information-theoretic boundaries
One-time pads require uniformly random independent secret material, never reused, equal in length to plaintext, plus independent authentication and secure distribution. CSPRNG output is not an unconditional OTP. Study universal-hash authentication and its key-consumption bounds with vetted implementations. Secret sharing protects fewer-than-threshold shares under its assumptions, not plaintext during reconstruction. SSD overwrites cannot be assumed secure erasure.

## Independence model
Document provider, administration, credentials, source lineage, runtime, algorithm assumptions, entropy source, endpoint and physical custody for each enforcement mechanism. Treat unknown dependencies as correlated until demonstrated otherwise.

## Evidence and testing
Use synthetic inputs and owned isolated targets. Simulate capability loss by disabling adapters or supplying controlled invalid evidence, not by claiming a real primitive was broken. Record the exact threat, assumptions, expected property, observed property, false allow/deny outcomes and reproducible configuration.
