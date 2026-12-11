# Phase 7 — Information-theoretic security research laboratory

Scope: isolated local synthetic experiments only. No integration into the deployed gateway; no public listener, customer data, actual physical entropy certification, or unconditional security claim. Original reference accounting code; established PyCryptodome library for XOR and Shamir, standard HMAC for computational integrity. Pin PyCryptodome 4.7.0 (2026-11-30) plus prior Phase 6 dependencies. Wheel hash and license closure/independent review remain open.

## Foundations and assumptions
Shannon perfect secrecy requires a secret uniformly random independent pad equal to message length, never reused, and no adversary access. Ciphertext length and traffic metadata may leak. The experiment consumes OS CSPRNG output, not certified physical full-entropy material. Statistical tests alone cannot establish true full entropy. NIST SP 800-90B addresses noise sources, entropy estimation and health tests; NISTIR 8427 addresses full-entropy assumptions. Future physical custody requires source characterization, independent distribution and protection at both endpoints. No key expansion can be presented as unconditional OTP.

Wegman-Carter authentication motivates independent, one-time authentication material. Here a tiny exact affine field experiment over F17 demonstrates uniform conditional tag probabilities for distinct single-symbol messages under fresh uniformly chosen coefficients. Forgery probability is 1/17 for one attempt, far too weak for use. No deployed universal hash protocol, no arbitrary-length-message or multi-attempt bound, no claim that HMAC is information theoretic. A production authentication construction, exact forgery bound, entropy and independent review remain mandatory.

Shamir threshold secrecy follows from uniform independent polynomial coefficients; fewer than k shares disclose no secret in the ideal mathematical model. Library randomness is computational in this demonstration. Library interpolation does not authenticate shares, so integrity is independently checked with conventional HMAC. This dealer can forge shares and knows the full secret; not verifiable secret sharing, MPC, or independent physical custody.

## Local accounting experiment
A fresh, exclusively created 0600 SQLite ledger in a private directory binds a session ID, capacity, monotonic allocation cursor and revision. Only ephemeral OS-generated material held in process memory; no API loads or resumes old pad material. Every reservation is committed before XOR or tag generation. A message of n bytes consumes n pad bytes plus 32 separately allocated HMAC key bytes. A pending receive range is burned before checking the tag, so a failed verification cannot reuse it. Abandoned ranges are never recovered. Live memory high-water counters checked against ledger every transition; mismatch, missing ledger or uncertain commit poisons whole session. Restart requires new session and material, even if old ledger has unconsumed ranges. Forked process cannot use inherited session through API; whole VM snapshot, compromised process, memory access, filesystem manipulation, rollback of all state and entropy reuse are out of scope. Memory overwrite is best effort, not secure erasure. This is a single-process closed-loop accounting proof, not a distributed protocol; attacker can cause loss of availability by burning pending ranges. No power-loss or hardware-backed monotonicity claims.

## Threshold experiment
16-byte synthetic secret split into 5 shares with threshold 3 using PyCryptodome Shamir. Five share indices mapped to four declared custody groups: indices 1/2 share group A; 3/4/5 each have separate logical group. All ten mathematical triples reconstruct. Guard requires exactly three distinct share indices AND custody groups, exact tenant/bundle/threshold, and separately checked HMAC tags. Seven triples are accepted, three correlated triples denied. All run on same machine/dealer. Two-share refusal is policy, not empirical proof of secrecy; separately enumerate ideal F17 polynomial distributions. Negative control: corrupt share passed directly to library can yield wrong secret without an error. This is why authenticated custody is required.

## Exact finite verification
- Byte XOR: enumerate all 65,536 message/pad pairs, each message/ciphertext pair occurs exactly once.
- One-symbol affine authentication: 272 ordered distinct symbol pairs, 289 possible keys each; check every joint tag pair occurs once.
- Degree-2 threshold polynomial: all ten share-location pairs, all 17 secrets and all 289 coefficient pairs; check all 289 observed share value pairs equiprobable for each secret.
These are exact combinatorial checks, not statistical entropy claims or formal verification of the actual library.

## References
- Shannon, Communication Theory of Secrecy Systems (1949): https://doi.org/10.1002/j.1538-7305.1949.tb00928.x
- Shamir, How to Share a Secret (1979): https://dspace.mit.edu/entities/publication/91c51bfc-5678-409c-80c5-44ce8fcdbadf
- Wegman and Carter, New Hash Functions and Their Use in Authentication and Set Equality (1981): https://research.ibm.com/publications/new-hash-functions-and-their-use-in-authentication-and-set-equality
- NIST SP 800-90B: https://csrc.nist.gov/pubs/sp/800/90/b/final
- NISTIR 8427: https://csrc.nist.gov/pubs/ir/8427/final
- PyCryptodome release: https://pypi.org/project/pycryptodome/4.7.0/ ; share integrity warning: https://www.pycryptodome.org/src/protocol/ss

## Reproduce
Install requirements-phase7.txt into a venv using binary wheels. Run python -m unittest discover -s tests -v and python -m hs_info.theory. Preserve all earlier tests. Report observed hosted outcomes, not inferred results. No production gateway or cryptographic failure continuity claim from this experiment.
