# CryptoSunset: targets

Every number in the README must come from a script in `research/` that anyone
can re-run. A target that is missed is reported as missed, with the real number.

## The tool (unchanged rules)
One Python file, standard library only, read-only, no network, never prints or
decrypts private keys.

## Targets

| # | Area | Pass when |
|---|---|---|
| 1 | Correctness: reading | 1,000,000 real certificates from public Certificate Transparency logs, every field CryptoSunset uses (subject, issuer, dates, key type, key size, key fingerprint, CA flag) matches OpenSSL (via the `cryptography` package). Disagreements: 0, or each one explained. |
| 2 | Correctness: signatures | Every certificate whose issuer is in the corpus: CryptoSunset's own signature maths gives the same answer as OpenSSL. Tampered copies are rejected. |
| 3 | Scale | 1,000,000 certificates scanned in one run. Time and peak memory measured and published. |
| 4 | Robustness | 1,000,000 deliberately damaged files: 0 crashes, 0 hangs. |
| 5 | Formats | PEM, DER, PKCS#7 (.p7b), PFX/P12 (certificates only, keys never decrypted), Java JKS/JCEKS, Azure Key Vault JSON (single and bulk), Windows certificate stores read directly. |
| 6 | Real-world study | Findings on real certificates: key reuse across renewals, CAs valid past NIST's 2035 date, certificates that outlive their CA. |
| 7 | Dates | NIST IR 8547 (final, 2026): deprecated after 2030, disallowed after 2035. Both shown. |

## Status (measured 27 December 2026)

| # | Result | Pass? |
|---|---|---|
| 1 | 1,003,520 real certificates from 7 CT logs: every field matches OpenSSL, 0 disagreements | Pass |
| 2 | 1,003,520 of 1,003,520 signature answers agree with OpenSSL; 1,003,520 tampered copies rejected | Pass |
| 3 | 1,012,507 certificates in one run: 0 unreadable, 1,011,505 links proven by signature, 28 min on one laptop core (310 s read, 1,384 s link and judge), peak 3.1 GB. The first full runs exposed a cache flaw (slow path for the busiest CA keys); fixed, re-measured, and the 1M OpenSSL cross-check re-run on the new maths: 0 disagreements. | Pass |
| 4 | 1,000,000 damaged files: 0 crashes, 0 hangs (first run found 3 crashes; fixed) | Pass |
| 5 | All formats listed, each with a unit test; Windows stores match Windows' API (1,136 of 1,136); PFX ciphers pass 10,018 checks | Pass (Key Vault bulk and AD CS untested on real tenants) |
| 6 | See README, "What it found in the real world" | Pass |
| 7 | Both dates in the report and README | Pass |

## What is not claimed
- Live servers, revocation, whether a certificate is in use or trusted.
- Anything about how connections agree on keys ("record now, decrypt later").
