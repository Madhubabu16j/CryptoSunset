# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org):
1.0.1 fixes bugs, 1.1.0 adds features, 2.0.0 changes how something already works.

## 1.0.0

The first public release.

**What it does**
- Sorts every certificate into *Fix now*, *Needs a decision*, *Switch at renewal*, *Already expired* or
  *Already post-quantum*, against the NIST IR 8547 dates (RSA and elliptic-curve deprecated after 2030, disallowed
  after 2035). Every answer says why.
- Finds what an expiry date hides: CAs that nobody renews on a schedule, renewals that kept the same key,
  Azure Key Vault certificates set to `reuseKey: true`, and certificates that outlive the CA that signed them.
- Proves who signed what with the signature itself (RSA, RSA-PSS, ECDSA P-256/384/521), not by matching names.
- Says what to do, in order, in plain words, and why renewal alone will not do it.

**What it reads**
- PEM, DER, CRT/CER, PKCS#7 (.p7b), PKCS#12 (.pfx/.p12, with no password or the one set in
  `CRYPTOSUNSET_PFX_PASSWORD`), Java keystores (JKS/JCEKS), Windows .sst files.
- This computer's Windows certificate stores (every store, machine and user).
- Azure Key Vault (`az keyvault certificate show`), AWS Certificate Manager (`aws acm get-certificate`) and
  Google Cloud Certificate Manager exports, Kubernetes TLS secrets.
- Certificates inside YAML, JSON, Terraform state, XML/.config and other text files, including base64 and
  escaped PEM.

**The app**
- Overview with a step-by-step plan, Certificates (searchable, with the reason for each), Chain, Timeline,
  Keys and Proof tabs. Light and dark look.
- Exports to Excel, HTML, CSV, JSON, Markdown and text. A saved JSON report opens again in the app.
- Runs on Windows (as a program, or with Python) and on Linux and macOS with Python 3.10 or newer
  (the macOS app window needs 3.11 or newer).
  The tests run on all three on every change.

**How it was tested** (scripts in `research/`)
- 1,003,520 real certificates from 7 Certificate Transparency logs: every field and every signature answer
  matches OpenSSL, 0 differences. 1,003,520 tampered copies: all rejected.
- 1,000,000 deliberately damaged files: 0 crashes, 0 hangs.
- 1,012,507 certificates in one run on one laptop core: 28 minutes. 10,472 public CA certificates: 10 seconds.
- Windows stores: 1,136 of 1,136 certificates, the same as Windows' own list.
- .pfx ciphers: 10,018 checks against official test vectors and OpenSSL.

**Known limits**
- Bulk exports from live Key Vault, AWS, Google Cloud and Kubernetes accounts are not yet tested on real tenants.
- "This computer" reads Windows stores only. On Linux and macOS, open the system certificate folder instead
  (for example `/etc/ssl/certs`).
