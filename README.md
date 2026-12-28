<img src="assets/logo.png" width="96" alt="CryptoSunset logo">

# CryptoSunset: which certificates will renewal fix, and which will it not?

[![CI](https://github.com/Madhubabu16j/CryptoSunset/actions/workflows/ci.yml/badge.svg)](https://github.com/Madhubabu16j/CryptoSunset/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg?logo=python&logoColor=white)](#quick-start)
[![Windows | Linux | macOS](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-555.svg)](#download)
[![Offline](https://img.shields.io/badge/network-none-555.svg)](SECURITY.md)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-555.svg)](#how-it-works)

**Expiry dashboards tell you when a certificate renews. CryptoSunset tells you whether that renewal will
actually move it off RSA and elliptic-curve keys before the post-quantum deadline, and proves why.**

<img src="docs/screenshots/overview-dark.png" alt="CryptoSunset overview: every publicly trusted CA, sorted into fix now, needs a decision and switch at renewal, with a step-by-step plan" width="100%">

## Contents

- [Why CryptoSunset](#why-cryptosunset)
- [What it reads](#what-it-reads)
- [A tour](#a-tour)
- [Download](#download)
- [Quick start](#quick-start)
- [Cloud and Kubernetes](#cloud-and-kubernetes)
- [Reports](#reports)
- [How it works](#how-it-works)
- [Validation](#validation)
- [What it found in the real world](#what-it-found-in-the-real-world)
- [Limitations](#limitations)
- [For developers](#for-developers)
- [Acknowledgements and legal](#acknowledgements-and-legal)

## Why CryptoSunset

RSA and elliptic-curve keys can be broken by a large enough quantum computer. NIST's final transition plan
(IR 8547) says they are **deprecated after 2030 and disallowed after 2035**. Most certificates expire and get
renewed long before then, and renewal is the moment to switch. The problem is the certificates where normal
renewal will *not* do it:

| What | Why renewal misses it |
|---|---|
| **CAs valid past 2030 or 2035** | Root and issuing CAs live 20 to 25 years and nobody renews them on a schedule |
| **Renewals that kept the same key** | A new certificate with the old key inside looks fixed on a dashboard and changes nothing |
| **Azure Key Vault `reuseKey: true`** | Every automatic renewal keeps the old key |
| **Certificates that outlive their CA** | They stop working on the CA's date, before their own |
| **Weak today** | RSA under 2048, DSA, SHA-1, MD5: no quantum computer needed |

For every certificate CryptoSunset says which group it is in, **why**, and **what to do first**, in plain words.

## What it reads

| Source | Formats |
|---|---|
| **Files and folders** | PEM, DER, CRT/CER, PKCS#7 (.p7b), PKCS#12 (.pfx/.p12), Java keystores (JKS/JCEKS), Windows .sst |
| **Certificates inside other files** | Kubernetes secrets, Terraform state, Helm and Ansible YAML, JSON, .NET `.config`/XML, base64 and escaped PEM |
| **This computer** | Every Windows certificate store, machine and user, read-only. On Linux and macOS: open `/etc/ssl/certs` |
| **Cloud exports** | Azure Key Vault, AWS Certificate Manager, Google Cloud Certificate Manager ([how](#cloud-and-kubernetes)) |
| **Its own reports** | A saved JSON report opens again in the app |

## A tour

### The plan, in order
The Overview at the top counts every group and lists what to do first, with the reason renewal alone will not
do it. Click a step to see the exact certificates.

### Every answer has a reason
<img src="docs/screenshots/certificates-dark.png" alt="Certificates tab: USERTrust RSA root renewed with the same key since 2000, valid to 2038, 301 CAs under it" width="100%">

Search by name, key, file or SHA-256. The panel on the right says why a certificate is in its group, which
key it has, who signed it, how many live certificates depend on it, and the file it came from.

### Who signed what, proven
<img src="docs/screenshots/chain-dark.png" alt="Chain tab: a root CA and the issuing CAs under it, each link proven by its signature" width="100%">

Each link is checked with the signature itself, not guessed from names, because real CAs reuse names.

### Where to start
<img src="docs/screenshots/timeline-dark.png" alt="Timeline tab: the busiest CAs drawn from today to their expiry against the 2031 cutoff and 2035" width="100%">

The CAs that need a decision, busiest first, against the 2031 cutoff and the 2035 line.

<table>
<tr>
<td width="50%"><img src="docs/screenshots/proof-dark.png" alt="Proof tab: signature links proven, files read, private keys never opened"><br><sub><b>Proof</b>: how sure each answer is, and what was not read.</sub></td>
<td width="50%"><img src="docs/screenshots/this-computer.png" alt="This computer: a Windows laptop's own certificate stores in the light look"><br><sub><b>This computer</b>: a Windows laptop's own stores, in the light look (Ctrl+D switches).</sub></td>
</tr>
</table>

Every screenshot is real output: the 10,472 publicly trusted CA certificates, and one ordinary laptop.

## Download

From the [latest release](https://github.com/Madhubabu16j/CryptoSunset/releases/latest):

| File | For |
|---|---|
| `CryptoSunset-1.0.0-windows-x64.exe` | Windows 10 and 11. One program, no Python needed. Double-click it |
| `cryptosunset-1.0.0.py` | Windows, Linux and macOS with Python 3.10 or newer. The same tool as one readable file |
| `SHA256SUMS.txt` | Checksums of both |

Check a download before you run it:

    certutil -hashfile CryptoSunset-1.0.0-windows-x64.exe SHA256      # Windows: compare with SHA256SUMS.txt
    sha256sum -c SHA256SUMS.txt --ignore-missing                       # Linux and macOS

The Windows program is not code-signed yet, so Windows may show "Windows protected your PC" the first time.
Choose **More info › Run anyway**, or use the `.py` file instead.

## Quick start

**Windows:** double-click the program, then **Open folder…**, **Open files…** or **This computer**.

**Any system, from the Python file:**

    python cryptosunset.py                    # the app
    python cryptosunset.py --app demo         # the app, showing an invented demo company
    python cryptosunset.py demo               # a text report in the terminal
    python cryptosunset.py C:\certs D:\ssl    # your own folders
    python cryptosunset.py windows            # this Windows computer's certificate stores

On Linux and macOS use `python3`. The app needs Tkinter, which most Python installs include
(Debian and Ubuntu: `sudo apt install python3-tk`). On macOS the app window needs Python 3.11 or newer
(the window library that comes with 3.10 crashes on current macOS); reports work on 3.10. On a server with no screen, save a JSON report and open it
later in the app on your laptop:

    python3 cryptosunset.py /etc/ssl/certs --json server-plan.json

**A .pfx with a password:** put it in an environment variable, never on the command line. Only the certificate
part is decrypted; private keys are counted, never opened.

    $env:CRYPTOSUNSET_PFX_PASSWORD = "the PFX password"     # PowerShell
    export CRYPTOSUNSET_PFX_PASSWORD='the PFX password'     # Linux, macOS

## Cloud and Kubernetes

CryptoSunset never connects to a cloud and never holds a password, token or key. You export with the tools you
already use, as yourself, and point CryptoSunset at the files.

| Where | Command | What it returns | Least access needed |
|---|---|---|---|
| **Azure Key Vault** | `az keyvault certificate show` | the public certificate (`cer`) and its policy, including `reuseKey` | certificate **Get** and **List** |
| **AWS Certificate Manager** | `aws acm get-certificate --certificate-arn ARN` | the certificate and its chain; never the key | `acm:GetCertificate` |
| **Google Cloud** | `gcloud certificate-manager certificates describe NAME --location=global --format=json` | `pemCertificate` | Certificate Manager Viewer |
| **Kubernetes** | see below | only the `tls.crt` half of TLS secrets | read secrets |

**Azure Key Vault, one vault** (PowerShell):

    $vault = "YOUR-VAULT"
    New-Item -ItemType Directory -Force exports | Out-Null
    az keyvault certificate list --vault-name $vault --query "[].name" -o tsv |
      ForEach-Object { az keyvault certificate show --vault-name $vault --name $_ > "exports/$vault-$_.json" }
    python cryptosunset.py exports

Every vault in the subscription: wrap the same lines in
`foreach ($vault in (az keyvault list --query "[].name" -o tsv)) { ... }`.
`certificate show` does not return the private key (that is `az keyvault secret show`, which you do not need).
With Azure RBAC, the built-in *Key Vault Certificate User* role can also read secrets; the tightest option is
a custom role with only `Microsoft.KeyVault/vaults/certificates/read`.

**Kubernetes:**

    kubectl get secrets -A --field-selector type=kubernetes.io/tls -o jsonpath="{range .items[*]}{.data.tls\.crt}{'\n'}{end}" > k8s-certs.txt

To see who signed your certificates, put your CA certificates in the same folder.

## Reports

    python cryptosunset.py C:\certs --html plan.html --xlsx plan.xlsx --csv plan.csv --json plan.json --md plan.md

| Format | For |
|---|---|
| **HTML** | people: the plan, every certificate and its reason, in one page |
| **Excel** | filtering and sorting: Plan, Summary and Not read sheets, frozen header |
| **CSV** | any other tool |
| **JSON** | scripts, and reopening in the app |
| **Markdown** | wikis and tickets |

The app exports the same formats from **Export**. Reports list internal host names: treat them as internal
documents.

## How it works

1. Reads each certificate's raw bytes with its own small decoder. Nothing is installed or downloaded: only
   Python's standard library is used.
2. Fingerprints the **key**, not only the certificate, so a renewal that kept the old key is visible.
3. **Proves who signed what** by checking the signature (RSA PKCS#1 v1.5 and PSS, ECDSA P-256/384/521). If it
   cannot prove a link, it says so and does not guess.
4. Builds the tree from roots to issuing CAs to servers, and counts what depends on each CA.
5. Sorts everything into *Fix now*, *Needs a decision*, *Switch at renewal*, *Check by hand*,
   *Already expired* and *Already post-quantum*, and writes the plan.

Read-only and offline by design: see [SECURITY.md](SECURITY.md).

## Validation

Every number below is measured by the scripts in [`research/`](research), which anyone can re-run.

| Test | Result |
|---|---|
| Reading, compared with OpenSSL field by field (name, dates, key type, key fingerprint, CA flag) | **1,003,520 real certificates, 0 differences** |
| Signature answers (who signed what), compared with OpenSSL | **1,003,520 of 1,003,520 agree** |
| Copies with a tampered signature | **1,003,520 of 1,003,520 rejected** |
| Deliberately damaged files (flipped bytes, cut files, broken lengths) | **1,000,000 cases, 0 crashes, 0 hangs** (the first run found 3 crashes; fixed) |
| Windows certificate stores, compared with Windows' own API | **1,136 of 1,136**, none missed, none extra |
| .pfx ciphers (AES, 3DES, RC2) | **10,018 checks** against official test vectors (FIPS-197, RFC 2268) and OpenSSL |
| Speed | **10,472** public CA certificates in **10 seconds**; **1,012,507** in one run on one laptop core in **28 minutes** |
| Automated tests | 22 tests on every change, on Windows, Linux and macOS |

## What it found in the real world

Run on 27 December 2026.

| Population | Result |
|---|---|
| **All 10,472 publicly trusted CA certificates** (CCADB) | 6,060 unexpired, **0 post-quantum**. **3,304 still valid after 2030, 1,505 (24.8%) after 2035**; the last expires in 2053. **483 CA keys reused across 1,148 CA certificates.** 42 CAs outlive the CA that signed them |
| **1,002,035 real website certificates** (7 Certificate Transparency logs, 5 operators) | **0 post-quantum.** Median lifetime 90 days, so renewal replaces them many times before 2030. But **99.2% chain up to a root still valid after 2035** |
| **One ordinary Windows 11 laptop** | 1,137 certificates: 160 need a decision, 6 weak today (including an RSA-512 and a DSA key Windows still ships), 108 valid after 2035 |

Website certificates renew every few months, so renewal fixes them. **The CAs above them do not.** That is
where the decisions are.

## Limitations

- It reads files and stores, not live servers or traffic. It cannot tell whether a certificate is in use,
  revoked or trusted.
- Signatures checked: RSA and ECDSA. Others are linked by name only, and marked.
- .pfx files protected by a public key, or with the newer PBMAC1 check, are listed as not read.
- Bulk exports from live Key Vault, AWS, Google Cloud and Kubernetes accounts are tested on sample files, not
  yet on real tenants.
- On macOS the app window needs Python 3.11 or newer. Reports work on 3.10.
- "This computer" reads Windows stores. On Linux and macOS, open the system certificate folder.
- It does not judge how connections agree on keys ("record now, decrypt later").
- The default cutoff, 2031-01-01, follows NIST IR 8547. Set your own with `--cutoff`.

## For developers

    python -m unittest test_cryptosunset      # 22 tests, standard library only (one opens the app window)
    python make_demo.py                       # rebuild the invented demo company (needs cryptography)

| Path | What |
|---|---|
| `cryptosunset.py` | the whole tool, one file |
| `test_cryptosunset.py` | the tests |
| `research/` | every script behind the validation numbers (some need `cryptography`; the tool never does) |
| `tools/build_windows.py` | builds the Windows program and checksums |
| `.github/workflows/` | tests on every change; a version tag (`v1.0.0`) builds and publishes the release |
| `CHANGELOG.md` | what changed in each version; the release text is copied from it |

Versions follow [semantic versioning](https://semver.org): 1.0.1 fixes bugs, 1.1.0 adds features.
Bug reports and ideas are welcome in [Issues](https://github.com/Madhubabu16j/CryptoSunset/issues);
security problems privately, as [SECURITY.md](SECURITY.md) describes.

## Acknowledgements and legal

- Deadlines: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), *Transition to Post-Quantum Cryptography
  Standards* (RSA and elliptic-curve deprecated after 2030, disallowed after 2035).
- Publicly trusted CA certificates: the [Common CA Database (CCADB)](https://www.ccadb.org).
- Real website certificates for testing: public [Certificate Transparency](https://certificate.transparency.dev) logs.
- Every reading and signature answer was checked against [OpenSSL](https://www.openssl.org). The test scripts in
  `research/` use the [cryptography](https://cryptography.io) package; CryptoSunset itself uses only Python's
  standard library.
- The Windows program is built with [PyInstaller](https://pyinstaller.org) and contains Python
  ([PSF License](https://docs.python.org/3/license.html)) and Tcl/Tk (BSD-style licence).

CryptoSunset is an independent project, not affiliated with or endorsed by NIST, Microsoft, Amazon Web Services,
Google or any certificate authority. Product names are trademarks of their owners. Use it only on systems and
files you are authorised to examine.

Licensed under the [MIT License](LICENSE). Copyright (c) 2026 Madhu Babu K.
