# Research scripts: how every number was made

These scripts use the network and the `cryptography` package (`pip install
cryptography`). `cryptosunset.py` itself uses neither.

| Step | Command | What it does |
|---|---|---|
| 1 | `python research/fetch_ccadb.py ccadb.pem` | Every CA certificate in the CCADB, the database the browser makers use (10,472 on 27 Dec 2026). |
| 2 | `python research/fetch_all.py corpus ccadb.pem 560` | ~1,000,000 real certificates: random 256-certificate tiles from 7 public Certificate Transparency logs run by 5 operators. |
| 3 | `python research/crosscheck.py corpus` | Every certificate read by CryptoSunset and by OpenSSL; every field and every signature compared; tampered copies must fail. Disagreements saved to `corpus/crosscheck.json`. |
| 4 | `python research/cipher_check.py` | The PFX ciphers (AES, 3DES, RC2) against official test vectors and OpenSSL; PFX files in every encryption OpenSSL offers. |
| 5 | `python research/make_fuzz_seeds.py seeds corpus` then `python research/fuzz.py seeds --cases 1000000` | Damaged files: must never crash or hang. |
| 6 | `python research/windows_check.py thumbs.txt` | The Windows store reader against Windows' own certificate API (thumbprints from `Get-ChildItem Cert:\ -Recurse`). |
| 7 | `python research/scale.py corpus/leaves ccadb.pem` | Time and peak memory on the whole corpus. |
| 8 | `python research/study.py --ccadb ccadb.pem --corpus corpus --windows` | The real-world findings in the main README. |

Certificate Transparency logs and the CCADB are public by design: reading them
is what they are for. The downloads are rate-limited and identify themselves as
`cryptosunset-research`.
