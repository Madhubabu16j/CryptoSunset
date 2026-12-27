# Security

CryptoSunset is pointed at certificate stores, key vault exports and configuration files, some of which also
hold private keys. It is built so that nothing it reads can change those files, reach the network, or leave a
copy of a key behind.

## Reporting a vulnerability

Please report it privately through GitHub: **Security › Report a vulnerability** on this repository.
Include the version (`python cryptosunset.py --version`), what you ran and, if you can, a small crafted file
that shows the problem. Please do not attach real private keys or your organisation's certificates.

| Version | Supported |
|---|---|
| 1.0.x | yes |

## What the design protects

| Boundary | Threat | Control |
|---|---|---|
| **Files → tool** | Crafted or damaged files meant to crash or hang the scan | Every length is checked before it is read; files over 64 MB are skipped and listed; key-derivation rounds and nesting depth are capped. One bad file is listed under *Not read* and never stops the rest. Tested with 1,000,000 damaged files: 0 crashes, 0 hangs |
| **Tool → your files** | Changing what is examined | Files and stores are only opened for reading. Nothing is written unless you export a report, and then only the file you name |
| **Tool → network** | Sending inventory or keys anywhere | There is no network code. The program imports nothing that can open a connection |
| **Private keys** | A key being read, shown or copied | Keys are counted, never decrypted, printed, exported or kept. Windows stores are read from the registry, where private keys are not kept. Java keystore and .pfx key entries are skipped |
| **Reports → readers** | A report that runs code | HTML reports escape every value from a certificate. CSV and Excel cells cannot start a spreadsheet formula |
| **Supply chain** | A dependency being swapped | It uses only Python's standard library: nothing to download, nothing to pin |

## What it does not protect

- Reports list internal host names and where certificates are stored. Treat them as internal documents.
- A .pfx password given through `CRYPTOSUNSET_PFX_PASSWORD` is visible to other programs running as you.
