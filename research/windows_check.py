"""Compare CryptoSunset's direct read of the Windows certificate stores with what
Windows' own certificate API reports (a list of SHA-1 thumbprints, made by
PowerShell: Get-ChildItem Cert:\\LocalMachine, Cert:\\CurrentUser -Recurse).

    python research/windows_check.py THUMBPRINTS.txt
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cryptosunset as cs  # noqa: E402


def main(path):
    with open(path, encoding="ascii", errors="ignore") as fh:
        want = {line.strip().upper() for line in fh if line.strip()}
    got = set()
    inv = cs.Inventory()
    add = inv.add

    def spy(der, place, reuse=False):
        got.add(hashlib.sha1(der).hexdigest().upper())
        add(der, place, reuse)
    inv.add = spy
    inv.windows()
    print("Windows API: %d unique, CryptoSunset: %d unique, both: %d" % (len(want), len(got), len(want & got)))
    print("only Windows sees:", len(want - got), sorted(want - got)[:10])
    print("only CryptoSunset sees:", len(got - want), sorted(got - want)[:10])
    print("not read:", inv.skipped[:5])


if __name__ == "__main__":
    main(sys.argv[1])
