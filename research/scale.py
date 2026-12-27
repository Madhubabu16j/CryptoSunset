"""Measure how CryptoSunset behaves on a big input: time per stage and peak memory.

    python research/scale.py PATH [PATH ...] [--limit-files N]

Uses only the standard library (peak memory via the Windows API, or
resource.getrusage elsewhere), so the numbers describe the tool exactly as shipped.
"""
import argparse
import datetime
import glob
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cryptosunset as cs  # noqa: E402


def peak_mb():
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (n, ctypes.c_size_t) for n in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                                               "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                                               "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")]
        c = PMC()
        c.cb = ctypes.sizeof(c)
        k32 = ctypes.WinDLL("kernel32")
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
        k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(c), c.cb)
        return c.PeakWorkingSetSize / 2 ** 20
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--limit-files", type=int, default=0)
    a = ap.parse_args()
    t0 = time.time()
    inv = cs.Inventory()
    for p in a.paths:
        if os.path.isdir(p) and a.limit_files:
            for f in sorted(glob.glob(os.path.join(p, "*")))[:a.limit_files]:
                inv.file(f, os.path.relpath(f, p))
        else:
            inv.walk(p)
    t1 = time.time()
    certs = list(inv.certs.values())
    print("read: %d files, %d unique certificates, %.0fs, peak %.0f MB" % (inv.files, len(certs), t1 - t0, peak_mb()), flush=True)
    t2 = t1
    data = list(cs.rows(cs.judge(certs, datetime.date(2026, 12, 27), datetime.date(2031, 1, 1))))
    t3 = time.time()
    proofs = {}
    for c in certs:
        proofs[c["proof"]] = proofs.get(c["proof"], 0) + 1
    print("link (signature maths) + judge: %.0fs, links %s, peak %.0f MB" % (t3 - t1, proofs, peak_mb()), flush=True)
    groups = {}
    for r in data:
        groups[r["group"]] = groups.get(r["group"], 0) + 1
    print("judge + rows: %.0fs, groups %s" % (t3 - t2, groups))
    print("TOTAL %d certificates in %.0fs (%.0f per second), peak memory %.0f MB, not read: %d"
          % (len(certs), t3 - t0, len(certs) / max(t3 - t0, 1e-9), peak_mb(), len(inv.skipped)))


if __name__ == "__main__":
    main()
