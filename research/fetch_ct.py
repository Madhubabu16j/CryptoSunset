"""Download a random sample of real certificates from a public Certificate
Transparency log (static "tiled" API, c2sp.org/static-ct-api).

This is research tooling: it uses the network. cryptosunset.py itself never does.

    python research/fetch_ct.py OUTDIR --tiles 400 [--log URL] [--seed 1]

Writes OUTDIR/leaves/NNNNN.pem (256 certificates per tile), OUTDIR/issuers/*.pem
and OUTDIR/pairs.csv (leaf sha256, issuer sha256), so every number can be re-run.
"""
import argparse
import base64
import concurrent.futures as cf
import gzip
import hashlib
import os
import random
import re
import time
import urllib.request

UA = {"User-Agent": "cryptosunset-research/1.0"}
LOG = "https://tuscolo2027h1.skylight.geomys.org/"


def get(url, tries=8):
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
                b = r.read()
            return gzip.decompress(b) if b[:2] == b"\x1f\x8b" else b
        except Exception as err:
            if i == tries - 1:
                raise
            wait = getattr(err, "headers", None) and err.headers.get("Retry-After")
            time.sleep(int(wait) if wait and wait.isdigit() else min(60, 3 * 2 ** i))


def tile_path(n):
    s = "%d" % n
    s = "0" * (-len(s) % 3) + s
    parts = [s[i:i + 3] for i in range(0, len(s), 3)]
    return "/".join(["x" + p for p in parts[:-1]] + parts[-1:])


def parse_tile(b):
    p, out = 0, []
    u = lambda n: int.from_bytes(b[p:p + n], "big")
    while p < len(b):
        p += 8
        et = u(2); p += 2
        if et == 0:
            n = u(3); p += 3; cert = b[p:p + n]; p += n
        else:
            p += 32; n = u(3); p += 3 + n
        n = u(2); p += 2 + n
        if et == 1:
            n = u(3); p += 3; cert = b[p:p + n]; p += n
        n = u(2); p += 2
        fps = [b[p + i:p + i + 32].hex() for i in range(0, n, 32)]
        p += n
        out.append((cert, fps))
    return out


def pem(der):
    b = base64.encodebytes(der).replace(b"\n", b"")
    return b"-----BEGIN CERTIFICATE-----\n" + b"\n".join(b[i:i + 64] for i in range(0, len(b), 64)) + b"\n-----END CERTIFICATE-----\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--tiles", type=int, default=400)
    ap.add_argument("--log", default=LOG)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--ccadb", help="PEM file from fetch_ccadb.py")
    a = ap.parse_args()
    size = int(get(a.log + "checkpoint").decode().splitlines()[1])
    full = size // 256
    rnd = random.Random(a.seed)
    picks = sorted(rnd.sample(range(full), a.tiles))
    for d in ("leaves", "issuers"):
        os.makedirs(os.path.join(a.out, d), exist_ok=True)
    tag = hashlib.sha256(a.log.encode()).hexdigest()[:6]
    seen, pairs, done, t0 = set(os.listdir(os.path.join(a.out, "issuers"))), [], 0, time.time()

    def one(n):
        dest = os.path.join(a.out, "leaves", "%s-%09d.pem" % (tag, n))
        if os.path.exists(dest):
            return []
        entries = parse_tile(get(a.log + "tile/data/" + tile_path(n)))
        with open(dest + ".tmp", "wb") as fh:
            fh.write(b"".join(pem(c) for c, _ in entries))
        os.replace(dest + ".tmp", dest)
        return [(hashlib.sha256(c).hexdigest(), f[0] if f else "", f) for c, f in entries]

    known = set()
    if a.ccadb:     # issuers already in the CCADB need no request to the log
        with open(a.ccadb, "rb") as fh:
            for b in re.findall(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", fh.read(), re.S):
                der = base64.b64decode(b)
                h = hashlib.sha256(der).hexdigest()
                known.add(h)
                if h + ".pem" not in seen:
                    seen.add(h + ".pem")
                    with open(os.path.join(a.out, "issuers", h + ".pem"), "wb") as fh2:
                        fh2.write(pem(der))
    missing = set()
    with cf.ThreadPoolExecutor(a.workers) as ex, open(os.path.join(a.out, "pairs-%s.csv" % tag), "a") as pf:
        for res in ex.map(one, picks):
            for leaf, iss, chain in res:
                pf.write("%s,%s\n" % (leaf, iss))
                missing.update(fp for fp in chain[:1] if fp + ".pem" not in seen)
            done += 1
            if done % 20 == 0:
                print("%d/%d tiles, %.0fs" % (done, len(picks), time.time() - t0), flush=True)
    print("issuers not in CCADB, fetching %d slowly from the log" % len(missing), flush=True)
    for fp in sorted(missing):
        try:
            der = get(a.log + "issuer/" + fp)
        except Exception as err:
            print("  could not fetch", fp[:16], err)
            continue
        with open(os.path.join(a.out, "issuers", fp + ".pem"), "wb") as fh:
            fh.write(pem(der))
        time.sleep(1)
    print("done: %d tiles from %s (log size %d) in %.0fs" % (done, a.log, size, time.time() - t0))


if __name__ == "__main__":
    main()
