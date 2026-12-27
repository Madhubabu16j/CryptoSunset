"""Feed CryptoSunset deliberately damaged files and check it never crashes or hangs.

    python research/fuzz.py SEED_FOLDER [SEED_FOLDER ...] --cases 1000000 [--workers 8]

Seeds: every file in the folders (demo company, real certificates, PFX, P7B, SST,
Key Vault JSON...). Each case damages one seed in a random way (flip bytes, cut
it short, insert junk, break a length field), then reads it AND runs the full
analysis on what was read. A crash is any exception that escapes; a hang is a
case slower than 5 seconds. Failing inputs are saved so they can be replayed.
"""
import argparse
import collections
import datetime
import multiprocessing as mp
import os
import random
import sys
import time
import traceback

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cryptosunset as cs  # noqa: E402

SEEDS = []
TODAY, CUTOFF = datetime.date(2026, 12, 27), datetime.date(2031, 1, 1)


def init(folders, limit):
    for f in folders:
        for folder, _, names in os.walk(f):
            for n in sorted(names):
                p = os.path.join(folder, n)
                if os.path.getsize(p) <= limit:
                    with open(p, "rb") as fh:
                        SEEDS.append((n.lower(), fh.read()))
    os.environ[cs.PFX_PASSWORD_ENV] = "demo"


def damage(rnd, data):
    b = bytearray(data)
    for _ in range(rnd.randint(1, 4)):
        how = rnd.random()
        if not b:
            b = bytearray(os.urandom(4))
        if how < 0.45:
            for _ in range(rnd.randint(1, 8)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
        elif how < 0.6:
            b = b[:rnd.randrange(len(b))]
        elif how < 0.75:
            i = rnd.randrange(len(b) + 1)
            b[i:i] = os.urandom(rnd.randint(1, 16))
        elif how < 0.9:          # break a DER length: the classic parser killer
            i = rnd.randrange(len(b))
            b[i:i + 1] = rnd.choice([b"\x84\xff\xff\xff\xff", b"\x80", b"\x82\xff\xff", b"\x00", b"\x81\x7f"])
        else:
            i, j = sorted(rnd.randrange(len(b) + 1) for _ in range(2))
            b[i:j] = b[i:j] * rnd.randint(2, 4)
    return bytes(b)


def run(job):
    start, count, seed = job
    rnd = random.Random(seed)
    stats, fails = collections.Counter(), []
    for k in range(start, start + count):
        name, data = rnd.choice(SEEDS)
        bad = damage(rnd, data)
        t = time.time()
        try:
            inv = cs.Inventory()
            inv.read_bytes(bad, name, name)
            list(cs.rows(cs.judge(list(inv.certs.values()), TODAY, CUTOFF)))
            stats["read_ok" if inv.certs else "rejected_cleanly"] += 1
        except Exception as err:
            stats["CRASH"] += 1
            if len(fails) < 20:
                fails.append((k, name, type(err).__name__, str(err)[:100], traceback.format_exc()[-600:], bad))
        if time.time() - t > 5:
            stats["HANG"] += 1
            if len(fails) < 20:
                fails.append((k, name, "slow", "%.1fs" % (time.time() - t), "", bad))
    return stats, fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("seeds", nargs="+")
    ap.add_argument("--cases", type=int, default=100000)
    ap.add_argument("--workers", type=int, default=max(1, os.cpu_count() - 1))
    ap.add_argument("--out", default="fuzz-failures")
    ap.add_argument("--max-seed-bytes", type=int, default=64 * 1024)
    a = ap.parse_args()
    init(a.seeds, a.max_seed_bytes)
    print("%d seed files" % len(SEEDS), flush=True)
    step = 2000
    jobs = [(i, min(step, a.cases - i), i) for i in range(0, a.cases, step)]
    total, fails, t0 = collections.Counter(), [], time.time()
    with mp.Pool(a.workers, init, (a.seeds, a.max_seed_bytes)) as pool:
        for n, (s, f) in enumerate(pool.imap_unordered(run, jobs)):
            total.update(s)
            fails += f
            if (n + 1) % 25 == 0:
                print("%d cases, %s, %.0fs" % (sum(total.values()) - total["HANG"], dict(total), time.time() - t0), flush=True)
    os.makedirs(a.out, exist_ok=True)
    for k, name, kind, msg, tb, data in fails[:50]:
        with open(os.path.join(a.out, "%d-%s" % (k, name)), "wb") as fh:
            fh.write(data)
        print("\n%s %s: %s %s\n%s" % (k, name, kind, msg, tb))
    print("\nFINAL %d cases in %.0fs: %s" % (a.cases, time.time() - t0, dict(total)))


if __name__ == "__main__":
    main()
