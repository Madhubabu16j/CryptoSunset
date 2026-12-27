"""Download about 1,000,000 real certificates: random tiles from 7 public CT logs
run by 5 different operators, in parallel.

    python research/fetch_all.py CORPUS CCADB.pem [--tiles-per-log 560]
"""
import subprocess
import sys

LOGS = ["https://mon.sycamore.ct.letsencrypt.org/2027h1/",
        "https://mon.willow.ct.letsencrypt.org/2027h1/",
        "https://halloumi2027h1.mon.ct.ipng.ch/",
        "https://gouda2027h1.mon.ct.ipng.ch/",
        "https://monument2027h1.mon.ct.sectigo.com/",
        "https://eszigno2027h1.mon.ct.e-szigno.hu/",
        "https://storage.googleapis.com/parcelyard2027h1.prod.certificate.transparency.goog/"]


def main(corpus, ccadb, tiles=560):
    script = __file__.replace("fetch_all.py", "fetch_ct.py")
    procs = [subprocess.Popen([sys.executable, script, corpus, "--log", log, "--tiles", str(tiles),
                               "--ccadb", ccadb, "--workers", "2", "--seed", str(i + 1)])
             for i, log in enumerate(LOGS)]
    sys.exit(max(p.wait() for p in procs))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 560)
