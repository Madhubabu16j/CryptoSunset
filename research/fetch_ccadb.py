"""Download every CA certificate published in the CCADB (the database Mozilla,
Microsoft, Google and Apple use), one year at a time, into one PEM file.

    python research/fetch_ccadb.py OUT.pem
"""
import csv
import io
import sys
import urllib.request

URL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeYear=%d"


def main(out):
    seen, n = set(), 0
    with open(out, "w", encoding="ascii") as fh:
        for year in range(1990, 2028):
            req = urllib.request.Request(URL % year, headers={"User-Agent": "cryptosunset-research/1.0"})
            try:
                text = urllib.request.urlopen(req, timeout=300).read().decode()
            except Exception as err:
                print(year, "failed:", err)
                continue
            got = 0
            for row in list(csv.reader(io.StringIO(text)))[1:]:
                if len(row) > 1 and row[0] not in seen and "BEGIN CERTIFICATE" in row[1]:
                    seen.add(row[0])
                    fh.write(row[1].strip().replace("'", "") + "\n")
                    got += 1
            n += got
            print(year, got, flush=True)
    print("total", n)


if __name__ == "__main__":
    main(sys.argv[1])
