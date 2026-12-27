"""Compare CryptoSunset's own certificate reader and signature maths with OpenSSL
(through the `cryptography` package) on every certificate in a corpus.

    python research/crosscheck.py CORPUS [--limit N] [--workers 8]

CORPUS is what fetch_ct.py writes. Prints a summary and saves CORPUS/crosscheck.json
with every disagreement, so each one can be looked at.
"""
import argparse
import base64
import collections
import glob
import hashlib
import json
import multiprocessing as mp
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cryptosunset as cs  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization as S  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

PEM = re.compile(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)
ISSUERS = {}


def ders(path):
    with open(path, "rb") as fh:
        return [base64.b64decode(b) for b in PEM.findall(fh.read())]


PAIRS = {}


def init(corpus):
    for p in glob.glob(os.path.join(corpus, "issuers", "*.pem")):
        ISSUERS[os.path.basename(p)[:-4]] = ders(p)[0]
    for pf in glob.glob(os.path.join(corpus, "pairs*.csv")):
        with open(pf) as fh:
            for line in fh:
                leaf, _, iss = line.strip().partition(",")
                PAIRS[leaf] = iss


def expect(c):
    """What OpenSSL says, in CryptoSunset's terms."""
    k = c.public_key()
    if isinstance(k, rsa.RSAPublicKey):
        name, bits = "RSA-%d" % k.key_size, k.key_size
    elif isinstance(k, ec.EllipticCurvePublicKey):
        name, bits = "EC " + {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(k.curve.name, k.curve.name), None
    else:
        name, bits = type(k).__name__, None
    try:
        ca = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = False
    cn = c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    spki = hashlib.sha256(k.public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    return {"key": name, "bits": bits, "ca": ca, "cn": cn[0].value if cn else None, "spki": spki,
            "start": c.not_valid_before_utc.date(), "end": c.not_valid_after_utc.date()}


def check(der, issuer_fp):
    out = collections.Counter()
    bad = []
    try:
        ref = x509.load_der_x509_certificate(der)
        want = expect(ref)
    except Exception as err:
        out["openssl_cannot_read"] += 1
        try:
            cs.read_cert(der)
            out["we_read_but_openssl_cannot"] += 1
        except cs.DERError:
            out["both_reject"] += 1
        return out, [("openssl_cannot_read", str(err)[:80])]
    try:
        got = cs.read_cert(der)
    except Exception as err:
        out["we_cannot_read"] += 1
        return out, [("we_cannot_read", "%s: %s" % (type(err).__name__, str(err)[:80]))]
    out["read"] += 1
    checks = {"start": got["start"] == want["start"], "end": got["end"] == want["end"],
              "key": got["key"]["name"] == want["key"], "ca": got["ca"] == want["ca"],
              "fingerprint": got["key"]["id"] == want["spki"],
              "name": want["cn"] is None or got["subject"] == want["cn"]}
    for k, ok in checks.items():
        out[k + ("_ok" if ok else "_DIFF")] += 1
        if not ok:
            bad.append((k + "_DIFF", "%r vs openssl %r" % (
                {"start": got["start"], "end": got["end"], "key": got["key"]["name"], "ca": got["ca"],
                 "fingerprint": got["key"]["id"][:16], "name": got["subject"]}[k],
                {"fingerprint": want["spki"][:16], "name": want["cn"]}.get(k, want.get(k)))))
    issuer = ISSUERS.get(issuer_fp)
    if issuer:
        try:
            iss_ref = x509.load_der_x509_certificate(issuer)
            try:
                ref.verify_directly_issued_by(iss_ref)
                truth = True
            except Exception:
                truth = False
            mine = cs.signed_by(got, cs.read_cert(issuer)["key"])
        except Exception as err:
            out["sig_error"] += 1
            return out, bad + [("sig_error", "%s %s" % (type(err).__name__, str(err)[:80]))]
        if mine is None:
            out["sig_cannot_check"] += 1
            out["sig_cannot_check_" + got["sig_oid"]] += 1
        elif mine == truth:
            out["sig_agree_" + ("valid" if truth else "invalid")] += 1
            if mine:
                t = cs.signed_by(dict(got, digest=got["digest"][:-1] + bytes([got["digest"][-1] ^ 1])), cs.read_cert(issuer)["key"])
                out["tamper_rejected" if t is False else "tamper_NOT_rejected"] += 1
        else:
            out["sig_DISAGREE"] += 1
            bad.append(("sig_DISAGREE", "mine=%s openssl=%s %s" % (mine, truth, got["sig_oid"])))
    return out, bad


def job(path):
    total, bad = collections.Counter(), []
    for der in ders(path):
        h = hashlib.sha256(der).hexdigest()
        c, b = check(der, PAIRS.get(h, ""))
        total.update(c)
        bad += [(os.path.basename(path), h[:16], kind, msg) for kind, msg in b]
    return total, bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--workers", type=int, default=max(1, os.cpu_count() - 1))
    a = ap.parse_args()
    files = sorted(glob.glob(os.path.join(a.corpus, "leaves", "*.pem")))
    if a.limit:
        files = files[:a.limit]
    t0, total, bad = time.time(), collections.Counter(), []
    with mp.Pool(a.workers, init, (a.corpus,)) as pool:
        for i, (c, b) in enumerate(pool.imap_unordered(job, files, chunksize=1)):
            total.update(c)
            bad += b
            if (i + 1) % 50 == 0:
                print("%d/%d files, %d certs, %.0fs" % (i + 1, len(files), total["read"], time.time() - t0), flush=True)
    summary = dict(sorted(total.items()))
    summary["seconds"] = round(time.time() - t0)
    with open(os.path.join(a.corpus, "crosscheck.json"), "w") as fh:
        json.dump({"summary": summary, "disagreements": bad[:5000],
                   "disagreement_kinds": collections.Counter(b[2] for b in bad)}, fh, indent=1, default=str)
    print(json.dumps(summary, indent=1))
    print("disagreement kinds:", dict(collections.Counter(b[2] for b in bad)))
    for b in bad[:15]:
        print("  ", b)


if __name__ == "__main__":
    main()
