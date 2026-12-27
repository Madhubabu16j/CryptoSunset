#!/usr/bin/env python3
"""
CryptoSunset - which certificates will renewal fix, and which will it not?

RSA and elliptic-curve certificates have to be replaced with post-quantum ones.
Most expire and get renewed before that matters. The problem is the rest:
long-lived CAs, renewals that keep the same old key, certificates that outlive
the CA that signed them. CryptoSunset reads certificate files and Azure Key
Vault exports, proves which CA signed what, and sorts everything into a plan.

Read-only. No network. Standard library only. Never prints key material.

    python3 cryptosunset.py                      opens the window (or double-click the file)
    python3 cryptosunset.py FOLDER               text report
    python3 cryptosunset.py FOLDER --html plan.html --xlsx plan.xlsx --json plan.json --csv plan.csv --md plan.md
    python3 cryptosunset.py --app FOLDER         the window, already showing FOLDER
"""
import argparse
import base64
import csv
import datetime
import hashlib
import hmac
import html
import io
import json
import os
import re
import stat
import sys
import zipfile

VERSION = "1.0.0"
DISALLOWED = datetime.date(2035, 12, 31)    # NIST IR 8547 (final): RSA and EC disallowed after 2035
MAX_BYTES = 64 * 1024 * 1024


# ---------------------------------------------------------------- DER reader

class DERError(ValueError):
    pass


def tlv(data, pos=0):
    """One DER element: (tag, content, raw bytes, position after it)."""
    if pos + 2 > len(data):
        raise DERError("truncated")
    tag, n, p = data[pos], data[pos + 1], pos + 2
    if n & 0x80:
        size = n & 0x7F
        if not 1 <= size <= 4 or p + size > len(data):
            raise DERError("bad length")
        n = int.from_bytes(data[p:p + size], "big")
        p += size
    if p + n > len(data):
        raise DERError("content past end")
    return tag, data[p:p + n], data[pos:p + n], p + n


def kids(content):
    out, pos = [], 0
    while pos < len(content):
        tag, val, raw, pos = tlv(content, pos)
        out.append((tag, val, raw))
    return out


def oid(content):
    arcs, val = [], 0
    for b in content:
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(val)
            val = 0
    if not arcs:
        raise DERError("empty OID")
    first = min(arcs[0] // 40, 2)
    return ".".join(map(str, [first, arcs[0] - 40 * first] + arcs[1:]))


# ---------------------------------------------------------------- algorithms

PQ = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
      "2.16.840.1.101.3.4.3.19": "ML-DSA-87", "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
      "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024"}
PQ.update({"2.16.840.1.101.3.4.3.%d" % n: "SLH-DSA" for n in range(20, 32)})
RSA_OIDS = {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"}
EC_OID = "1.2.840.10045.2.1"
CLASSIC = {"1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.3.101.110": "X25519",
           "1.3.101.111": "X448", "1.2.840.10040.4.1": "DSA", "1.2.840.113549.1.3.1": "DH"}
# name, prime, a, b, order, generator x, generator y
CURVES = {
    "1.2.840.10045.3.1.7": ("P-256",
        0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff,
        0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
        0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
        0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
        0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5),
    "1.3.132.0.34": ("P-384",
        0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff,
        0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
        0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
        0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
        0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f),
    "1.3.132.0.35": ("P-521", 2 ** 521 - 1,
        0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
        0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
        0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
        0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650),
}
# signature OID -> (family, hash)
SIGS = {"1.2.840.113549.1.1.4": ("RSA", "md5"), "1.2.840.113549.1.1.5": ("RSA", "sha1"),
        "1.2.840.113549.1.1.11": ("RSA", "sha256"), "1.2.840.113549.1.1.12": ("RSA", "sha384"),
        "1.2.840.113549.1.1.13": ("RSA", "sha512"), "1.2.840.10045.4.1": ("ECDSA", "sha1"),
        "1.2.840.10045.4.3.2": ("ECDSA", "sha256"), "1.2.840.10045.4.3.3": ("ECDSA", "sha384"),
        "1.2.840.10045.4.3.4": ("ECDSA", "sha512")}
PSS_OID = "1.2.840.113549.1.1.10"
HASHES = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256",
          "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
DIGEST_INFO = {"md5": "3020300c06082a864886f70d020505000410", "sha1": "3021300906052b0e03021a05000414",
               "sha256": "3031300d060960864801650304020105000420",
               "sha384": "3041300d060960864801650304020205000430",
               "sha512": "3051300d060960864801650304020305000440"}


def read_spki(raw):
    """Describe a SubjectPublicKeyInfo. The hash identifies the key itself."""
    seq = kids(tlv(raw)[1])
    alg = kids(seq[0][1])
    kind = oid(alg[0][1])
    key = {"id": hashlib.sha256(raw).hexdigest(), "name": "unknown (%s)" % kind,
           "status": "unknown", "bits": None}
    point = seq[1][1][1:]
    if kind in PQ:
        key.update(name=PQ[kind], status="post-quantum")
    elif kind in RSA_OIDS:
        n, e = (int.from_bytes(k[1], "big") for k in kids(tlv(point)[1])[:2])
        key.update(name="RSA-%d" % n.bit_length(), status="classical", bits=n.bit_length(), rsa=(n, e))
    elif kind == EC_OID:
        curve = oid(alg[1][1]) if len(alg) > 1 and alg[1][0] == 6 else ""
        key.update(name="EC", status="classical")
        if curve in CURVES:
            key["name"] = "EC " + CURVES[curve][0]
            size = (CURVES[curve][1].bit_length() + 7) // 8
            if len(point) == 1 + 2 * size and point[0] == 4:
                key["ec"] = (curve, int.from_bytes(point[1:1 + size], "big"),
                             int.from_bytes(point[1 + size:], "big"))
    elif kind in CLASSIC:
        key.update(name=CLASSIC[kind], status="classical")
    return key


# ------------------------------------------- signature check (public maths only)

def _double(P, p):
    """Points are (X, Y, Z) with x = X/Z^2, y = Y/Z^3, which avoids slow division."""
    X, Y, Z = P
    if not Y or not Z:
        return 0, 1, 0
    d, g = Z * Z % p, Y * Y % p
    b = X * g % p
    a = 3 * (X - d) * (X + d) % p
    x = (a * a - 8 * b) % p
    return x, (a * (4 * b - x) - 8 * g * g) % p, 2 * Y * Z % p


def _add(P, Q, p):
    if not P[2]:
        return Q
    if not Q[2]:
        return P
    zp, zq = P[2] * P[2] % p, Q[2] * Q[2] % p
    u, v = P[0] * zq % p, Q[0] * zp % p
    s, t = P[1] * Q[2] * zq % p, Q[1] * P[2] * zp % p
    if u == v:
        return _double(P, p) if s == t else (0, 1, 0)
    h, r = v - u, t - s
    hh = h * h % p
    hhh, k = h * hh % p, u * hh % p
    x = (r * r - hhh - 2 * k) % p
    return x, (r * (k - x) - s * hhh) % p, h * P[2] * Q[2] % p


def _madd(P, x2, y2, p):
    """P + (x2, y2) where the second point is plain (Z = 1): fewer multiplications than _add."""
    X, Y, Z = P
    if not Z:
        return x2, y2, 1
    zz = Z * Z % p
    v, t = x2 * zz % p, y2 * Z * zz % p
    if X == v:
        return _double(P, p) if Y == t else (0, 1, 0)
    h, r = v - X, t - Y
    hh = h * h % p
    hhh, k = h * hh % p, X * hh % p
    x = (r * r - hhh - 2 * k) % p
    return x, (r * (k - x) - Y * hhh) % p, h * Z % p


_TABLES, _SEEN = {}, {}


def _table(key, p, bits, w):
    """j * 2^(w*k) * P for every w-bit window k, as plain (x, y), so u * P needs only
    about bits/w additions. Built once per point: the curve's generator, and CA keys
    that sign many certificates."""
    t = _TABLES.get(key)
    if t is None:
        pts, P = [], (key[1], key[2], 1)
        for _ in range(0, bits, w):
            base = P
            for _ in range(1, 1 << w):
                pts.append(P)
                P = _add(P, base, p)          # ends at 2^w * base: the next row's base
        # all points to plain (x, y) with one slow inversion (Montgomery's trick)
        pre, acc = [], 1
        for P in pts:
            pre.append(acc)
            acc = acc * P[2] % p
        inv, flat = pow(acc, -1, p), [None] * len(pts)
        for i in range(len(pts) - 1, -1, -1):
            zi = inv * pre[i] % p
            inv = inv * pts[i][2] % p
            z2 = zi * zi % p
            flat[i] = (pts[i][0] * z2 % p, pts[i][1] * z2 * zi % p)
        n = (1 << w) - 1
        t = [[None] + flat[j:j + n] for j in range(0, len(flat), n)]
        _TABLES[key] = t
    return t


def _times(table, u, p):
    R, k, m = (0, 1, 0), 0, len(table[0]) - 1
    w = m.bit_length()
    while u:
        if u & m:
            R = _madd(R, *table[k][u & m], p)
        u, k = u >> w, k + 1
    return R


def pss_params(raw):
    """RSA-PSS settings: hash, mask hash, salt length (RFC 4055 defaults: SHA-1, 20)."""
    h, mgf, salt = "sha1", "sha1", 20
    for tag, val, _ in kids(tlv(raw)[1]) if raw else []:
        inner = tlv(val)
        if tag == 0xA0:
            h = HASHES[oid(kids(inner[1])[0][1])]
        elif tag == 0xA1:
            mgf = HASHES[oid(kids(kids(inner[1])[1][1])[0][1])]
        elif tag == 0xA2:
            salt = int.from_bytes(inner[1], "big")
    return h, mgf, salt


def _pss_ok(m, n, digest, h, mgf, slen):
    """EMSA-PSS verification (RFC 8017, 9.1.2)."""
    embits = n.bit_length() - 1
    emlen, hlen = (embits + 7) // 8, len(digest)
    if m >> (8 * emlen) or emlen < hlen + slen + 2:
        return False
    em, zero_bits = m.to_bytes(emlen, "big"), 8 * emlen - embits
    if em[-1] != 0xBC or (zero_bits and em[0] >> (8 - zero_bits)):
        return False
    masked, H = em[:emlen - hlen - 1], em[emlen - hlen - 1:-1]
    mask, c = b"", 0
    while len(mask) < len(masked):
        mask += hashlib.new(mgf, H + c.to_bytes(4, "big")).digest()
        c += 1
    db = bytearray(a ^ b for a, b in zip(masked, mask))
    db[0] &= 0xFF >> (8 * emlen - embits)
    pad = emlen - hlen - slen - 2
    if any(db[:pad]) or db[pad] != 1:
        return False
    return hashlib.new(h, bytes(8) + digest + bytes(db[len(db) - slen:] if slen else b"")).digest() == H


def sig_hash(cert):
    if cert["sig_oid"] == PSS_OID:
        try:
            return pss_params(cert["sig_params"])[0]
        except (KeyError, IndexError, ValueError):
            return None
    return SIGS.get(cert["sig_oid"], (None, None))[1]


def signed_by(cert, key):
    """True or False when the maths can be checked, None when it cannot."""
    if cert["sig_oid"] == PSS_OID:
        if "rsa" not in key:
            return None if key["status"] == "unknown" else False
        try:
            h, mgf, slen = pss_params(cert["sig_params"])
        except (KeyError, IndexError, ValueError):
            return None
        digest = cert["digest"]
        if digest is None:
            return None
        n, e = key["rsa"]
        s = int.from_bytes(cert["sig"], "big")
        if not 512 <= n.bit_length() <= 16384 or e.bit_length() > 64:
            return None
        return s < n and _pss_ok(pow(s, e, n), n, digest, h, mgf, slen)
    family, hname = SIGS.get(cert["sig_oid"], (None, None))
    if not family:
        return None
    digest = cert["digest"]
    if digest is None:      # e.g. MD5 disabled on a hardened system
        return None
    sig = cert["sig"]
    if family == "RSA" and "rsa" in key:
        n, e = key["rsa"]
        size = (n.bit_length() + 7) // 8
        if not 512 <= n.bit_length() <= 16384 or e.bit_length() > 64:
            return None
        if len(sig) != size:
            return False
        tail = bytes.fromhex(DIGEST_INFO[hname]) + digest
        want = b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail
        return pow(int.from_bytes(sig, "big"), e, n).to_bytes(size, "big") == want
    if family == "ECDSA" and "ec" in key:
        curve, x, y = key["ec"]
        _, p, b, order, gx, gy = CURVES[curve]
        if (y * y - (x * x * x - 3 * x + b)) % p:
            return False
        try:
            r, s = (int.from_bytes(k[1], "big") for k in kids(tlv(sig)[1]))
        except (DERError, ValueError):
            return False
        if not (0 < r < order and 0 < s < order):
            return False
        z = int.from_bytes(digest, "big") >> max(0, len(digest) * 8 - order.bit_length())
        w = pow(s, -1, order)
        u, v = z * w % order, r * w % order
        bits = order.bit_length()
        R = _times(_table((curve, gx, gy), p, bits, 8), u, p)
        qkey = (curve, x, y)
        _SEEN[qkey] = _SEEN.get(qkey, 0) + 1
        if qkey not in _TABLES and _SEEN[qkey] >= 8 and len(_TABLES) >= 64:
            # full: keep tables for the CA keys that sign the most (else the first 64 roots read win)
            low = min((k for k in _TABLES if k in _SEEN), key=_SEEN.get, default=None)
            if low and _SEEN[low] * 2 < _SEEN[qkey]:
                del _TABLES[low]
        if qkey in _TABLES or (_SEEN[qkey] >= 8 and len(_TABLES) < 64):    # a busy CA key: worth a table
            R = _add(R, _times(_table(qkey, p, bits, 6), v, p), p)
        else:
            Q, V = (x, y, 1), (0, 1, 0)
            for i in range(v.bit_length() - 1, -1, -1):
                V = _double(V, p)
                if v >> i & 1:
                    V = _add(V, Q, p)
            R = _add(R, V, p)
        if not R[2]:
            return False
        zi = pow(R[2], -1, p)
        return R[0] * zi * zi % p % order == r
    if family in ("RSA", "ECDSA"):
        return None if key["status"] == "unknown" or key["name"] == "EC" else False
    return None


# ---------------------------------------------------------------- certificate

def read_time(tag, val):
    s = val.decode("ascii")
    if tag == 0x17:
        s = ("20" if int(s[:2]) < 50 else "19") + s
    return datetime.date(int(s[:4]), int(s[4:6]), int(s[6:8]))


def read_name(content):
    """Common name if there is one, otherwise the last part of the name."""
    last = ""
    for _, rdn, _ in kids(content):
        for _, atv, _ in kids(rdn):
            k = kids(atv)
            last = k[1][1].decode("utf-16-be" if k[1][0] == 0x1E else "utf-8", "replace")
            if oid(k[0][1]) == "2.5.4.3":
                return last
    return last


def read_cert(der):
    try:
        tag, body, raw, _ = tlv(der)
        if tag != 0x30:
            raise DERError("not a certificate")
        tbs, alg, sig = kids(body)[:3]
        f = kids(tbs[1])
        if f[0][0] == 0xA0:
            f = f[1:]
        start, end = kids(f[3][1])[:2]
        ak = kids(alg[1])
        c = {"id": hashlib.sha256(raw).hexdigest(), "sig": sig[1][1:],
             "sig_oid": oid(ak[0][1]), "sig_params": ak[1][2] if len(ak) > 1 and ak[1][0] == 0x30 else b"",
             "issuer_raw": f[2][2], "subject_raw": f[4][2],
             "issuer": read_name(f[2][1]), "subject": read_name(f[4][1]),
             "start": read_time(start[0], start[1]), "end": read_time(end[0], end[1]),
             "key": read_spki(f[5][2]), "ca": False, "places": [], "vault_reuse": False}
        for tag, val, _ in f[6:]:
            if tag != 0xA3:
                continue
            for _, ext, _ in kids(tlv(val)[1]):
                e = kids(ext)
                if oid(e[0][1]) == "2.5.29.17":          # subjectAltName
                    names = [v.decode("ascii", "replace") for t, v, _ in kids(tlv(e[-1][1])[1]) if t == 0x82]
                    c["subject"] = c["subject"] or (names[0] if names else "")
                if oid(e[0][1]) == "2.5.29.19":          # basicConstraints
                    c["ca"] = any(t == 1 and v != b"\x00" for t, v, _ in kids(tlv(e[-1][1])[1]))
        c["subject"] = c["subject"] or "(no name)"
        h = sig_hash(c)     # keep only the hash of the signed part: 32-64 bytes instead of ~1 KB
        try:
            c["digest"] = hashlib.new(h, tbs[2]).digest() if h else None
        except ValueError:
            c["digest"] = None
        return c
    except (IndexError, ValueError, OverflowError) as err:
        raise DERError("unreadable certificate: %s" % err)


# ---------------------------------------------------------------- file readers

PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
STORES = (".p12", ".pfx")
# text files where certificates hide inside other formats: Kubernetes secrets, Terraform state,
# AWS/GCP CLI output, .NET config, Ansible, Helm values, HAR files ...
TEXTY = (".json", ".yaml", ".yml", ".tf", ".tfstate", ".tfvars", ".bicep", ".xml", ".config", ".conf",
         ".cfg", ".ini", ".properties", ".env", ".txt", ".toml", ".ps1", ".sh", ".har", ".csv", ".md")
B64_DER = re.compile(rb"MII[A-Za-z0-9+/]{300,}={0,2}")             # base64 certificate, no PEM armour
B64_PEM = re.compile(rb"LS0tLS1CRUdJT[A-Za-z0-9+/]{40,}={0,2}")    # base64 of '-----BEGIN ...' (Kubernetes)


def jks_certs(data):
    """Java keystores keep certificates in the clear; private keys are skipped."""
    pos = 12

    def take(n):
        nonlocal pos
        if n < 0 or pos + n > len(data):
            raise DERError("truncated keystore")
        pos += n
        return data[pos - n:pos]

    def num(n):
        return int.from_bytes(take(n), "big")
    if len(data) < 12:
        raise DERError("truncated keystore")
    version, out = int.from_bytes(data[4:8], "big"), []
    for _ in range(int.from_bytes(data[8:12], "big")):
        kind = num(4)
        take(num(2))
        take(8)
        if kind == 1:
            take(num(4))
            count = num(4)
        elif kind == 2:
            count = 1
        else:
            raise DERError("keystore holds an entry type that is not supported")
        for _ in range(count):
            if version == 2:
                take(num(2))
            out.append(take(num(4)))
    return out


P7_SIGNED = bytes.fromhex("06092a864886f70d010702")      # OID 1.2.840.113549.1.7.2 (signedData)


def p7_certs(der):
    """Certificates inside a PKCS#7 bundle (.p7b / .p7c), as Windows and CAs export chains."""
    k = kids(tlv(der)[1])
    if oid(k[0][1]) != "1.2.840.113549.1.7.2":
        raise DERError("PKCS#7 file without certificates")
    for tag, val, _ in kids(tlv(k[1][1])[1])[3:]:
        if tag == 0xA0:
            return [raw for _, _, raw in kids(val)]
    return []


def store_certs(data, pos=0):
    """Windows serialized certificate store: registry 'Blob' values and .sst files.
    Each entry is (property id, 1, length, data) in little-endian; id 0x20 is the certificate."""
    out = []
    while pos + 12 <= len(data):
        pid, n = int.from_bytes(data[pos:pos + 4], "little"), int.from_bytes(data[pos + 8:pos + 12], "little")
        pos += 12
        if pid == 0 and n == 0:
            break
        if pos + n > len(data):
            raise DERError("truncated certificate store")
        if pid == 0x20:
            out.append(data[pos:pos + n])
        pos += n
    return out


def json_docs(text):
    """One JSON document, or several in a row (a loop of `az ... show` into one file)."""
    dec, pos, out = json.JSONDecoder(), 0, []
    while True:
        while pos < len(text) and text[pos] in " \t\r\n,":
            pos += 1
        if pos >= len(text):
            return out
        obj, pos = dec.raw_decode(text, pos)
        out.append(obj)


# ---------------------------------------------------------------- PFX / PKCS#12
# A .pfx keeps its certificates encrypted with the file's password. CryptoSunset
# decrypts only the certificate part. Private key parts are counted, never decrypted.
# The ciphers below are the standard ones (AES, 3DES, RC2), written out because
# Python's standard library has none; research/cipher_check.py tests them against OpenSSL.

PFX_PASSWORD_ENV = "CRYPTOSUNSET_PFX_PASSWORD"
MAX_ROUNDS = 1000000


class PasswordNeeded(DERError):
    pass


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = (a << 1) ^ 0x11B if a & 0x80 else a << 1
        b >>= 1
    return r


_AES = {}


def _aes_tables():
    if not _AES:
        sbox = []
        for x in range(256):
            v, e, b = 1, 254, x                  # inverse in GF(2^8) is x^254
            while e:
                if e & 1:
                    v = _gmul(v, b)
                b, e = _gmul(b, b), e >> 1
            v = v if x else 0
            sbox.append(v ^ 0x63 ^ (((v << 1) | (v >> 7)) & 255) ^ (((v << 2) | (v >> 6)) & 255)
                        ^ (((v << 3) | (v >> 5)) & 255) ^ (((v << 4) | (v >> 4)) & 255))
        inv = [0] * 256
        for i, v in enumerate(sbox):
            inv[v] = i
        _AES.update(s=sbox, i=inv, m=[[_gmul(x, k) for x in range(256)] for k in (9, 11, 13, 14)],
                    shift=[i % 4 + 4 * ((i // 4 - i % 4) % 4) for i in range(16)])
    return _AES


def _aes(key):
    T = _aes_tables()
    sbox, nk = T["s"], len(key) // 4
    w, rcon = [list(key[4 * i:4 * i + 4]) for i in range(nk)], 1
    for i in range(nk, 4 * (nk + 7)):
        t = w[-1]
        if i % nk == 0:
            t = [sbox[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _gmul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = [sbox[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    rk = [sum(w[4 * r:4 * r + 4], []) for r in range(nk + 7)]
    m9, m11, m13, m14 = T["m"]
    inv, shift = T["i"], T["shift"]

    def decrypt(blk):
        s = [a ^ b for a, b in zip(blk, rk[-1])]
        for r in range(len(rk) - 2, -1, -1):
            k = rk[r]
            s = [inv[s[shift[i]]] ^ k[i] for i in range(16)]
            if r:
                t = []
                for c in range(0, 16, 4):
                    a0, a1, a2, a3 = s[c:c + 4]
                    t += [m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3], m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3],
                          m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3], m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3]]
                s = t
        return bytes(s)
    return decrypt, 16


_DES_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
           64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
           61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_DES_FP = [_DES_IP.index(i) + 1 for i in range(1, 65)]
_DES_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
          16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
          2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_DES_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
            63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_DES_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
            41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_DES_S = [bytes(s) for s in (
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11])]


def _perm(x, table, n):
    """Pick bits of an n-bit number by position, counted from 1 on the left."""
    out = 0
    for t in table:
        out = (out << 1) | (x >> (n - t) & 1)
    return out


def _des_keys(key):
    k = _perm(int.from_bytes(key, "big"), _DES_PC1, 64)
    c, d, out = k >> 28, k & 0xFFFFFFF, []
    for s in _DES_SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        out.append(_perm(c << 28 | d, _DES_PC2, 56))
    return out


def _des_block(keys, x):
    x = _perm(x, _DES_IP, 64)
    l, r = x >> 32, x & 0xFFFFFFFF
    for k in keys:
        e, f = _perm(r, _DES_E, 32) ^ k, 0
        for i in range(8):
            six = e >> (42 - 6 * i) & 0x3F
            f = f << 4 | _DES_S[i][(six & 0x20) | (six & 1) << 4 | (six >> 1 & 0xF)]
        l, r = r, l ^ _perm(f, _DES_P, 32)
    return _perm(r << 32 | l, _DES_FP, 64)


def _3des(key):
    k1, k2, k3 = (_des_keys(key[i:i + 8]) for i in (0, 8, 16 if len(key) == 24 else 0))
    d1, e2, d3 = k1[::-1], k2, k3[::-1]

    def decrypt(blk):
        x = _des_block(d3, int.from_bytes(blk, "big"))
        return _des_block(d1, _des_block(e2, x)).to_bytes(8, "big")
    return decrypt, 8


_RC2_PI = bytes.fromhex(
    "d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2179a59f587b34f1361456d8d09817d32"
    "bd8f40eb86b77b0bf09521225c6b4e8254d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb626"
    "6fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed708e8eade8052eef784aa72ac354d6a2a"
    "961ad2715a1549744b9fd05e0418a4ecc2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b25559731"
    "2d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a90d38341bab33ffb0bb480c5fb9b1cd2e"
    "c5f3db47e5a59c770aa62068fe7fc1ad")


def _rc2(key, bits):
    """RC2 (RFC 2268). Old .pfx files use it with 40-bit keys for the certificates."""
    t, t8 = len(key), (bits + 7) // 8
    L = list(key) + [0] * (128 - t)
    for i in range(t, 128):
        L[i] = _RC2_PI[(L[i - 1] + L[i - t]) & 255]
    L[128 - t8] = _RC2_PI[L[128 - t8] & (255 % (1 << (8 + bits - 8 * t8)))]
    for i in range(127 - t8, -1, -1):
        L[i] = _RC2_PI[L[i + 1] ^ L[i + t8]]
    K = [L[2 * i] | L[2 * i + 1] << 8 for i in range(64)]

    def decrypt(blk):
        R, j = [blk[2 * i] | blk[2 * i + 1] << 8 for i in range(4)], 63
        for rounds, mash in ((5, True), (6, True), (5, False)):
            for _ in range(rounds):
                for i, s in ((3, 5), (2, 3), (1, 2), (0, 1)):
                    R[i] = ((R[i] >> s) | (R[i] << (16 - s))) & 0xFFFF
                    R[i] = (R[i] - K[j] - (R[i - 1] & R[i - 2]) - (~R[i - 1] & R[i - 3])) & 0xFFFF
                    j -= 1
            if mash:
                for i in (3, 2, 1, 0):
                    R[i] = (R[i] - K[R[i - 1] & 63]) & 0xFFFF
        return bytes(b for r in R for b in (r & 255, r >> 8))
    return decrypt, 8


def cbc_decrypt(cipher, iv, data):
    decrypt, size = cipher
    if not data or len(data) % size or len(iv) != size:
        raise DERError("damaged encrypted data")
    out, prev = bytearray(), iv
    for i in range(0, len(data), size):
        blk = data[i:i + size]
        out += bytes(a ^ b for a, b in zip(decrypt(blk), prev))
        prev = blk
    n = out[-1]
    if not 1 <= n <= size or out[-n:] != bytes([n]) * n:
        raise PasswordNeeded("wrong password")
    return bytes(out[:-n])


def p12_kdf(hname, password, salt, purpose, rounds, n):
    """Key derivation from PKCS#12 (RFC 7292, appendix B). purpose: 1 key, 2 IV, 3 MAC key."""
    u, v = hashlib.new(hname).digest_size, hashlib.new(hname).block_size

    def fill(x):
        size = v * -(-len(x) // v)
        return (x * (size // len(x) + 1))[:size] if x else b""
    I, out = bytearray(fill(salt) + fill(password)), b""
    while len(out) < n:
        A = hashlib.new(hname, bytes([purpose]) * v + bytes(I)).digest()
        for _ in range(rounds - 1):
            A = hashlib.new(hname, A).digest()
        out += A
        B = int.from_bytes((A * (v // u + 1))[:v], "big") + 1
        for j in range(0, len(I), v):
            I[j:j + v] = ((int.from_bytes(I[j:j + v], "big") + B) & ((1 << 8 * v) - 1)).to_bytes(v, "big")
    return out[:n]


P12_PBE = {"1.2.840.113549.1.12.1.3": (_3des, 24), "1.2.840.113549.1.12.1.4": (_3des, 16),
           "1.2.840.113549.1.12.1.5": (lambda k: _rc2(k, 128), 16), "1.2.840.113549.1.12.1.6": (lambda k: _rc2(k, 40), 5)}
PBES2_CIPHERS = {"2.16.840.1.101.3.4.1.2": (_aes, 16), "2.16.840.1.101.3.4.1.22": (_aes, 24),
                 "2.16.840.1.101.3.4.1.42": (_aes, 32), "1.2.840.113549.3.7": (_3des, 24)}
PRFS = {"1.2.840.113549.2.7": "sha1", "1.2.840.113549.2.8": "sha224", "1.2.840.113549.2.9": "sha256",
        "1.2.840.113549.2.10": "sha384", "1.2.840.113549.2.11": "sha512"}


def _rounds(raw, limit=200000):
    """Iteration counts come from the file. The PKCS#12 derivation runs in pure Python
    (~1 s per million rounds), so a damaged or hostile file must not set a huge one.
    Real files use 2,000-10,000. PBKDF2 runs in C and may go to MAX_ROUNDS."""
    n = int.from_bytes(raw, "big")
    if not 1 <= n <= limit:
        raise DERError("unreasonable iteration count %d" % n)
    return n


def _octets(tag, val):
    """OCTET STRING, also the 'constructed' form some tools write (chunks in a row)."""
    if tag in (0x04, 0x80):
        return val
    if tag in (0x24, 0xA0):
        return b"".join(_octets(t, v) for t, v, _ in kids(val))
    raise DERError("expected octet string")


def _pbe_decrypt(alg, data, password):
    a = kids(alg)
    name = oid(a[0][1])
    if name in P12_PBE:
        make, size = P12_PBE[name]
        p = kids(a[1][1])
        bmp = password.encode("utf-16-be") + b"\0\0" if password is not None else b""
        rounds = _rounds(p[1][1])
        return cbc_decrypt(make(p12_kdf("sha1", bmp, p[0][1], 1, rounds, size)),
                           p12_kdf("sha1", bmp, p[0][1], 2, rounds, 8), data)
    if name == "1.2.840.113549.1.5.13":                     # PBES2
        kdf, enc = kids(a[1][1])[:2]
        kdf, enc = kids(kdf[1]), kids(enc[1])
        if oid(kdf[0][1]) != "1.2.840.113549.1.5.12" or oid(enc[0][1]) not in PBES2_CIPHERS:
            raise DERError("PFX uses an encryption CryptoSunset does not read")
        kp = kids(kdf[1][1])
        prf = "sha1"
        for tag, val, _ in kp[2:]:
            if tag == 0x30:
                prf = PRFS[oid(kids(val)[0][1])]
        make, size = PBES2_CIPHERS[oid(enc[0][1])]
        key = hashlib.pbkdf2_hmac(prf, (password or "").encode("utf-8"), kp[0][1], _rounds(kp[1][1], MAX_ROUNDS), size)
        return cbc_decrypt(make(key), enc[1][1], data)
    raise DERError("PFX uses an encryption CryptoSunset does not read (%s)" % name)


def _bags(data, password, depth=0):
    certs, keys = [], 0
    for _, bag, _ in kids(tlv(data)[1]):
        b = kids(bag)
        kind = oid(b[0][1])
        if kind == "1.2.840.113549.1.12.10.1.3":                # certBag
            cb = kids(tlv(b[1][1])[1])
            if oid(cb[0][1]) == "1.2.840.113549.1.9.22.1":      # X.509 certificate
                certs.append(_octets(*tlv(cb[1][1])[:2]))
        elif kind in ("1.2.840.113549.1.12.10.1.1", "1.2.840.113549.1.12.10.1.2"):
            keys += 1                                           # private key: counted, never opened
        elif kind == "1.2.840.113549.1.12.10.1.6" and depth < 4:
            c, k = _bags(tlv(b[1][1])[2], password, depth + 1)
            certs, keys = certs + c, keys + k
    return certs, keys


def _mac_ok(mac, auth, password):
    di = kids(mac[0][1])
    h = HASHES.get(oid(kids(di[0][1])[0][1]))
    if not h:
        return None                                             # e.g. PBMAC1: cannot check the password this way
    rounds = _rounds(mac[2][1]) if len(mac) > 2 else 1
    for bmp in ([password.encode("utf-16-be") + b"\0\0"] + ([b""] if password == "" else [])):
        key = p12_kdf(h, bmp, mac[1][1], 3, rounds, hashlib.new(h).digest_size)
        if hmac.compare_digest(hmac.new(key, auth, h).digest(), di[1][1]):
            return bmp
    return False


def pfx_certs(data, passwords):
    """Certificates in a PKCS#12 file, and how many private keys it holds.
    Tries each password; the file's MAC tells whether a password is right."""
    k = kids(tlv(data)[1])
    if len(k) < 2 or k[0][1] != b"\x03":
        raise DERError("not a PKCS#12 file")
    ci = kids(k[1][1])
    if oid(ci[0][1]) != "1.2.840.113549.1.7.1":
        raise DERError("PFX protected with a public key, not a password; not supported")
    auth = _octets(*tlv(ci[1][1])[:2])
    mac = kids(k[2][1]) if len(k) > 2 else None
    for pw in passwords:
        ok = _mac_ok(mac, auth, pw) if mac else None
        if ok is False:
            continue
        legacy = None if ok == b"" else pw                      # empty password written as no bytes at all
        try:
            certs, keys = [], 0
            for _, info, _ in kids(tlv(auth)[1]):
                c = kids(info)
                kind = oid(c[0][1])
                if kind == "1.2.840.113549.1.7.1":              # data: not encrypted
                    bags = _octets(*tlv(c[1][1])[:2])
                elif kind == "1.2.840.113549.1.7.6":            # encryptedData
                    eci = kids(kids(tlv(c[1][1])[1])[1][1])
                    bags = _pbe_decrypt(eci[1][1], _octets(eci[2][0], eci[2][1]), legacy)
                else:
                    continue
                c2, k2 = _bags(bags, pw)
                certs, keys = certs + c2, keys + k2
            return certs, keys
        except PasswordNeeded:
            continue
    raise PasswordNeeded("password-protected; set %s to its password and run again" % PFX_PASSWORD_ENV)


def pfx_passwords():
    pw = os.environ.get(PFX_PASSWORD_ENV)
    return [""] + ([pw] if pw else [])


WINDOWS_STORES = [("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\SystemCertificates"),
                  ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Policies\Microsoft\SystemCertificates"),
                  ("HKEY_LOCAL_MACHINE", r"SOFTWARE\Microsoft\EnterpriseCertificates"),
                  ("HKEY_CURRENT_USER", r"Software\Microsoft\SystemCertificates"),
                  ("HKEY_CURRENT_USER", r"Software\Policies\Microsoft\SystemCertificates")]


def vault_items(obj):
    """Certificates inside `az keyvault certificate show` output."""
    if isinstance(obj, list):
        for x in obj:
            yield from vault_items(x)
    elif isinstance(obj, dict) and isinstance(obj.get("cer"), str):
        policy = obj.get("policy") or {}
        props = (policy.get("keyProperties") or {}) if isinstance(policy, dict) else {}
        reuse = isinstance(props, dict) and props.get("reuseKey") is True
        yield obj["cer"], str(obj.get("id") or obj.get("name") or "Key Vault"), reuse


class Inventory:
    def __init__(self):
        self.certs, self.skipped, self.files, self.keys = {}, [], 0, 0

    def add(self, der, place, reuse=False):
        c = read_cert(der)
        c = self.certs.setdefault(c["id"], c)
        if place not in c["places"]:
            c["places"].append(place)
        c["vault_reuse"] = c["vault_reuse"] or reuse

    def skip(self, place, why):
        self.skipped.append({"file": place, "reason": why})

    def file(self, path, place):
        try:
            st = os.stat(path)
            if not stat.S_ISREG(st.st_mode):
                return
            low = path.lower()
            likely = low.endswith((".pem", ".crt", ".cer", ".der", ".jks", ".jceks", ".ks", ".p7b", ".p7c", ".sst") + STORES)
            if st.st_size > MAX_BYTES:
                if likely:
                    self.skip(place, "larger than %d MB" % (MAX_BYTES >> 20))
                return
            with open(path, "rb") as fh:
                data = fh.read(st.st_size)       # exact size: read(MAX_BYTES) would reserve 64 MB per file
        except OSError as err:
            self.skip(place, err.strerror or "cannot read")
            return
        self.files += 1
        self.read_bytes(data, low, place, likely)

    def read_bytes(self, data, low, place, likely=True):
        """Everything after the file is read: decide what it is and take its certificates."""
        try:
            if data[:2] in (b"\xff\xfe", b"\xfe\xff"):     # Windows PowerShell saves text as UTF-16
                data = data.decode("utf-16").encode("utf-8")
            if low.endswith(STORES):
                certs, nkeys = pfx_certs(data, pfx_passwords())
                self.keys += nkeys
                for der in certs:
                    self.add(der, place)
            elif data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
                for der in jks_certs(data):
                    self.add(der, place)
            elif data[:8] == b"\0\0\0\0CERT":
                for der in store_certs(data, 8):
                    self.add(der, place)
            elif data[:1] == b"\x30" and P7_SIGNED in data[:24]:
                for der in p7_certs(data):
                    self.add(der, place)
            elif low.endswith(".json") and b'"cer"' in data:
                for cer, name, reuse in vault_items(json_docs(data.decode("utf-8-sig"))):
                    self.add(base64.b64decode(cer), name, reuse)
            elif b"-----BEGIN " in data or low.endswith(TEXTY):
                self.pem(data, place)
                if low.endswith(TEXTY):
                    self.embedded(data, place)
            elif likely:
                self.add(data, place)
        except (ValueError, RecursionError) as err:
            self.skip(place, str(err)[:120])
        except (IndexError, KeyError, OverflowError):      # a damaged file is missing a piece it should have
            self.skip(place, "damaged or unsupported file")

    def pem(self, data, place):
        data = data.replace(b"\\r", b"").replace(b"\\n", b"\n")      # PEM inside a JSON string
        for label, body in PEM.findall(data):
            if label.endswith(b"PRIVATE KEY"):
                self.keys += 1
            elif label in (b"CERTIFICATE", b"TRUSTED CERTIFICATE", b"X509 CERTIFICATE", b"PKCS7"):
                try:
                    der = base64.b64decode(body)
                    for d in p7_certs(der) if label == b"PKCS7" else [der]:
                        self.add(d, place)
                except ValueError as err:
                    self.skip(place, str(err)[:120])
                except (IndexError, KeyError, OverflowError):
                    self.skip(place, "damaged or unsupported file")

    def embedded(self, data, place):
        """Certificates stored as base64 inside YAML, JSON, XML ... Anything that is not one is ignored."""
        for blob in B64_PEM.findall(data):
            try:
                self.pem(base64.b64decode(blob + b"=" * (-len(blob) % 4)), place)
            except ValueError:
                pass
        for blob in B64_DER.findall(data):
            try:
                self.add(base64.b64decode(blob + b"=" * (-len(blob) % 4)), place)
            except (ValueError, IndexError, KeyError, OverflowError, RecursionError):
                pass                                    # a private key, a PFX or other base64: not a certificate

    def windows(self):
        """Read this computer's Windows certificate stores straight from the registry,
        read-only. Private keys are not kept there. The 'Disallowed' store is skipped:
        those certificates are explicitly distrusted, not in use."""
        try:
            import winreg
        except ImportError:
            self.skip("windows", "Windows certificate stores can only be read on Windows")
            return
        for hive, base in WINDOWS_STORES:
            try:
                root = winreg.OpenKey(getattr(winreg, hive), base, 0, winreg.KEY_READ)
            except OSError:
                continue
            for store in self._subkeys(winreg, root):
                if store.lower() == "disallowed":
                    continue
                try:
                    ck = winreg.OpenKey(root, store + "\\Certificates", 0, winreg.KEY_READ)
                except OSError:
                    continue
                place = "Windows %s\\%s" % ("LocalMachine" if "MACHINE" in hive else "CurrentUser", store)
                for thumb in self._subkeys(winreg, ck):
                    try:
                        blob = winreg.QueryValueEx(winreg.OpenKey(ck, thumb, 0, winreg.KEY_READ), "Blob")[0]
                        for der in store_certs(bytes(blob)):
                            self.add(der, place)
                    except (OSError, ValueError) as err:
                        self.skip("%s\\%s" % (place, thumb), str(err)[:120])
        mine = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "SystemCertificates")
        if os.environ.get("APPDATA") and os.path.isdir(mine):    # CurrentUser\My keeps certificates as files
            for folder, _, names in os.walk(mine):
                if os.path.basename(folder) == "Certificates":
                    store = os.path.basename(os.path.dirname(folder))
                    for n in names:
                        try:
                            with open(os.path.join(folder, n), "rb") as fh:
                                for der in store_certs(fh.read(1 << 20)):
                                    self.add(der, "Windows CurrentUser\\%s" % store)
                        except (OSError, ValueError) as err:
                            self.skip("Windows CurrentUser\\%s\\%s" % (store, n), str(err)[:120])

    @staticmethod
    def _subkeys(winreg, key):
        i = 0
        while True:
            try:
                yield winreg.EnumKey(key, i)
            except OSError:
                return
            i += 1

    def walk(self, root):
        if os.path.isfile(root):
            self.file(root, os.path.basename(root))
            return
        for folder, dirs, names in os.walk(root, onerror=lambda e: self.skip(str(e.filename), "cannot open folder")):
            dirs.sort()
            for n in sorted(names):
                p = os.path.join(folder, n)
                self.file(p, os.path.relpath(p, root))


# ---------------------------------------------------------------- the thinking

GROUPS = [
    ("now", "Fix now", "Weak today, no quantum computer needed."),
    ("decide", "Needs a decision", "Normal renewal alone will NOT fix these."),
    ("renewal", "Switch at renewal", "They expire before the cutoff, so normal renewal is your chance to change them."),
    ("review", "Check by hand", "CryptoSunset does not recognise the key type."),
    ("expired", "Already expired", "Usually leftovers. Confirm nothing uses them, then clean up."),
    ("done", "Already post-quantum", "The key itself is fine."),
]
GROUP_NAME = {g[0]: g[1] for g in GROUPS}


def link(certs):
    """Give each certificate its signer, proven by signature where possible."""
    names = {}
    for c in certs:
        names.setdefault(c["subject_raw"], []).append(c)
    for c in certs:
        c.update(parent=None, proof=None, under=[], root=False)
    for c in certs:
        if c["subject_raw"] == c["issuer_raw"] and signed_by(c, c["key"]) is not False:
            c["root"] = True
            continue
        maybe, cache = [], {}
        for p in names.get(c["issuer_raw"], []):
            if p is c or p["key"]["id"] == c["key"]["id"]:
                continue
            k = p["key"]["id"]
            if k not in cache:
                cache[k] = signed_by(c, p["key"])
            if cache[k] is not False:
                maybe.append((cache[k] is True, p["ca"], p["end"], p["id"], p))
        proven = [m for m in maybe if m[0]]
        if not proven and len({m[4]["key"]["id"] for m in maybe}) > 1:
            c["proof"] = "ambiguous"        # several CAs share the name: do not guess
        elif maybe:
            best = max(proven or maybe, key=lambda m: m[:4])
            c["parent"], c["proof"] = best[4], "signature" if best[0] else "name only"
    for c in certs:
        seen, p = {c["id"]}, c["parent"]
        while p and p["id"] not in seen:
            p["under"].append(c)
            seen.add(p["id"])
            p = p["parent"]


def judge(certs, today, cutoff):
    link(certs)
    by_key = {}
    for c in certs:
        by_key.setdefault(c["key"]["id"], []).append(c)
    for c in certs:
        key, why, group = c["key"], [], "renewal"
        live = [u for u in c["under"] if u["end"] >= today]
        c["live_under"] = len(live)
        c["is_ca"] = c["ca"] or bool(c["under"])
        hashed = sig_hash(c)
        twins = [t for t in by_key[key["id"]] if t["subject_raw"] == c["subject_raw"]]
        first = min(t["start"] for t in twins)
        reused = first < c["start"]
        if key["status"] == "post-quantum":
            group = "done"
            top, seen = c, set()
            while top["parent"] and top["id"] not in seen:
                seen.add(top["id"])
                top = top["parent"]
                if top["key"]["status"] == "classical":
                    why.append("Signed under '%s', which is still %s, so its identity can still be faked "
                               "until that CA is replaced." % (top["subject"], top["key"]["name"]))
                    break
        elif key["status"] == "unknown":
            group = "review"
            why.append("Key type is not recognised.")
        else:
            if c["end"] >= cutoff:
                group = "decide"
                why.append("Valid until %s, past the %s cutoff." % (c["end"], cutoff))
            if c["end"] > DISALLOWED:
                why.append("Still valid after 2035, when NIST disallows RSA and elliptic-curve keys (NIST IR 8547).")
            if reused:
                group = "decide"
                why.append("Renewed with the same key since %s, so renewal is not changing the key." % first)
            if c["vault_reuse"]:
                group = "decide"
                why.append("Key Vault is set to reuse the key (reuseKey: true). Turn that off first.")
            if c["is_ca"] and live and group == "renewal":
                why.append("It is a CA. Plan its replacement before the %d live certificate(s) under it." % len(live))
            elif c["is_ca"] and live:
                why.append("It is a CA with %d live certificate(s) under it." % len(live))
        # 2040-2047 bits are 2048-bit keys whose top bits happen to be zero (seen in real public CAs)
        if key["name"] == "DSA" or (key["bits"] and key["bits"] < 2040):
            group = "now"
            why.insert(0, "%s is too weak today." % key["name"])
        if hashed in ("md5", "sha1") and not c["root"]:
            group = "now"
            why.insert(0, "Signed with %s, which is already broken." % hashed.upper())
        if c["parent"] and c["end"] > c["parent"]["end"]:
            why.append("Outlives its CA: '%s' expires first, on %s, and this stops working then."
                       % (c["parent"]["subject"], c["parent"]["end"]))
            if group == "renewal":
                group = "decide"
        if c["end"] < today:
            group = "expired"
            why = ["Expired on %s." % c["end"]]
            if live:
                why.append("It is a CA with %d unexpired certificate(s) under it." % len(live))
        if c["proof"] == "name only":
            why.append("Linked to its CA by name only; the signature could not be checked.")
        if c["proof"] == "ambiguous":
            why.append("Several CAs here share its issuer's name and the signature could not be checked, so it is not linked.")
        c["group"], c["why"] = group, why
    order = [g[0] for g in GROUPS]
    certs.sort(key=lambda c: (order.index(c["group"]), -c["live_under"], c["end"], c["subject"], c["id"]))
    return certs


# ---------------------------------------------------------------- output

def clean(s):
    """Names come from untrusted files: drop control and bidi characters."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(s))


def signer(c, twins):
    p = c["parent"]
    if p:
        return clean(p["subject"]) + (" (the one expiring %s)" % p["end"] if twins[p["subject"]] > 1 else "")
    if c["root"]:
        return "itself"
    return clean(c["issuer"]) + (" (more than one match)" if c["proof"] == "ambiguous" else " (not found)")


def rows(certs):
    twins = {}
    for c in certs:
        if c["is_ca"]:
            twins[c["subject"]] = twins.get(c["subject"], 0) + 1
    for c in certs:
        yield {"group": c["group"], "subject": clean(c["subject"]), "key": c["key"]["name"],
               "valid_from": str(c["start"]), "expires": str(c["end"]), "is_ca": c["is_ca"],
               "live_certs_under": c["live_under"], "signed_by": signer(c, twins),
               "signed_by_sha256": c["parent"]["id"] if c["parent"] else c["id"] if c["root"] else None,
               "link_proof": c["proof"], "why": [clean(w) for w in c["why"]],
               "found_in": [clean(p) for p in c["places"]], "sha256": c["id"]}


def headline(data):
    n = {g[0]: sum(r["group"] == g[0] for r in data) for g in GROUPS}
    return n, "%d certificates: %d can switch at normal renewal, %d need a decision, %d to fix now." % (
        len(data), n["renewal"], n["decide"], n["now"])


def proof_line(data):
    n = {}
    for r in data:
        n[r["link_proof"]] = n.get(r["link_proof"], 0) + 1
    roots = sum(r["signed_by"] == "itself" for r in data)
    return "Who signed what: %d proven by signature maths, %d by name only, %d not found, %d self-signed." % (
        n.get("signature", 0), n.get("name only", 0), n.get(None, 0) - roots + n.get("ambiguous", 0), roots)


def text_report(data, inv, cutoff):
    n, head = headline(data)
    out = ["CryptoSunset " + VERSION, head, "Cutoff used: %s (change it with --cutoff)" % cutoff, proof_line(data)]
    for gid, title, note in GROUPS:
        if not n[gid]:
            continue
        out += ["", "%s (%d)" % (title.upper(), n[gid]), note]
        for r in data:
            if r["group"] == gid:
                out += ["", "  %s%s" % (r["subject"], "  [CA]" if r["is_ca"] else ""),
                        "    %s, expires %s, signed by %s" % (r["key"], r["expires"], r["signed_by"])]
                out += ["    - " + w for w in r["why"]]
                out.append("    found in: " + ", ".join(r["found_in"][:3]) +
                           (" and %d more" % (len(r["found_in"]) - 3) if len(r["found_in"]) > 3 else ""))
    if inv.skipped:
        out += ["", "NOT READ (%d) - this report does not cover these" % len(inv.skipped)]
        out += ["  %s: %s" % (clean(s["file"]), clean(s["reason"])) for s in inv.skipped]
    return "\n".join(out)


def html_report(data, inv, cutoff):
    e = html.escape
    n, head = headline(data)
    body = []
    for gid, title, note in GROUPS:
        if not n[gid]:
            continue
        body.append("<section class=%s><h2>%s <b>%d</b></h2><p>%s</p>" % (gid, e(title), n[gid], e(note)))
        for r in data:
            if r["group"] == gid:
                body.append("<article><h3>%s%s</h3><p class=m>%s &middot; expires %s &middot; signed by %s</p><ul>%s</ul><p class=f>%s</p></article>" % (
                    e(r["subject"]), " <i>CA</i>" if r["is_ca"] else "", e(r["key"]), r["expires"], e(r["signed_by"]),
                    "".join("<li>%s</li>" % e(w) for w in r["why"]), "<br>".join(map(e, r["found_in"]))))
        body.append("</section>")
    if inv.skipped:
        body.append("<section><h2>Not read <b>%d</b></h2><p>This report does not cover these.</p><ul>%s</ul></section>" % (
            len(inv.skipped), "".join("<li>%s: %s</li>" % (e(clean(s["file"])), e(clean(s["reason"]))) for s in inv.skipped)))
    return """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width">
<meta http-equiv=Content-Security-Policy content="default-src 'none'; style-src 'unsafe-inline'">
<title>CryptoSunset plan</title><style>
body{font:16px/1.5 system-ui,sans-serif;max-width:820px;margin:40px auto;padding:0 20px;color:#1d2330;background:#fff}
h1{font-size:30px;margin:0}.h{font-size:20px;margin:8px 0}.m,.f,section>p,.c{color:#5a6376;margin:4px 0}.f{font:13px monospace;overflow-wrap:anywhere}
section{margin-top:36px;--k:#6b7280}.now{--k:#b42318}.decide{--k:#b45309}.renewal,.done{--k:#187a4b}
h2{font-size:20px;margin:0;color:var(--k)}h2 b{margin-left:6px}article{border:1px solid #dde1e8;border-radius:8px;padding:12px 16px;margin:12px 0}
h3{margin:0;font-size:17px;overflow-wrap:anywhere}h3 i{font:600 12px system-ui;border:1px solid;border-radius:4px;padding:1px 5px}ul{margin:6px 0;padding-left:20px}
</style><h1>CryptoSunset</h1><p class=h>%s</p><p class=c>Cutoff used: %s. %s</p>%s</html>""" % (e(head), cutoff, e(proof_line(data)), "".join(body))


def cell(v):
    """Stop spreadsheet programs running a certificate name as a formula."""
    v = "; ".join(v) if isinstance(v, list) else "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@") else v


COLS = ["group", "subject", "key", "valid_from", "expires", "is_ca", "live_certs_under", "signed_by", "link_proof",
        "why", "found_in", "sha256"]


def scan(paths, today, cutoff, inv=None):
    """Read every path ('windows' = this computer's stores) and judge what was found."""
    inv = inv or Inventory()
    for p in paths:
        if p.lower() == "windows" and not os.path.exists(p):
            inv.windows()
        else:
            inv.walk(p)
    return inv, list(rows(judge(list(inv.certs.values()), today, cutoff)))


def load_report(path):
    """A JSON report saved earlier, e.g. on a server with no screen: (inventory, rows), or None."""
    try:
        if not path.lower().endswith(".json") or os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, encoding="utf-8-sig") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    if not (isinstance(doc, dict) and isinstance(doc.get("certificates"), list) and "cutoff" in doc):
        return None
    inv = Inventory()
    inv.files, inv.keys = doc.get("files_read", 0), doc.get("private_keys_seen", 0)
    inv.skipped = [s for s in doc.get("not_read", []) if isinstance(s, dict)]
    data = [r for r in doc["certificates"] if isinstance(r, dict) and "sha256" in r and r.get("group") in GROUP_NAME]
    for r in data:
        for k, v in (("why", []), ("found_in", []), ("valid_from", ""), ("signed_by_sha256", None),
                     ("is_ca", False), ("live_certs_under", 0), ("link_proof", None)):
            r.setdefault(k, v)
    return inv, data


def json_report(data, inv, cutoff):
    return json.dumps({"version": VERSION, "cutoff": str(cutoff), "summary": headline(data)[0], "files_read": inv.files,
                       "private_keys_seen": inv.keys, "certificates": data,
                       "not_read": [{k: clean(v) for k, v in s.items()} for s in inv.skipped]}, indent=2)


def csv_report(data):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(COLS)
    w.writerows([cell(r[c]) for c in COLS] for r in data)
    return out.getvalue()


def markdown_report(data, inv, cutoff):
    def esc(v):
        return clean(v).replace("|", "\\|")
    n, head = headline(data)
    out = ["# CryptoSunset plan", "", head, "", "Cutoff used: %s. %s" % (cutoff, proof_line(data)), "",
           "| Group | Certificates |", "|---|---:|"]
    out += ["| %s | %d |" % (t, n[g]) for g, t, _ in GROUPS if n[g]]
    for gid, title, note in GROUPS:
        if not n[gid]:
            continue
        out += ["", "## %s (%d)" % (title, n[gid]), "", note, "",
                "| Certificate | Key | Expires | Live under it | Signed by | Why |", "|---|---|---|---:|---|---|"]
        out += ["| %s%s | %s | %s | %d | %s | %s |" % (esc(r["subject"]), " (CA)" if r["is_ca"] else "", r["key"], r["expires"],
                r["live_certs_under"], esc(r["signed_by"]), "<br>".join(map(esc, r["why"]))) for r in data if r["group"] == gid]
    if inv.skipped:
        out += ["", "## Not read (%d)" % len(inv.skipped), ""] + ["- %s: %s" % (esc(s["file"]), esc(s["reason"])) for s in inv.skipped]
    return "\n".join(out) + "\n"


def xlsx_report(data, inv, cutoff):
    """An Excel workbook built by hand: a zip of a few XML files. Text cells are never formulas."""
    def col(i):
        return chr(65 + i) if i < 26 else "A" + chr(39 + i)

    def sheet(table, widths):
        xml = []
        for y, line in enumerate(table, 1):
            cells = []
            for x, v in enumerate(line):
                ref = "%s%d" % (col(x), y)
                if isinstance(v, bool) or v is None:
                    v = "yes" if v else "no" if v is False else ""
                if isinstance(v, int):
                    cells.append('<c r="%s"><v>%d</v></c>' % (ref, v))
                else:
                    v = "; ".join(v) if isinstance(v, list) else str(v)
                    cells.append('<c r="%s" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>'
                                 % (ref, html.escape(clean(v)[:32000], quote=False)))
            xml.append('<row r="%d">%s</row>' % (y, "".join(cells)))
        last = "%s%d" % (col(len(table[0]) - 1), len(table))
        return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
                '</sheetView></sheetViews><cols>%s</cols><sheetData>%s</sheetData><autoFilter ref="A1:%s"/></worksheet>'
                % ("".join('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (i + 1, i + 1, w) for i, w in enumerate(widths)),
                   "".join(xml), last))

    n, head = headline(data)
    summary = [["What", "Count"]] + [[t, n[g]] for g, t, _ in GROUPS] + [
        ["Certificates", len(data)], ["Files read", inv.files], ["Private keys seen (counted, never opened)", inv.keys],
        ["Not read", len(inv.skipped)], ["Cutoff", str(cutoff)], ["Who signed what", proof_line(data)], ["CryptoSunset", VERSION]]
    sheets = [("Plan", sheet([COLS] + [[r[c] for c in COLS] for r in data], [16, 48, 12, 12, 12, 8, 10, 40, 12, 90, 40, 66])),
              ("Summary", sheet(summary, [44, 70])),
              ("Not read", sheet([["file", "reason"]] + [[s["file"], s["reason"]] for s in inv.skipped], [70, 60]))]
    ns = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>%s</Types>'
                   % "".join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % i
                             for i in range(1, len(sheets) + 1)))
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships %s><Relationship Id="r1" '
                   'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>' % ns)
        z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>%s</sheets>'
                   '<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">Plan!$A$1:$L$%d</definedName></definedNames></workbook>'
                   % ("".join('<sheet name="%s" sheetId="%d" r:id="r%d"/>' % (s[0], i, i) for i, s in enumerate(sheets, 1)), len(data) + 1))
        z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships %s>%s</Relationships>' % (ns, "".join(
            '<Relationship Id="r%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i, i)
            for i in range(1, len(sheets) + 1))))
        for i, s in enumerate(sheets, 1):
            z.writestr("xl/worksheets/sheet%d.xml" % i, s[1])
    return out.getvalue()


SAVERS = {".html": lambda d, i, c: html_report(d, i, c), ".json": json_report, ".csv": lambda d, i, c: csv_report(d),
          ".xlsx": xlsx_report, ".md": markdown_report, ".txt": text_report}


def save(path, data, inv, cutoff, kind=None):
    """Write a report; its type is `kind` ('.xlsx' ...) or else the file extension."""
    out = SAVERS[kind or os.path.splitext(path)[1].lower()](data, inv, cutoff)
    if isinstance(out, bytes):
        with open(path, "wb") as fh:
            fh.write(out)
    else:
        with open(path, "w", encoding="utf-8-sig" if (kind or path.lower()).endswith(".csv") else "utf-8", newline="") as fh:
            fh.write(out)


# ---------------------------------------------------------------- the window (Tkinter, which ships with Python)

LIGHT = {"bg": "#f3f5f9", "card": "#ffffff", "line": "#dde2ea", "ink": "#1b2333", "mute": "#667085", "faint": "#98a2b3",
         "blue": "#2563eb", "soft": "#e7eefc", "now": "#d92d20", "decide": "#d97706", "renewal": "#15924a",
         "expired": "#98a2b3", "done": "#7c3aed", "review": "#667085", "plan": "#c9d6ee"}
DARK = {"bg": "#0e131d", "card": "#161d2b", "line": "#273042", "ink": "#e7eaf0", "mute": "#9aa4b5", "faint": "#56607a",
        "blue": "#6b9bff", "soft": "#1f2b45", "now": "#ff5c5c", "decide": "#f5a524", "renewal": "#3ccf7f",
        "expired": "#6b7385", "done": "#b197fc", "review": "#9aa4b5", "plan": "#34415c"}
LOOK = dict(LIGHT)
STORE_NAMES = {"root": "Trusted roots", "authroot": "Trusted roots from Windows Update", "ca": "Intermediate CAs",
               "my": "Personal certificates (My)", "trustedpublisher": "Trusted software publishers",
               "trustedpeople": "Trusted people", "addressbook": "Other people", "smartcardroot": "Smart card roots"}
CHIPS = [
    ("CAs", lambda r, t: r["is_ca"] and r["expires"] >= t),
    ("Past 2035", lambda r, t: r["expires"] > str(DISALLOWED) and r["group"] != "done"),
    ("Same key reused", lambda r, t: any(w.startswith("Renewed with the same key") for w in r["why"])),
    ("reuseKey on", lambda r, t: any("reuseKey" in w for w in r["why"])),
    ("Weak today", lambda r, t: r["group"] == "now"),
    ("Outlives its CA", lambda r, t: any(w.startswith("Outlives its CA") for w in r["why"])),
    ("Post-quantum", lambda r, t: r["group"] == "done"),
]
TESTED = [
    "1,003,520 real certificates read and signature-checked; OpenSSL agreed on every field and every signature (0 differences).",
    "1,003,520 copies with a changed signature: every one rejected.",
    "1,012,507 certificates (web + every public CA) in one run on a laptop: 28 minutes, 1,011,505 signer links proven.",
    "1,000,000 damaged files (flipped bytes, cut files, broken lengths): 0 crashes, 0 hangs.",
    "Every Windows certificate store on a real laptop: 1,136 of 1,136 certificates, the same as Windows' own list.",
]
HELP = """CryptoSunset reads certificates and sorts them into a plan.

Fix now: weak today, no quantum computer needed.
Needs a decision: normal renewal will NOT fix these. Long-lived CAs, renewals that keep the same key,
Key Vault set to reuse the key, certificates that outlive their CA.
Switch at renewal: they expire before the cutoff, so the normal renewal is the moment to change them.

What it reads: PEM, DER, CRT, CER, P7B, PFX/P12 (set CRYPTOSUNSET_PFX_PASSWORD), Java keystores, Windows
.sst and certificate stores, Azure Key Vault JSON, and certificates inside YAML, JSON, Terraform state,
Kubernetes secrets, XML/.config and other text files. It also opens its own JSON reports.

It only reads. No network, nothing installed, nothing written unless you export. Private keys are counted,
never opened or shown. Signer links are proven with signature maths, not guessed from names."""


def app(paths, today, cutoff):
    global tk, ttk, filedialog, messagebox
    try:
        import tkinter as tk
        from tkinter import ttk, filedialog, messagebox
    except ImportError:
        print("This Python has no Tkinter, so the window cannot open. Give a folder instead to get the text report.")
        return 1
    App(today, cutoff).run(paths)
    return 0


class App:
    def __init__(self, today, cutoff):
        import threading
        import time
        self.threading, self.time = threading, time
        self.today, self.cutoff, self.t = today, cutoff, str(today)
        self.data, self.inv, self.by_id, self.kids, self.sources = [], Inventory(), {}, {}, []
        self.busy, self.sel, self.chip, self.sort, self.took = False, None, None, ("live_certs_under", True), 0.0
        self.dark = False
        LOOK.clear()
        LOOK.update(LIGHT)
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)      # sharp text on Windows
        except (ImportError, AttributeError, OSError):
            pass
        r = self.root = tk.Tk()
        self.k = max(1.0, r.winfo_fpixels("1i") / 96)          # Windows display scaling: 125 %, 150 % ...
        r.title("CryptoSunset " + VERSION)
        r.geometry("%dx%d" % (min(self.p(1440), r.winfo_screenwidth() - 40), min(self.p(900), r.winfo_screenheight() - 90)))
        r.minsize(self.p(1100), self.p(680))
        r.configure(bg=LOOK["bg"])
        self.fam = "Segoe UI" if os.name == "nt" else "Helvetica"
        self.q, self.gvar, self.cavar = tk.StringVar(), tk.StringVar(value="All groups"), tk.BooleanVar()
        for v in (self.q, self.gvar, self.cavar):
            v.trace_add("write", lambda *_: self.fill_table())
        r.bind("<Control-o>", lambda e: self.open_folder())
        r.bind("<Control-f>", lambda e: (self.nb.select(1), self.search.focus_set()))
        r.bind("<Control-e>", lambda e: self.export(".html"))
        r.bind("<Control-d>", lambda e: self.toggle_theme())
        self.build()
        self.refresh()

    def build(self):
        r = self.root
        r.configure(bg=LOOK["bg"])
        self.styles()
        self.header()
        self.status = tk.Label(r, anchor="w", bg=LOOK["card"], fg=LOOK["mute"], font=self.f(9), padx=14, pady=5,
                               highlightthickness=1, highlightbackground=LOOK["line"])
        self.status.pack(side="bottom", fill="x")
        body = tk.Frame(r, bg=LOOK["bg"])
        body.pack(fill="both", expand=True)
        self.side = tk.Frame(body, bg=LOOK["card"], width=self.p(300), highlightthickness=1, highlightbackground=LOOK["line"])
        self.side.pack(side="left", fill="y")
        self.side.pack_propagate(False)
        self.nb = ttk.Notebook(body)
        self.nb.pack(side="left", fill="both", expand=True, padx=14, pady=(10, 12))
        self.tabs = {}
        for name in ("Overview", "Certificates", "Chain", "Timeline", "Keys", "Proof"):
            f = tk.Frame(self.nb, bg=LOOK["bg"])
            self.nb.add(f, text="  %s  " % name)
            self.tabs[name] = f
        self.build_certificates()
        self.build_chain()
        self.build_timeline()
        self.build_keys()

    def toggle_theme(self):
        tab, keep = self.nb.index("current"), self.sel
        LOOK.clear()
        LOOK.update(LIGHT if self.dark else DARK)
        self.dark = not self.dark
        for w in self.root.winfo_children():
            w.destroy()
        self.build()
        self.refresh(keep)
        self.nb.select(tab)

    # -------------------------------------------------- look
    def p(self, n):
        """Pixels designed at 100 % display scaling, for this screen."""
        return int(n * self.k)

    def f(self, size=10, weight="normal"):
        return (self.fam, size, weight)

    def styles(self):
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure(".", font=self.f(10), background=LOOK["bg"], foreground=LOOK["ink"])
        s.configure("TNotebook", background=LOOK["bg"], borderwidth=0, tabmargins=(0, 0, 0, 0))
        s.configure("TNotebook.Tab", padding=(14, 7), font=self.f(10), background=LOOK["bg"], foreground=LOOK["mute"],
                    bordercolor=LOOK["line"], lightcolor=LOOK["bg"])
        s.map("TNotebook.Tab", background=[("selected", LOOK["card"])], foreground=[("selected", LOOK["blue"])],
              font=[("selected", self.f(10, "bold"))])
        s.configure("Treeview", rowheight=self.p(30), background=LOOK["card"], fieldbackground=LOOK["card"], borderwidth=0,
                    foreground=LOOK["ink"], font=self.f(10))
        s.configure("Treeview.Heading", font=self.f(10, "bold"), background=LOOK["bg"], foreground=LOOK["mute"],
                    relief="flat", padding=(6, 6), bordercolor=LOOK["line"])
        s.map("Treeview", background=[("selected", LOOK["soft"])], foreground=[("selected", LOOK["ink"])])
        s.configure("TCombobox", padding=5)
        s.configure("TCheckbutton", background=LOOK["bg"], foreground=LOOK["ink"])
        s.map("TCheckbutton", background=[("active", LOOK["bg"])])
        s.configure("TCombobox", fieldbackground=LOOK["card"], background=LOOK["card"], foreground=LOOK["ink"],
                    arrowcolor=LOOK["ink"], bordercolor=LOOK["line"])
        s.map("TCombobox", fieldbackground=[("readonly", LOOK["card"])], foreground=[("readonly", LOOK["ink"])])
        s.configure("Vertical.TScrollbar", background=LOOK["line"], troughcolor=LOOK["card"], bordercolor=LOOK["card"],
                    arrowcolor=LOOK["mute"])
        self.root.option_add("*TCombobox*Listbox.background", LOOK["card"])
        self.root.option_add("*TCombobox*Listbox.foreground", LOOK["ink"])

    def card(self, parent, **kw):
        return tk.Frame(parent, bg=LOOK["card"], highlightthickness=1, highlightbackground=LOOK["line"], **kw)

    def label(self, parent, text="", size=10, weight="normal", fg="ink", bg="card", **kw):
        return tk.Label(parent, text=text, font=self.f(size, weight), fg=LOOK.get(fg, fg), bg=LOOK.get(bg, bg), **kw)

    def button(self, parent, text, cmd, primary=False):
        b = tk.Button(parent, text=text, command=cmd, font=self.f(10, "bold" if primary else "normal"), relief="flat",
                      bg=LOOK["blue"] if primary else LOOK["bg"], fg="#ffffff" if primary else LOOK["ink"],
                      activebackground=LOOK["soft"], activeforeground=LOOK["ink"], padx=14, pady=6, cursor="hand2", bd=0,
                      highlightthickness=1, highlightbackground=LOOK["blue"] if primary else LOOK["line"])
        return b

    def clear(self, frame):
        for w in frame.winfo_children():
            w.destroy()

    # -------------------------------------------------- frame
    def header(self):
        h = tk.Frame(self.root, bg=LOOK["card"], highlightthickness=1, highlightbackground=LOOK["line"])
        h.pack(fill="x")
        logo = tk.Canvas(h, width=34, height=34, bg=LOOK["card"], highlightthickness=0)
        logo.pack(side="left", padx=(16, 8), pady=10)
        logo.create_rectangle(0, 0, 34, 34, fill=LOOK["blue"], outline="")
        logo.create_arc(8, 13, 26, 31, start=0, extent=180, fill="#ffffff", outline="")
        for x1, y1, x2, y2 in ((17, 5, 17, 9), (6, 11, 9, 14), (28, 11, 25, 14)):
            logo.create_line(x1, y1, x2, y2, fill="#ffffff", width=2)
        logo.create_line(5, 23, 29, 23, fill="#ffffff", width=2)
        self.label(h, "CryptoSunset", 16, "bold").pack(side="left")
        self.src = self.label(h, "", 10, fg="mute")
        self.src.pack(side="left", padx=(14, 10))
        self.label(h, " read-only · offline · private keys never opened ", 9, fg="mute", bg="bg").pack(side="left")
        self.button(h, "☀  Light" if self.dark else "☾  Dark", self.toggle_theme).pack(side="right", padx=(6, 16))
        self.button(h, "Help", self.help).pack(side="right", padx=6)
        ex = tk.Menubutton(h, text="Export  ▾", font=self.f(10), relief="flat", bg=LOOK["bg"], fg=LOOK["ink"], padx=14, pady=6,
                           activeforeground=LOOK["ink"],
                           highlightthickness=1, highlightbackground=LOOK["line"], cursor="hand2", activebackground=LOOK["soft"])
        m = tk.Menu(ex, tearoff=0, font=self.f(10), bg=LOOK["card"], fg=LOOK["ink"], activebackground=LOOK["soft"],
                    activeforeground=LOOK["ink"])
        for text, ext in (("HTML report (to share)", ".html"), ("Excel workbook (.xlsx)", ".xlsx"), ("CSV", ".csv"),
                          ("JSON (opens in this app later)", ".json"), ("Markdown (for wikis, tickets)", ".md"), ("Plain text", ".txt")):
            m.add_command(label=text, command=lambda e=ext: self.export(e))
        ex["menu"] = m
        ex.pack(side="right", padx=6)
        if os.name == "nt":
            self.button(h, "This computer", lambda: self.load(["windows"])).pack(side="right", padx=6)
        self.button(h, "Open files…", self.open_files).pack(side="right", padx=6)
        self.button(h, "Open folder…", self.open_folder, primary=True).pack(side="right", padx=6)

    def fill_side(self):
        s = self.side
        self.clear(s)
        top = tk.Frame(s, bg=LOOK["card"])
        top.pack(fill="x", padx=14, pady=(14, 6))
        self.label(top, "Sources", 13, "bold", fg="blue").pack(side="left")
        self.label(top, "  %d" % len(self.sources), 10, fg="mute").pack(side="left")
        self.label(s, "Find a certificate, CA, key or file", 9, fg="mute").pack(anchor="w", padx=14)
        self.search = tk.Entry(s, textvariable=self.q, font=self.f(10), relief="flat", bg=LOOK["bg"], fg=LOOK["ink"],
                               insertbackground=LOOK["ink"],
                               highlightthickness=1, highlightbackground=LOOK["line"], highlightcolor=LOOK["blue"])
        self.search.pack(fill="x", padx=14, pady=4, ipady=6)
        self.search.bind("<KeyRelease>", lambda e: self.nb.select(1))
        chips = tk.Frame(s, bg=LOOK["card"])
        chips.pack(fill="x", padx=12, pady=6)
        line, used = None, 1e9
        for name, test in CHIPS:
            n = sum(1 for r in self.data if test(r, self.t))
            on = self.chip == name
            b = tk.Label(chips, text="%s  %s" % (name, f"{n:,}"), font=self.f(9), cursor="hand2", padx=7, pady=3,
                         bg=LOOK["blue"] if on else LOOK["bg"], fg="#ffffff" if on else LOOK["ink"],
                         highlightthickness=1, highlightbackground=LOOK["line"])
            b.bind("<Button-1>", lambda e, k=name: self.set_chip(k))
            if used + b.winfo_reqwidth() > self.p(272):
                line, used = tk.Frame(chips, bg=LOOK["card"]), 0
                line.pack(fill="x", pady=2)
            b.pack(in_=line, side="left", padx=(0, 4))
            b.lift()
            used += b.winfo_reqwidth() + 4
        n = {g[0]: 0 for g in GROUPS}
        for r in self.data:
            n[r["group"]] += 1
        box = tk.Frame(s, bg=LOOK["card"])
        box.pack(fill="x", padx=8, pady=(8, 0))
        for name in self.sources[:4]:
            row = tk.Frame(box, bg=LOOK["soft"])
            row.pack(fill="x", pady=1)
            self.label(row, "▾ " + self.short(os.path.basename(name.rstrip("/\\")) or name, 28), 10, bg="soft").pack(side="left", padx=6, pady=4)
        if len(self.sources) > 4:
            self.label(box, "  and %d more" % (len(self.sources) - 4), 9, fg="mute").pack(anchor="w")
        for gid, title, _ in GROUPS:
            if not n[gid]:
                continue
            row = tk.Frame(box, bg=LOOK["card"], cursor="hand2")
            row.pack(fill="x")
            dot = self.label(row, "●", 10, fg=gid)
            dot.pack(side="left", padx=(18, 6), pady=3)
            a = self.label(row, title, 10)
            a.pack(side="left")
            b = self.label(row, f"{n[gid]:,}", 10)
            b.pack(side="right", padx=8)
            for w in (row, dot, a, b):
                w.bind("<Button-1>", lambda e, t=title: self.show_group(t))
        busy = [r for r in self.data if r["is_ca"] and r["group"] in ("now", "decide") and r["live_certs_under"]]
        busy.sort(key=lambda r: -r["live_certs_under"])
        if busy:
            self.label(s, "Busiest CAs that need a decision", 9, "bold", fg="mute").pack(anchor="w", padx=16, pady=(16, 4))
        for r in busy[:9]:
            row = tk.Frame(s, bg=LOOK["card"], cursor="hand2")
            row.pack(fill="x", padx=8)
            b = self.label(row, f'{r["live_certs_under"]:,}', 10)
            b.pack(side="right", padx=8)
            a = self.label(row, "●  " + self.short(r["subject"], 30), 10, fg=r["group"], anchor="w")
            a.pack(side="left", fill="x", padx=8, pady=2)
            for w in (row, a, b):
                w.bind("<Button-1>", lambda e, i=r["sha256"]: self.show_chain(i))

    def set_status(self, extra=""):
        if not self.data and not self.busy:
            text = "Nothing open yet · nothing is ever sent anywhere · nothing written unless you export"
        else:
            sig = sum(r["link_proof"] == "signature" for r in self.data)
            text = "   ·   ".join([f"{len(self.data):,} certificates", f"{self.inv.files:,} file%s read" % ("" if self.inv.files == 1 else "s") if self.inv.files or self.sources != ["This computer"]
                                   else "Windows certificate stores read",
                                   "scanned in %.1f s" % self.took, f"{sig:,} issuer links proven by signature",
                                   "%d not read" % len(self.inv.skipped), extra or "nothing written"])
        self.status.config(text=text)

    def short(self, s, n):
        return s if len(s) <= n else s[:n - 1] + "…"

    # -------------------------------------------------- loading
    def run(self, paths):
        if paths:
            self.root.after(100, lambda: self.load(paths))
        self.root.mainloop()

    def open_folder(self):
        p = filedialog.askdirectory(title="Pick a folder of certificates")
        if p:
            self.load([p])

    def open_files(self):
        p = filedialog.askopenfilenames(title="Pick certificate files, Key Vault exports or a CryptoSunset JSON report")
        if p:
            self.load(list(p))

    def load(self, paths):
        if self.busy:
            return
        self.busy, inv, box, t0 = True, Inventory(), {}, self.time.time()

        def work():
            try:
                done = load_report(paths[0]) if len(paths) == 1 else None
                box["v"] = done or scan(paths, self.today, self.cutoff, inv)
            except Exception as err:            # shown to the user; the window must not die
                box["err"] = err

        th = self.threading.Thread(target=work, daemon=True)
        th.start()

        def poll():
            if th.is_alive():
                self.status.config(text="Reading…   %s files   ·   %s certificates   ·   then proving who signed what"
                                   % (f"{inv.files:,}", f"{len(inv.certs):,}"))
                self.root.after(150, poll)
                return
            self.busy = False
            if "err" in box:
                messagebox.showerror("CryptoSunset", "Could not read that: %s" % box["err"])
                self.set_status()
                return
            self.inv, self.data = box["v"]
            self.took, self.sources = self.time.time() - t0, ["This computer" if p == "windows" else p for p in paths]
            self.chip, self.sel = None, None
            self.refresh()
        poll()

    def refresh(self, keep=None):
        self.by_id = {r["sha256"]: r for r in self.data}
        self.kids = {}
        for r in self.data:
            if r.get("signed_by_sha256") not in (None, r["sha256"]):
                self.kids.setdefault(r["signed_by_sha256"], []).append(r)
        busy = sorted((r for r in self.data if r["is_ca"] and r["group"] in ("now", "decide")), key=lambda r: -r["live_certs_under"])
        self.sel = keep if keep in self.by_id else busy[0]["sha256"] if busy else (self.data[0]["sha256"] if self.data else None)
        self.src.config(text=self.short(" + ".join(os.path.basename(p.rstrip("/\\")) or p for p in self.sources), 60))
        self.fill_side()
        self.build_overview()
        self.fill_table()
        self.draw_chain()
        self.draw_timeline()
        self.fill_keys()
        self.build_proof()
        self.set_status()

    def export(self, ext):
        if not self.data:
            messagebox.showinfo("CryptoSunset", "Open some certificates first.")
            return
        p = filedialog.asksaveasfilename(defaultextension=ext, initialfile="cryptosunset-plan" + ext,
                                         filetypes=[(ext[1:].upper(), "*" + ext)])
        if p:
            try:
                save(p, self.data, self.inv, self.cutoff)
                self.set_status("saved " + os.path.basename(p))
            except (OSError, KeyError) as err:
                messagebox.showerror("CryptoSunset", "Could not save: %s" % err)

    def help(self):
        messagebox.showinfo("CryptoSunset " + VERSION, HELP)

    # -------------------------------------------------- overview
    def build_overview(self):
        o = self.tabs["Overview"]
        self.clear(o)
        if not self.data:
            return self.welcome(o)
        live = [r for r in self.data if r["expires"] >= self.t]
        n = {g[0]: sum(r["group"] == g[0] for r in self.data) for g in GROUPS}
        top = tk.Frame(o, bg=LOOK["bg"])
        top.pack(fill="x", pady=(12, 8))
        self.label(top, "Overview", 18, "bold", fg="blue", bg="bg").pack(side="left")
        self.label(top, "   %s certificates · %s unexpired · cutoff %s (NIST IR 8547)" % (f"{len(self.data):,}", f"{len(live):,}", self.cutoff),
                   10, fg="mute", bg="bg").pack(side="left", pady=(6, 0))
        cards = tk.Frame(o, bg=LOOK["bg"])
        cards.pack(fill="x")
        past = sum(1 for r in self.data if CHIPS[1][1](r, self.t))
        sig = sum(r["link_proof"] == "signature" for r in self.data)
        spec = [("Fix now", n["now"], "weak today: no quantum\ncomputer needed", "now", lambda: self.show_group("Fix now")),
                ("Needs a decision", n["decide"], "renewal alone won't\nfix these", "decide", lambda: self.show_group("Needs a decision")),
                ("Switch at renewal", n["renewal"], "replaced before %d\nanyway" % self.cutoff.year, "renewal", lambda: self.show_group("Switch at renewal")),
                ("Valid past 2035", past, "when NIST disallows\nRSA and EC", "now", lambda: self.set_chip("Past 2035")),
                ("Post-quantum", n["done"], "of %s unexpired" % f"{len(live):,}", "done", lambda: self.set_chip("Post-quantum")),
                ("Who signed what", sig, "proven by signature\nmaths, not names", "blue", lambda: self.nb.select(5))]
        for i, (title, num, note, color, cmd) in enumerate(spec):
            c = self.card(cards, cursor="hand2")
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            cards.columnconfigure(i, weight=1, uniform="c")
            parts = [self.label(c, title, 10, fg="mute"), self.label(c, f"{num:,}", 24, "bold", fg=color),
                     self.label(c, note, 9, fg="mute", justify="left")]
            for j, w in enumerate(parts):
                w.pack(anchor="w", padx=14, pady=(12 if j == 0 else 0, 12 if j == 2 else 0))
            for w in [c] + parts:
                w.bind("<Button-1>", lambda e, k=cmd: k())
        low = tk.Frame(o, bg=LOOK["bg"])
        low.pack(fill="both", expand=True, pady=(10, 0))
        right = tk.Frame(low, bg=LOOK["bg"], width=self.p(470))
        right.pack(side="right", fill="y", padx=(10, 0))
        right.pack_propagate(False)
        plan = self.card(low)
        plan.pack(side="left", fill="both", expand=True)
        self.label(plan, "What to do, in order", 13, "bold").pack(anchor="w", padx=16, pady=(12, 0))
        intro = self.label(plan, self.plan_intro(), 9, fg="mute", justify="left", anchor="w")
        intro.pack(fill="x", padx=16, pady=(0, 6))
        plan.bind("<Configure>", lambda e: intro.config(wraplength=e.width - 40))
        for i, (color, title, why, cmd) in enumerate(self.plan()[:6], 1):
            row = tk.Frame(plan, bg=LOOK["card"], cursor="hand2")
            row.pack(fill="x", padx=12, pady=4)
            num = tk.Label(row, text=str(i), font=self.f(12, "bold"), fg="#ffffff", bg=LOOK[color], width=2)
            num.pack(side="left", anchor="n", padx=(4, 12), pady=2)
            go = self.label(row, "Show  →", 9, "bold", fg="blue")
            go.pack(side="right", anchor="n", padx=8, pady=4)
            txt = tk.Frame(row, bg=LOOK["card"])
            txt.pack(side="left", fill="x", expand=True)
            a = self.label(txt, title, 11, "bold", anchor="w", justify="left", wraplength=self.p(600))
            a.pack(anchor="w")
            b = self.label(txt, why, 9, fg="mute", anchor="w", justify="left", wraplength=self.p(600))
            b.pack(anchor="w")
            txt.bind("<Configure>", lambda e, ls=(a, b): [x.config(wraplength=max(e.width - 6, 100)) for x in ls])
            for w in (row, num, txt, a, b, go):
                w.bind("<Button-1>", lambda e, k=cmd: k())
        h = self.card(right)
        h.pack(fill="x")
        self.label(h, "When the unexpired ones expire", 11, "bold").pack(anchor="w", padx=14, pady=(10, 0))
        hc = tk.Canvas(h, bg=LOOK["card"], highlightthickness=0, height=self.p(170))
        hc.pack(fill="x", padx=8, pady=6)
        hc.bind("<Configure>", lambda e: self.draw_hist(hc, live))
        w = self.card(right)
        w.pack(fill="both", expand=True, pady=(10, 0))
        self.label(w, "Where they were found", 11, "bold").pack(anchor="w", padx=14, pady=(10, 4))
        tv = ttk.Treeview(w, columns=("where", "n", "now", "decide"), show="headings")
        for cid, name, wd in (("where", "Place", 230), ("n", "Certificates", 85), ("now", "Fix now", 60), ("decide", "Decide", 60)):
            tv.heading(cid, text=name, anchor="w")
            tv.column(cid, width=self.p(wd), anchor="w" if cid == "where" else "e", stretch=cid == "where")
        tv.pack(fill="both", expand=True, padx=1, pady=(0, 1))
        for place, (cnt, nw, dc) in self.places():
            tv.insert("", "end", iid=place, values=(place, f"{cnt:,}", f"{nw:,}", f"{dc:,}"))
        tv.bind("<Double-1>", lambda e: tv.focus() and self.find_place(tv.focus()))

    def place_name(self, p):
        """A friendly name for where a certificate was found."""
        if p.startswith("Windows "):
            who, _, store = p[8:].partition("\\")
            return "%s · %s" % (STORE_NAMES.get(store.lower(), store), "this user" if who == "CurrentUser" else "this computer")
        parts = re.split(r"[\\/]", p)
        return parts[0] if len(parts) > 1 else p

    def places(self):
        out = {}
        for r in self.data:
            for name in {self.place_name(p) for p in r["found_in"]}:
                s = out.setdefault(name, [0, 0, 0])
                s[0] += 1
                s[1] += r["group"] == "now"
                s[2] += r["group"] == "decide"
        return sorted(out.items(), key=lambda x: (-x[1][1] - x[1][2], -x[1][0]))[:40]

    def find_place(self, place):
        self.chip = None
        self.gvar.set("All groups")
        self.q.set(place.split(" · ")[0] if not place.startswith(("Trusted", "Personal", "Intermediate", "Other", "Smart")) else "")
        self.nb.select(1)

    def plan_intro(self):
        if any(p.startswith("Windows ") for r in self.data[:2000] for p in r["found_in"]):
            return ("This computer: most of these are roots and CAs that Windows ships and updates itself, so you do not fix "
                    "them one by one. Your part is your own certificates (Personal) and what your company or other software "
                    "added. For a company, the CAs below are the questions to ask your CA vendor and IT.")
        return ("Each step says what to do and why renewal alone will not do it. Click a step to see the certificates.")

    def plan(self):
        d, t, cut = self.data, self.t, str(self.cutoff)
        has = lambda text: [r for r in d if any(w.startswith(text) for w in r["why"])]
        out = []
        now = [r for r in d if r["group"] == "now"]
        if now:
            out.append(("now", "Replace or remove %s weak certificate%s now" % (f"{len(now):,}", "s" if len(now) > 1 else ""),
                        "Short RSA keys, DSA, SHA-1 or MD5 can be broken today, no quantum computer needed. First: %s (%s)."
                        % (now[0]["subject"], now[0]["key"]), lambda: self.show_group("Fix now")))
        cas = sorted((r for r in d if r["group"] == "decide" and r["is_ca"] and r["expires"] >= t), key=lambda r: -r["live_certs_under"])
        if cas:
            out.append(("decide", "Ask who owns %s CA%s for their post-quantum plan" % (f"{len(cas):,}", "s" if len(cas) > 1 else ""),
                        "They stay valid past %s and nobody renews a CA on a schedule, so renewal will not replace them. "
                        "Start with %s: %s certificates depend on it, valid until %s."
                        % (cut, cas[0]["subject"], f'{cas[0]["live_certs_under"]:,}', cas[0]["expires"]),
                        lambda: (self.show_group("Needs a decision"), self.cavar.set(True))))
        same = has("Renewed with the same key")
        if same:
            old = min(same, key=lambda r: next(w for w in r["why"] if w.startswith("Renewed")).split("since ")[1][:10])
            out.append(("decide", "Make renewal create a new key (%s kept the old one)" % f"{len(same):,}",
                        "A renewed certificate with the old key looks fixed on a dashboard but changes nothing. Oldest: %s, %s."
                        % (old["subject"], next(w for w in old["why"] if w.startswith("Renewed")).split(",")[0].replace("Renewed with the ", "")), lambda: self.set_chip("Same key reused")))
        vault = has("Key Vault is set to reuse")
        if vault:
            out.append(("decide", "Turn off reuseKey in Key Vault (%s certificate%s)" % (f"{len(vault):,}", "s" if len(vault) > 1 else ""),
                        "With reuseKey: true every automatic renewal keeps the same key, forever.", lambda: self.set_chip("reuseKey on")))
        outl = has("Outlives its CA")
        if outl:
            out.append(("decide", "Re-issue %s certificate%s that outlive their CA" % (f"{len(outl):,}", "s" if len(outl) > 1 else ""),
                        "They stop working on the day their CA expires, before their own date.", lambda: self.set_chip("Outlives its CA")))
        leaf = [r for r in d if r["group"] == "decide" and not r["is_ca"] and r["expires"] >= cut]
        if leaf:
            out.append(("decide", "Plan the next renewal of %s long-lived certificate%s" % (f"{len(leaf):,}", "s" if len(leaf) > 1 else ""),
                        "Valid past %s. At renewal ask for a post-quantum (or hybrid) certificate, or a shorter life." % cut,
                        lambda: (self.show_group("Needs a decision"), self.cavar.set(False))))
        ren = [r for r in d if r["group"] == "renewal"]
        if ren:
            out.append(("renewal", "Nothing to do yet for %s: they renew before %d anyway" % (f"{len(ren):,}", self.cutoff.year),
                        "Just make sure the process behind them can switch algorithm when your CA offers post-quantum.",
                        lambda: self.show_group("Switch at renewal")))
        exp = [r for r in d if r["group"] == "expired"]
        if exp:
            out.append(("expired", "Clean up %s expired certificate%s" % (f"{len(exp):,}", "s" if len(exp) > 1 else ""),
                        "Leftovers. Check nothing still uses them, then remove them (Windows keeps some old roots on purpose).",
                        lambda: self.show_group("Already expired")))
        return out

    def welcome(self, o):
        c = self.card(o)
        c.pack(fill="both", expand=True, pady=12)
        inner = tk.Frame(c, bg=LOOK["card"])
        inner.place(relx=0.5, rely=0.45, anchor="center")
        self.label(inner, "Which certificates will renewal fix, and which will it not?", 20, "bold").pack()
        self.label(inner, "RSA and elliptic-curve certificates must be gone by 2035 (NIST IR 8547). Most get renewed in time.\n"
                          "CryptoSunset finds the rest: long-lived CAs, renewals that keep the same key, Key Vault set to reuse keys,\n"
                          "certificates that outlive their CA. Every signer link is proven with signature maths.",
                   11, fg="mute", justify="center").pack(pady=(10, 22))
        row = tk.Frame(inner, bg=LOOK["card"])
        row.pack()
        self.button(row, "Open a folder…", self.open_folder, primary=True).pack(side="left", padx=6)
        self.button(row, "Open files…", self.open_files).pack(side="left", padx=6)
        if os.name == "nt":
            self.button(row, "Check this computer", lambda: self.load(["windows"])).pack(side="left", padx=6)
        self.label(inner, "\nReads PEM · DER · CRT · CER · P7B · PFX/P12 · Java keystores · Windows stores and .sst · Azure Key Vault JSON\n"
                          "and certificates inside YAML · JSON · Terraform state · Kubernetes secrets · XML/.config · CryptoSunset reports",
                   9, fg="mute", justify="center").pack(pady=(18, 4))
        self.label(inner, "Read-only  ·  works offline  ·  nothing to install  ·  private keys counted, never opened", 9, "bold",
                   fg="renewal", justify="center").pack()

    def draw_hist(self, c, live):
        c.delete("all")
        W, H = c.winfo_width() / self.k, c.winfo_height() / self.k
        y0 = self.today.year
        years = {}
        for r in live:
            y = min(int(r["expires"][:4]), y0 + 29)
            years[y] = years.get(y, 0) + 1
        if not years:
            return
        last = max(max(years), 2041)
        span = last - y0 + 1
        bw, top = (W - 40) / span, max(years.values())
        for i in range(span):
            y = y0 + i
            v = years.get(y, 0)
            color = LOOK["renewal"] if y < self.cutoff.year else LOOK["decide"] if y <= 2035 else LOOK["now"]
            x = 20 + i * bw
            hgt = (H - 46) * v / top
            c.create_rectangle(x + 2, H - 24 - hgt, x + bw - 2, H - 24, fill=color, outline="")
            if v and bw > 26:
                c.create_text(x + bw / 2, H - 30 - hgt, text=f"{v:,}", font=self.f(7), fill=LOOK["mute"])
            if y % 5 == 0 or i == 0:
                c.create_text(x + bw / 2, H - 10, text=str(y) + ("+" if y == y0 + 29 else ""), font=self.f(8), fill=LOOK["mute"])
        for y, text in ((self.cutoff.year, "cutoff %d" % self.cutoff.year), (2036, "after 2035: disallowed")):
            x = 20 + (y - y0) * bw
            c.create_line(x, 10, x, H - 24, dash=(4, 3), fill=LOOK["ink"])
            c.create_text(x + 5, 12, text=text, anchor="w", font=self.f(8, "bold"), fill=LOOK["ink"])
        c.scale("all", 0, 0, self.k, self.k)

    def draw_keys(self, c, live):
        c.delete("all")
        W = c.winfo_width() / self.k
        k = {}
        for r in live:
            k[r["key"]] = k.get(r["key"], 0) + 1
        top = sorted(k.items(), key=lambda x: -x[1])[:8]
        if not top:
            return
        big = top[0][1]
        for i, (name, v) in enumerate(top):
            y = 14 + i * 24
            c.create_text(6, y, text=self.short(name, 14), anchor="w", font=self.f(9), fill=LOOK["ink"])
            w = (W - 170) * v / big
            weak = r_weak(name)
            c.create_rectangle(110, y - 7, 110 + max(w, 2), y + 7, fill=LOOK["now"] if weak else LOOK["blue"], outline="")
            c.create_text(116 + w, y, text=f"{v:,}", anchor="w", font=self.f(9), fill=LOOK["mute"])
        c.scale("all", 0, 0, self.k, self.k)

    # -------------------------------------------------- certificates
    def build_certificates(self):
        o = self.tabs["Certificates"]
        bar = tk.Frame(o, bg=LOOK["bg"])
        bar.pack(fill="x", pady=(12, 8))
        e = tk.Entry(bar, textvariable=self.q, font=self.f(10), relief="flat", bg=LOOK["card"], fg=LOOK["ink"],
                     insertbackground=LOOK["ink"], highlightthickness=1,
                     highlightbackground=LOOK["line"], highlightcolor=LOOK["blue"], width=40)
        e.pack(side="left", ipady=6)
        self.label(bar, "  name, key, file or SHA-256", 9, fg="mute", bg="bg").pack(side="left")
        cb = ttk.Combobox(bar, textvariable=self.gvar, state="readonly", width=20,
                          values=["All groups"] + [g[1] for g in GROUPS])
        cb.pack(side="left", padx=10)
        ttk.Checkbutton(bar, text="CAs only", variable=self.cavar).pack(side="left")
        self.chiplabel = self.label(bar, "", 9, "bold", fg="blue", bg="bg", cursor="hand2")
        self.chiplabel.pack(side="left", padx=10)
        self.chiplabel.bind("<Button-1>", lambda e: self.set_chip(None))
        self.count = self.label(bar, "", 10, fg="mute", bg="bg")
        self.count.pack(side="right")
        main = tk.Frame(o, bg=LOOK["bg"])
        main.pack(fill="both", expand=True)
        self.detail = self.card(main, width=self.p(400))
        self.detail.pack(side="right", fill="y", padx=(10, 0))
        self.detail.pack_propagate(False)
        t = self.card(main)
        t.pack(side="left", fill="both", expand=True)
        cols = (("subject", "Subject", 260), ("group", "Group", 125), ("key", "Key", 80), ("expires", "Expires", 85),
                ("live_certs_under", "Live", 45), ("signed_by", "Signed by", 110))
        self.tv = ttk.Treeview(t, columns=[c[0] for c in cols], show="headings", selectmode="browse")
        for cid, name, w in cols:
            self.tv.heading(cid, text=name, anchor="w", command=lambda k=cid: self.sort_by(k))
            self.tv.column(cid, width=self.p(w), anchor="e" if cid == "live_certs_under" else "w", stretch=cid in ("subject", "signed_by"))
        sb = ttk.Scrollbar(t, orient="vertical", command=self.tv.yview)
        self.tv.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.tv.pack(fill="both", expand=True)
        for g in LOOK:
            self.tv.tag_configure(g, foreground=LOOK[g] if g in ("now", "expired") else LOOK["ink"])
        self.tv.bind("<<TreeviewSelect>>", lambda e: self.show_detail(self.tv.focus()))

    def fill_table(self):
        if not hasattr(self, "tv"):
            return
        self.tv.delete(*self.tv.get_children())
        rows_ = [r for r in self.data if self.matches(r)]
        k, rev = self.sort
        rows_.sort(key=lambda r: (r[k] if not isinstance(r[k], str) else r[k].lower()), reverse=rev)
        for r in rows_[:5000]:
            self.tv.insert("", "end", iid=r["sha256"], tags=(r["group"],), values=(
                r["subject"], GROUP_NAME[r["group"]], r["key"], r["expires"], f'{r["live_certs_under"]:,}', r["signed_by"]))
        more = "  (first 5,000 shown: narrow the search)" if len(rows_) > 5000 else ""
        self.count.config(text="%s of %s rows%s" % (f"{len(rows_):,}", f"{len(self.data):,}", more))
        self.chiplabel.config(text="filter: %s  ✕" % self.chip if self.chip else "")
        if rows_:
            first = self.sel if self.sel in self.tv.get_children() else rows_[0]["sha256"]
            self.tv.selection_set(first)
            self.tv.focus(first)
            self.tv.see(first)
            self.show_detail(first)
        else:
            self.show_detail(None)

    def matches(self, r):
        q = self.q.get().strip().lower()
        if q and q not in r["subject"].lower() and q not in r["key"].lower() and not r["sha256"].startswith(q) \
                and not any(q in p.lower() for p in r["found_in"]):
            return False
        g = self.gvar.get()
        if g != "All groups" and GROUP_NAME[r["group"]] != g:
            return False
        if self.cavar.get() and not r["is_ca"]:
            return False
        return not self.chip or dict(CHIPS)[self.chip](r, self.t)

    def sort_by(self, k):
        self.sort = (k, not self.sort[1] if self.sort[0] == k else k in ("live_certs_under",))
        self.fill_table()

    def set_chip(self, name):
        self.chip = None if self.chip == name else name
        self.fill_side()
        self.nb.select(1)
        self.fill_table()

    def show_group(self, title):
        self.chip = None
        self.q.set("")
        self.gvar.set(title)
        self.fill_side()
        self.nb.select(1)

    def show_detail(self, i):
        d = self.detail
        self.clear(d)
        r = self.by_id.get(i)
        if not r:
            self.label(d, "Nothing selected", 11, fg="mute").pack(pady=40)
            return
        self.sel = i
        self.label(d, r["subject"], 14, "bold", wraplength=self.p(360), justify="left").pack(anchor="w", padx=16, pady=(14, 6))
        tags = tk.Frame(d, bg=LOOK["card"])
        tags.pack(anchor="w", padx=16)
        tk.Label(tags, text=GROUP_NAME[r["group"]], font=self.f(9, "bold"), fg=LOOK[r["group"]], bg=LOOK["card"], padx=6, pady=2,
                 highlightthickness=1, highlightbackground=LOOK[r["group"]]).pack(side="left")
        for t in (["CA"] if r["is_ca"] else []) + (["root"] if r["signed_by"] == "itself" else []):
            tk.Label(tags, text=t, font=self.f(9), bg=LOOK["bg"], padx=6, pady=2).pack(side="left", padx=4)
        self.label(d, "Why it is here" if r["group"] != "renewal" else "Why renewal is enough", 10, "bold").pack(anchor="w", padx=16, pady=(14, 4))
        for w in r["why"] or ["It expires before the cutoff and nothing else stands in the way."]:
            self.label(d, "•  " + w, 10, wraplength=self.p(350), justify="left").pack(anchor="w", padx=20, pady=1)
        grid = tk.Frame(d, bg=LOOK["card"])
        grid.pack(fill="x", padx=16, pady=14)
        proof = {"signature": "signature checked", "name only": "name only, not proven", "ambiguous": "unclear"}.get(r["link_proof"], "")
        fields = [("Key", r["key"]), ("Valid from", r.get("valid_from", "")), ("Expires", r["expires"]),
                  ("Signed by", r["signed_by"] + (" (%s)" % proof if proof else "")),
                  ("Live under it", f'{r["live_certs_under"]:,} certificates'),
                  ("Found in", "\n".join(self.short(p, 46) for p in r["found_in"][:3]) + (
                      "\nand %d more" % (len(r["found_in"]) - 3) if len(r["found_in"]) > 3 else "")),
                  ("SHA-256", r["sha256"][:24] + "…")]
        for y, (k, v) in enumerate(fields):
            self.label(grid, k, 9, fg="mute").grid(row=y, column=0, sticky="nw", pady=3)
            self.label(grid, v, 10, wraplength=self.p(290), justify="left").grid(row=y, column=1, sticky="w", padx=12, pady=3)
        self.button(d, "Show its chain", lambda: self.show_chain(i)).pack(fill="x", padx=16, pady=3)
        if r["live_certs_under"]:
            self.button(d, "Show what it signed", lambda: self.show_chain(i)).pack(fill="x", padx=16, pady=3)
        self.button(d, "Copy SHA-256", lambda: (self.root.clipboard_clear(), self.root.clipboard_append(r["sha256"]),
                                                self.set_status("SHA-256 copied"))).pack(fill="x", padx=16, pady=3)

    # -------------------------------------------------- chain
    def build_chain(self):
        o = self.tabs["Chain"]
        self.chain_title = self.label(o, "", 10, fg="mute", bg="bg")
        self.chain_title.pack(anchor="w", pady=(12, 8))
        main = tk.Frame(o, bg=LOOK["bg"])
        main.pack(fill="both", expand=True)
        self.chain_side = self.card(main, width=self.p(320))
        self.chain_side.pack(side="right", fill="y", padx=(10, 0))
        self.chain_side.pack_propagate(False)
        c = self.card(main)
        c.pack(side="left", fill="both", expand=True)
        self.chain_cv = tk.Canvas(c, bg=LOOK["card"], highlightthickness=0)
        self.chain_cv.pack(fill="both", expand=True)
        self.chain_cv.bind("<Configure>", lambda e: self.draw_chain())

    def show_chain(self, i):
        self.sel = i
        self.nb.select(2)
        self.draw_chain()

    def box(self, c, x, y, w, r, strong=False):
        tag = "n" + r["sha256"][:16]
        c.create_rectangle(x, y, x + w, y + 50, fill=LOOK["soft"] if strong else LOOK["card"], outline=LOOK[r["group"]],
                           width=3 if strong else 1.5, tags=tag)
        c.create_text(x + 12, y + 16, text=self.short(r["subject"], int(w / 7.6)), anchor="w", font=self.f(10, "bold"),
                      fill=LOOK["ink"], tags=tag)
        c.create_text(x + 12, y + 35, text="%s · until %s · %s" % (r["key"], r["expires"], GROUP_NAME[r["group"]]), anchor="w",
                      font=self.f(9), fill=LOOK[r["group"]], tags=tag)
        c.tag_bind(tag, "<Button-1>", lambda e, i=r["sha256"]: self.show_chain(i))
        c.tag_bind(tag, "<Double-1>", lambda e, i=r["sha256"]: (self.nb.select(1), self.q.set(i[:16])))

    def draw_chain(self):
        self._chain()
        self.chain_cv.scale("all", 0, 0, self.k, self.k)

    def _chain(self):
        c = self.chain_cv
        c.delete("all")
        self.clear(self.chain_side)
        r = self.by_id.get(self.sel)
        W, H = max(c.winfo_width() / self.k, 600), max(c.winfo_height() / self.k, 400)
        if not r:
            c.create_text(W / 2, H / 2, text="Open certificates, then pick one to see who signed it and what it signed.",
                          font=self.f(11), fill=LOOK["mute"])
            self.chain_title.config(text="")
            return
        path, x, seen = [], r, set()
        while x and x["sha256"] not in seen:
            path.append(x)
            seen.add(x["sha256"])
            x = self.by_id.get(x.get("signed_by_sha256"))
        path.reverse()
        order = [g[0] for g in GROUPS]
        kids = sorted(self.kids.get(r["sha256"], []), key=lambda k: (
            k["expires"] < self.t, -k["live_certs_under"], order.index(k["group"]), k["subject"]))
        self.chain_title.config(text="%s  ·  signed by: %s  ·  %s live certificates under it  ·  double-click a box to see it in the list"
                                % (r["subject"], r["signed_by"], f'{r["live_certs_under"]:,}'))
        bw = min(330, (W - 120) / 2)
        lx, rx = 30, W - bw - 30
        shown = path[-6:]
        y = max(30, H / 2 - len(shown) * 40)
        prev = None
        for i, p in enumerate(shown):
            if prev:
                c.create_line(lx + 30, prev + 50, lx + 30, y, fill=LOOK["faint"], width=2, arrow="last")
            self.box(c, lx, y, bw, p, strong=p is r)
            prev = y
            y += 80
        sy = prev + 25
        fit = max(1, int((H - 70) // 62))
        for i, k in enumerate(kids[:fit]):
            ky = 20 + i * 62
            c.create_line(lx + bw, sy, (lx + bw + rx) / 2, sy, (lx + bw + rx) / 2, ky + 25, rx, ky + 25, smooth=True,
                          fill=LOOK["faint"], width=1.5)
            self.box(c, rx, ky, bw, k)
        if len(kids) > fit:
            c.create_text(rx, 20 + fit * 62 + 4, text="+ %s more signed directly by it" % f"{len(kids) - fit:,}", anchor="nw",
                          font=self.f(9), fill=LOOK["mute"])
        if not kids:
            c.create_text(rx + bw / 2, H / 2, text="Nothing here was signed by it.", font=self.f(10), fill=LOOK["mute"])
        s = self.chain_side
        self.label(s, "If this is not replaced", 11, "bold").pack(anchor="w", padx=14, pady=(14, 6))
        since = next((w.split("since ")[1][:10] for w in r["why"] if w.startswith("Renewed with the same key")), None)
        for title, value, color in (("Live certificates under it", f'{r["live_certs_under"]:,}', "decide" if r["live_certs_under"] else "ink"),
                                    ("Valid until", r["expires"], "now" if r["expires"] > str(DISALLOWED) else "decide" if r["expires"] >= str(self.cutoff) else "renewal"),
                                    ("Same key since" if since else "Key", since or r["key"], "now" if since else "ink"),
                                    ("Signed directly by it", f"{len(kids):,}", "ink")):
            b = tk.Frame(s, bg=LOOK["bg"])
            b.pack(fill="x", padx=14, pady=4)
            self.label(b, title, 9, fg="mute", bg="bg").pack(anchor="w", padx=10, pady=(8, 0))
            self.label(b, value, 18, "bold", fg=color, bg="bg").pack(anchor="w", padx=10, pady=(0, 8))
        self.label(s, "Legend", 10, "bold").pack(anchor="w", padx=14, pady=(14, 2))
        for g in ("now", "decide", "renewal", "expired", "done"):
            self.label(s, "●  " + GROUP_NAME[g], 9, fg=g).pack(anchor="w", padx=18)

    # -------------------------------------------------- timeline
    def build_timeline(self):
        o = self.tabs["Timeline"]
        self.label(o, "The CAs that need a decision, busiest first. Click a row to see what depends on it.",
                   10, fg="mute", bg="bg").pack(anchor="w", pady=(12, 8))
        c = self.card(o)
        c.pack(fill="both", expand=True)
        self.tl = tk.Canvas(c, bg=LOOK["card"], highlightthickness=0)
        self.tl.pack(fill="both", expand=True)
        self.tl.bind("<Configure>", lambda e: self.draw_timeline())

    def draw_timeline(self):
        self._timeline()
        self.tl.scale("all", 0, 0, self.k, self.k)

    def _timeline(self):
        c = self.tl
        c.delete("all")
        W, H = max(c.winfo_width() / self.k, 700), max(c.winfo_height() / self.k, 300)
        need = [r for r in self.data if r["group"] in ("now", "decide") and r["expires"] >= self.t]
        cas = sorted([r for r in need if r["is_ca"]] or need, key=lambda r: (-r["live_certs_under"], r["expires"]))
        cas = cas[:max(1, int((H - 200) // 38))]
        if not cas:
            c.create_text(W / 2, H / 2, text="Nothing unexpired needs a decision.", font=self.f(11), fill=LOOK["mute"])
            return
        late = [r for r in cas if r["expires"] > str(DISALLOWED)]
        c.create_text(24, 22, anchor="w", font=self.f(13, "bold"), fill=LOOK["ink"],
                      text="%d of these %d are still valid after 2035, when RSA and EC are disallowed." % (len(late), len(cas)))
        c.create_text(24, 46, anchor="w", font=self.f(10), fill=LOOK["mute"],
                      text="%s live certificates depend on them. Each bar runs from today to the day it expires."
                      % f'{sum(r["live_certs_under"] for r in cas):,}')
        y0, y1 = self.today.year, max(2047, max(int(r["expires"][:4]) for r in cas) + 1)
        L, R, top = 380, W - 150, 104

        def X(day):
            return L + (R - L) * (day.year + (day.timetuple().tm_yday - 1) / 366 - y0) / (y1 - y0)
        cut, dis = X(self.cutoff), X(datetime.date(2036, 1, 1))
        bottom = top + len(cas) * 38
        c.create_text(24, top - 18, anchor="w", text="CA", font=self.f(9, "bold"), fill=LOOK["mute"])
        c.create_text(L - 20, top - 18, anchor="e", text="depend on it", font=self.f(9, "bold"), fill=LOOK["mute"])
        for x, text in ((cut, "%d cutoff" % self.cutoff.year), (dis, "2035: disallowed")):
            c.create_line(x, top - 10, x, bottom, dash=(4, 3), fill=LOOK["mute"])
            c.create_text(x, top - 20, text=text, font=self.f(9, "bold"), fill=LOOK["ink"])
        for y in range(y0, y1 + 1, 2 if y1 - y0 < 26 else 4):
            x = X(datetime.date(y, 1, 1))
            c.create_text(x, bottom + 14, text=str(y), font=self.f(8), fill=LOOK["mute"])
        start = X(self.today)
        for i, r in enumerate(cas):
            y = top + i * 38 + 19
            end = X(datetime.date.fromisoformat(r["expires"]))
            tag = "t%d" % i
            if i % 2:
                c.create_rectangle(16, y - 19, W - 16, y + 19, fill=LOOK["bg"], outline="", tags=tag)
            c.create_text(24, y, text=self.short(r["subject"], 40), anchor="w", font=self.f(10), fill=LOOK["ink"], tags=tag)
            c.create_text(L - 20, y, text=f'{r["live_certs_under"]:,}', anchor="e", font=self.f(11, "bold"), fill=LOOK["ink"], tags=tag)
            for a, b, color in ((start, min(end, cut), LOOK["plan"]), (cut, min(end, dis), LOOK["decide"]), (dis, end, LOOK["now"])):
                if b > a:
                    c.create_rectangle(a, y - 10, b, y + 10, fill=color, outline="", tags=tag)
            c.create_text(end + 8, y, text=r["expires"], anchor="w", font=self.f(9), fill=LOOK["mute"], tags=tag)
            c.tag_bind(tag, "<Button-1>", lambda e, k=r["sha256"]: self.show_chain(k))
        ly = bottom + 40
        x = 24
        for color, text in ((LOOK["plan"], "time left before the cutoff"), (LOOK["decide"], "past the cutoff"),
                            (LOOK["now"], "after 2035: disallowed")):
            c.create_rectangle(x, ly - 6, x + 22, ly + 6, fill=color, outline="")
            c.create_text(x + 30, ly, text=text, anchor="w", font=self.f(9), fill=LOOK["mute"])
            x += 60 + len(text) * 7

    # -------------------------------------------------- keys
    def build_keys(self):
        o = self.tabs["Keys"]
        self.label(o, "Every key type found. RSA and EC are what NIST disallows after 2035; ML-DSA / SLH-DSA are post-quantum.",
                   10, fg="mute", bg="bg").pack(anchor="w", pady=(12, 8))
        c = self.card(o)
        c.pack(fill="both", expand=True)
        cols = (("key", "Key type", 200), ("all", "Certificates", 120), ("live", "Unexpired", 120), ("cut", "Valid past cutoff", 150),
                ("late", "Valid past 2035", 150), ("weak", "Weak today", 120), ("ca", "Unexpired CAs", 130))
        self.keys_tv = ttk.Treeview(c, columns=[x[0] for x in cols], show="headings")
        for cid, name, w in cols:
            self.keys_tv.heading(cid, text=name, anchor="w")
            self.keys_tv.column(cid, width=self.p(w), anchor="w" if cid == "key" else "e")
        self.keys_tv.pack(fill="both", expand=True)
        self.keys_tv.bind("<Double-1>", lambda e: self.keys_tv.focus() and (self.q.set(self.keys_tv.focus()), self.nb.select(1)))

    def fill_keys(self):
        t = self.keys_tv
        t.delete(*t.get_children())
        k = {}
        for r in self.data:
            s = k.setdefault(r["key"], [0] * 6)
            live = r["expires"] >= self.t
            for j, hit in enumerate((True, live, live and r["expires"] >= str(self.cutoff), live and r["expires"] > str(DISALLOWED),
                                     r["group"] == "now", live and r["is_ca"])):
                s[j] += hit
        for name, s in sorted(k.items(), key=lambda x: -x[1][0]):
            t.insert("", "end", iid=name, values=[name] + [f"{v:,}" for v in s])

    # -------------------------------------------------- proof
    def build_proof(self):
        o = self.tabs["Proof"]
        self.clear(o)
        if not self.data:
            return
        n = {}
        for r in self.data:
            n[r["link_proof"]] = n.get(r["link_proof"], 0) + 1
        roots = sum(r["signed_by"] == "itself" for r in self.data)
        self.label(o, "How sure is this? Every claim below can be checked.", 10, fg="mute", bg="bg").pack(anchor="w", pady=(12, 8))
        cards = tk.Frame(o, bg=LOOK["bg"])
        cards.pack(fill="x")
        spec = [("Proven by signature maths", n.get("signature", 0), "the CA's public key verifies the signature", "renewal"),
                ("Self-signed roots", roots, "checked against their own key", "blue"),
                ("Linked by name only", n.get("name only", 0), "signature could not be checked", "decide"),
                ("Signer not found", n.get(None, 0) - roots + n.get("ambiguous", 0), "its CA is not in what you opened", "mute"),
                ("Files read", self.inv.files, "nothing changed, nothing uploaded", "ink"),
                ("Private keys seen", self.inv.keys, "counted only, never opened or shown", "ink")]
        for i, (title, num, note, color) in enumerate(spec):
            c = self.card(cards)
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            cards.columnconfigure(i, weight=1, uniform="p")
            self.label(c, title, 10, fg="mute").pack(anchor="w", padx=14, pady=(12, 0))
            self.label(c, f"{num:,}", 22, "bold", fg=color).pack(anchor="w", padx=14)
            self.label(c, note, 9, fg="mute", wraplength=self.p(140), justify="left").pack(anchor="w", padx=14, pady=(0, 12))
        tested = self.card(o)
        tested.pack(fill="x", pady=(10, 0))
        self.label(tested, "How CryptoSunset itself was tested (details and scripts: research/README.md)", 11, "bold").pack(
            anchor="w", padx=14, pady=(10, 4))
        for line in TESTED:
            self.label(tested, "✓  " + line, 10, fg="ink", anchor="w", justify="left").pack(anchor="w", padx=18)
        self.label(tested, "", 4).pack()
        t = self.card(o)
        t.pack(fill="both", expand=True, pady=10)
        self.label(t, "Not read (%d): this plan does not cover these" % len(self.inv.skipped), 11, "bold").pack(anchor="w", padx=14, pady=(10, 4))
        tv = ttk.Treeview(t, columns=("file", "reason"), show="headings")
        tv.heading("file", text="File", anchor="w")
        tv.heading("reason", text="Reason", anchor="w")
        tv.column("file", width=self.p(600))
        tv.pack(fill="both", expand=True)
        for s in self.inv.skipped[:5000]:
            tv.insert("", "end", values=(clean(s["file"]), clean(s["reason"])))
        if not self.inv.skipped:
            tv.insert("", "end", values=("Every file that looked like a certificate was read.", ""))


def r_weak(name):
    """Key names the plan calls weak today."""
    m = re.match(r"RSA-(\d+)$", name)
    return name == "DSA" or bool(m and int(m.group(1)) < 2040)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Which certificates will renewal fix, and which will it not?")
    ap.add_argument("path", nargs="*", help="folders or files to read; 'windows' reads this computer's certificate stores. "
                                            "None: open the window")
    for ext in ("html", "xlsx", "csv", "json", "md"):
        ap.add_argument("--" + ext, metavar="FILE", help="also save the plan as %s" % ext.upper())
    ap.add_argument("--app", action="store_true", help="open the window")
    ap.add_argument("--cutoff", type=datetime.date.fromisoformat, default=datetime.date(2031, 1, 1),
                    help="date classical certificates should be gone by (default 2031-01-01)")
    ap.add_argument("--today", type=datetime.date.fromisoformat, default=datetime.date.today(), help=argparse.SUPPRESS)
    ap.add_argument("--version", action="version", version=VERSION)
    a = ap.parse_args(argv)
    for p in a.path:
        if p.lower() != "windows" and not os.path.exists(p):
            ap.error("no such path: " + p)
    if a.app or not a.path:
        return app(a.path, a.today, a.cutoff)
    report = load_report(a.path[0]) if len(a.path) == 1 else None
    inv, data = report or scan(a.path, a.today, a.cutoff)
    if hasattr(sys.stdout, "reconfigure"):      # Windows consoles cannot show every script in CA names
        sys.stdout.reconfigure(errors="replace")
    if sys.stdout is not None:                  # the Windows program has no console; it can still save reports
        print(text_report(data, inv, a.cutoff))
    for ext in ("html", "xlsx", "csv", "json", "md"):
        if getattr(a, ext):
            save(getattr(a, ext), data, inv, a.cutoff, "." + ext)
    return 0


if __name__ == "__main__":
    try:                                        # the Python docs' recipe for SIGPIPE
        code = main()
        if sys.stdout is not None:
            sys.stdout.flush()                  # a cut pipe shows up here, not at exit
    except BrokenPipeError:                     # the reader stopped early, e.g. "| head": not an error
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 0
    sys.exit(code)
