"""Check CryptoSunset's hand-written ciphers and PFX reader against OpenSSL
(through the `cryptography` package) and against the published test values.

    python research/cipher_check.py [--rounds 2000]
"""
import argparse
import os
import sys
import warnings

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cryptosunset as cs  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.decrepit.ciphers.algorithms import RC2, TripleDES  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization as S  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, rsa  # noqa: E402
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402

warnings.filterwarnings("ignore")
ok = bad = 0


def check(name, cond):
    global ok, bad
    if cond:
        ok += 1
    else:
        bad += 1
        print("FAIL", name)


def ref_decrypt(alg, key, block):
    d = Cipher(alg, modes.CBC(bytes(len(block)))).decryptor()     # one block, zero IV = plain block decryption
    return d.update(block) + d.finalize()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=2000)
    n = ap.parse_args().rounds
    # published test values
    dec, _ = cs._aes(bytes(range(32)))
    check("AES-256 FIPS-197 C.3", dec(bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")) == bytes.fromhex("00112233445566778899aabbccddeeff"))
    dec, _ = cs._aes(bytes(range(16)))
    check("AES-128 FIPS-197 C.1", dec(bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")) == bytes.fromhex("00112233445566778899aabbccddeeff"))
    keys = cs._des_keys(bytes.fromhex("133457799BBCDFF1"))
    check("DES classic vector", cs._des_block(keys[::-1], 0x85E813540F0AB405) == 0x0123456789ABCDEF)
    check("RC2 table is a permutation", sorted(cs._RC2_PI) == list(range(256)))
    for key, bits, pt, ct in [("0000000000000000", 63, "0000000000000000", "ebb773f993278eff"),
                              ("ffffffffffffffff", 64, "ffffffffffffffff", "278b27e42e2f0d49"),
                              ("3000000000000000", 64, "1000000000000001", "30649edf9be7d2c2"),
                              ("88", 64, "0000000000000000", "61a8a244adacccf0"),
                              ("88bca90e90875a", 64, "0000000000000000", "6ccf4308974c267f"),
                              ("88bca90e90875a7f0f79c384627bafb2", 64, "0000000000000000", "1a807d272bbe5db1"),
                              ("88bca90e90875a7f0f79c384627bafb2", 128, "0000000000000000", "2269552ab0f85ca6")]:
        check("RC2 RFC 2268 %s/%d" % (key, bits), cs._rc2(bytes.fromhex(key), bits)[0](bytes.fromhex(ct)) == bytes.fromhex(pt))
    # random keys and blocks against OpenSSL
    for i in range(n):
        for size in (16, 24, 32):
            k, b = os.urandom(size), os.urandom(16)
            check("AES-%d random" % (size * 8), cs._aes(k)[0](b) == ref_decrypt(algorithms.AES(k), k, b))
        k, b = os.urandom(24), os.urandom(8)
        check("3DES random", cs._3des(k)[0](b) == ref_decrypt(TripleDES(k), k, b))
        k, b = os.urandom(16), os.urandom(8)
        check("RC2-128 random", cs._rc2(k, 128)[0](b) == ref_decrypt(RC2(k), k, b))
    # PFX files made by OpenSSL with each encryption it offers
    key = rsa.generate_private_key(65537, 2048)
    eck = ec.generate_private_key(ec.SECP256R1())
    import datetime as D
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "pfx.test")])
    u = D.timezone.utc
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(D.datetime(2026, 1, 1, tzinfo=u)).not_valid_after(D.datetime(2030, 1, 1, tzinfo=u))
            .sign(key, hashes.SHA256()))
    extra = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(eck.public_key())
             .serial_number(2).not_valid_before(D.datetime(2026, 1, 1, tzinfo=u)).not_valid_after(D.datetime(2030, 1, 1, tzinfo=u))
             .sign(key, hashes.SHA256()))
    want = sorted(c.public_bytes(S.Encoding.DER) for c in (cert, extra))
    builder = S.PrivateFormat.PKCS12.encryption_builder
    cases = {"no password": (S.NoEncryption(), ""),
             "AES-256 (modern default)": (S.BestAvailableEncryption(b"s3cret"), "s3cret"),
             "3DES (Windows default)": (builder().kdf_rounds(2000).key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1()).build(b"s3cret"), "s3cret"),
             "AES, SHA-256 MAC, unicode password": (builder().kdf_rounds(5000).key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256()).build("pässwörd".encode()), "pässwörd")}
    for label, (enc, pw) in cases.items():
        data = pkcs12.serialize_key_and_certificates(b"x", key, cert, [extra], enc)
        try:
            certs, keys = cs.pfx_certs(data, ["", pw] if pw else [""])
            check("PFX " + label, sorted(certs) == want and keys == 1)
        except Exception as err:
            check("PFX %s (%s: %s)" % (label, type(err).__name__, err), False)
        if pw:
            try:
                cs.pfx_certs(data, ["", "wrong"])
                check("PFX %s: wrong password refused" % label, False)
            except cs.PasswordNeeded:
                check("PFX wrong password refused", True)
    print("%d checks passed, %d failed" % (ok, bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
