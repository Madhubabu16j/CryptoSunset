"""Build a folder of varied, small seed files for fuzz.py (needs `cryptography`).

    python research/make_fuzz_seeds.py OUT CORPUS
"""
import glob
import os
import shutil
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

HERE = os.path.dirname(os.path.abspath(__file__))


def main(out, corpus):
    shutil.copytree(os.path.join(HERE, "..", "demo"), os.path.join(out, "demo"), dirs_exist_ok=True)
    real = []
    for p in sorted(glob.glob(os.path.join(corpus, "leaves", "*.pem")))[:40]:
        real += x509.load_pem_x509_certificates(open(p, "rb").read())[:3]
    for i, c in enumerate(real):
        open(os.path.join(out, "real-%03d.%s" % (i, "pem" if i % 2 else "der")), "wb").write(
            c.public_bytes(S.Encoding.PEM if i % 2 else S.Encoding.DER))
    open(os.path.join(out, "chain.p7b"), "wb").write(pkcs7.serialize_certificates(real[:4], S.Encoding.DER))
    open(os.path.join(out, "chain-pem.p7b"), "wb").write(pkcs7.serialize_certificates(real[4:7], S.Encoding.PEM))
    key = rsa.generate_private_key(65537, 2048)
    b = S.PrivateFormat.PKCS12.encryption_builder
    for name, enc in {"aes": S.BestAvailableEncryption(b"demo"), "none": S.NoEncryption(),
                      "3des": b().kdf_rounds(50).key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).hmac_hash(hashes.SHA1()).build(b"demo"),
                      "aes-sha256": b().kdf_rounds(50).key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256()).build(b"demo")}.items():
        open(os.path.join(out, "store-%s.pfx" % name), "wb").write(
            pkcs12.serialize_key_and_certificates(b"k", None, real[0], real[1:3], enc) if name == "none" else
            pkcs12.serialize_key_and_certificates(b"k", key, None, real[:3], enc))
    print("seeds in", out)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
