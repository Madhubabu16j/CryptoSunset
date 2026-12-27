"""Rebuild the demo company in ./demo. Only this script needs `pip install cryptography`."""
import base64
import datetime as D
import json
import os
import struct
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as S
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo")


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme Demo"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make(cn, key, by, bykey, start, end, ca=False, **kw):
    u = D.timezone.utc
    return (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(name(by)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(D.datetime(start, 6, 1, tzinfo=u))
            .not_valid_after(D.datetime(end, 6, 1, tzinfo=u))
            .add_extension(x509.BasicConstraints(ca, None), True).sign(bykey, kw.pop("h", hashes.SHA256()), **kw))


def der(c):
    return c.public_bytes(S.Encoding.DER)


def pem(*cs):
    return b"".join(c.public_bytes(S.Encoding.PEM) for c in cs)


def write(path, data):
    path = os.path.join(OUT, path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def jks(certs):
    b = b"\xfe\xed\xfe\xed" + struct.pack(">II", 2, len(certs))
    for i, c in enumerate(certs):
        a, d = b"entry%d" % i, der(c)
        b += struct.pack(">IH", 2, len(a)) + a + bytes(8) + struct.pack(">H", 5) + b"X.509" + struct.pack(">I", len(d)) + d
    return b + bytes(20)


def vault(n, c, reuse):
    return json.dumps({"id": "https://acme-demo.vault.azure.net/certificates/%s/1" % n, "cer": base64.b64encode(der(c)).decode(),
                       "policy": {"keyProperties": {"keyType": "RSA", "reuseKey": reuse}}}, indent=2).encode()


def extra_formats(web, c2, croot):
    """The same certificates again, in the formats Windows and Key Vault downloads use:
    a PFX with no password (like `az keyvault secret download`) and a PKCS#7 chain."""
    from cryptography.hazmat.primitives.serialization import pkcs7
    write("azure/www-cert.pfx", pkcs12.serialize_key_and_certificates(b"www", None, web, [c2], S.NoEncryption()))
    write("pki/chain.p7b", pkcs7.serialize_certificates([c2, croot], S.Encoding.DER))


def main():
    R = lambda n=2048: rsa.generate_private_key(65537, n)
    P = lambda c=ec.SECP256R1: ec.generate_private_key(c())
    root, ca1, ca2 = R(3072), R(), P(ec.SECP384R1)
    pay = R()
    CA = "Acme Issuing CA"
    croot = make("Acme Root CA", root, "Acme Root CA", root, 2020, 2040, True)
    c1 = make(CA, ca1, "Acme Root CA", root, 2020, 2030, True)
    c2 = make(CA, ca2, "Acme Root CA", root, 2025, 2035, True)      # same name, different key
    web = make("www.acme.example", P(), CA, ca2, 2026, 2027)
    write("pki/root.crt", pem(croot))
    write("pki/issuing-2020.crt", pem(c1))
    write("pki/issuing-2025.cer", der(c2))
    write("web-1/fullchain.pem", pem(web, c2))
    write("web-2/fullchain.pem", pem(web, c2))
    write("payments/2024.crt", pem(make("payments.acme.example", pay, CA, ca1, 2024, 2026)))
    write("payments/2026.crt", pem(make("payments.acme.example", pay, CA, ca2, 2026, 2028)))
    write("vpn/vpn.crt", pem(make("vpn.acme.example", P(), CA, ca1, 2025, 2034)))
    old = R(1024)
    write("printer/printer.crt", pem(make("printer.acme.example", old, "printer.acme.example", old, 2015, 2035)))
    write("java/app.jks", jks([make("app.acme.example", P(), CA, ca2, 2026, 2028)]))
    pss = make("pss.acme.example", R(), CA, ca1, 2026, 2028,
               rsa_padding=padding.PSS(padding.MGF1(hashes.SHA256()), 32))
    write("other/pss.crt", pem(pss))
    pk = R()
    write("windows/legacy.pfx", pkcs12.serialize_key_and_certificates(
        b"legacy", pk, make("legacy.acme.example", pk, CA, ca1, 2025, 2028), None, S.BestAvailableEncryption(b"demo")))
    extra_formats(web, c2, croot)
    write("azure/db-cert.json", vault("db-cert", make("db.acme.example", R(), CA, ca2, 2026, 2027), True))
    write("azure/api-cert.json", vault("api-cert", make("api.acme.example", R(), CA, ca2, 2026, 2027), False))
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        q = mldsa.MLDSA65PrivateKey.generate()
        write("pilot/pq.crt", pem(make("pilot.acme.example", q, CA, ca2, 2026, 2028)))
    except Exception as err:
        print("skipped the post-quantum pilot:", type(err).__name__, err)


if __name__ == "__main__":
    main()
