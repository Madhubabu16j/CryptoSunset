"""python3 -m unittest   (standard library only, uses the ./demo certificates)"""
import csv
import datetime
import json
import os
import random
import socket
import sys
import tempfile
import unittest
from unittest import mock

import cryptosunset as cs

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.join(HERE, "demo")
TODAY, CUTOFF = datetime.date(2026, 12, 27), datetime.date(2031, 1, 1)


def scan(path=DEMO):
    inv = cs.Inventory()
    inv.walk(path)
    return inv, list(cs.rows(cs.judge(list(inv.certs.values()), TODAY, CUTOFF)))


class Demo(unittest.TestCase):
    def setUp(self):
        self.inv, self.data = scan()

    def one(self, subject, expires=None):
        hit = [r for r in self.data if r["subject"] == subject and expires in (None, r["expires"][:4])]
        self.assertEqual(len(hit), 1)
        return hit[0]

    def test_groups(self):
        want = {("printer.acme.example", "2035"): "now", ("Acme Root CA", "2040"): "decide",
                ("Acme Issuing CA", "2035"): "decide", ("Acme Issuing CA", "2030"): "renewal",
                ("db.acme.example", "2027"): "decide", ("api.acme.example", "2027"): "renewal",
                ("payments.acme.example", "2028"): "decide", ("payments.acme.example", "2026"): "expired",
                ("vpn.acme.example", "2034"): "decide", ("www.acme.example", "2027"): "renewal",
                ("app.acme.example", "2028"): "renewal", ("pss.acme.example", "2028"): "renewal",
                ("pilot.acme.example", "2028"): "done"}
        self.assertEqual({(r["subject"], r["expires"][:4]): r["group"] for r in self.data}, want)

    def test_same_named_cas_are_told_apart_by_signature(self):
        self.assertEqual(self.one("Acme Issuing CA", "2030")["live_certs_under"], 2)
        self.assertEqual(self.one("Acme Issuing CA", "2035")["live_certs_under"], 6)
        self.assertIn("expiring 2030", self.one("vpn.acme.example")["signed_by"])

    def test_rsa_pss_signature_is_proven(self):
        self.assertEqual(self.one("pss.acme.example")["link_proof"], "signature")

    def test_does_not_guess_when_ambiguous(self):
        certs = list(self.inv.certs.values())
        pss = next(c for c in certs if c["subject"] == "pss.acme.example")
        pss["sig_oid"] = "1.2.3.4"      # a signature type CryptoSunset cannot check
        r = [r for r in cs.rows(cs.judge(certs, TODAY, CUTOFF)) if r["subject"] == "pss.acme.example"][0]
        self.assertEqual(r["link_proof"], "ambiguous")
        self.assertIn("more than one match", r["signed_by"])

    def test_copies_are_one_certificate(self):
        self.assertEqual(len(self.one("www.acme.example")["found_in"]), 3)

    def test_pfx_without_password_and_p7b_are_read(self):
        self.assertIn(os.path.join("azure", "www-cert.pfx"), self.one("www.acme.example")["found_in"])
        self.assertIn(os.path.join("pki", "chain.p7b"), self.one("Acme Root CA")["found_in"])

    def test_pfx_password_from_environment(self):
        with mock.patch.dict(os.environ, {cs.PFX_PASSWORD_ENV: "demo"}):
            inv, data = scan()
        self.assertEqual(inv.skipped, [])
        legacy = [r for r in data if r["subject"] == "legacy.acme.example"]
        self.assertEqual([r["group"] for r in legacy], ["renewal"])
        self.assertEqual(inv.keys, 1)       # its private key was counted, never opened

    def test_windows_store_file_and_bulk_vault_json(self):
        with open(os.path.join(DEMO, "pki", "issuing-2025.cer"), "rb") as fh:
            der = fh.read()
        with open(os.path.join(DEMO, "azure", "db-cert.json"), encoding="utf-8") as fh:
            vault = fh.read()
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "store.sst"), "wb") as fh:     # Windows serialized store layout
                fh.write(b"\0\0\0\0CERT" + (0x20).to_bytes(4, "little") + (1).to_bytes(4, "little")
                         + len(der).to_bytes(4, "little") + der)
            with open(os.path.join(d, "all.json"), "w", encoding="utf-8") as fh:
                fh.write(vault + "\n" + vault.replace("db-cert", "db-cert-copy"))   # `az ... show` in a loop
            inv, data = scan(d)
        self.assertEqual(inv.skipped, [])
        self.assertEqual(sorted(r["subject"] for r in data), ["Acme Issuing CA", "db.acme.example"])

    def test_2035_is_mentioned(self):
        self.assertTrue(any("2035" in w for w in self.one("Acme Root CA")["why"]))
        self.assertFalse(any("2035" in w for w in self.one("vpn.acme.example")["why"]))

    def test_pfx_wrong_or_missing_password_is_reported(self):
        self.assertIn(cs.PFX_PASSWORD_ENV, self.inv.skipped[0]["reason"])

    def test_powershell_export(self):
        with open(os.path.join(DEMO, "azure", "db-cert.json"), encoding="utf-8") as fh:
            text = fh.read()
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "x.json"), "w", encoding="utf-16") as fh:
                fh.write(text)
            self.assertEqual([r["group"] for r in scan(d)[1]], ["decide"])

    def test_unread_store_is_reported(self):
        self.assertEqual([s["file"] for s in self.inv.skipped], [os.path.join("windows", "legacy.pfx")])


class Hostile(unittest.TestCase):
    def certs(self):
        inv = cs.Inventory()
        inv.walk(DEMO)
        return inv.certs.values()

    def test_changed_signature_is_rejected(self):
        cs.judge(list(self.certs()), TODAY, CUTOFF)
        tried = 0
        for c in self.certs():
            c.update(parent=None)
        certs = list(self.certs())
        cs.link(certs)
        for c in certs:
            if c["proof"] == "signature":
                tried += 1
                self.assertTrue(cs.signed_by(c, c["parent"]["key"]))
                changed = bytes([c["digest"][0] ^ 1]) + c["digest"][1:]     # content changed => different hash
                self.assertFalse(cs.signed_by(dict(c, digest=changed), c["parent"]["key"]))
        self.assertGreater(tried, 8)

    def test_damaged_files_never_crash(self):
        rnd, seeds = random.Random(7), []
        for folder, _, names in os.walk(DEMO):
            for n in names:
                with open(os.path.join(folder, n), "rb") as fh:
                    seeds.append((n, fh.read()))
        with tempfile.TemporaryDirectory() as d:
            for i in range(1500):
                n, data = rnd.choice(seeds)
                b = bytearray(data)
                for _ in range(rnd.randint(1, 6)):
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
                with open(os.path.join(d, "%d-%s" % (i, n)), "wb") as fh:
                    fh.write(b[:rnd.randint(1, len(b))] if i % 3 == 0 else b)
            scan(d)

    def test_no_network_and_scan_leaves_files_alone(self):
        before = {p: os.stat(os.path.join(DEMO, p)).st_mtime_ns for p in os.listdir(DEMO)}
        with mock.patch.object(socket, "socket", side_effect=AssertionError("network used")):
            scan()
        self.assertEqual(before, {p: os.stat(os.path.join(DEMO, p)).st_mtime_ns for p in os.listdir(DEMO)})

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_named_pipe_does_not_hang(self):
        with tempfile.TemporaryDirectory() as d:
            os.mkfifo(os.path.join(d, "trap.pem"))
            self.assertEqual(scan(d)[1], [])

    def test_names_cannot_inject(self):
        c = dict(next(iter(self.certs())), subject="=cmd()<script>\x1b[2J")
        inv = cs.Inventory()
        data = list(cs.rows(cs.judge([c], TODAY, CUTOFF)))
        self.assertTrue(cs.cell(data[0]["subject"]).startswith("'="))
        self.assertNotIn("<script>", cs.html_report(data, inv, CUTOFF))
        self.assertNotIn("\x1b", cs.text_report(data, inv, CUTOFF))


class Outputs(unittest.TestCase):
    def test_files_agree(self):
        with tempfile.TemporaryDirectory() as d, mock.patch("builtins.print"):
            f = {k: os.path.join(d, k) for k in ("html", "json", "csv")}
            cs.main([DEMO, "--html", f["html"], "--json", f["json"], "--csv", f["csv"]])
            with open(f["json"], encoding="utf-8") as fh:
                n = len(json.load(fh)["certificates"])
            with open(f["csv"], encoding="utf-8-sig", newline="") as fh:
                self.assertEqual(len(list(csv.DictReader(fh))), n)
            self.assertEqual(n, 13)

    def test_every_export_and_reopening_a_report(self):
        import xml.dom.minidom
        import zipfile
        inv, data = scan()
        with tempfile.TemporaryDirectory() as d:
            for ext in (".html", ".json", ".csv", ".xlsx", ".md", ".txt"):
                cs.save(os.path.join(d, "plan" + ext), data, inv, CUTOFF)
            with zipfile.ZipFile(os.path.join(d, "plan.xlsx")) as z:
                for part in z.namelist():
                    xml.dom.minidom.parseString(z.read(part))       # Excel refuses broken XML
                sheet = z.read("xl/worksheets/sheet1.xml").decode()
            self.assertEqual(sheet.count("<row "), len(data) + 1)
            self.assertNotIn("<f>", sheet)                          # text is never a formula
            with open(os.path.join(d, "plan.md"), encoding="utf-8") as fh:
                self.assertIn("## Needs a decision", fh.read())
            again = cs.load_report(os.path.join(d, "plan.json"))
            self.assertEqual(json.loads(json.dumps(data)), again[1])
            self.assertIsNone(cs.load_report(os.path.join(d, "plan.csv")))
            with mock.patch("builtins.print") as out:                # the command line opens a saved report too
                cs.main([os.path.join(d, "plan.json"), "--today", "2026-12-27"])
            self.assertIn("13 certificates", out.call_args[0][0])

    def test_signer_ids_point_at_real_certificates(self):
        _, data = scan()
        ids = {r["sha256"] for r in data}
        linked = [r for r in data if r["signed_by_sha256"]]
        self.assertTrue(linked)
        self.assertTrue(all(r["signed_by_sha256"] in ids for r in linked))


class Embedded(unittest.TestCase):
    """Certificates stored inside other text formats."""

    def test_kubernetes_terraform_config_and_cli_output(self):
        import base64
        pems = []
        for name in ("pki/root.crt", "payments/2026.crt", "vpn/vpn.crt", "printer/printer.crt", "other/pss.crt"):
            with open(os.path.join(DEMO, name), "rb") as fh:
                data = fh.read()
            if data.startswith(b"-----BEGIN CERTIFICATE-----") and data.count(b"-----BEGIN") == 1:
                pems.append(data)
        pems = pems[:4]
        self.assertEqual(len(pems), 4)
        der = base64.b64decode(b"".join(pems[2].split(b"\n")[1:-2]))
        key = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
        files = {"secret.yaml": b"data:\n  tls.crt: " + base64.b64encode(pems[0]) + b"\n  tls.key: " + base64.b64encode(key),
                 "terraform.tfstate": json.dumps({"certificate_pem": pems[1].decode()}).encode(),
                 "web.config": b'<add key="cert" value="' + base64.b64encode(der) + b'"/>',
                 "acm.json": json.dumps({"Certificate": pems[3].decode()}).encode(),
                 "noise.txt": b"MII" + b"A" * 600 + b" LS0tLS1CRUdJTi" + b"Q" * 90}
        with tempfile.TemporaryDirectory() as d:
            for name, body in files.items():
                with open(os.path.join(d, name), "wb") as fh:
                    fh.write(body)
            inv, data = scan(d)
        self.assertEqual(sorted(p for r in data for p in r["found_in"]),
                         ["acm.json", "secret.yaml", "terraform.tfstate", "web.config"])
        self.assertEqual((inv.keys, inv.skipped), (1, []))


class Window(unittest.TestCase):
    def test_window_opens_shows_every_tab_and_closes(self):
        if sys.platform == "darwin" and sys.version_info < (3, 11):
            self.skipTest("the Tk bundled with Python 3.10 on current macOS crashes; use Python 3.11+ for the window")
        try:
            import tkinter
            tkinter.Tk().destroy()
        except Exception:                                          # no screen (CI server) or no Tkinter
            self.skipTest("no display")
        from tkinter import ttk, filedialog, messagebox
        with mock.patch.multiple(cs, tk=tkinter, ttk=ttk, filedialog=filedialog, messagebox=messagebox, create=True):
            app = cs.App(TODAY, CUTOFF)
            try:
                app.inv, app.data = scan()
                app.refresh()
                for i in range(6):
                    app.nb.select(i)
                    app.root.update()
                app.q.set("acme root")
                self.assertEqual(len(app.tv.get_children()), 1)
                app.set_chip("Weak today")
                self.assertEqual(len(app.tv.get_children()), 0)        # the search is still on
                app.q.set("")
                self.assertEqual(len(app.tv.get_children()), 1)
            finally:
                app.root.destroy()


if __name__ == "__main__":
    unittest.main()
