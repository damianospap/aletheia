"""Dropping a file in should be enough: it is recognised, kept, checked and dated."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from aletheia import cli
from aletheia.importers import detect, parse_chat
from aletheia.vault import Vault

PHISH = """From: "ELTA Courier" <info@parcel-help.top>
Reply-To: claims@other.example
To: you@example.com
Date: Mon, 21 Dec 2026 09:30:00 +0200
Subject: Your parcel is on hold
Authentication-Results: mx.example.com; spf=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=b

--b
Content-Type: text/html; charset=utf-8

<p>Pay the 1.99 fee today.</p><a href="http://elta-fees.top/pay">https://www.elta.gr/pay</a>
--b
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice.html"

<b>x</b>
--b--
"""
CHAT = """21/12/2026, 10:00 - Maria: Καλημέρα
21/12/2026, 10:05 - +30 690 000 0000: Μαμά χάλασε το κινητό μου, στείλε 850 ευρώ σήμερα
στο IBAN GR1601101250000000012300695
[12/22/26, 9:15:02 PM] John: ok see you
"""


class ImportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "vault"
        with Vault(self.home).create_case("t", "victim-report", accept_aup=True) as case:
            self.cid = case.case_id

    def run_import(self, name, content):
        path = self.root / name
        path.write_text(content, encoding="utf-8")
        out = io.StringIO()
        code = cli.main(["--home", str(self.home), "--lang", "en", "--json", "import", self.cid, str(path)],
                        stdin=io.StringIO(""), stdout=out, stderr=out, env={})
        self.assertEqual(code, 0, out.getvalue())
        return json.loads(out.getvalue())

    def test_phishing_email_is_recognised_and_explained(self):
        item = self.run_import("mail.eml", PHISH)["items"][0]
        self.assertEqual((item["kind"], item["level"]), ("email", "high"))
        self.assertEqual(set(item["warnings"]), {"reply_to", "brand_name", "auth_fail", "link_mismatch", "attachment"})
        with Vault(self.home).open_case(self.cid) as case:
            kinds = [e.kind for e in case.list_evidence()]
            self.assertEqual(kinds, ["email", "text", "file"])  # the original is kept byte for byte
            self.assertEqual(case.list_analyses("timeline")[0]["result"]["events"][0]["ts"], "2026-12-21T09:30:00+02:00")
            self.assertTrue(case.verify().ok)

    def test_whatsapp_chat_is_recognised_and_dated(self):
        result = self.run_import("chat.txt", CHAT)["items"][0]
        self.assertEqual((result["kind"], result["level"]), ("whatsapp", "high"))
        with Vault(self.home).open_case(self.cid) as case:
            events = case.list_analyses("timeline")[0]["result"]["events"]
        self.assertEqual(events[0]["ts"], "2026-12-21T10:05:00")
        self.assertIn("IBAN", events[0]["snippet"])  # the second line belongs to the same message

    def test_chat_times_in_both_export_styles(self):
        self.assertEqual([m[0] for m in parse_chat(CHAT)],
                         ["2026-12-21T10:00:00", "2026-12-21T10:05:00", "2026-12-22T21:15:02"])

    def test_plain_files_and_other_zips_are_not_mistaken(self):
        note = self.root / "note.txt"
        note.write_text("hello")
        other = self.root / "photos.zip"
        with zipfile.ZipFile(other, "w") as z:
            z.writestr("a.jpg", "x")
        self.assertEqual((detect(note), detect(other)), ("file", "file"))


if __name__ == "__main__":
    unittest.main()


class DesktopImportTests(unittest.TestCase):
    setUp = ImportTests.setUp

    def test_report_draws_how_items_are_connected(self):
        from aletheia.gui.service import Service

        service = Service(self.home, lang="en", env={"HOME": str(self.root), "XDG_CACHE_HOME": str(self.root)})
        for text in ("pay GR1601101250000000012300695 now <script>", "again GR1601101250000000012300695"):
            service.add_text(self.cid, text, "sms")
        out = io.StringIO()
        code = cli.main(["--home", str(self.home), "--lang", "en", "case", "export", self.cid, "--out",
                         str(self.root / "report")], stdin=io.StringIO(""), stdout=out, stderr=out, env={})
        self.assertEqual(code, 0, out.getvalue())
        page = (self.root / "report" / "report.en.html").read_text(encoding="utf-8")
        self.assertIn("<svg", page)
        self.assertIn('font-weight="bold">iban:', page)
        self.assertNotIn("<script>", page)

    def test_dropped_email_shows_up_in_the_case_summary(self):
        import gtk_fakes

        gtk_fakes.install()
        from aletheia.gui.service import Service

        service = Service(self.home, lang="en", env={"HOME": str(self.root), "XDG_CACHE_HOME": str(self.root)})
        self.assertIsNone(service.overview(self.cid).summary["level"])
        path = self.root / "mail.eml"
        path.write_text(PHISH, encoding="utf-8")
        self.assertEqual(service.import_files(self.cid, [path])["level"], "high")
        summary = service.overview(self.cid).summary
        self.assertEqual(summary["level"], "high")
        self.assertTrue(summary["advice"] and summary["warnings"])

    def test_pasted_text_is_checked_automatically(self):
        from aletheia.gui.service import Service

        service = Service(self.home, lang="el", env={"HOME": str(self.root), "XDG_CACHE_HOME": str(self.root)})
        service.add_text(self.cid, "Πληρώστε 1,99€ σήμερα στο http://elta-fees.top/pay", "sms")
        self.assertEqual(service.overview(self.cid).summary["level"], "high")
