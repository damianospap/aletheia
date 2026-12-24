"""Regression tests for defects that could mislead, leak or lose evidence."""
from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

import gtk_fakes

from aletheia import bundle, cli, errors
from aletheia.gui.service import Service
from aletheia.indicators.urls import parse_url
from aletheia.models import Purpose
from aletheia.platform_info import resolve_home
from aletheia.vault import Vault

IBAN = "GR1601101250000000012300695"


class TempCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "vault"
        self.case = Vault(self.home).create_case("t", Purpose.VICTIM_REPORT, accept_aup=True)
        self.addCleanup(self.case.close)

    def cli(self, *argv):
        out = io.StringIO()
        code = cli.main(["--home", str(self.home), "--lang", "en", *argv], stdin=io.StringIO(""), stdout=out,
                        stderr=out, env={})
        return code, out.getvalue()

    def export(self, name, *extra):
        dest = self.root / name
        code, out = self.cli("case", "export", self.case.case_id, "--out", str(dest), *extra)
        return code, out, dest


class UrlAccuracyTests(unittest.TestCase):
    def test_parameter_names_are_not_read_as_html_entities(self):
        url = "https://shop.example.com/pay?id=7&region=gr&currency=EUR&section=2&notify=1"
        result = parse_url(url).canonical
        for name in ("region=gr", "currency=EUR", "section=2", "notify=1", "id=7"):
            self.assertIn(name, result)

    def test_escaped_ampersand_from_html_is_still_decoded(self):
        self.assertIn("b=2", parse_url("https://example.com/?a=1&amp;b=2").canonical)
        self.assertNotIn("amp;", parse_url("https://example.com/?a=1&amp;b=2").canonical)


class ExportHonestyTests(TempCase):
    def test_damaged_case_export_does_not_report_success(self):
        sqlite3.connect(self.case.dir / "case.db", isolation_level=None).execute("UPDATE audit SET actor='x' WHERE seq=1")
        code, out, dest = self.export("out")
        self.assertEqual(code, errors.VaultIntegrityError.exit_code, out)
        self.assertIn("FAILED", out)
        self.assertTrue((dest / "report.json").is_file())
        service = Service(self.home, lang="en", env={"XDG_CACHE_HOME": str(self.root / "c"), "HOME": str(self.root)})
        result = service.export_to_temp(self.case.case_id, "handover", "en")
        self.assertFalse(result.integrity_ok)

    def test_publication_drops_url_paths_and_queries(self):
        self.cli("add", self.case.case_id, "--text", "write https://wa.me/306941234567 or https://t.me/some_person")
        code, out, dest = self.export("pub", "--profile", "publication")
        self.assertEqual(code, 0, out)
        for name in ("report.json", "indicators.json", "report.en.md", "report.en.html"):
            if (dest / name).exists():
                text = (dest / name).read_text(encoding="utf-8")
                self.assertNotIn("306941234567", text, name)
                self.assertNotIn("some_person", text, name)

    def test_publication_check_survives_unparsable_numbers(self):
        self.cli("add", self.case.case_id, "--text", "see https://x.example.top/?ref=003012345678")
        Service(self.home, lang="en", env={}).publication_leaks(self.case.case_id)

    def test_markdown_report_cannot_load_remote_content(self):
        payload = "![x](https://t.example/p.png) <img src=https://t.example/h.png> [a](https://t.example)"
        thread = {"participants": [], "messages": [{"sender_name": "<b>", "timestamp_ms": 1, "content": payload}]}
        export = self.root / "ig" / "messages" / "inbox" / "t"
        export.mkdir(parents=True)
        (export / "message_1.json").write_text(json.dumps(thread))
        self.assertEqual(self.cli("ig-export", self.case.case_id, str(self.root / "ig"))[0], 0)
        _, _, dest = self.export("md")
        text = (dest / "report.en.md").read_text(encoding="utf-8")
        for live in (r"!\[x\]\(", r"<img", r"\[a\]\(", r"<b>"):  # none of these unless escaped
            self.assertNotRegex(text, r"(?<!\\)" + live)
        self.assertIn("img src=", text)  # the text is still shown to the reader

    def test_zip_bundle_is_readable_by_the_owner_only(self):
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        _, _, dest = self.export("b.zip", "--zip")
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)

    def test_output_path_follows_links_before_dot_dot(self):
        (self.root / "far" / "deep").mkdir(parents=True)
        (self.root / "link").symlink_to(self.root / "far" / "deep", target_is_directory=True)
        code, out, _ = self.export("link/../out")
        self.assertEqual(code, 0, out)
        self.assertTrue((self.root / "far" / "out" / "manifest.json").is_file())
        self.assertFalse((self.root / "out").exists())


class StorageTests(TempCase):
    def test_adding_over_a_damaged_copy_fails_loudly(self):
        first = self.case.add_evidence(b"good", kind="text", source="a", method="manual_import")
        blob = self.case.blob_path(first.sha256)
        os.chmod(blob, 0o600)
        blob.write_bytes(b"rot")
        with self.assertRaises(errors.VaultIntegrityError):
            self.case.add_evidence(b"good", kind="text", source="b", method="manual_import")
        self.assertEqual(len(self.case.list_evidence()), 1)
        self.assertEqual(list(self.case.blobs.glob(".tmp-*")), [])

    def test_relative_home_is_made_absolute(self):
        self.assertTrue(resolve_home("some/relative", {}).is_absolute())


class GuiIntegrityStateTests(TempCase):
    def open_page(self, damage):
        gtk_fakes.install()
        from aletheia.gui import app
        from aletheia.gui.strings import Strings
        service = Service(self.home, lang="en", env={"XDG_CACHE_HOME": str(self.root / "c"), "HOME": str(self.root)})
        self.case.add_evidence(b"note", kind="text", source="a", method="manual_import")
        damage()
        window = app.MainWindow(app.Application(service, Strings("en")), service, Strings("en"))
        gtk_fakes.pump(window)
        page = window.open_case(window.cases.cards[0])
        gtk_fakes.pump(window, quiet=0.6)
        return page

    def classes(self, widget):
        out = set()
        for name, args in widget._calls:
            if name == "add_css_class":
                out.add(args[0])
            elif name == "remove_css_class":
                out.discard(args[0])
        return out

    def test_failed_check_is_not_styled_as_muted(self):
        def damage():
            blob = self.case.blob_path(self.case.list_evidence()[0].sha256)
            os.chmod(blob, 0o600)
            blob.write_bytes(b"changed")
        badge = self.open_page(damage).overview.integrity_badge
        self.assertEqual(self.classes(badge), {"aletheia-badge", "aletheia-badge-bad"})

    def test_check_that_cannot_run_is_shown_as_a_failure(self):
        def damage():
            sqlite3.connect(self.case.dir / "case.db", isolation_level=None).execute("UPDATE evidence SET meta='x'")
        page = self.open_page(damage)
        self.assertNotEqual(page.overview.integrity_badge._props.get("label"), "Checking")
        self.assertIn("aletheia-badge-bad", self.classes(page.overview.integrity_badge))
        self.assertTrue(page.banner._props.get("revealed"))


class VerifierTests(TempCase):
    TOOL = Path(__file__).resolve().parents[1] / "tools" / "verify.py"

    def make(self, name, *extra):
        self.cli("add", self.case.case_id, "--text", "pay " + IBAN)
        code, out, dest = self.export(name, *extra)
        self.assertEqual(code, 0, out)
        return dest

    def verify(self, target, *head):
        proc = subprocess.run([sys.executable, str(self.TOOL), str(target), *head], capture_output=True, text=True,
                              timeout=60)
        return proc.returncode, proc.stdout

    def rewrite(self, target, change):
        manifest = json.loads((target / "manifest.json").read_text())
        change(manifest)
        (target / "manifest.json").write_text(json.dumps(manifest))

    def test_repository_copy_matches_the_bundled_one(self):
        self.assertEqual(self.TOOL.read_text(encoding="utf-8"), bundle.VERIFY_SCRIPT)

    def test_genuine_bundle_verifies_against_its_saved_head(self):
        target = self.make("g")
        head = json.loads((target / "manifest.json").read_text())["audit_head"]["entry_hash"]
        self.assertEqual(self.verify(target, head)[0], 0)
        self.assertEqual(self.verify(target, "0" * 64)[0], 1)

    def test_replaced_evidence_fails_even_with_a_rewritten_manifest(self):
        target = self.make("r")

        def swap(manifest):
            item = manifest["evidence"][0]
            data = b"something else"
            digest = hashlib.sha256(data).hexdigest()
            (target / "evidence" / item["sha256"]).unlink()
            (target / "evidence" / digest).write_bytes(data)
            item.update(sha256=digest, size=len(data))

        self.rewrite(target, swap)
        code, out = self.verify(target)
        self.assertEqual(code, 1, out)
        self.assertIn("differs from the audit log", out)

    def test_removed_log_added_file_and_empty_manifest_fail(self):
        target = self.make("a")
        (target / "audit.jsonl").unlink()
        self.rewrite(target, lambda m: (m.update(audit_included=False), m["files"].pop("audit.jsonl")))
        self.assertEqual(self.verify(target)[0], 1)
        target = self.make("b")
        (target / "report.fr.html").write_text("added later")
        self.assertEqual(self.verify(target)[0], 1)
        (target / "report.fr.html").unlink()
        (target / "manifest.json").write_text("{}")
        self.assertEqual(self.verify(target)[0], 2)

    def test_duplicate_zip_entries_fail(self):
        packed = self.make("z.zip", "--zip")
        forged = self.root / "dup.zip"
        with zipfile.ZipFile(packed) as src, zipfile.ZipFile(forged, "w") as out, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            out.writestr("report.en.md", "forged")
            for info in src.infolist():
                out.writestr(info.filename, src.read(info))
        code, text = self.verify(forged)
        self.assertEqual(code, 1, text)
        self.assertIn("duplicate entry", text)


class LiveIntegrityTests(TempCase):
    def codes_after(self, sql):
        self.cli("add", self.case.case_id, "--text", "pay " + IBAN)
        self.case.save_analysis("triage", "E0001", {"level": "high", "score": 9, "hits": []})
        self.assertEqual([i.code for i in self.case.verify().issues], [])
        sqlite3.connect(self.case.dir / "case.db", isolation_level=None).execute(sql)
        report = self.case.verify()
        self.assertFalse(report.ok)
        return {i.code for i in report.issues}

    def test_swapped_identifier_is_detected(self):
        codes = self.codes_after("UPDATE indicator SET value='DE89370400440532013000' WHERE type='iban'")
        self.assertIn("INDICATORS_MODIFIED", codes)

    def test_edited_collection_time_is_detected(self):
        self.codes_after("UPDATE evidence SET collected_at='2020-01-01T00:00:00.000000Z'")

    def test_deleted_analysis_is_detected(self):
        self.assertIn("ANALYSIS_MISSING_FROM_DB", self.codes_after("DELETE FROM analysis"))

    def test_edited_purpose_is_detected(self):
        self.assertIn("CASE_DETAILS_MODIFIED", self.codes_after("UPDATE meta SET value='journalism' WHERE key='purpose'"))

    def test_unreadable_metadata_is_a_finding_not_a_crash(self):
        self.assertIn("DB_UNREADABLE", self.codes_after("UPDATE evidence SET meta='not json'"))


if __name__ == "__main__":
    unittest.main()
