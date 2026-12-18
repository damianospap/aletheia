"""Tests for the desktop UI's non-toolkit layers: display safety, strings and the service (no GTK needed)."""
from __future__ import annotations

import http.server
import re
import socketserver
import stat
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from aletheia.errors import ValidationError  # noqa: E402
from aletheia.gui import service as svc_mod  # noqa: E402
from aletheia.gui.safe import clean_text, defang, escape_markup, fmt_ts, humanize_size  # noqa: E402
from aletheia.gui.service import Service, ServiceError, ascii_url  # noqa: E402
from aletheia.gui.strings import CATALOGS, EL, EN, Strings, normalize  # noqa: E402
from aletheia.http import HttpClient, HttpPolicy  # noqa: E402


class SafeTextTests(unittest.TestCase):
    def test_direction_overrides_and_controls_become_visible(self):
        out = clean_text("invoice\u202egnp.exe\x00 \u200b ok")
        self.assertNotIn("\u202e", out)
        self.assertNotIn("\x00", out)
        self.assertNotIn("\u200b", out)
        self.assertIn("\u27e6U+202E\u27e7", out)
        self.assertIn("\u27e6U+200B\u27e7", out)

    def test_whitespace_controls_collapse_and_text_is_truncated(self):
        self.assertEqual(clean_text("a\nb\tc\r\nd"), "a b c  d")
        out = clean_text("x" * 50, limit=10)
        self.assertEqual(len(out), 10)
        self.assertTrue(out.endswith("\u2026"))
        self.assertEqual(len(clean_text("x" * 50, limit=0)), 50)

    def test_multiline_keeps_newlines_and_joiners_only_when_asked(self):
        self.assertEqual(clean_text("a\r\nb\n\n\n\nc", multiline=True, limit=0), "a\nb\n\nc")
        family = "\U0001F468\u200d\U0001F469"
        self.assertIn("\u200d", clean_text(family, allow_joiners=True))
        self.assertNotIn("\u200d", clean_text(family))

    def test_greek_text_is_untouched(self):
        self.assertEqual(clean_text("Το δέμα σας ΕΛΤΑ"), "Το δέμα σας ΕΛΤΑ")

    def test_defang(self):
        self.assertEqual(defang("https://www.evil.example/a.b?x=1", "url"), "hxxps://www[.]evil[.]example/a.b?x=1")
        self.assertEqual(defang("http://evil.example", "url"), "hxxp://evil[.]example")
        self.assertEqual(defang("evil.example", "domain"), "evil[.]example")
        self.assertEqual(defang("a.b@evil.example", "email"), "a.b[@]evil[.]example")
        self.assertEqual(defang("1.2.3.4", "ip"), "1[.]2[.]3[.]4")
        self.assertEqual(defang("GR1601101250000000012300695", "iban"), "GR1601101250000000012300695")

    def test_escape_markup_neutralises_pango(self):
        self.assertEqual(escape_markup('<a href="x">&</a>'), '&lt;a href="x"&gt;&amp;&lt;/a&gt;')
        self.assertEqual(escape_markup("It's", attribute=True), "It&#39;s")
        self.assertEqual(escape_markup("It's"), "It's")

    def test_formatting_helpers(self):
        self.assertEqual(humanize_size(0), "0 B")
        self.assertEqual(humanize_size(1536), "1.5 KB")
        self.assertEqual(fmt_ts("2026-12-16T19:50:17.123456Z"), "2026-12-16 19:50 UTC")
        self.assertEqual(fmt_ts(None), "-")


class StringsTests(unittest.TestCase):
    def test_catalogs_have_identical_keys_and_placeholders(self):
        self.assertEqual(set(EN), set(EL))
        field = re.compile(r"\{(\w+)\}")
        for key in EN:
            self.assertEqual(set(field.findall(EN[key])), set(field.findall(EL[key])), key)
            self.assertTrue(EN[key].strip() and EL[key].strip(), key)

    def test_lookup_fallback_and_normalisation(self):
        self.assertEqual(normalize("el_GR.UTF-8"), "el")
        self.assertEqual(normalize("en-US"), "en")
        self.assertEqual(normalize(None), "en")
        S = Strings("el")
        self.assertEqual(S("cases.row.sub", date="d", purpose="p", n=2), "d · p · Τεκμήρια: 2")
        self.assertEqual(S("no.such.key"), "no.such.key")
        self.assertEqual(S("cases.row.sub"), CATALOGS["el"]["cases.row.sub"])  # missing params never raise


class AsciiUrlTests(unittest.TestCase):
    def test_greek_path_query_and_idn_host(self):
        out = ascii_url("https://παράδειγμα.gr/προσφορά?q=δοκιμή#frag")
        self.assertTrue(out.isascii())
        self.assertTrue(out.startswith("https://xn--hxajbheg2az3al.gr/"))
        self.assertNotIn("#", out)

    def test_existing_escapes_ports_and_ipv6_are_preserved(self):
        self.assertEqual(ascii_url("http://example.com:8080/a%20b?x=%CE%B1"), "http://example.com:8080/a%20b?x=%CE%B1")
        self.assertEqual(ascii_url("https://[::1]:8443/a b"), "https://[::1]:8443/a%20b")

    def test_non_http_input_is_left_for_the_core_to_refuse(self):
        self.assertEqual(ascii_url("ftp://x/y"), "ftp://x/y")
        self.assertEqual(ascii_url("not a url"), "not a url")
        self.assertEqual(ascii_url("http://[bad"), "http://[bad")


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        if self.path == "/robots.txt":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = "<html>Πληρώστε στο IBAN GR1601101250000000012300695</html>".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class ServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = {"ALETHEIA_LANG": "en", "XDG_CACHE_HOME": str(self.root / "cache"), "HOME": str(self.root)}
        self.svc = Service(self.root / "home", lang="en", env=env, client_factory=self._local_client)

    @staticmethod
    def _local_client() -> HttpClient:  # loopback allowed for the test server only
        return HttpClient(HttpPolicy(allow_private=True, min_interval=0))

    def new_case(self, title: str = "Test case") -> str:
        return self.svc.create_case(title, "journalism", accepted_aup=True)

    # -- cases and policy ------------------------------------------------------------------------

    def test_policy_gates_stay_in_the_core(self):
        with self.assertRaises(ServiceError) as cm:
            self.svc.create_case("x", "journalism", accepted_aup=False)
        self.assertEqual(cm.exception.code, "E_AUP_REQUIRED")
        cid = self.new_case()
        with self.assertRaises(ServiceError) as cm:
            self.svc.capture(cid, "http://127.0.0.1:9/", confirmed=False)
        self.assertEqual(cm.exception.code, "E_ACTIVE_CONFIRM")

    def test_values_starting_with_a_dash_are_never_parsed_as_flags(self):
        cid = self.svc.create_case("-dash title", "victim-report", accepted_aup=True)
        self.assertEqual(self.svc.overview(cid).title, "-dash title")
        for bad in ("-evil", "  ", ""):
            with self.assertRaises(ServiceError):
                self.svc.check_domain(cid, bad, offline=True)
        with self.assertRaises(ServiceError):
            self.svc.capture(cid, "--confirm-active", confirmed=True)

    def test_create_list_and_gui_actor(self):
        self.assertEqual(self.svc.list_cases(), [])
        cid = self.new_case("Courier SMS")
        cards = self.svc.list_cases()
        self.assertEqual([c.case_id for c in cards], [cid])
        self.assertEqual(cards[0].title, "Courier SMS")
        with self.svc._open(cid) as case:
            self.assertEqual({e.actor for e in case.audit_entries()}, {"operator/gui"})

    def test_relative_home_is_made_absolute(self):
        rel = Service("some/relative/dir", lang="en", env={"HOME": str(self.root)})
        self.assertTrue(rel.home.is_absolute())

    # -- reads -----------------------------------------------------------------------------------

    def test_add_text_overview_indicators_and_verify(self):
        cid = self.new_case()
        data = self.svc.add_text(cid, "Pay IBAN GR1601101250000000012300695 or call +306912345678", "sms")
        self.assertGreaterEqual(data["indicators_recorded"], 2)
        ov = self.svc.overview(cid)
        self.assertEqual((ov.evidence_count, ov.head_seq is not None), (1, True))
        self.assertGreaterEqual(ov.indicator_count, 2)
        ev = self.svc.evidence(cid)[0]
        self.assertEqual((ev.id, ev.kind, ev.source, ev.previewable), ("E0001", "text", "sms", True))
        kinds = {i.type for i in self.svc.indicators(cid)}
        self.assertTrue({"iban", "phone"} <= kinds)
        rep = self.svc.verify(cid)
        self.assertTrue(rep.ok)
        self.assertEqual((rep.errors, rep.evidence_checked), (0, 1))

    def test_privacy_mode_masks_only_personal_values(self):
        cid = self.new_case()
        self.svc.add_text(cid, "call +306912345678 or visit https://shop.example.top/x", "sms")
        by_type = {i.type: i for i in self.svc.indicators(cid)}
        phone, domain = by_type["phone"], by_type["domain"]
        self.assertNotEqual(phone.shown(True), phone.value)
        self.assertNotIn("6912345678", phone.shown(True))
        self.assertEqual(phone.shown(False), phone.value)
        self.assertEqual(domain.shown(True), domain.value)

    def test_preview_states_and_hostile_text(self):
        cid = self.new_case()
        self.svc.add_text(cid, "invoice\u202egnp.exe <b>bold</b> \x00end", "chat")
        pv = self.svc.preview(cid, "E0001")
        self.assertEqual(pv.state, "text")
        self.assertNotIn("\u202e", pv.text)
        self.assertIn("<b>bold</b>", pv.text)  # kept as inert plain text; the widget never interprets markup
        binary = self.root / "photo.bin"
        binary.write_bytes(b"\x00\x01\x02" * 100)
        self.svc.add_file(cid, binary)
        self.assertEqual(self.svc.preview(cid, "E0002").state, "none")
        old = svc_mod.PREVIEW_MAX_BYTES
        svc_mod.PREVIEW_MAX_BYTES = 5
        try:
            self.assertEqual(self.svc.preview(cid, "E0001").state, "big")
        finally:
            svc_mod.PREVIEW_MAX_BYTES = old

    def test_unanalysed_file_types_are_distinguishable_from_no_indicators(self):
        cid = self.new_case()
        eml = self.root / "phish.eml"
        eml.write_text("Subject: parcel\n\nPay IBAN GR1601101250000000012300695\n")
        data = self.svc.add_file(cid, eml)
        self.assertEqual(data["indicators_recorded"], 0)
        self.assertFalse(self.svc.evidence(cid)[0].previewable)  # the UI words this as "not analysed"

    def test_links_report_the_weakest_link(self):
        cid = self.new_case()
        self.svc.add_text(cid, "Order ref 2012345678 shipped. ask @support", "mail1")
        self.svc.add_text(cid, "Invoice 2012345678 for another shop, contact @support", "mail2")
        clusters = self.svc.links(cid)
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0].weakest, "low")
        self.assertIn(clusters[0].confidence, ("low", "medium", "high"))
        self.assertEqual(set(clusters[0].evidence_ids), {"E0001", "E0002"})

    def test_triage_roundtrip(self):
        cid = self.new_case()
        self.svc.add_text(cid, "URGENT: Your account will be suspended. Verify your password within 24 hours: http://x.top", "sms")
        view = self.svc.run_triage(cid, "E0001")
        self.assertIsNotNone(view)
        self.assertEqual(view.level, "high")
        self.assertTrue(view.hits and all(isinstance(h, str) for h in view.hits))
        saved = self.svc.triage_results(cid)
        self.assertEqual([(t.evidence_id, t.level) for t in saved], [("E0001", "high")])

    # -- privacy check ---------------------------------------------------------------------------

    def _leaky_case(self) -> str:
        cid = self.new_case()
        self.svc.add_text(
            cid,
            "Write me on https://wa.me/306912345678 or https://t.me/some_person . "
            "Pay https://evil.example/pay?iban=GR1601101250000000012300695 . Mail victim.person@gmail.com",
            "sms")
        return cid

    def test_publication_check_finds_personal_data_inside_links(self):
        cid = self._leaky_case()
        leaks = self.svc.publication_leaks(cid)
        found = {lk.type for lk in leaks}
        self.assertTrue({"phone", "iban", "handle"} <= found, found)
        self.assertNotIn("email", found)  # the standalone email is masked correctly
        phone = next(lk for lk in leaks if lk.type == "phone")
        self.assertTrue(any("wa.me" in u for u in phone.where))
        self.assertNotIn("6912345678", phone.masked)

    def test_publication_check_scans_values_that_exist_only_inside_a_link(self):
        cid = self.new_case()
        self.svc.add_text(cid, "unsubscribe: https://evil.example/u?email=jane.doe@gmail.com&tel=%2B306987654321", "mail")
        self.assertFalse({i.type for i in self.svc.indicators(cid)} & {"email", "phone"})  # never listed on their own
        leaks = {(lk.type, lk.masked): lk for lk in self.svc.publication_leaks(cid)}
        self.assertEqual({t for t, _ in leaks}, {"email", "phone"})
        self.assertTrue(all(lk.where and "evil.example" in lk.where[0] for lk in leaks.values()))
        self.assertEqual(self.svc.publication_leaks(cid, reveal={"email", "phone"}), [])

    def test_publication_check_respects_reveal_and_clean_cases(self):
        cid = self._leaky_case()
        self.assertNotIn("phone", {lk.type for lk in self.svc.publication_leaks(cid, reveal={"phone"})})
        clean = self.new_case("clean")
        self.svc.add_text(clean, "call +306912345678 or mail victim.person@gmail.com", "sms")
        self.assertEqual(self.svc.publication_leaks(clean), [])

    # -- network write ---------------------------------------------------------------------------

    def test_capture_with_greek_path_after_confirmation(self):
        server = _Server(("127.0.0.1", 0), _Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        cid = self.new_case()
        url = f"http://127.0.0.1:{server.server_address[1]}/προσφορά?q=δοκιμή"
        data = self.svc.capture(cid, url, confirmed=True)
        self.assertEqual(data["status"], 200)
        evidence = self.svc.evidence(cid)
        self.assertEqual({e.kind for e in evidence}, {"http_body", "http_capture_meta"})
        self.assertTrue(any(i.type == "iban" for i in self.svc.indicators(cid)))
        with self.svc._open(cid) as case:
            self.assertIn("capture.attempt", [e.action for e in case.audit_entries()])

    # -- export ----------------------------------------------------------------------------------

    def test_export_to_temp_and_discard(self):
        cid = self._leaky_case()
        res = self.svc.export_to_temp(cid, "handover", "en")
        self.assertTrue(res.path.is_file())
        self.assertTrue(res.integrity_ok)
        with zipfile.ZipFile(res.path) as zf:
            self.assertIn("manifest.json", zf.namelist())
            self.assertIn("verify.py", zf.namelist())
        self.assertEqual(stat.S_IMODE(res.tmpdir.parent.stat().st_mode) & 0o077, 0)  # private cache directory
        self.svc.discard(res)
        self.assertFalse(res.tmpdir.exists())

    def test_reveal_is_audited_and_publication_needs_no_force(self):
        cid = self._leaky_case()
        res = self.svc.export_to_temp(cid, "publication", "el", reveal={"email"})
        self.addCleanup(self.svc.discard, res)
        with self.svc._open(cid) as case:
            reveals = [e for e in case.audit_entries() if e.action == "report.reveal"]
        self.assertEqual([e.payload["types"] for e in reveals], [["email"]])
        self.assertEqual(self.svc.suggested_export_name(cid, "publication"), f"aletheia-{cid}-publication.zip")
        with self.assertRaises(ServiceError):  # reveal needs the publication profile (enforced by the core)
            self.svc.export_to_temp(cid, "handover", "en", reveal={"email"})

    def test_failed_export_leaves_no_temp_files(self):
        cache = self.svc.cache_dir()
        before = set(cache.iterdir())
        with self.assertRaises(ServiceError):
            self.svc.export_to_temp("20260101-000000-abcdef", "handover", "en")
        self.assertEqual(set(cache.iterdir()), before)

    # -- errors ----------------------------------------------------------------------------------

    def test_error_descriptions_do_not_leak_details_of_unexpected_errors(self):
        self.assertIn("ZeroDivisionError", self.svc.describe_error(ZeroDivisionError("secret case data")))
        self.assertNotIn("secret", self.svc.describe_error(ZeroDivisionError("secret case data")))
        self.assertTrue(self.svc.describe_error(ValidationError()))
        self.assertEqual(self.svc.describe_error(ServiceError("already localised")), "already localised")

    def test_json_parsing_tolerates_a_warning_line(self):
        self.assertEqual(svc_mod._parse_json_object("WARNING: revealing\n{\n  \"a\": 1\n}\n"), {"a": 1})
        self.assertEqual(svc_mod._parse_json_object("no json here"), {})


if __name__ == "__main__":
    unittest.main()
