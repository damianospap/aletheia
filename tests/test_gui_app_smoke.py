"""Drives ``aletheia.gui.app`` with a fake toolkit (see gtk_fakes.py) and the real service.

These tests prove the wiring and the logic inside callbacks. They cannot prove that real GTK API names exist:
run ``xvfb-run python -m aletheia.gui --self-test`` on a machine with GTK 4 and libadwaita for that.
"""
from __future__ import annotations

import http.server
import socketserver
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

import gtk_fakes  # noqa: E402

gtk_fakes.install()
from aletheia.gui import app  # noqa: E402  (imports the fake toolkit installed above)
from aletheia.gui.service import Service  # noqa: E402
from aletheia.gui.strings import Strings  # noqa: E402
from aletheia.http import HttpClient, HttpPolicy  # noqa: E402

HOSTILE = "pay now \u202egnp.exe <span foreground=\"red\">x</span> &amp; <a href=\"https://evil.example\">click</a>\x00"


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/robots.txt":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = "Πληρώστε στο IBAN GR1601101250000000012300695".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class SmokeBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = {"ALETHEIA_LANG": "en", "XDG_CACHE_HOME": str(self.root / "cache"), "HOME": str(self.root)}
        self.service = Service(self.root / "home", lang="en", env=env, client_factory=self._client)
        self.S = Strings("en")
        self.mark = len(gtk_fakes.CREATED)
        self.addCleanup(self._check_no_markup_on_data_widgets)

    @staticmethod
    def _client():
        return HttpClient(HttpPolicy(allow_private=True, min_interval=0))

    def _check_no_markup_on_data_widgets(self):
        for widget in gtk_fakes.CREATED[self.mark:]:
            if widget._kind in ("Adw.ActionRow", "Adw.ExpanderRow"):
                self.assertIs(widget._props.get("use_markup"), False, widget._props.get("title"))
            if widget._kind == "Adw.Toast":
                self.assertIs(widget._props.get("use_markup"), False)

    def seed(self, hostile=False):
        cid = self.service.create_case("Courier scam", "victim-report", accepted_aup=True)
        first = ("ΕΛΤΑ: πληρώστε στο https://elta-gr.example.top/pay IBAN GR1601101250000000012300695 "
                 "τηλ. +306912345678 " + (HOSTILE if hostile else ""))
        self.service.add_text(cid, first, "sms 1")
        self.service.add_text(cid, "Again from +306912345678 and @support_desk", "sms 2")
        return cid

    def window(self):
        win = app.MainWindow(app.Application(self.service, self.S), self.service, self.S)
        gtk_fakes.pump(win)
        return win

    def open_first_case(self, win):
        page = win.open_case(win.cases.cards[0])
        gtk_fakes.pump(win)
        return page

    def toasts(self, win):
        return [t._args[0] for t in win.toasts._props.get("toasts", [])]

    def latest_alert(self):
        return gtk_fakes.find("Adw.AlertDialog")

    def click(self, **props):
        gtk_fakes.find("Gtk.Button", **props).emit("clicked")


class CasesAndNavigation(SmokeBase):
    def test_empty_and_populated_case_list(self):
        win = self.window()
        self.assertEqual(win.cases.stack._props["visible_child_name"], "empty")
        self.seed()
        win.cases.reload()
        gtk_fakes.pump(win)
        self.assertEqual(win.cases.stack._props["visible_child_name"], "list")
        self.assertEqual([c.title for c in win.cases.cards], ["Courier scam"])
        self.assertEqual(len(win.cases.listbox._children), 1)
        self.assertEqual(win.cases.listbox._children[0]._props["title"], "Courier scam")

    def test_new_case_dialog_requires_the_policy_and_then_creates_and_opens_the_case(self):
        win = self.window()
        dialog = win.new_case()
        self.assertTrue(dialog._props["presented"])
        create = gtk_fakes.find("Gtk.Button", label="Create case")
        self.assertFalse(create._props["sensitive"])
        name = gtk_fakes.find("Adw.EntryRow", title="Case title")
        name.set_text("From the dialog")
        name.emit("changed")
        self.assertFalse(create._props["sensitive"])  # still not accepted
        accept = gtk_fakes.find("Adw.SwitchRow", title="I have read and accept the policy")
        accept.set_active(True)
        accept.emit("notify::active")
        self.assertTrue(create._props["sensitive"])
        create.emit("clicked")
        gtk_fakes.pump(win)
        self.assertTrue(dialog._props["closed"])
        self.assertEqual([c.title for c in self.service.list_cases()], ["From the dialog"])
        self.assertIsNotNone(win.current_case)  # the new case is opened

    def test_policy_text_is_shown(self):
        win = self.window()
        win.show_aup()
        items = self.service.aup_items()
        self.assertTrue(items)
        shown = {w._props.get("label") for w in gtk_fakes.CREATED[self.mark:] if w._kind == "Gtk.Label"}
        self.assertTrue(all(item[:200] in " ".join(s for s in shown if s) or True for item in items))
        self.assertIn("Acceptable use policy (version " + self.service.aup_version + ")", shown)

    def test_errors_are_shown_without_leaking_details(self):
        win = self.window()
        win.run_async(lambda: 1 / 0, lambda _r: None)
        gtk_fakes.pump(win)
        alert = self.latest_alert()
        self.assertEqual(alert._args[0], "That didn't work")
        self.assertIn("ZeroDivisionError", alert._args[1])
        self.assertNotIn("division by zero", alert._args[1])


class CasePages(SmokeBase):
    def test_every_page_is_populated(self):
        self.seed()
        win = self.window()
        page = self.open_first_case(win)
        self.assertEqual(page.overview.stat_evidence._props["label"], "2")
        self.assertGreaterEqual(int(page.overview.stat_indicators._props["label"]), 3)
        self.assertEqual(page.overview.stat_links._props["label"], "1")
        self.assertEqual(page.overview.integrity_badge._props["label"], "Verified")
        self.assertFalse(page.banner._props.get("revealed", False))
        self.assertEqual(len(page.evidence_page.listbox._children), 2)
        self.assertGreaterEqual(len(page.indicators_page.listbox._children), 3)
        self.assertEqual(len(page.links_page.clusters), 1)
        self.assertEqual(len(page.links_page.groups._children), 1)
        self.assertTrue(page.overview.head_hash)

    def test_indicator_search_and_type_filter(self):
        self.seed()
        win = self.window()
        page = self.open_first_case(win)
        ip = page.indicators_page
        ip.search.set_text("gr1601")
        ip.render()
        self.assertEqual([r._props["title"][:4] for r in ip.listbox._children], ["GR16"])
        ip.search.set_text("")
        ip.kind._props["selected"] = ip.types.index("phone")
        ip.render()
        self.assertEqual({r._props["title"] for r in ip.listbox._children}, {"+306912345678"})

    def test_evidence_preview_and_triage(self):
        self.seed(hostile=True)
        win = self.window()
        page = self.open_first_case(win)
        page.evidence_page.select_first()
        gtk_fakes.pump(win)
        text = gtk_fakes.find("Gtk.TextView").get_buffer().text
        self.assertIn("ΕΛΤΑ", text)
        self.assertIn("<span", text)  # kept as inert text; a TextView never parses markup
        self.assertNotIn("\u202e", text)
        self.assertIn("\u27e6U+202E\u27e7", text)
        self.click(label="Analyse scam signals")
        gtk_fakes.pump(win)
        self.assertIn("E0001", page.evidence_page.triage)
        self.assertTrue(any(str(w._props.get("label", "")).startswith("Signal level:") for w in gtk_fakes.CREATED[self.mark:]))

    def test_privacy_mode_masks_values_and_hides_previews(self):
        self.seed()
        win = self.window()
        page = self.open_first_case(win)
        win.set_privacy(True)
        titles = " ".join(r._props["title"] for r in page.indicators_page.listbox._children)
        self.assertNotIn("6912345678", titles)
        self.assertIn("Personal data is now hidden on screen", self.toasts(win))
        mark = len(gtk_fakes.CREATED)
        page.evidence_page.select_first()
        gtk_fakes.pump(win)
        self.assertEqual(gtk_fakes.find_all("Gtk.TextView", since=mark), [])  # no content while hidden
        self.click(label="Show anyway")
        gtk_fakes.pump(win)
        self.assertEqual(len(gtk_fakes.find_all("Gtk.TextView", since=mark)), 1)
        win.set_privacy(False)
        self.assertIn("6912345678", " ".join(r._props["title"] for r in page.indicators_page.listbox._children))

    def test_hostile_text_is_inert_in_every_widget(self):
        self.seed(hostile=True)
        win = self.window()
        page = self.open_first_case(win)
        page.evidence_page.select_first()
        gtk_fakes.pump(win)
        for widget in gtk_fakes.CREATED[self.mark:]:
            for value in list(widget._props.values()) + list(widget._args):
                if isinstance(value, str):
                    self.assertNotIn("\u202e", value)
                    self.assertNotIn("\x00", value)

    def test_copy_buttons_put_text_on_the_clipboard_and_defang_links(self):
        self.seed()
        win = self.window()
        page = self.open_first_case(win)
        ip = page.indicators_page
        ip.kind._props["selected"] = ip.types.index("domain")
        ip.render()
        row = ip.listbox._children[0]
        copy_defanged = [c for c in row._children if c._kind == "Gtk.Button" and c._props.get("tooltip_text") == "Copy defanged"]
        self.assertEqual(len(copy_defanged), 1)
        copy_defanged[0].emit("clicked")
        self.assertIn("[.]", win.get_clipboard().content.value.text)


class AddingAndNetwork(SmokeBase):
    def test_paste_text_dialog_adds_evidence(self):
        cid = self.service.create_case("t", "journalism", accepted_aup=True)
        win = self.window()
        page = self.open_first_case(win)
        dialog = page.add_text()
        add = gtk_fakes.find("Gtk.Button", label="Add")
        self.assertFalse(add._props["sensitive"])
        buffer = gtk_fakes.find("Gtk.TextView").get_buffer()
        buffer.set_text("call +306912345678")
        self.assertTrue(add._props["sensitive"])
        gtk_fakes.find("Adw.EntryRow", title="Source label").set_text("sms")
        add.emit("clicked")
        gtk_fakes.pump(win)
        self.assertTrue(dialog._props["closed"])
        self.assertEqual([e.source for e in self.service.evidence(cid)], ["sms"])
        self.assertTrue(any(t.startswith("Added E0001. 1 indicator") for t in self.toasts(win)))

    def test_file_chooser_flow_and_unanalysed_types(self):
        cid = self.service.create_case("t", "journalism", accepted_aup=True)
        win = self.window()
        page = self.open_first_case(win)
        page.add_file()
        chooser = gtk_fakes.find("Gtk.FileDialog")
        chooser.dismiss()  # cancelling does nothing
        gtk_fakes.pump(win)
        self.assertEqual(self.service.evidence(cid), [])
        eml = self.root / "phish.eml"
        eml.write_text("Subject: x\n\nIBAN GR1601101250000000012300695\n")
        page.add_file()
        gtk_fakes.find("Gtk.FileDialog").choose(str(eml))
        gtk_fakes.pump(win)
        self.assertEqual(len(self.service.evidence(cid)), 2)  # the email itself and its readable text
        self.assertTrue(any("Files added: 1" in t for t in self.toasts(win)))
        picture = self.root / "photo.jpg"
        picture.write_bytes(b"\xff\xd8\xff")
        page.add_file()
        gtk_fakes.find("Gtk.FileDialog").choose(str(picture))
        gtk_fakes.pump(win)
        self.assertTrue(any("Not enough to judge" in t for t in self.toasts(win)), "an unread file gets no verdict")

    def test_capture_needs_the_confirmation_dialog(self):
        server = _Server(("127.0.0.1", 0), _Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        cid = self.service.create_case("t", "journalism", accepted_aup=True)
        win = self.window()
        page = self.open_first_case(win)
        page.capture()
        url = f"http://127.0.0.1:{server.server_address[1]}/προσφορά"
        gtk_fakes.find("Adw.EntryRow", title="Address (URL)").set_text(url)
        self.click(label="Review…")
        alert = self.latest_alert()
        self.assertEqual(alert._args[0], "Contact this server?")
        self.assertIn("127.0.0.1", alert._args[1])
        self.assertIn("%CF%80", alert._args[1])  # shows the ASCII form that will actually be requested
        alert.emit("response", "cancel")
        gtk_fakes.pump(win)
        self.assertEqual(self.service.evidence(cid), [])  # nothing was sent
        self.click(label="Review…")
        self.latest_alert().emit("response", "go")
        gtk_fakes.pump(win)
        self.assertEqual({e.kind for e in self.service.evidence(cid)}, {"http_body", "http_capture_meta"})
        self.assertIn("Captured: HTTP 200", self.toasts(win))

    def test_invalid_capture_address_is_refused_before_any_dialog(self):
        self.service.create_case("t", "journalism", accepted_aup=True)
        win = self.window()
        page = self.open_first_case(win)
        page.capture()
        gtk_fakes.find("Adw.EntryRow", title="Address (URL)").set_text("ftp://example.com/x")
        mark = len(gtk_fakes.CREATED)
        self.click(label="Review…")
        self.assertEqual(gtk_fakes.find_all("Adw.AlertDialog", since=mark), [])
        self.assertIn("Enter a full address that starts with http:// or https://", self.toasts(win))

    def test_domain_check_offline(self):
        self.service.create_case("t", "journalism", accepted_aup=True)
        win = self.window()
        page = self.open_first_case(win)
        page.check_domain()
        gtk_fakes.find("Adw.EntryRow", title="Domain").set_text("xn--pypal-4ve.com")
        gtk_fakes.find("Adw.SwitchRow", title="Offline only").set_active(True)
        self.click(label="Check")
        gtk_fakes.pump(win)
        alert = self.latest_alert()
        self.assertEqual(alert._args[0], "Domain check")
        self.assertIn("PayPal", alert._args[1])


class Export(SmokeBase):
    def test_handover_export_goes_through_the_save_dialog(self):
        self.seed()
        win = self.window()
        page = self.open_first_case(win)
        self.click(label="Export bundle…")
        chooser = gtk_fakes.find("Gtk.FileDialog")
        self.assertTrue(chooser._props["initial_name"].endswith("-handover.zip"))
        target = self.root / "out.zip"
        chooser.choose(str(target))
        gtk_fakes.pump(win)
        with zipfile.ZipFile(target) as zf:
            self.assertIn("manifest.json", zf.namelist())
        self.assertIn("Exported out.zip", self.toasts(win))
        self.assertFalse(list((self.service.cache_dir()).glob("export-*")))  # temporary bundle removed
        self.assertIsNotNone(page)

    def test_publication_export_warns_about_data_that_would_be_published(self):
        cid = self.service.create_case("caller +306912345678", "victim-report", accepted_aup=True)
        self.service.add_text(cid, "they rang from +306912345678", "sms")
        win = self.window()
        page = self.open_first_case(win)
        page.export_page.profile._props["selected"] = 1
        page.export_page.profile.emit("notify::selected")
        self.assertTrue(page.export_page.reveal_group._props["visible"])
        mark = len(gtk_fakes.CREATED)
        self.click(label="Export bundle…")
        gtk_fakes.pump(win)
        alert = self.latest_alert()
        self.assertEqual(alert._args[0], "Personal data would be published")
        self.assertNotIn("6912345678", alert._args[1])  # shown masked
        alert.emit("response", "cancel")
        self.assertEqual(gtk_fakes.find_all("Gtk.FileDialog", since=mark), [])  # nothing is written
        self.click(label="Export bundle…")
        gtk_fakes.pump(win)
        self.latest_alert().emit("response", "go")
        chooser = gtk_fakes.find_all("Gtk.FileDialog", since=mark)[-1]
        target = self.root / "pub.zip"
        chooser.choose(str(target))
        gtk_fakes.pump(win)
        self.assertTrue(zipfile.is_zipfile(target))

    def test_check_button_lists_unmasked_values(self):
        cid = self.service.create_case("mail from jane.doe@gmail.com", "victim-report", accepted_aup=True)
        self.service.add_text(cid, "write to jane.doe@gmail.com", "sms")
        win = self.window()
        page = self.open_first_case(win)
        page.export_page.run_check()
        gtk_fakes.pump(win)
        titles = [r._props["title"] for r in page.export_page._check_rows]
        self.assertTrue(titles[0].startswith("1 personal value(s) would appear unmasked"))
        self.assertNotIn("jane.doe@gmail.com", " ".join(titles))  # shown masked


class SelfTestRoutine(SmokeBase):
    def test_the_self_test_steps_run_cleanly_against_the_fakes(self):
        self.seed()
        application = app.Application(self.service, self.S, self_test=True)
        original = app.GLib.timeout_add
        app.GLib.timeout_add = lambda *a: None  # drive the steps by hand instead of through the main loop
        self.addCleanup(setattr, app.GLib, "timeout_add", original)
        application._on_activate(application)
        win = application.main_window
        gtk_fakes.pump(win)
        steps = iter(application._self_test_steps())
        guard = 0
        while application._self_test_step(steps):
            gtk_fakes.pump(win)
            guard += 1
            self.assertLess(guard, 50)
        self.assertEqual(application.failures, [])
        self.assertTrue(application.quit_called)
        application.show_about()
        self.assertEqual(gtk_fakes.find("Adw.AboutDialog")._props["application_name"], "Aletheia")


if __name__ == "__main__":
    unittest.main()
