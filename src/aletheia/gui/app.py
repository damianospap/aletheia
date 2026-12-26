"""Aletheia Desktop: a GTK 4 / libadwaita front-end (Linux only).

    python -m aletheia.gui                      # run
    xvfb-run python -m aletheia.gui --self-test # build every page and dialog once, then exit 0/1

This is the only module that imports the toolkit. It holds no logic of its own beyond wiring widgets to
``service.Service``; see ``service.py`` for what the UI can do and ``docs/GUI.md`` for the threat model.

Rules enforced by tests/test_gui_service.py (GuiInvariantTests):
* evidence-derived text reaches a widget only through ``label``, ``plain_row``, ``plain_expander``,
  ``make_toast``, ``alert`` or a ``Gtk.TextView`` buffer, so it is cleaned and never parsed as markup;
* no clickable links, no web view, no image decoding, no subprocesses, no ``eval``;
* every translated string key used here exists in both catalogs.
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import threading
import traceback
from importlib import resources
from urllib.parse import urlsplit

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango  # noqa: E402

from .. import __version__  # noqa: E402
from ..indexing import is_texty  # noqa: E402
from ..models import Purpose  # noqa: E402
from .safe import clean_text, defang, escape_markup, fmt_ts, humanize_size  # noqa: E402
from .service import Service, ascii_url  # noqa: E402
from .strings import Strings  # noqa: E402

APP_ID = "io.github.damianospap.Aletheia"
WEBSITE = "https://github.com/damianospap/aletheia"
MIN_ADW = (1, 5)
MAX_ROWS = 300
DEFANGABLE = ("url", "domain", "email", "ip")
CONFIDENCE_KIND = {"high": "ok", "medium": "warn", "low": "mute"}
EXPOSURE_KIND = {"none": "ok", "passive_third_party": "warn", "active_target": "bad"}
LEVEL_KIND = {"none": "mute", "low": "info", "medium": "warn", "high": "bad"}
PERSONAL_TYPES = ("email", "phone", "iban", "handle")
REPORT_LANGS = ("both", "el", "en")


# --- widget helpers: the only places evidence-derived text is turned into widgets ------------------------


def set_margins(widget, top=0, bottom=None, start=None, end=None):
    bottom = top if bottom is None else bottom
    start = top if start is None else start
    end = start if end is None else end
    widget.set_margin_top(top)
    widget.set_margin_bottom(bottom)
    widget.set_margin_start(start)
    widget.set_margin_end(end)


def clear(container):
    child = container.get_first_child()
    while child is not None:
        following = child.get_next_sibling()
        container.remove(child)
        child = following


def label(text, *css, selectable=False, xalign=0.0, wrap=True, limit=600, lines=0):
    """A plain-text label. ``Gtk.Label`` never interprets markup unless ``use_markup`` is set, and it is not."""
    lab = Gtk.Label(label=clean_text(text, limit=limit), xalign=xalign, wrap=wrap, selectable=selectable)
    if wrap:
        lab.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    if lines:
        lab.set_lines(lines)
        lab.set_ellipsize(Pango.EllipsizeMode.END)
    for name in css:
        lab.add_css_class(name)
    return lab


def badge(text, kind="mute"):
    lab = Gtk.Label(label=clean_text(text, limit=40))
    lab.add_css_class("aletheia-badge")
    lab.add_css_class(f"aletheia-badge-{kind}")
    lab.set_valign(Gtk.Align.CENTER)
    return lab


def plain_row(title, subtitle="", *, activatable=False, icon=None, tooltip=None, css=()):
    """An ``Adw.ActionRow`` whose title and subtitle are shown literally (libadwaita parses markup by default)."""
    row = Adw.ActionRow()
    row.set_use_markup(False)
    row.set_title(clean_text(title, limit=300))
    if subtitle:
        row.set_subtitle(clean_text(subtitle, limit=600))
    row.set_activatable(activatable)
    if icon:
        row.add_prefix(Gtk.Image.new_from_icon_name(icon))
    if tooltip:
        row.set_tooltip_text(clean_text(tooltip, limit=600))
    for name in css:
        row.add_css_class(name)
    return row


def plain_expander(title, subtitle=""):
    row = Adw.ExpanderRow()
    row.set_use_markup(False)
    row.set_title(clean_text(title, limit=300))
    if subtitle:
        row.set_subtitle(clean_text(subtitle, limit=600))
    return row


def make_toast(text, timeout=4):
    toast = Adw.Toast.new(clean_text(text, limit=240))
    toast.set_use_markup(False)
    toast.set_timeout(timeout)
    return toast


def icon_button(icon, tooltip, callback):
    button = Gtk.Button(icon_name=icon, tooltip_text=tooltip, valign=Gtk.Align.CENTER)
    button.add_css_class("flat")
    button.connect("clicked", lambda _b: callback())
    return button


def copy_text(widget, text):
    value = GObject.Value()
    value.init(GObject.TYPE_STRING)
    value.set_string(text)
    widget.get_clipboard().set_content(Gdk.ContentProvider.new_for_value(value))


def make_dialog(win, title, body, *, width=520, height=0, action=None):
    dlg = Adw.Dialog()
    dlg.set_title(title)
    dlg.set_content_width(width)
    if height:
        dlg.set_content_height(height)
    view = Adw.ToolbarView()
    view.add_top_bar(Adw.HeaderBar())
    scroller = Gtk.ScrolledWindow()
    scroller.set_child(body)
    scroller.set_vexpand(True)
    scroller.set_propagate_natural_height(True)
    view.set_content(scroller)
    if action is not None:
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        bar.set_halign(Gtk.Align.END)
        set_margins(bar, 12, 16, 16, 16)
        bar.append(action)
        view.add_bottom_bar(bar)
    dlg.set_child(view)
    dlg.present(win)
    return dlg


def alert(win, heading, body, responses, *, default=None, close="cancel", suggested=(), destructive=(), on_response=None):
    dlg = Adw.AlertDialog.new(clean_text(heading, limit=160), clean_text(body, limit=1800, multiline=True))
    for response_id, text in responses:
        dlg.add_response(response_id, text)
    for response_id in suggested:
        dlg.set_response_appearance(response_id, Adw.ResponseAppearance.SUGGESTED)
    for response_id in destructive:
        dlg.set_response_appearance(response_id, Adw.ResponseAppearance.DESTRUCTIVE)
    if default:
        dlg.set_default_response(default)
    dlg.set_close_response(close)
    if on_response is not None:
        dlg.connect("response", lambda _d, response_id: on_response(response_id))
    dlg.present(win)
    return dlg


def aup_widget(win):
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    set_margins(box, 18, 18, 20, 20)
    box.append(label(win.S("newcase.aup.heading", version=win.service.aup_version), "heading"))
    for number, item in enumerate(win.service.aup_items(), 1):
        card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        card.add_css_class("card")
        set_margins(card, 12, 12, 14, 14)
        card.append(label(f"{number}.", "dim-label", wrap=False))
        card.append(label(item, limit=1200))
        box.append(card)
    return box


def kind_label(S, kind):
    text = S("kind." + kind)
    return kind if text == "kind." + kind else text


# --- main window -----------------------------------------------------------------------------------------


class MainWindow(Adw.ApplicationWindow):
    def __init__(self, app, service, S):
        super().__init__(application=app)
        self.service = service
        self.S = S
        self.privacy = False
        self.current_case = None
        self._busy = 0
        self._spinners = []
        self.set_title(S("app.title"))
        self.set_default_size(1120, 760)
        self.set_size_request(760, 560)
        self.toasts = Adw.ToastOverlay()
        self.nav = Adw.NavigationView()
        self.nav.connect("popped", self._on_popped)
        self.cases = CasesPage(self)
        self.nav.push(self.cases)
        self.toasts.set_child(self.nav)
        self.set_content(self.toasts)
        self.cases.reload()

    # -- shared services for the pages -----------------------------------------------------------------

    def toast(self, text):
        self.toasts.add_toast(make_toast(text))

    def error(self, message):
        alert(self, self.S("error.heading"), message, [("ok", self.S("common.ok"))], default="ok", close="ok")

    def copy(self, text):
        copy_text(self, text)
        self.toast(self.S("common.copied"))

    def purpose_label(self, purpose):
        return self.service.t("purpose." + purpose)

    def primary_menu(self):
        S = self.S
        menu = Gio.Menu()
        privacy = Gio.Menu()
        privacy.append(S("menu.privacy"), "app.privacy")
        menu.append_section(None, privacy)
        general = Gio.Menu()
        general.append(S("menu.aup"), "app.aup")
        general.append(S("menu.about"), "app.about")
        general.append(S("menu.quit"), "app.quit")
        menu.append_section(None, general)
        return Gtk.MenuButton(icon_name="open-menu-symbolic", menu_model=menu, valign=Gtk.Align.CENTER)

    def new_spinner(self):
        spinner = Gtk.Spinner()
        spinner.set_spinning(self._busy > 0)
        spinner.set_visible(self._busy > 0)
        self._spinners.append(spinner)
        return spinner

    def _set_busy(self, delta):
        self._busy = max(0, self._busy + delta)
        busy = self._busy > 0
        for spinner in self._spinners:
            spinner.set_spinning(busy)
            spinner.set_visible(busy)
        self.set_cursor_from_name("progress" if busy else None)

    def run_async(self, work, done, *, busy=True, failed=None):
        """Run ``work`` in a thread; call ``done(result)`` on the main loop. Errors become a localised dialog."""
        if busy:
            self._set_busy(+1)

        def worker():
            try:
                result = work()
            except BaseException as exc:  # noqa: BLE001 - shown to the person, never swallowed
                GLib.idle_add(self._finish_error, exc, busy, failed)
            else:
                GLib.idle_add(self._finish_ok, done, result, busy)

        threading.Thread(target=worker, daemon=True).start()

    def _finish_ok(self, done, result, busy):
        if busy:
            self._set_busy(-1)
        try:
            done(result)
        except Exception:  # noqa: BLE001 - a bug in a callback must not take the window down
            traceback.print_exc()
            self.error(self.S("error.heading"))
        return False

    def _finish_error(self, exc, busy, failed=None):
        if busy:
            self._set_busy(-1)
        if failed is not None:
            failed()
        self.error(self.service.describe_error(exc))
        return False

    # -- navigation and modes --------------------------------------------------------------------------

    def open_case(self, card):
        page = CasePage(self, card.case_id, card.title)
        self.current_case = page
        self.nav.push(page)
        return page

    def _on_popped(self, _nav, page):
        if page is self.current_case:
            self.current_case = None
            self.cases.reload()

    def set_privacy(self, on):
        self.privacy = bool(on)
        if self.current_case is not None:
            self.current_case.rerender()
        self.toast(self.S("privacy.on" if self.privacy else "privacy.off"))

    def show_aup(self):
        return make_dialog(self, self.S("menu.aup"), aup_widget(self), width=560, height=600)

    def new_case(self, *, then=None, suggested_name=""):
        S = self.S
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=18)
        set_margins(body, 18, 18, 20, 20)
        group = Adw.PreferencesGroup()
        name = Adw.EntryRow()
        name.set_title(S("newcase.name"))
        name.set_text(suggested_name)
        group.add(name)
        purposes = [p.value for p in Purpose]
        purpose = Adw.ComboRow()
        purpose.set_title(S("newcase.purpose"))
        purpose.set_model(Gtk.StringList.new([self.purpose_label(p) for p in purposes]))
        group.add(purpose)
        body.append(group)
        body.append(aup_widget(self))
        accept_group = Adw.PreferencesGroup()
        accept = Adw.SwitchRow()
        accept.set_title(S("newcase.aup.accept"))
        accept_group.add(accept)
        body.append(accept_group)
        create = Gtk.Button(label=S("newcase.create"))
        create.add_css_class("suggested-action")
        create.add_css_class("pill")
        create.set_sensitive(False)
        dialog = make_dialog(self, S("newcase.title"), body, width=580, height=720, action=create)

        def update(*_args):
            create.set_sensitive(bool(name.get_text().strip()) and accept.get_active())

        name.connect("changed", update)
        accept.connect("notify::active", update)

        def submit(_button):
            title, chosen = name.get_text().strip(), purposes[purpose.get_selected()]
            dialog.close()
            self.run_async(lambda: self.service.create_case(title, chosen, accepted_aup=True),
                           lambda case_id: self._case_created(case_id, then))

        create.connect("clicked", submit)
        return dialog

    def _case_created(self, case_id, then=None):
        def open_new(cards):
            self.cases.reload()
            for card in cards:
                if card.case_id == case_id:
                    self.open_case(card)
                    if then is not None:
                        then(case_id)
                    return

        self.run_async(self.service.list_cases, open_new, busy=False)


# --- case list -------------------------------------------------------------------------------------------


class CheckView:
    """The first screen: paste a message, get a plain answer and the next steps."""

    def __init__(self, win):
        self.win = win
        S = win.S
        self.verdict = None  # the last answer, so tests and callers can read it
        self._result = None
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        set_margins(page, 32, 32, 16, 16)
        title = label(S("check.title"), "title-1")
        title.set_wrap(True)
        page.append(title)
        subtitle = label(S("check.subtitle"), "check-subtitle")
        subtitle.set_wrap(True)
        page.append(subtitle)
        self.input = Gtk.TextView()
        self.input.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        set_margins(self.input, 12, 12, 14, 14)
        self.input.set_tooltip_text(S("check.placeholder"))
        frame = Gtk.ScrolledWindow()
        frame.set_child(self.input)
        frame.set_min_content_height(150)
        frame.add_css_class("card")
        page.append(label(S("check.placeholder"), "heading"))
        page.append(frame)
        buttons = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.check_button = Gtk.Button(label=S("check.button"))
        self.check_button.add_css_class("suggested-action")
        self.check_button.add_css_class("pill")
        self.check_button.connect("clicked", lambda _b: self.run())
        example = Gtk.Button(label=S("check.example"))
        example.add_css_class("pill")
        example.connect("clicked", lambda _b: self.try_example())
        clear_button = Gtk.Button(label=S("check.clear"))
        clear_button.add_css_class("flat")
        clear_button.connect("clicked", lambda _b: self.reset())
        for button in (self.check_button, example, clear_button):
            buttons.append(button)
        page.append(buttons)
        self.holder = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        page.append(self.holder)
        privacy = label(S("check.privacy"), "check-subtitle")
        privacy.set_wrap(True)
        page.append(privacy)
        clamp = Adw.Clamp()
        clamp.set_maximum_size(720)
        clamp.set_child(page)
        self.widget = Gtk.ScrolledWindow()
        self.widget.set_child(clamp)

    def text(self):
        buffer = self.input.get_buffer()
        return buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False)

    def try_example(self):
        self.input.get_buffer().set_text(self.win.S("check.example_text"), -1)
        self.run()

    def reset(self):
        self.input.get_buffer().set_text("", -1)
        self._show(None)

    def run(self):
        text = self.text()
        if not text.strip():
            self.win.toast(self.win.S("check.empty"))
            return
        self.win.run_async(lambda: self.win.service.quick_check(text), lambda v: self._show(v, text), busy=False)

    def _show(self, verdict, text=""):
        if self._result is not None:
            self.holder.remove(self._result)
            self._result = None
        self.verdict = verdict
        if verdict is None:
            return
        S = self.win.S
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        card.add_css_class("verdict-card")
        card.add_css_class("verdict-" + verdict["level"])
        serious = verdict["level"] in ("high", "medium")
        icon = Gtk.Image.new_from_icon_name("dialog-warning-symbolic" if serious else "dialog-information-symbolic")
        icon.set_pixel_size(40)
        card.append(icon)
        headline = label(verdict["headline"], "verdict-title")
        headline.set_wrap(True)
        headline.set_hexpand(True)
        card.append(headline)
        box.append(card)
        if verdict["advice"]:
            steps = Adw.PreferencesGroup()
            steps.set_title(S("check.todo"))
            for step in verdict["advice"]:
                row = plain_row(step)
                row.set_title_lines(0)
                steps.add(row)
            box.append(steps)
        if verdict["reasons"]:
            why = Adw.PreferencesGroup()
            why.set_title(S("check.why"))
            for reason, snippet in verdict["reasons"]:
                row = plain_row(reason, "“" + clean_text(snippet, limit=120) + "”")
                row.set_title_lines(0)
                why.add(row)
            box.append(why)
        save = Gtk.Button(label=S("check.save"))
        save.add_css_class("pill")
        save.set_halign(Gtk.Align.START)
        save.connect("clicked", lambda _b: self.save(text))
        box.append(save)
        self._result = box
        self.holder.append(box)

    def save(self, text):
        """Keep the message as evidence in a new case (the usual acceptable-use step applies)."""
        def add(case_id):
            def done(_result):
                self.win.toast(self.win.S("check.saved"))
                if self.win.current_case is not None:
                    self.win.current_case.refresh()

            self.win.run_async(lambda: self.win.service.add_text(case_id, text, "checked message"), done)

        return self.win.new_case(then=add, suggested_name=self.win.S("check.case_name"))


class CasesPage(Adw.NavigationPage):
    def __init__(self, win):
        super().__init__(title=win.S("app.title"))
        self.win = win
        S = win.S
        self.cards = []
        header = Adw.HeaderBar()
        self.views = Adw.ViewStack()
        switcher = Adw.ViewSwitcher()
        switcher.set_stack(self.views)
        switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)
        new_button = Gtk.Button(label=S("cases.new"))
        new_button.add_css_class("suggested-action")
        new_button.connect("clicked", lambda _b: win.new_case())
        header.pack_start(new_button)
        header.pack_end(win.primary_menu())
        header.pack_end(win.new_spinner())
        self.empty = Adw.StatusPage()
        self.empty.set_icon_name("folder-symbolic")
        self.empty.set_title(S("cases.empty.title"))
        self.empty.set_description(escape_markup(S("cases.empty.body")))
        self.listbox = Gtk.ListBox()
        self.listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        self.listbox.add_css_class("boxed-list")
        clamp = Adw.Clamp()
        clamp.set_maximum_size(760)
        set_margins(clamp, 24, 24, 12, 12)
        clamp.set_child(self.listbox)
        scroller = Gtk.ScrolledWindow()
        scroller.set_child(clamp)
        self.stack = Gtk.Stack()
        self.stack.add_named(self.empty, "empty")
        self.stack.add_named(scroller, "list")
        view = Adw.ToolbarView()
        view.add_top_bar(header)
        self.check = CheckView(win)
        self.views.add_titled_with_icon(self.check.widget, "check", S("check.tab"), "system-search-symbolic")
        self.views.add_titled_with_icon(self.stack, "cases", S("cases.tab"), "folder-symbolic")
        view.set_content(self.views)
        self.set_child(view)

    def reload(self):
        self.win.run_async(self.win.service.list_cases, self._populate, busy=False)

    def _populate(self, cards):
        S = self.win.S
        self.cards = list(cards)
        clear(self.listbox)
        for card in self.cards:
            sub = S("cases.row.sub", date=fmt_ts(card.created_at)[:10], purpose=self.win.purpose_label(card.purpose),
                    n=card.evidence_count)
            row = plain_row(card.title or card.case_id, sub, activatable=True)
            row.add_prefix(Adw.Avatar.new(40, clean_text(card.title or "A", limit=40), True))
            row.add_suffix(Gtk.Image.new_from_icon_name("go-next-symbolic"))
            row.connect("activated", lambda _row, c=card: self.win.open_case(c))
            self.listbox.append(row)
        self.stack.set_visible_child_name("list" if self.cards else "empty")


# --- a case ----------------------------------------------------------------------------------------------


class CasePage(Adw.NavigationPage):
    def __init__(self, win, case_id, title):
        super().__init__(title=clean_text(title, limit=60) or case_id)
        self.win = win
        self.service = win.service
        self.S = win.S
        self.case_id = case_id
        S = self.S
        self._integrity = None
        self.actions = Gio.SimpleActionGroup()
        for name, handler in (("add-text", self.add_text), ("add-file", self.add_file), ("add-ig", self.add_ig),
                              ("capture", self.capture), ("domain", self.check_domain)):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", lambda _a, _p, h=handler: h())
            self.actions.add_action(action)
        self.insert_action_group("case", self.actions)
        drop = Gtk.DropTarget.new(Gdk.FileList, Gdk.DragAction.COPY)
        drop.connect("drop", self.drop_files)
        self.add_controller(drop)

        self.stack = Adw.ViewStack()
        self.overview = OverviewPage(self)
        self.evidence_page = EvidencePage(self)
        self.indicators_page = IndicatorsPage(self)
        self.links_page = LinksPage(self)
        self.export_page = ExportPage(self)
        for name, key, icon, page in (
                ("overview", "tab.overview", "dialog-information-symbolic", self.overview),
                ("evidence", "tab.evidence", "folder-documents-symbolic", self.evidence_page),
                ("indicators", "tab.indicators", "system-search-symbolic", self.indicators_page),
                ("links", "tab.links", "insert-link-symbolic", self.links_page),
                ("export", "tab.export", "document-send-symbolic", self.export_page)):
            self.stack.add_titled_with_icon(page.widget, name, S(key), icon)

        header = Adw.HeaderBar()
        switcher = Adw.ViewSwitcher()
        switcher.set_stack(self.stack)
        switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)
        header.set_title_widget(switcher)
        menu = Gio.Menu()
        for key, action in (("add.text", "add-text"), ("add.file", "add-file"), ("add.ig", "add-ig"),
                            ("add.capture", "capture"), ("add.domain", "domain")):
            menu.append(S(key), f"case.{action}")
        add_button = Gtk.MenuButton(menu_model=menu, valign=Gtk.Align.CENTER)
        add_button.set_child(Adw.ButtonContent(icon_name="list-add-symbolic", label=S("add.menu")))
        add_button.add_css_class("suggested-action")
        header.pack_start(add_button)
        header.pack_end(win.primary_menu())
        header.pack_end(icon_button("emblem-ok-symbolic", S("verify.button"), lambda: self.verify(quiet=False)))
        header.pack_end(win.new_spinner())

        self.banner = Adw.Banner.new(S("verify.bad"))
        self.banner.set_button_label(S("verify.button"))
        self.banner.connect("button-clicked", lambda _b: self.verify(quiet=False))
        view = Adw.ToolbarView()
        view.add_top_bar(header)
        view.add_top_bar(self.banner)
        view.set_content(self.stack)
        self.set_child(view)
        self.refresh()

    # -- loading -----------------------------------------------------------------------------------------

    def refresh(self):
        cid, svc, run = self.case_id, self.service, self.win.run_async
        run(lambda: svc.overview(cid), self.overview.show_overview)
        run(lambda: svc.evidence(cid), self.evidence_page.show_items, busy=False)
        run(lambda: svc.indicators(cid), self.indicators_page.show_items, busy=False)
        run(lambda: svc.links(cid), self._show_links, busy=False)
        run(lambda: svc.triage_results(cid), self.evidence_page.show_triage, busy=False)
        self.verify(quiet=True)

    def _show_links(self, clusters):
        self.links_page.show_clusters(clusters)
        self.overview.show_link_count(len(clusters))

    def rerender(self):
        self.indicators_page.render()
        self.links_page.render()
        self.evidence_page.rerender_detail()

    def verify(self, *, quiet):
        def done(view):
            self._integrity = view
            self.overview.show_integrity(view)
            self.banner.set_title(self.S("verify.bad"))
            self.banner.set_revealed(not view.ok)
            if not quiet:
                self.win.toast(self.S("verify.ok" if view.ok else "verify.bad"))

        def failed():  # a check that could not run must never look like a pending or passed one
            self._integrity = None
            self.overview.show_unchecked()
            self.banner.set_title(self.S("verify.unknown"))
            self.banner.set_revealed(True)

        self.win.run_async(lambda: self.service.verify(self.case_id), done, busy=not quiet, failed=failed)

    @property
    def integrity_ok(self):
        return self._integrity is None or self._integrity.ok

    # -- adding material ---------------------------------------------------------------------------------

    def _added(self, data):
        S = self.S
        ev = data.get("evidence", {})
        count = int(data.get("indicators_recorded", 0))
        key = "added.toast" if count else ("added.none" if is_texty(ev.get("media_type"), ev.get("kind")) else "added.noindex")
        self.win.toast(S(key, id=ev.get("id", "?"), n=count))
        self.refresh()

    def add_text(self):
        S = self.S
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        set_margins(body, 16, 16, 20, 20)
        body.append(label(S("addtext.hint"), "dim-label"))
        view = Gtk.TextView()
        view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        set_margins(view, 10, 10, 12, 12)
        scroller = Gtk.ScrolledWindow()
        scroller.set_child(view)
        scroller.set_min_content_height(240)
        scroller.add_css_class("card")
        body.append(scroller)
        group = Adw.PreferencesGroup()
        source = Adw.EntryRow()
        source.set_title(S("addtext.source"))
        group.add(source)
        body.append(group)
        add = Gtk.Button(label=S("addtext.add"))
        add.add_css_class("suggested-action")
        add.add_css_class("pill")
        add.set_sensitive(False)
        dialog = make_dialog(self.win, S("addtext.title"), body, width=560, height=560, action=add)
        buffer = view.get_buffer()
        buffer.connect("changed", lambda _b: add.set_sensitive(buffer.get_char_count() > 0))

        def submit(_button):
            text = buffer.get_text(buffer.get_start_iter(), buffer.get_end_iter(), False)
            label_text = source.get_text()
            dialog.close()
            self.win.run_async(lambda: self.service.add_text(self.case_id, text, label_text), self._added)

        add.connect("clicked", submit)
        return dialog

    def _choose_file(self, title, work):
        chooser = Gtk.FileDialog.new()
        chooser.set_title(title)

        def finished(dialog, result):
            try:
                gfile = dialog.open_finish(result)
            except GLib.Error:
                return  # dismissed
            path = gfile.get_path()
            if not path:
                self.win.error(self.S("file.nolocal"))
                return
            self.win.run_async(lambda: work(path), self._after_import)

        chooser.open(self.win, None, finished)

    def _after_import(self, data):
        if "evidence" in data:
            self._added(data)
            return
        if "items" in data:  # say what was found, not just that it worked
            verdict = self.service.t("verdict." + data.get("level", "unknown"))
            self.win.toast(self.S("import.done", n=len(data["items"])) + " " + verdict)
        else:
            self.win.toast(self.S("ig.done"))
        self.refresh()

    def add_file(self):
        self._choose_file(self.S("file.dialog"), lambda path: self.service.import_files(self.case_id, [path]))

    def drop_files(self, _target, value, _x, _y):
        """Files dragged onto the case are recognised and checked like any added file."""
        paths = [f.get_path() for f in value.get_files() if f.get_path()]
        if not paths:
            return False

        self.win.run_async(lambda: self.service.import_files(self.case_id, paths), self._after_import)
        return True

    def add_ig(self):
        self._choose_file(self.S("ig.dialog"), lambda path: self.service.import_instagram(self.case_id, path))

    def capture(self):
        S = self.S
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        set_margins(body, 16, 16, 20, 20)
        warn = label(S("capture.warn"))
        callout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        callout.add_css_class("aletheia-callout")
        callout.add_css_class("aletheia-callout-warn")
        callout.append(warn)
        body.append(callout)
        group = Adw.PreferencesGroup()
        url = Adw.EntryRow()
        url.set_title(S("capture.url"))
        group.add(url)
        body.append(group)
        advanced = plain_expander(S("capture.adv"))
        robots = Adw.SwitchRow()
        robots.set_title(S("capture.robots"))
        robots.set_subtitle(S("capture.robots.sub"))
        tls = Adw.SwitchRow()
        tls.set_title(S("capture.tls"))
        tls.set_subtitle(S("capture.tls.sub"))
        advanced.add_row(robots)
        advanced.add_row(tls)
        adv_group = Adw.PreferencesGroup()
        adv_group.add(advanced)
        body.append(adv_group)
        review = Gtk.Button(label=S("capture.review"))
        review.add_css_class("suggested-action")
        review.add_css_class("pill")
        dialog = make_dialog(self.win, S("capture.title"), body, width=560, action=review)

        def on_review(_button):
            target = ascii_url(url.get_text())
            parts = urlsplit(target)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                self.win.toast(S("capture.invalid"))
                return
            lines = [S("capture.confirm.body", url=target, notice=self.service.t("msg.capture.active_notice", host=parts.hostname))]
            if robots.get_active():
                lines.append("• " + S("capture.robots"))
            if tls.get_active():
                lines.append("• " + S("capture.tls"))
            ignore_robots, allow_tls = robots.get_active(), tls.get_active()

            def decided(response):
                if response != "go":
                    return
                dialog.close()
                self.win.run_async(lambda: self.service.capture(self.case_id, target, confirmed=True, ignore_robots=ignore_robots,
                                                                allow_invalid_tls=allow_tls), self._captured)

            alert(self.win, S("capture.confirm.heading"), "\n".join(lines),
                  [("cancel", S("common.cancel")), ("go", S("capture.confirm.go"))],
                  default="cancel", suggested=("go",), on_response=decided)

        review.connect("clicked", on_review)
        return dialog

    def _captured(self, data):
        self.win.toast(self.S("capture.done", status=data.get("status", "?")))
        self.refresh()

    def check_domain(self):
        S = self.S
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        set_margins(body, 16, 16, 20, 20)
        body.append(label(S("domain.note"), "dim-label"))
        group = Adw.PreferencesGroup()
        name = Adw.EntryRow()
        name.set_title(S("domain.name"))
        group.add(name)
        offline = Adw.SwitchRow()
        offline.set_title(S("domain.offline"))
        offline.set_subtitle(S("domain.offline.sub"))
        group.add(offline)
        body.append(group)
        run = Gtk.Button(label=S("domain.run"))
        run.add_css_class("suggested-action")
        run.add_css_class("pill")
        dialog = make_dialog(self.win, S("domain.title"), body, width=540, action=run)

        def submit(_button):
            value, only_offline = name.get_text(), offline.get_active()
            dialog.close()
            self.win.run_async(lambda: self.service.check_domain(self.case_id, value, offline=only_offline), self._domain_done)

        run.connect("clicked", submit)
        return dialog

    def _domain_done(self, lines):
        text = "\n".join(lines) if lines else self.S("domain.none")
        alert(self.win, self.S("domain.result"), text, [("ok", self.S("common.ok"))], default="ok", close="ok")
        self.refresh()


# --- pages -----------------------------------------------------------------------------------------------


def scrolled_clamp(content, maximum=860):
    clamp = Adw.Clamp()
    clamp.set_maximum_size(maximum)
    set_margins(clamp, 24, 24, 16, 16)
    clamp.set_child(content)
    scroller = Gtk.ScrolledWindow()
    scroller.set_child(clamp)
    scroller.set_vexpand(True)
    return scroller


def status(icon, title, body):
    page = Adw.StatusPage()
    page.set_icon_name(icon)
    page.set_title(title)
    page.set_description(escape_markup(body))
    return page


class OverviewPage:
    def _show_summary(self, summary):
        """The answer comes first: what was found and what to do about it."""
        S = self.S
        if self._summary is not None:
            self.summary_holder.remove(self._summary)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        level = self.summary_level = summary.get("level")
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        card.add_css_class("verdict-card")
        card.add_css_class("verdict-" + (level or "unknown"))
        headline = label(summary.get("headline") or S("sum.nothing"), "verdict-title")
        headline.set_wrap(True)
        card.append(headline)
        if summary.get("flagged"):
            card.append(label(S("sum.flagged", n=summary["flagged"])))
        hint = label(S("drop.hint"))
        hint.set_wrap(True)
        card.append(hint)
        box.append(card)
        for title, lines in ((S("check.why"), summary.get("warnings", [])), (S("check.todo"), summary.get("advice", []))):
            if lines:
                group = Adw.PreferencesGroup()
                group.set_title(title)
                for text in lines:
                    row = plain_row(text)
                    row.set_title_lines(0)
                    group.add(row)
                box.append(group)
        self._summary = box
        self.summary_holder.append(box)

    def __init__(self, case):
        self.case, self.S = case, case.S
        S = self.S
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=24)
        self.title = label("", "aletheia-hero-title")
        self.subtitle = label("", "dim-label")
        hero = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        hero.append(self.title)
        hero.append(self.subtitle)
        column.append(hero)
        self.summary_holder = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self._summary = None
        self.summary_level = None
        column.append(self.summary_holder)

        self.integrity_group = Adw.PreferencesGroup()
        self.integrity_group.set_title(S("ov.integrity"))
        self.integrity_row = plain_row(S("ov.integrity"), S("ov.integrity.checking"))
        self.integrity_badge = badge(S("badge.checking"), "mute")
        self.integrity_row.add_suffix(self.integrity_badge)
        self.integrity_group.add(self.integrity_row)
        self._issue_rows = []
        column.append(self.integrity_group)
        column.append(label(S("ov.integrity.scope"), "caption", "dim-label"))

        stats = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        stats.set_homogeneous(True)
        self.stat_evidence = self._stat(stats, S("ov.stat.evidence"))
        self.stat_indicators = self._stat(stats, S("ov.stat.indicators"))
        self.stat_links = self._stat(stats, S("ov.stat.links"))
        column.append(stats)

        head_group = Adw.PreferencesGroup()
        head_group.set_title(S("ov.head"))
        self.head_row = plain_row("-", "-", css=("property", "aletheia-hash"))
        self.head_row.set_subtitle_selectable(True)
        self.head_hash = ""
        self.head_row.add_suffix(icon_button("edit-copy-symbolic", S("common.copy"), lambda: self.case.win.copy(self.head_hash)))
        head_group.add(self.head_row)
        column.append(head_group)
        column.append(label(S("ov.head.hint"), "caption", "dim-label"))

        steps = Adw.PreferencesGroup()
        steps.set_title(S("ov.next"))
        for key, icon, handler in (("add.text", "edit-paste-symbolic", case.add_text), ("add.file", "document-open-symbolic", case.add_file),
                                   ("add.capture", "web-browser-symbolic", case.capture), ("add.domain", "network-server-symbolic", case.check_domain)):
            row = plain_row(S(key), activatable=True, icon=icon)
            row.add_suffix(Gtk.Image.new_from_icon_name("go-next-symbolic"))
            row.connect("activated", lambda _r, h=handler: h())
            steps.add(row)
        column.append(steps)
        self.widget = scrolled_clamp(column)

    def _stat(self, parent, caption):
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        card.add_css_class("card")
        card.add_css_class("aletheia-stat")
        number = label("-", "aletheia-stat-number", wrap=False)
        card.append(number)
        card.append(label(caption, "aletheia-stat-label", wrap=False))
        parent.append(card)
        return number

    def show_overview(self, ov):
        win = self.case.win
        self.title.set_label(clean_text(ov.title, limit=160))
        self._show_summary(ov.summary or {})
        self.subtitle.set_label(f"{win.purpose_label(ov.purpose)} · {fmt_ts(ov.created_at)}")
        self.stat_evidence.set_label(str(ov.evidence_count))
        self.stat_indicators.set_label(str(ov.indicator_count))
        self.head_hash = ov.head_hash or ""
        self.head_row.set_title(f"#{ov.head_seq}" if ov.head_seq is not None else "-")
        self.head_row.set_subtitle(self.head_hash or "-")

    def show_link_count(self, n):
        self.stat_links.set_label(str(n))

    def show_unchecked(self):
        for stale in ("aletheia-badge-ok", "aletheia-badge-mute"):
            self.integrity_badge.remove_css_class(stale)
        self.integrity_badge.add_css_class("aletheia-badge-bad")
        self.integrity_badge.set_label(self.S("badge.unknown"))
        self.integrity_row.set_subtitle(self.S("verify.unknown"))

    def show_integrity(self, view):
        S = self.S
        for row in self._issue_rows:
            self.integrity_group.remove(row)
        self._issue_rows = []
        for stale in ("aletheia-badge-ok", "aletheia-badge-bad", "aletheia-badge-mute"):
            self.integrity_badge.remove_css_class(stale)
        self.integrity_badge.add_css_class("aletheia-badge-ok" if view.ok else "aletheia-badge-bad")
        self.integrity_badge.set_label(S("badge.ok" if view.ok else "badge.bad"))
        if view.ok:
            self.integrity_row.set_subtitle(S("ov.integrity.ok", entries=view.entries_checked, files=view.evidence_checked))
        else:
            self.integrity_row.set_subtitle(S("ov.integrity.bad", n=view.errors + view.warnings))
        for code, detail, severity in view.issues:
            row = plain_row(code, detail, css=("property",))
            row.add_suffix(badge(severity, "bad" if severity == "error" else "warn"))
            self.integrity_group.add(row)
            self._issue_rows.append(row)


class EvidencePage:
    def __init__(self, case):
        self.case, self.S = case, case.S
        S = self.S
        self.items, self.triage = [], {}
        self.current = None
        self._reveal = False
        self.listbox = Gtk.ListBox()
        self.listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.listbox.add_css_class("navigation-sidebar")
        self.listbox.add_css_class("aletheia-sidebar")
        self.listbox.connect("row-selected", self._on_selected)
        side = Gtk.ScrolledWindow()
        side.set_child(self.listbox)
        self.detail = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        set_margins(self.detail, 20, 20, 24, 24)
        self.detail.append(status("folder-documents-symbolic", S("ev.pick"), ""))
        detail_scroller = Gtk.ScrolledWindow()
        detail_scroller.set_child(self.detail)
        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        paned.set_start_child(side)
        paned.set_end_child(detail_scroller)
        paned.set_position(370)
        paned.set_shrink_start_child(False)
        paned.set_resize_start_child(False)
        paned.set_shrink_end_child(False)
        self.stack = Gtk.Stack()
        self.stack.add_named(status("folder-documents-symbolic", S("ev.empty.title"), S("ev.empty.body")), "empty")
        self.stack.add_named(paned, "split")
        self.widget = self.stack

    def show_items(self, items):
        S = self.S
        self.items = list(items)
        clear(self.listbox)
        for ev in self.items:
            row = plain_row(f"{ev.id} · {kind_label(S, ev.kind)}",
                            f"{ev.source} · {humanize_size(ev.size)} · {fmt_ts(ev.collected_at)}")
            short = self.case.service.t("exposure." + ev.exposure).split(" (")[0]
            row.add_suffix(badge(short, EXPOSURE_KIND.get(ev.exposure, "mute")))
            row.evidence = ev
            self.listbox.append(row)
        self.stack.set_visible_child_name("split" if self.items else "empty")

    def show_triage(self, results):
        self.triage = {t.evidence_id: t for t in results}
        self.rerender_detail()

    def select_first(self):
        row = self.listbox.get_first_child()
        if row is not None:
            self.listbox.select_row(row)

    def _on_selected(self, _box, row):
        self.current = getattr(row, "evidence", None) if row is not None else None
        self._reveal = False
        self.rerender_detail()

    def rerender_detail(self):
        ev, S, win = self.current, self.S, self.case.win
        clear(self.detail)
        if ev is None:
            self.detail.append(status("folder-documents-symbolic", S("ev.pick"), ""))
            return
        self.detail.append(label(f"{ev.id} · {kind_label(S, ev.kind)}", "title-2"))
        facts = Adw.PreferencesGroup()
        t = self.case.service.t
        for key, value in (("ev.field.source", ev.source), ("ev.field.method", ev.method),
                           ("ev.field.exposure", t("exposure." + ev.exposure)), ("ev.field.collected", fmt_ts(ev.collected_at)),
                           ("ev.field.size", humanize_size(ev.size)), ("ev.field.media", ev.media_type or "-"),
                           ("ev.field.note", ev.note or "-")):
            facts.add(plain_row(S(key), value, css=("property",)))
        sha = plain_row(S("ev.field.sha"), ev.sha256, css=("property", "aletheia-hash"))
        sha.set_subtitle_selectable(True)
        sha.add_suffix(icon_button("edit-copy-symbolic", S("common.copy"), lambda h=ev.sha256: win.copy(h)))
        facts.add(sha)
        self.detail.append(facts)

        if ev.previewable:
            button = Gtk.Button(label=S("ev.triage"))
            button.set_halign(Gtk.Align.START)
            button.connect("clicked", lambda _b, e=ev: self._run_triage(e))
            self.detail.append(button)
        result = self.triage.get(ev.id)
        if result is not None:
            self.detail.append(self._triage_card(result))

        self.detail.append(label(S("ev.preview"), "heading"))
        if not ev.previewable:
            self.detail.append(label(S("ev.preview.none"), "dim-label"))
        elif win.privacy and not self._reveal:
            self.detail.append(label(S("ev.preview.hidden"), "dim-label"))
            show = Gtk.Button(label=S("common.show"))
            show.set_halign(Gtk.Align.START)
            show.connect("clicked", lambda _b: self._show_preview())
            self.detail.append(show)
        else:
            self._load_preview(ev)

    def _show_preview(self):
        self._reveal = True
        self.rerender_detail()

    def _load_preview(self, ev):
        S = self.S
        holder = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        holder.append(label(S("ev.preview.loading"), "dim-label"))
        self.detail.append(holder)

        def done(preview):
            if self.current is None or self.current.id != ev.id:
                return  # the selection moved on
            clear(holder)
            if preview.state == "big":
                holder.append(label(S("ev.preview.big", size=humanize_size(preview.size)), "dim-label"))
            elif preview.state == "none":
                holder.append(label(S("ev.preview.none"), "dim-label"))
            else:
                view = Gtk.TextView()
                view.set_editable(False)
                view.set_cursor_visible(False)
                view.set_monospace(True)
                view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
                view.add_css_class("aletheia-preview")
                set_margins(view, 12, 12, 14, 14)
                view.get_buffer().set_text(preview.text, -1)
                scroller = Gtk.ScrolledWindow()
                scroller.set_child(view)
                scroller.set_min_content_height(260)
                scroller.add_css_class("card")
                holder.append(scroller)
                if preview.truncated:
                    holder.append(label(S("ev.preview.truncated", n=len(preview.text)), "caption", "dim-label"))

        self.case.win.run_async(lambda: self.case.service.preview(self.case.case_id, ev.id), done, busy=False)

    def _run_triage(self, ev):
        def done(view):
            if view is None:
                self.case.win.toast(self.S("triage.nothing"))
                return
            self.triage[ev.id] = view
            self.rerender_detail()

        self.case.win.run_async(lambda: self.case.service.run_triage(self.case.case_id, ev.id), done)

    def _triage_card(self, view):
        S = self.S
        t = self.case.service.t
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card.add_css_class("aletheia-callout")
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        top.append(label(S("triage.result", level=t("level." + view.level), score=view.score), "heading", wrap=False))
        top.append(badge(t("level." + view.level), LEVEL_KIND.get(view.level, "mute")))
        card.append(top)
        for hit in view.hits:
            card.append(label("• " + hit))
        card.append(label(S("triage.none") if view.level == "none" else S("triage.caveat"), "caption", "dim-label"))
        return card


class IndicatorsPage:
    def __init__(self, case):
        self.case, self.S = case, case.S
        S = self.S
        self.items = []
        self.types = ["all", "url", "domain", "email", "phone", "iban", "wallet", "handle", "ip"]
        self.search = Gtk.SearchEntry()
        self.search.set_placeholder_text(S("ind.search"))
        self.search.set_hexpand(True)
        self.search.connect("search-changed", lambda _s: self.render())
        self.kind = Gtk.DropDown.new_from_strings([S("ind.all")] + [S("type." + t) for t in self.types[1:]])
        self.kind.connect("notify::selected", lambda *_a: self.render())
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        bar.append(self.search)
        bar.append(self.kind)
        self.listbox = Gtk.ListBox()
        self.listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        self.listbox.add_css_class("boxed-list")
        self.note = label("", "caption", "dim-label")
        column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        column.append(bar)
        column.append(self.listbox)
        column.append(self.note)
        self.stack = Gtk.Stack()
        self.stack.add_named(status("system-search-symbolic", S("ind.empty.title"), S("ind.empty.body")), "empty")
        self.stack.add_named(scrolled_clamp(column), "list")
        self.widget = self.stack

    def show_items(self, items):
        self.items = list(items)
        self.stack.set_visible_child_name("list" if self.items else "empty")
        self.render()

    def render(self):
        S, win = self.S, self.case.win
        needle = clean_text(self.search.get_text(), limit=120).lower()
        chosen = self.types[self.kind.get_selected()]
        matches = [i for i in self.items
                   if (chosen == "all" or i.type == chosen) and (not needle or needle in i.shown(win.privacy).lower())]
        clear(self.listbox)
        for item in matches[:MAX_ROWS]:
            shown = item.shown(win.privacy)
            ids = ", ".join(item.evidence_ids[:4]) + (" …" if len(item.evidence_ids) > 4 else "")
            row = plain_row(shown, S("ind.sub", type=S("type." + item.type), confidence=self.case.service.t("confidence." + item.confidence),
                                     n=item.observations, ids=ids), tooltip=shown)
            row.add_suffix(badge(self.case.service.t("confidence." + item.confidence), CONFIDENCE_KIND.get(item.confidence, "mute")))
            if item.type in DEFANGABLE:
                row.add_suffix(icon_button("security-medium-symbolic", S("common.copy_defanged"),
                                           lambda i=item: win.copy(defang(i.shown(win.privacy), i.type))))
            row.add_suffix(icon_button("edit-copy-symbolic", S("common.copy"), lambda i=item: win.copy(i.shown(win.privacy))))
            self.listbox.append(row)
        self.note.set_label(S("ind.capped", shown=MAX_ROWS, total=len(matches)) if len(matches) > MAX_ROWS else "")


class LinksPage:
    def __init__(self, case):
        self.case, self.S = case, case.S
        S = self.S
        self.clusters = []
        self.column = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        callout = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        callout.add_css_class("aletheia-callout")
        callout.append(label(S("links.note")))
        self.column.append(callout)
        self.groups = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        self.column.append(self.groups)
        self.stack = Gtk.Stack()
        self.stack.add_named(status("insert-link-symbolic", S("links.empty.title"), S("links.empty.body")), "empty")
        self.stack.add_named(scrolled_clamp(self.column), "list")
        self.widget = self.stack

    def show_clusters(self, clusters):
        self.clusters = list(clusters)
        self.stack.set_visible_child_name("list" if self.clusters else "empty")
        self.render()

    def render(self):
        S, win = self.S, self.case.win
        t = self.case.service.t
        clear(self.groups)
        for cluster in self.clusters:
            group = Adw.PreferencesGroup()
            expander = plain_expander(S("links.cluster", id=cluster.id),
                                      S("links.cluster.sub", n=len(cluster.evidence_ids), conf=t("confidence." + cluster.confidence),
                                        weak=t("confidence." + cluster.weakest)))
            expander.set_expanded(True)
            expander.add_suffix(badge(t("confidence." + cluster.weakest), CONFIDENCE_KIND.get(cluster.weakest, "mute")))
            for shared in cluster.shared:
                value = shared.shown(win.privacy)
                row = plain_row(value, S("links.shared.sub", type=S("type." + shared.type), confidence=t("confidence." + shared.confidence),
                                         n=shared.evidence_count), tooltip=value)
                row.add_suffix(icon_button("edit-copy-symbolic", S("common.copy"), lambda s=shared: win.copy(s.shown(win.privacy))))
                expander.add_row(row)
            expander.add_row(plain_row(", ".join(cluster.evidence_ids), css=("property",)))
            group.add(expander)
            self.groups.append(group)


class ExportPage:
    def __init__(self, case):
        self.case, self.S = case, case.S
        S = self.S
        self._check_rows = []
        page = Adw.PreferencesPage()
        profile_group = Adw.PreferencesGroup()
        profile_group.set_title(S("exp.profile"))
        self.profile = Adw.ComboRow()
        self.profile.set_use_markup(False)
        self.profile.set_title(S("exp.profile"))
        self.profile.set_model(Gtk.StringList.new([S("exp.profile.handover"), S("exp.profile.publication")]))
        self.profile.set_subtitle(S("exp.profile.handover.sub"))
        self.profile.connect("notify::selected", lambda *_a: self._on_profile())
        profile_group.add(self.profile)
        self.language = Adw.ComboRow()
        self.language.set_use_markup(False)
        self.language.set_title(S("exp.lang"))
        self.language.set_model(Gtk.StringList.new([S("exp.lang.both"), S("exp.lang.el"), S("exp.lang.en")]))
        profile_group.add(self.language)
        page.add(profile_group)

        self.reveal_group = Adw.PreferencesGroup()
        self.reveal_group.set_title(S("exp.reveal"))
        self.reveal_group.set_description(escape_markup(S("exp.reveal.warn")))
        self.reveals = {}
        for kind in PERSONAL_TYPES:
            row = Adw.SwitchRow()
            row.set_use_markup(False)
            row.set_title(S("type." + kind))
            self.reveal_group.add(row)
            self.reveals[kind] = row
        self.reveal_group.set_visible(False)
        page.add(self.reveal_group)

        self.check_group = Adw.PreferencesGroup()
        self.check_group.set_title(S("exp.check"))
        self.check_group.set_description(escape_markup(S("exp.check.sub")))
        self.check_row = plain_row(S("exp.check"), activatable=True, icon="security-high-symbolic")
        self.check_row.add_suffix(Gtk.Image.new_from_icon_name("go-next-symbolic"))
        self.check_row.connect("activated", lambda _r: self.run_check())
        self.check_group.add(self.check_row)
        self.check_group.set_visible(False)
        page.add(self.check_group)

        run_group = Adw.PreferencesGroup()
        run = Gtk.Button(label=S("exp.run"))
        run.add_css_class("suggested-action")
        run.add_css_class("pill")
        run.set_halign(Gtk.Align.CENTER)
        run.connect("clicked", lambda _b: self.export())
        run_group.add(run)
        page.add(run_group)
        self.widget = page

    # -- selections ------------------------------------------------------------------------------------

    def _publication(self):
        return self.profile.get_selected() == 1

    def _revealed(self):
        return {kind for kind, row in self.reveals.items() if row.get_active()} if self._publication() else set()

    def _on_profile(self):
        S = self.S
        publication = self._publication()
        self.profile.set_subtitle(S("exp.profile.publication.sub" if publication else "exp.profile.handover.sub"))
        self.reveal_group.set_visible(publication)
        self.check_group.set_visible(publication)

    # -- privacy check ---------------------------------------------------------------------------------

    def run_check(self):
        cid, service = self.case.case_id, self.case.service
        revealed = self._revealed()
        self.case.win.run_async(lambda: service.publication_leaks(cid, revealed), self._show_check)

    def _show_check(self, leaks):
        S = self.S
        for row in self._check_rows:
            self.check_group.remove(row)
        self._check_rows = []
        summary = plain_row(S("exp.check.leaks", n=len(leaks)) if leaks else S("exp.check.clean"),
                            icon="dialog-warning-symbolic" if leaks else "emblem-ok-symbolic")
        self.check_group.add(summary)
        self._check_rows.append(summary)
        for leak in leaks:
            where = leak.where[0] if leak.where else ""
            row = plain_row(leak.masked, S("exp.where.url", url=where) if where else S("exp.where.other"),
                            css=("property",))
            row.add_suffix(badge(S("type." + leak.type), "bad"))
            self.check_group.add(row)
            self._check_rows.append(row)

    # -- export ----------------------------------------------------------------------------------------

    def export(self):
        if not self._publication():
            self._choose_destination()
            return
        cid, service = self.case.case_id, self.case.service
        revealed = self._revealed()
        self.case.win.run_async(lambda: service.publication_leaks(cid, revealed), self._after_leak_check)

    def _after_leak_check(self, leaks):
        S = self.S
        self._show_check(leaks)
        if not leaks:
            self._choose_destination()
            return
        lines = []
        for leak in leaks:
            lines.append(f"• {S('type.' + leak.type)}: {leak.masked}" + (f" ({S('exp.where.url', url=leak.where[0])})" if leak.where else ""))
        alert(self.case.win, S("exp.leak.heading"), S("exp.leak.body", list="\n".join(lines)),
              [("cancel", S("common.cancel")), ("go", S("exp.leak.go"))], default="cancel", destructive=("go",),
              on_response=lambda response: self._choose_destination() if response == "go" else None)

    def _choose_destination(self):
        profile = "publication" if self._publication() else "handover"
        chooser = Gtk.FileDialog.new()
        chooser.set_title(self.S("exp.save.title"))
        chooser.set_initial_name(self.case.service.suggested_export_name(self.case.case_id, profile))

        def finished(dialog, result):
            try:
                gfile = dialog.save_finish(result)
            except GLib.Error:
                return  # dismissed
            self._run_export(gfile, profile)

        chooser.save(self.case.win, None, finished)

    def _run_export(self, gfile, profile):
        service, cid = self.case.service, self.case.case_id
        lang, revealed = REPORT_LANGS[self.language.get_selected()], self._revealed()

        def work():
            result = service.export_to_temp(cid, profile, lang, revealed)
            try:
                Gio.File.new_for_path(str(result.path)).copy(gfile, Gio.FileCopyFlags.OVERWRITE, None, None, None)
            finally:
                service.discard(result)
            return result, gfile.get_basename() or ""

        def done(outcome):
            result, name = outcome
            self.case.win.toast(self.S("exp.done", name=name))
            if not result.integrity_ok:
                self.case.win.error(self.S("exp.unverified"))
            self.case.refresh()

        self.case.win.run_async(work, done)


# --- application -----------------------------------------------------------------------------------------


def load_css():
    css = resources.files("aletheia.gui").joinpath("style.css").read_text(encoding="utf-8")
    provider = Gtk.CssProvider()
    if hasattr(provider, "load_from_string"):
        provider.load_from_string(css)
    else:  # pragma: no cover - GTK older than 4.12
        provider.load_from_data(css.encode("utf-8"))
    Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


class Application(Adw.Application):
    def __init__(self, service, S, *, self_test=False):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.service, self.S, self.self_test = service, S, self_test
        self.failures = []
        self.main_window = None
        privacy = Gio.SimpleAction.new_stateful("privacy", None, GLib.Variant.new_boolean(False))
        privacy.connect("change-state", self._on_privacy)
        self.add_action(privacy)
        for name, handler in (("aup", lambda *_a: self.main_window.show_aup()), ("about", lambda *_a: self.show_about()),
                              ("quit", lambda *_a: self.quit())):
            action = Gio.SimpleAction.new(name, None)
            action.connect("activate", handler)
            self.add_action(action)
        self.set_accels_for_action("app.quit", ["<Primary>q"])
        self.connect("activate", self._on_activate)

    def _on_privacy(self, action, value):
        action.set_state(value)
        if self.main_window is not None:
            self.main_window.set_privacy(value.get_boolean())

    def _on_activate(self, _app):
        if self.main_window is None:
            load_css()
            self.main_window = MainWindow(self, self.service, self.S)
        self.main_window.present()
        if self.self_test:
            GLib.timeout_add(700, self._self_test_step, iter(self._self_test_steps()))

    def show_about(self):
        about = Adw.AboutDialog.new()
        about.set_application_name(self.S("app.title"))
        about.set_application_icon(APP_ID)
        about.set_version(__version__)
        about.set_developer_name("Aletheia")
        about.set_comments(self.S("app.comments"))
        about.set_license_type(Gtk.License.APACHE_2_0)
        about.set_website(WEBSITE)
        about.present(self.main_window)

    # -- self test (run under xvfb-run in CI, or on your own desktop) ------------------------------------

    def _self_test_steps(self):
        win = self.main_window

        def open_case():
            card = win.cases.cards[0]
            return win.open_case(card)

        yield open_case
        yield lambda: [win.current_case.stack.set_visible_child_name(n) for n in ("evidence", "indicators", "links", "export", "overview")]
        yield lambda: win.current_case.evidence_page.select_first()
        yield lambda: (win.current_case.indicators_page.search.set_text("iban"), win.current_case.indicators_page.render())
        yield lambda: win.set_privacy(True)
        yield lambda: win.set_privacy(False)
        yield lambda: win.current_case.export_page.run_check()
        for opener in (win.show_aup, win.new_case, lambda: win.current_case.add_text(), lambda: win.current_case.capture(),
                       lambda: win.current_case.check_domain()):
            yield (lambda o=opener: o().close())

    def _self_test_step(self, steps):
        if self.main_window._busy:
            return True  # wait for background work
        try:
            step = next(steps)
        except StopIteration:
            self.quit()
            return False
        try:
            step()
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self.failures.append(traceback.format_exc())
        return True


def run(argv):
    parser = argparse.ArgumentParser(prog="aletheia-gui", description="Aletheia Desktop (GTK 4 / libadwaita)")
    parser.add_argument("--home", help="data directory (default: ALETHEIA_HOME or the XDG data directory)")
    parser.add_argument("--lang", choices=["en", "el"], help="interface language (default: from the environment)")
    parser.add_argument("--self-test", action="store_true", help="build every page and dialog once with demo data, then exit")
    ns, rest = parser.parse_known_args(argv)
    if (Adw.get_major_version(), Adw.get_minor_version()) < MIN_ADW:
        sys.stderr.write(f"Aletheia Desktop needs libadwaita {MIN_ADW[0]}.{MIN_ADW[1]} or newer "
                         f"(found {Adw.get_major_version()}.{Adw.get_minor_version()}).\n")
        return 69
    scratch = tempfile.TemporaryDirectory(prefix="aletheia-selftest-") if ns.self_test else None
    try:
        service = Service(scratch.name if scratch else ns.home, lang=ns.lang)
        if scratch:
            service.create_demo_case()
        app = Application(service, Strings(service.lang), self_test=ns.self_test)
        status_code = app.run([sys.argv[0], *rest])
        return 1 if app.failures else status_code
    finally:
        if scratch:
            scratch.cleanup()
