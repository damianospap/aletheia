"""A tiny stand-in for PyGObject (Gtk / Adw / Gio / GLib / ...) so the logic in ``aletheia.gui.app`` can run
without a display or the toolkit.

What it can do: build every page and dialog with real data from the real service, let tests find widgets,
set their values, emit their signals and read back what the app put on them -- which catches typos, wrong
arguments to our own helpers and to the service, and exceptions inside callbacks.

What it cannot do: tell whether a *real* GTK/libadwaita API name exists. ``python -m aletheia.gui --self-test``
(under xvfb-run, with the toolkit installed) covers that.
"""
from __future__ import annotations

import queue
import shutil
import sys
import threading
import time
import types

CREATED: list["FakeWidget"] = []
IDLE: "queue.Queue[tuple]" = queue.Queue()


class FakeGError(Exception):
    """Stands in for ``GLib.Error`` (what a dismissed file dialog raises)."""


class Enum:
    def __init__(self, name):
        self._name = name

    def __getattr__(self, attr):
        if attr.startswith("__"):
            raise AttributeError(attr)
        return f"{self._name}.{attr}"


class FakeWidget:
    _kind = "Fake"
    _defaults = {"text": "", "active": False, "selected": 0, "sensitive": True, "visible": True}

    def __init__(self, *args, **kwargs):
        self._props = dict(kwargs)
        self._args = args
        self._children: list[FakeWidget] = []
        self._parent = None
        self._signals: dict[str, list] = {}
        self._calls: list[tuple] = []
        CREATED.append(self)

    # -- construction helpers (``Gtk.Image.new_from_icon_name`` and friends) ---------------------------
    @classmethod
    def new(cls, *args, **kwargs):
        return cls(*args, **kwargs)

    new_from_icon_name = new_from_strings = new

    # -- signals -----------------------------------------------------------------------------------------
    def connect(self, signal, callback, *extra):
        self._signals.setdefault(signal, []).append((callback, extra))
        return len(self._signals[signal])

    def emit(self, signal, *args):
        for callback, extra in list(self._signals.get(signal, [])):
            callback(self, *args, *extra)

    # -- containers --------------------------------------------------------------------------------------
    def append(self, child):
        child._parent = self
        self._children.append(child)

    add = add_row = add_top_bar = add_bottom_bar = add_suffix = add_prefix = pack_start = pack_end = prepend = append

    def add_named(self, child, name):
        self.append(child)
        self._props.setdefault("named", {})[name] = child

    def remove(self, child):
        self._children.remove(child)
        child._parent = None

    def get_first_child(self):
        return self._children[0] if self._children else None

    def get_next_sibling(self):
        parent = self._parent
        if parent is None:
            return None
        i = parent._children.index(self)
        return parent._children[i + 1] if i + 1 < len(parent._children) else None

    def select_row(self, row):
        self._props["selected_row"] = row
        self.emit("row-selected", row)

    # -- specific behaviours -----------------------------------------------------------------------------
    def get_buffer(self):
        return self._props.setdefault("buffer", FakeBuffer())

    def get_clipboard(self):
        return self._props.setdefault("clipboard", FakeClipboard())

    def add_toast(self, toast):
        self._props.setdefault("toasts", []).append(toast)

    def close(self):
        self._props["closed"] = True
        return True

    def present(self, *args):
        self._props["presented"] = True

    def add_response(self, response_id, text):
        self._props.setdefault("responses", []).append((response_id, text))

    def pop(self):
        return None

    def push(self, page):
        self._props.setdefault("stack", []).append(page)

    # -- generic property access -------------------------------------------------------------------------
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        if name.startswith("set_"):
            key = name[4:]

            def setter(*args, **kwargs):
                self._props[key] = args[0] if args else None

            return setter
        if name.startswith("get_"):
            key = name[4:]

            def getter(*args, **kwargs):
                if key in self._props:
                    return self._props[key]
                return self._defaults.get(key)

            return getter
        if name.startswith(("insert_", "pack_", "add_", "remove_", "start", "stop", "show", "hide", "grab", "set")):
            def noop(*args, **kwargs):
                self._calls.append((name, args))

            return noop
        raise AttributeError(name)


class FakeMenu(FakeWidget):
    """``Gio.Menu``: ``append(label, action)`` is an item, not a child widget."""

    def append(self, label, action=None):
        self._props.setdefault("items", []).append((label, action))

    def append_section(self, label, menu):
        self._props.setdefault("sections", []).append(menu)


class FakeBuffer:
    def __init__(self):
        self.text = ""
        self.signals = {}

    def set_text(self, text, length=-1):
        self.text = text
        for cb in self.signals.get("changed", []):
            cb(self)

    def get_text(self, start=None, end=None, include_hidden=False):
        return self.text

    def get_start_iter(self):
        return 0

    def get_end_iter(self):
        return len(self.text)

    def get_char_count(self):
        return len(self.text)

    def connect(self, signal, callback, *extra):
        self.signals.setdefault(signal, []).append(callback)


class FakeClipboard:
    def __init__(self):
        self.content = None

    def set_content(self, provider):
        self.content = provider


class FakeValue:
    def init(self, _type):
        pass

    def set_string(self, text):
        self.text = text


class FakeProvider:
    def __init__(self, value=None):
        self.value = value

    @classmethod
    def new_for_value(cls, value):
        return cls(value)


class FakeCss(FakeWidget):
    def load_from_string(self, css):
        self._props["css"] = css


class FakeGFile:
    def __init__(self, path):
        self.path = str(path)

    @classmethod
    def new_for_path(cls, path):
        return cls(path)

    def get_path(self):
        return self.path

    def get_basename(self):
        return self.path.rsplit("/", 1)[-1]

    def copy(self, destination, flags, cancellable, progress, data):
        shutil.copyfile(self.path, destination.path)


class FakeFileDialog(FakeWidget):
    """``open``/``save`` remember the callback; a test finishes the dialog with ``choose(path)``."""

    def open(self, parent, cancellable, callback):
        self._props["callback"] = callback

    save = select_folder = open

    def choose(self, path):
        self._props["chosen"] = path
        self._props["callback"](self, "result")

    def dismiss(self):
        self._props["chosen"] = None
        self._props["callback"](self, "result")

    def open_finish(self, _result):
        if self._props.get("chosen") is None:
            raise FakeGError("dismissed")
        return FakeGFile(self._props["chosen"])

    save_finish = open_finish


class FakeApplication(FakeWidget):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.quit_called = False

    def run(self, argv):
        return 0

    def quit(self):
        self.quit_called = True


class FakeVariant:
    def __init__(self, value):
        self.value = value

    @classmethod
    def new_boolean(cls, value):
        return cls(value)

    def get_boolean(self):
        return self.value


class FakeAction(FakeWidget):
    @classmethod
    def new_stateful(cls, name, ptype, state):
        return cls(name, state=state)

    def set_state(self, value):
        self._props["state"] = value


def _namespace(module, names, base=FakeWidget):
    ns = types.SimpleNamespace()
    for name in names:
        setattr(ns, name, type(name, (base,), {"_kind": f"{module}.{name}"}))
    return ns


def install():
    """Put fake ``gi`` / ``gi.repository`` modules into ``sys.modules`` and return the namespaces."""
    adw = _namespace("Adw", [
        "ApplicationWindow", "NavigationPage", "NavigationView", "ToastOverlay", "ToolbarView", "HeaderBar", "WindowTitle",
        "StatusPage", "Clamp", "PreferencesGroup", "PreferencesPage", "ActionRow", "ExpanderRow", "EntryRow", "SwitchRow",
        "ComboRow", "Dialog", "AlertDialog", "Banner", "Avatar", "ViewStack", "ViewSwitcher", "ButtonContent", "AboutDialog",
        "Toast"])
    adw.Application = type("Application", (FakeApplication,), {"_kind": "Adw.Application"})
    adw.get_major_version = lambda: 1
    adw.get_minor_version = lambda: 6
    adw.ViewSwitcherPolicy = Enum("Adw.ViewSwitcherPolicy")
    adw.ResponseAppearance = Enum("Adw.ResponseAppearance")

    gtk = _namespace("Gtk", [
        "Box", "Label", "Button", "MenuButton", "ListBox", "ScrolledWindow", "SearchEntry", "DropDown", "StringList", "TextView",
        "Paned", "Stack", "Image", "Spinner"])
    gtk.FileDialog = type("FileDialog", (FakeFileDialog,), {"_kind": "Gtk.FileDialog"})
    gtk.CssProvider = type("CssProvider", (FakeCss,), {"_kind": "Gtk.CssProvider"})
    for name in ("Orientation", "Align", "SelectionMode", "WrapMode", "License"):
        setattr(gtk, name, Enum(f"Gtk.{name}"))
    gtk.STYLE_PROVIDER_PRIORITY_APPLICATION = 600
    gtk.StyleContext = types.SimpleNamespace(add_provider_for_display=lambda *a: None)
    gtk.DropTarget = types.SimpleNamespace(new=lambda *a: FakeWidget())

    gio = types.SimpleNamespace(
        Menu=type("Menu", (FakeMenu,), {"_kind": "Gio.Menu"}),
        SimpleAction=type("SimpleAction", (FakeAction,), {"_kind": "Gio.SimpleAction"}),
        SimpleActionGroup=type("SimpleActionGroup", (FakeWidget,), {"_kind": "Gio.SimpleActionGroup"}),
        File=FakeGFile,
        FileCopyFlags=Enum("Gio.FileCopyFlags"),
        ApplicationFlags=Enum("Gio.ApplicationFlags"))
    glib = types.SimpleNamespace(
        idle_add=lambda fn, *args: IDLE.put((fn, args)),
        timeout_add=lambda ms, fn, *args: IDLE.put((fn, args)),
        Variant=FakeVariant, Error=FakeGError)
    gobject = types.SimpleNamespace(Value=FakeValue, TYPE_STRING="string")
    gdk = types.SimpleNamespace(ContentProvider=FakeProvider, FileList="file-list", DragAction=types.SimpleNamespace(COPY=1), Display=types.SimpleNamespace(get_default=lambda: object()))
    pango = types.SimpleNamespace(WrapMode=Enum("Pango.WrapMode"), EllipsizeMode=Enum("Pango.EllipsizeMode"))

    repository = types.ModuleType("gi.repository")
    for name, value in (("Adw", adw), ("Gtk", gtk), ("Gio", gio), ("GLib", glib), ("GObject", gobject), ("Gdk", gdk), ("Pango", pango)):
        setattr(repository, name, value)
    gi = types.ModuleType("gi")
    gi.require_version = lambda *args: None
    gi.repository = repository
    sys.modules["gi"] = gi
    sys.modules["gi.repository"] = repository
    return repository


def find(kind, **props):
    """The most recently created widget of ``kind`` (e.g. ``"Gtk.Button"``) whose properties match."""
    for widget in reversed(CREATED):
        if widget._kind == kind and all(widget._props.get(k) == v for k, v in props.items()):
            return widget
    raise LookupError(f"no {kind} with {props}")


def find_all(kind, since=0):
    return [w for w in CREATED[since:] if w._kind == kind]


def pump(window=None, *, quiet=0.1, timeout=20.0):
    """Run queued idle callbacks (what GLib's main loop would) until background work has finished."""
    deadline, quiet_since = time.monotonic() + timeout, None
    base = threading.active_count()
    while time.monotonic() < deadline:
        try:
            fn, args = IDLE.get(timeout=0.05)
        except queue.Empty:
            working = threading.active_count() > base or (window is not None and getattr(window, "_busy", 0))
            quiet_since = None if working else (quiet_since or time.monotonic())
            if quiet_since and time.monotonic() - quiet_since >= quiet:
                return
            continue
        quiet_since = None
        fn(*args)
    raise TimeoutError("background work did not finish")
