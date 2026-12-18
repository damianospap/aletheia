# Aletheia Desktop (Linux)

A GTK 4 / libadwaita front-end for the same vault the command line uses. It is a visual shell: it can do nothing the
CLI cannot, and the acceptable-use gates are enforced in one place (the core), not re-implemented in the UI.

## Run it

System packages, not pip (the project stays dependency-free):

| Distribution | Install |
| --- | --- |
| Debian / Ubuntu 24.04+ | `sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1` |
| Fedora | `sudo dnf install python3-gobject gtk4 libadwaita` |
| Arch | `sudo pacman -S python-gobject gtk4 libadwaita` |
| Any (sandboxed) | `flatpak-builder --user --install --force-clean build-dir packaging/io.github.damianospap.Aletheia.yml` |

```sh
PYTHONPATH=src python3 -m aletheia.gui            # or the installed `aletheia-gui`
PYTHONPATH=src python3 -m aletheia.gui --lang el  # interface language: en | el (default: from the environment)
```

libadwaita 1.5 or newer is required (the app says so and exits with code 69 otherwise).

**First thing to do on a new machine:** `xvfb-run -a python3 -m aletheia.gui --self-test`. It builds every page and
dialog once with demo data in a scratch directory and exits 0 or 1. The unit tests use a stand-in for the toolkit,
so this is the check that proves the real GTK/libadwaita calls exist. `packaging/ci-gui.yml` runs it in CI.

## How the code is organised

| Module | Role | Needs GTK? |
| --- | --- | --- |
| `gui/safe.py` | make evidence-derived text visible and inert (`clean_text`, `defang`) | no |
| `gui/strings.py` | English / Greek UI strings (parity is tested) | no |
| `gui/service.py` | every action as a plain function returning plain data | no |
| `gui/app.py` | the widgets; the only file that imports the toolkit | yes |

Reads open the case, copy what they need and close it again, in a worker thread. **Writes call `aletheia.cli.main` with
`--json`**, so the AUP gate, `--confirm-active`, robots.txt handling, `--reveal` auditing and the localised errors are the
CLI's own. Audit entries made from the UI carry the actor `<name>/gui`.

## Threat model of the UI

| Risk | What the UI does | Where it is enforced |
| --- | --- | --- |
| Hostile text in widgets: Pango markup, `<a href>` in a label, bidi overrides, control characters | all text goes through `clean_text`; rows are built only by `plain_row`/`plain_expander` (markup off); toasts only by `make_toast`; free text is shown in a `Gtk.TextView` buffer | `tests/test_gui_invariants.py`, smoke tests |
| Click-through to a scam link | links are never clickable: **copy** and **copy defanged** only | invariants (no `LinkButton`, `show_uri`, `UriLauncher`) |
| Remote content, document or image parser bugs | no web view, no image decoding, no thumbnails; non-text evidence shows metadata only | invariants |
| UI bypassing the policy gates | `confirmed=True` is set in one place (after the "Contact this server?" dialog), `accepted_aup=True` in one place (after the policy switch); the dialog shows the exact ASCII URL that will be requested | invariants + smoke tests |
| Publication bundle leaking personal data that sits inside links (`wa.me/…`, `?iban=…`, `t.me/…`) | **privacy check**: builds the publication model and scans it, and every link inside it, for personal values; the export asks again if any are found | `Service.publication_leaks` |
| Export destination and sandbox portals | the bundle is built in a private (0700) cache directory, copied with `Gio.File.copy` to the location the file chooser returned, then deleted; no `--force` anywhere | service tests |
| Shoulder surfing, screen recording | **privacy mode** masks personal indicator values and hides message previews until you ask | smoke tests |
| Locks and threads | no sqlite connection or file lock is ever held by the UI thread | service design |
| Overstating integrity | the badge says what is covered: file hashes and the hash-chained log, not every metadata field | `ov.integrity.scope` |

## Limits you should know about

* **The GTK layer has been exercised only with a stand-in toolkit** until you run `--self-test` on a real desktop.
* Parsing of hostile data happens in the same process as the window. The Flatpak manifest limits the blast radius
  (no home directory, files only through portals); a worker process with Landlock/seccomp is the next step.
* Data at rest is not encrypted. Use full-disk encryption.
* The privacy check works around, but does not fix, the core's behaviour of listing a URL without masking what is
  inside it. The proper fix belongs in `report.build_model`.
* Screen-reader and keyboard behaviour is whatever GTK 4 / libadwaita give by default; it has not been audited.

## Adding it to an existing checkout

```sh
unzip aletheia-gui-overlay.zip -d .        # new files only
patch -p1 < integration.patch              # pyproject.toml (entry point, css) and one allow-list line in tests/test_core.py
PYTHONPATH=src:tests python3 -m unittest discover -s tests
```
