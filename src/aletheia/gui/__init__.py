"""Aletheia Desktop: a GTK 4 / libadwaita front-end for Linux.

Layout
    safe.py     display-safety helpers (pure stdlib)
    strings.py  English / Greek UI strings (pure stdlib)
    service.py  everything the UI does, as plain functions returning plain data (pure stdlib, fully tested);
                writes go through the same ``aletheia.cli.main`` entry point as the command line, so the
                policy gates (AUP, active-contact confirmation, robots.txt, reveal auditing) exist in one place only
    app.py      the GTK widgets; the only module that imports the toolkit

See docs/GUI.md for the threat model of the desktop UI.
"""
