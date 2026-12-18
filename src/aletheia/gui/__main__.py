"""``python -m aletheia.gui`` / ``aletheia-gui``: start the desktop UI (Linux, GTK 4 + libadwaita >= 1.5)."""
from __future__ import annotations

import sys

INSTALL_HELP = """Aletheia Desktop needs GTK 4, libadwaita 1.5+ and the Python bindings (PyGObject).
These are system packages, not pip packages:

  Debian / Ubuntu 24.04+ :  sudo apt install python3-gi gir1.2-gtk-4.0 gir1.2-adw-1
  Fedora                 :  sudo dnf install python3-gobject gtk4 libadwaita
  Arch                   :  sudo pacman -S python-gobject gtk4 libadwaita
  Flatpak (any distro)   :  see packaging/io.github.damianospap.Aletheia.yml

Details: {error}
"""


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        from .app import run
    except (ImportError, ValueError) as exc:  # missing bindings or typelibs
        sys.stderr.write(INSTALL_HELP.format(error=exc))
        return 69
    return int(run(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
