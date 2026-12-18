#!/bin/sh
# Flatpak launcher: the application is copied to /app/lib/aletheia-py (pure Python, no build step).
exec env PYTHONPATH=/app/lib/aletheia-py python3 -m aletheia.gui "$@"
