"""Display-safety helpers for the desktop UI (pure stdlib, so they can be tested without GTK).

Everything that originates in evidence -- message text, sender names, URLs, file names, registrar names -- is
hostile input. Before it reaches a widget it goes through these helpers, which make it *visible and inert*:
control and direction-override characters become visible markers, long values are truncated, and links are
never made clickable (the UI offers *copy* and *defang*, never *open*).
"""
from __future__ import annotations

import re
import unicodedata

__all__ = ["clean_text", "defang", "escape_markup", "humanize_size", "fmt_ts", "short_hash"]

_JOINERS = frozenset("\u200c\u200d")  # legitimate inside emoji sequences and several scripts
_SPACE_LIKE = frozenset("\r\n\t\x0b\x0c\x85\u2028\u2029")
_MARKER = "\u27e6U+{:04X}\u27e7"  # ⟦U+202E⟧


def clean_text(value: object, *, limit: int = 400, multiline: bool = False, allow_joiners: bool = False) -> str:
    """Return ``value`` as text that is safe to show in a plain-text widget.

    Control characters, direction overrides/isolates (U+202A-202E, U+2066-2069), zero-width and other format
    characters become visible ``⟦U+XXXX⟧`` markers so they cannot spoof or hide text. ``limit=0`` disables truncation.
    """
    raw = str(value)
    if multiline:
        raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    for ch in raw:
        if ch == "\n" and multiline:
            out.append("\n")
        elif ch in _SPACE_LIKE:
            out.append(" ")
        elif allow_joiners and ch in _JOINERS:
            out.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            out.append(_MARKER.format(ord(ch)))
        else:
            out.append(ch)
    text = "".join(out)
    if multiline:
        text = re.sub(r"\n{3,}", "\n\n", text)
    if limit and len(text) > limit:
        text = text[: max(0, limit - 1)].rstrip() + "\u2026"
    return text


def defang(value: str, kind: str = "") -> str:
    """Make an indicator inert for pasting into chats or documents: ``hxxps://evil[.]example/path``."""
    text = clean_text(value, limit=0)
    k = (kind or "").lower()
    scheme, sep, rest = text.partition("://")
    if sep:
        m = re.match(r"([^/?#]*)(.*)", rest, flags=re.S)
        host, tail = (m.group(1), m.group(2)) if m else (rest, "")
        scheme = re.sub(r"(?i)^http", "hxxp", scheme)
        return f"{scheme}://{host.replace('.', '[.]')}{tail}"
    if k in ("domain", "ip"):
        return text.replace(".", "[.]")
    if k == "email":
        local, at, domain = text.partition("@")
        return f"{local}[@]{domain.replace('.', '[.]')}" if at else text
    return text


def escape_markup(text: str, *, attribute: bool = False) -> str:
    """Escape ``text`` for the few widgets that interpret Pango markup (``&``, ``<``, ``>``; quotes too inside attributes)."""
    out = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return out.replace('"', "&quot;").replace("'", "&#39;") if attribute else out


def humanize_size(n: int) -> str:
    size, units = float(max(0, int(n))), ("B", "KB", "MB", "GB", "TB")
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{int(n)} B"  # pragma: no cover - loop always returns


def fmt_ts(iso: str | None) -> str:
    """``2026-12-16T19:50:17.123456Z`` -> ``2026-12-16 19:50 UTC`` (anything unexpected is shown cleaned, as is)."""
    if not iso:
        return "-"
    m = re.match(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})", iso)
    return f"{m.group(1)} {m.group(2)} UTC" if m else clean_text(iso, limit=40)


def short_hash(value: str, n: int = 12) -> str:
    return value if len(value) <= n else value[:n] + "\u2026"
