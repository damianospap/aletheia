"""A matching copy of a message that reads through common disguises. The original is never changed."""
from __future__ import annotations

import re
import unicodedata

# Letters that look alike across alphabets, used only inside words that mix alphabets.
_TO_LATIN = str.maketrans("αοερικνυτхасеорхуіѕјԁ", "aoepikvutxaceopxyisjd")
_TO_GREEK = str.maketrans("aoeiknvuxpyбc", "αοεικνυυχρυβc")
_LEET = str.maketrans("013457@$", "oieastas")
_WORD = re.compile(r"[^\s.,;:!?()\"'«»]+")
_SPACED = re.compile(r"(?<!\S)(?:[^\W\d_] ){2,}[^\W\d_](?!\S)")
_CACHE: dict[str, str] = {}


def _char(c: str) -> str:
    out = _CACHE.get(c)
    if out is None:
        if unicodedata.category(c) in ("Cf", "Mn"):  # zero-width, bidi controls, soft hyphen, accents
            out = ""
        else:
            out = "".join(x for x in unicodedata.normalize("NFKD", c).lower()
                          if unicodedata.category(x) not in ("Cf", "Mn")).replace("ς", "σ")
        _CACHE[c] = out
    return out


def _fix_word(word: str) -> str:
    latin = sum("a" <= c <= "z" for c in word)
    greek = sum("α" <= c <= "ω" for c in word)
    other = sum("\u0400" <= c <= "\u04ff" for c in word)
    if greek and (latin or other) and greek >= latin:
        word = word.translate(_TO_GREEK)
    elif (greek or other) and latin:
        word = word.translate(_TO_LATIN)
    if latin >= 2 and re.search(r"[a-z][013457@$]", word) and "@" not in word.rstrip("@")[1:][-6:] and "." not in word:
        word = word.translate(_LEET)
    return word


def normalize(text: str) -> tuple[str, list[int]]:
    """Return ``(matching_text, positions)`` where ``positions[i]`` is the source index of character ``i``."""
    chars: list[str] = []
    where: list[int] = []
    for i, c in enumerate(text):
        for x in _char(c):
            if x.isspace():
                if x == "\n" and chars and chars[-1] == "-":  # a word split across lines
                    chars.pop()
                    where.pop()
                    continue
                x = " "
            chars.append(x)
            where.append(i)
    plain = "".join(chars)
    plain = _WORD.sub(lambda m: _fix_word(m.group()), plain)
    drop: set[int] = set()
    for m in _SPACED.finditer(plain):
        drop.update(k for k in range(m.start(), m.end()) if plain[k] == " ")
    # collapse runs of spaces last: two spaces are what separate words written letter by letter
    keep = [k for k in range(len(plain)) if k not in drop and not (plain[k] == " " and k and plain[k - 1] == " ")]
    return "".join(plain[k] for k in keep), [where[k] for k in keep]
