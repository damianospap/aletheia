"""Explainable scam-signal triage driven by TOML rule packs.

The output is a list of *signals* with human-readable explanations (in English and Greek), a score
and a coarse level. It is not a verdict about any person and has no learned component: every
signal can be traced to a rule and to the text that triggered it.

Greek packs (``lang = "el"``) are matched against *folded* text (no tonos, final sigma as sigma)
using a length-preserving fold, so reported offsets are valid for the original text.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from .domains import analyze_domain, load_brands
from .errors import AletheiaError, PackError
from .indicators.extract import extract_indicators
from .indicators.urls import parse_url, registrable_domain
from .triage_text import normalize

MAX_TRIAGE_CHARS = 8_000_000
MAX_HITS_PER_RULE = 5
_NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


def lint_pattern(pattern: str) -> str | None:
    """Return a reason string if ``pattern`` is risky (catastrophic backtracking), else ``None``."""
    if len(pattern) > 2000:
        return "pattern too long"
    if _NESTED_QUANT.search(pattern):
        return "nested quantifier"
    return None


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: int
    pattern: re.Pattern[str]
    folded: bool
    explain: dict[str, str]


@dataclass(frozen=True)
class Pack:
    id: str
    lang: str
    version: int
    rules: tuple[Rule, ...]


def parse_pack(text: str, origin: str = "<memory>") -> Pack:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise PackError(path=origin, detail=str(exc)) from exc
    meta = data.get("pack")
    if not isinstance(meta, dict) or not isinstance(meta.get("id"), str) or not isinstance(meta.get("lang"), str):
        raise PackError(path=origin, detail="[pack] needs string 'id' and 'lang'")
    rules: list[Rule] = []
    seen: set[str] = set()
    for i, raw in enumerate(data.get("rule", [])):
        where = f"rule #{i + 1}"
        if not isinstance(raw, dict):
            raise PackError(path=origin, detail=f"{where}: not a table")
        rid, cat, weight, pattern = raw.get("id"), raw.get("category"), raw.get("weight"), raw.get("pattern")
        if not (isinstance(rid, str) and isinstance(cat, str) and isinstance(pattern, str)):
            raise PackError(path=origin, detail=f"{where}: 'id', 'category', 'pattern' must be strings")
        if not isinstance(weight, int) or isinstance(weight, bool) or not 1 <= weight <= 5:
            raise PackError(path=origin, detail=f"{rid}: 'weight' must be an integer 1-5")
        if rid in seen:
            raise PackError(path=origin, detail=f"duplicate rule id: {rid}")
        seen.add(rid)
        risk = lint_pattern(pattern)
        if risk:
            raise PackError(path=origin, detail=f"{rid}: {risk}")
        try:
            compiled = re.compile(pattern, re.I | re.U)
        except re.error as exc:
            raise PackError(path=origin, detail=f"{rid}: invalid pattern ({exc})") from exc
        explain = {k[8:]: v for k, v in raw.items() if k.startswith("explain_") and isinstance(v, str)}
        rules.append(Rule(rid, cat, weight, compiled, meta["lang"] == "el", explain))
    version = meta.get("version", 1)
    return Pack(meta["id"], meta["lang"], version if isinstance(version, int) else 1, tuple(rules))


def load_pack_file(path: Path) -> Pack:
    try:
        return parse_pack(Path(path).read_text(encoding="utf-8"), str(path))
    except OSError as exc:
        raise PackError(path=str(path), detail=exc.strerror or str(exc)) from exc


def load_default_packs() -> list[Pack]:
    out = []
    for name in ("en-core.toml", "el-core.toml", "el-latin.toml"):
        text = resources.files("aletheia.packs").joinpath(name).read_text(encoding="utf-8")
        out.append(parse_pack(text, name))
    return out


@dataclass(frozen=True)
class Hit:
    rule_id: str
    category: str
    weight: int
    start: int
    end: int
    snippet: str
    explain: dict[str, str]


@dataclass
class TriageResult:
    level: str  # none | low | medium | high
    score: int
    hits: list[Hit] = field(default_factory=list)
    categories: dict[str, int] = field(default_factory=dict)
    packs: list[str] = field(default_factory=list)
    truncated: bool = False
    assessable: bool = True  # False: too little text to judge either way
    advice: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level, "score": self.score, "categories": self.categories, "packs": self.packs,
            "truncated": self.truncated, "assessable": self.assessable, "advice": self.advice,
            "hits": [{"rule": h.rule_id, "category": h.category, "weight": h.weight, "start": h.start,
                      "end": h.end, "snippet": h.snippet, "explain": h.explain} for h in self.hits],
        }


# A tactic in these groups is dangerous on its own: it never scores below the given level.
_HIGH = {"violence", "extortion", "card_data", "remote_access", "family_impersonation", "invoice_change",
         "credential", "payment", "lookalike_link", "money_request"}
_MEDIUM = {"account_threat", "prize", "investment", "job_scam", "advance_fee", "romance", "secrecy",
           "off_platform", "risky_link", "short_link", "police_threat"}
_PRESSURE = {"urgency", "account_threat", "police_threat", "secrecy"}
_ACTION = {"risky_link", "unverified_link", "short_link", "payment", "credential", "advance_fee", "money_request"}
_ADVICE = {"violence": "violence", "extortion": "extortion", "remote_access": "remote", "credential": "codes",
           "card_data": "codes", "payment": "money", "money_request": "money", "invoice_change": "money",
           "family_impersonation": "family", "lookalike_link": "link", "risky_link": "link", "short_link": "link",
           "unverified_link": "link", "advance_fee": "money", "investment": "money", "job_scam": "money"}
_SAFE_WORDING = re.compile(
    r"never (ask|share|give|request|send)|do not share|don't share|will not ask|won't ask|δεν θα (σασ |σου )?(τον |το )?"
    r"(ζητησ|ζητουσ|ζητηθ)|δεν (σασ )?ζητ\w+ ποτε|μην (τον |το |την )?(δωσετε|μοιραστειτε|κοινοποιησετε|δωσεισ)|ποτε δεν")
_NEGATABLE = {"credential", "card_data", "payment", "money_request", "remote_access"}
_SUSPICIOUS_TLDS = frozenset("top xyz icu click buzz cyou gq tk ml cf ga cam rest monster quest sbs cfd lol zip mov "
                             "support help live shop online site website info work gift".split())
_SHORTENERS = frozenset("bit.ly tinyurl.com t.co goo.gl ow.ly is.gd buff.ly rebrand.ly cutt.ly rb.gy shorturl.at "
                        "s.id tiny.cc lnkd.in".split())
_BARE_SHORT = re.compile(r"(?<![\w./@-])(?:" + "|".join(re.escape(s) for s in sorted(_SHORTENERS)) + r")/[\w-]{3,}", re.I)
_LINK_TEXT = {
    "lookalike_link": {"en": "The link imitates a well-known company's address.",
                       "el": "Ο σύνδεσμος μιμείται τη διεύθυνση γνωστής εταιρείας."},
    "risky_link": {"en": "The link goes to an unusual kind of address often used by scammers.",
                   "el": "Ο σύνδεσμος οδηγεί σε ασυνήθιστη διεύθυνση που χρησιμοποιούν συχνά απατεώνες."},
    "short_link": {"en": "A shortened link hides where it really goes.",
                   "el": "Ο συντομευμένος σύνδεσμος κρύβει πού οδηγεί στην πραγματικότητα."},
    "unverified_link": {"en": "Contains a link that could not be verified.",
                        "el": "Περιέχει σύνδεσμο που δεν μπορεί να επαληθευτεί."},
}


def _official_domains() -> frozenset[str]:
    brands, stoplist = load_brands()
    return frozenset(d for b in brands for d in b.domains) | stoplist


def _link_hits(text: str) -> list[Hit]:
    """Judge links from their address alone. Nothing is opened or looked up."""
    official = _official_domains()
    hits: list[Hit] = []
    for m in _BARE_SHORT.finditer(text):  # SMS links often come without http://
        hits.append(Hit("link.short_link", "short_link", 3, m.start(), m.end(), m.group()[:120], _LINK_TEXT["short_link"]))
    for m in extract_indicators(text):
        if m.type not in ("url", "domain") or len(hits) >= 10:
            continue
        try:
            host = parse_url(m.value).host if m.type == "url" else m.value
            base = registrable_domain(host)
            if base in official and base not in _SHORTENERS:
                continue
            info = analyze_domain(host)
        except (AletheiaError, ValueError):
            host, base, info = m.value, m.value, None
        if base in _SHORTENERS or host in _SHORTENERS:
            kind, weight = "short_link", 3
        elif info is not None and (info.lookalikes or info.mixed_script):
            kind, weight = "lookalike_link", 5
        elif host.rsplit(".", 1)[-1] in _SUSPICIOUS_TLDS or re.fullmatch(r"[\d.]+|\[.*\]", host) or "xn--" in host \
                or host.count("-") >= 2:
            kind, weight = "risky_link", 4
        else:
            kind, weight = "unverified_link", 1
        hits.append(Hit("link." + kind, kind, weight, m.start, m.end, text[m.start:m.end][:120], _LINK_TEXT[kind]))
    return hits


def _level(score: int, categories: set[str]) -> str:
    pressured = categories & _PRESSURE and categories & _ACTION
    if categories & _HIGH or pressured or score >= 7:
        return "high"
    if categories & _MEDIUM or score >= 3:
        return "medium"
    return "low" if score >= 1 else "none"


def triage(text: str, packs: list[Pack] | None = None) -> TriageResult:
    """Look for warning signs. A result of "none" never means a message is safe."""
    packs = load_default_packs() if packs is None else packs
    truncated = len(text) > MAX_TRIAGE_CHARS
    text = text[:MAX_TRIAGE_CHARS]
    plain, where = normalize(text)
    hits: list[Hit] = []
    for pack in packs:
        for rule in pack.rules:
            found = 0
            for m in rule.pattern.finditer(plain):
                if found >= MAX_HITS_PER_RULE:
                    break
                if m.end() == m.start():
                    continue
                if rule.category in _NEGATABLE:
                    left = max(plain.rfind(c, 0, m.start()) for c in ".!;\n") + 1
                    if _SAFE_WORDING.search(plain[max(left, m.start() - 60) : m.end() + 40]):
                        continue
                found += 1
                a, b = where[m.start()], where[m.end() - 1] + 1
                snippet = re.sub(r"\s+", " ", text[a:b]).strip()[:120]
                hits.append(Hit(rule.id, rule.category, rule.weight, a, b, snippet, rule.explain))
    if len(text) <= 100_000:  # link analysis is for messages, not bulk dumps
        hits += _link_hits(text)
    per_rule = {h.rule_id: (h.category, h.weight) for h in hits}
    categories: dict[str, int] = {}
    for category, weight in per_rule.values():  # one tactic counts once, however many rules notice it
        categories[category] = max(categories.get(category, 0), weight)
    categories = dict(sorted(categories.items()))
    score = sum(categories.values())
    level = _level(score, set(categories))
    assessable = bool(hits) or len(plain.split()) >= 4
    advice = sorted({_ADVICE[c] for c in categories if c in _ADVICE})
    if level != "none":
        advice.append("report")
    hits.sort(key=lambda h: (h.start, h.rule_id))
    return TriageResult(level, score, hits, categories, [p.id for p in packs], truncated, assessable, advice)


def verdict_key(result: TriageResult) -> str:
    """Catalogue key of the plain-language verdict."""
    if result.level == "none" and not result.assessable:
        return "verdict.unknown"
    return "verdict." + result.level
