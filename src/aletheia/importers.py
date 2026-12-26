"""Recognise a file, keep the original as evidence, check it and date it. Offline, standard library only."""
from __future__ import annotations

import email
import mimetypes
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from email import policy
from email.utils import parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from .domains import load_brands
from .errors import InputTooLargeError
from .indexing import index_evidence, is_texty
from .indicators.extract import extract_indicators
from .indicators.urls import registrable_domain
from .triage import load_default_packs, triage
from .vault import Case

MAX_BYTES = 30 * 1024 * 1024
MAX_EVENTS = 500
LEVELS = ("none", "low", "medium", "high")
_CHAT = re.compile(r"^\u200e?\[?(\d{1,2})[/.](\d{1,2})[/.](\d{2,4}),? (\d{1,2}):(\d{2})(?::(\d{2}))?"
                   r"[\s\u202f]*([AaPp]\.?[Mm]\.?|π\.μ\.|μ\.μ\.)?\]?(?: -)? ([^:]{1,80}?): (.*)$")
_RUNNABLE = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".msi", ".iso", ".img", ".apk", ".html", ".htm",
             ".lnk", ".ps1", ".jar", ".docm", ".xlsm")


@dataclass
class Imported:
    name: str
    kind: str  # email | whatsapp | instagram | file
    level: str = "none"
    evidence_ids: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)  # catalogue keys under "warn."
    analysed: bool = True  # False: the contents could not be read, so there is no verdict


def detect(path: Path) -> str:
    suffix = path.suffix.lower()
    if path.is_dir():
        return "instagram"
    if suffix == ".zip":
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
        if any("messages/inbox/" in n for n in names):
            return "instagram"
        return "whatsapp" if any(n.lower().endswith(".txt") for n in names) else "file"
    with path.open("rb") as fh:
        head = fh.read(8192).decode("utf-8-sig", "replace")
    if suffix == ".eml" or (re.search(r"(?mi)^From: ", head) and re.search(r"(?mi)^(Subject|Received|Date): ", head)):
        return "email"
    if sum(bool(_CHAT.match(line)) for line in head.splitlines()[:30]) >= 2:
        return "whatsapp"
    return "file"


def _worst(levels: list[str]) -> str:
    return max(levels, key=LEVELS.index, default="none")


def _check(case: Case, evidence_id: str, text: str, packs: list) -> str:
    index_evidence(case, evidence_id)
    result = triage(text, packs)
    case.save_analysis("triage", evidence_id, result.to_dict())
    return result.level


def _event(ts: str, sender: str, text: str, level: str) -> dict[str, Any]:
    found = sorted({f"{x.type}:{x.value}" for x in extract_indicators(text)
                    if not x.derived and str(x.type) in {"iban", "wallet", "phone", "email", "url"}})
    return {"ts": ts, "sender": sender, "snippet": " ".join(text.split())[:200], "indicators": found, "level": level}


class _Html(HTMLParser):
    """Visible text plus (shown text, real address) for every link."""

    def __init__(self) -> None:
        super().__init__()
        self.text: list[str] = []
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._shown: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            self._href, self._shown = dict(attrs).get("href") or "", []
        elif tag in ("br", "p", "div", "tr"):
            self.text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        elif tag == "a" and self._href is not None:
            self.links.append(("".join(self._shown).strip(), self._href))
            if self._href.startswith("http"):
                self.text.append(f" {self._href} ")
            self._href = None

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)
            self._shown.append(data)


def _domain(address: str) -> str:
    host = address.rpartition("@")[2].strip("> ").lower()
    return registrable_domain(host) if host else ""


def _email_warnings(msg, links: list[tuple[str, str]], attachments: list[str]) -> list[str]:
    out = []
    name, address = parseaddr(str(msg.get("From", "")))
    sender = _domain(address)
    reply = _domain(parseaddr(str(msg.get("Reply-To", "")))[1])
    if reply and sender and reply != sender:
        out.append("reply_to")
    brands, _ = load_brands()
    words = re.findall(r"\w+", name.lower())
    # a brand is named either by its name or by the first label of its web address ("elta" for elta.gr)
    if sender and any(sender not in b.domains and set(words) & {b.name.lower(), *(d.split(".")[0] for d in b.domains)}
                      for b in brands):
        out.append("brand_name")
    if re.search(r"\b(spf|dkim|dmarc)=(fail|softfail)", " ".join(map(str, msg.get_all("Authentication-Results", []))), re.I):
        out.append("auth_fail")
    for shown, real in links:
        seen = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", shown.lower())
        target = re.match(r"https?://([^/:?#]+)", real.lower())
        if seen and target and registrable_domain(seen.group(1)) != registrable_domain(target.group(1)):
            out.append("link_mismatch")
            break
    if any(a.lower().endswith(_RUNNABLE) for a in attachments):
        out.append("attachment")
    return out


def _read(path: Path) -> bytes:
    if path.stat().st_size > MAX_BYTES:
        raise InputTooLargeError(limit=MAX_BYTES)
    return path.read_bytes()


def import_email(case: Case, path: Path, packs: list) -> Imported:
    raw = _read(path)
    msg = email.message_from_bytes(raw, policy=policy.default)
    original = case.add_evidence(raw, kind="email", source=path.name, method="manual_import", media_type="message/rfc822")
    html, plain, names, parts = _Html(), [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        data = part.get_payload(decode=True) or b""
        if part.get_filename() or part.get_content_disposition() == "attachment":
            names.append(part.get_filename() or "attachment")
            parts.append((names[-1], data))
        elif part.get_content_type() == "text/plain":
            plain.append(data.decode(part.get_content_charset() or "utf-8", "replace"))
        elif part.get_content_type() == "text/html":
            html.feed(data.decode(part.get_content_charset() or "utf-8", "replace"))
    body = "\n".join(plain).strip() or re.sub(r"\n\s*\n+", "\n", "".join(html.text)).strip()
    headers = "".join(f"{h}: {msg.get(h)}\n" for h in ("From", "Reply-To", "To", "Date", "Subject") if msg.get(h))
    derived = case.add_evidence(f"{headers}\n{body}".encode(), kind="text", source=f"{path.name} (text)",
                                method="derived", media_type="text/plain", meta={"derived_from": [original.id]})
    ids = [original.id, derived.id]
    for name, data in parts[:20]:
        ids.append(case.add_evidence(data, kind="file", source=f"{path.name}: {name}", method="derived",
                                     media_type="application/octet-stream", meta={"derived_from": [original.id]}).id)
    level = _check(case, derived.id, f"{msg.get('Subject', '')}\n{body}", packs)
    warnings = _email_warnings(msg, html.links, names)
    if warnings:
        level = _worst([level, "high" if {"link_mismatch", "brand_name", "attachment"} & set(warnings) else "medium"])
        case.save_analysis("email_checks", derived.id, {"warnings": warnings, "level": level})
    try:
        when = parsedate_to_datetime(str(msg.get("Date"))).isoformat()
    except (TypeError, ValueError):
        when = ""
    if when:
        case.save_analysis("timeline", derived.id, {"thread": path.name, "events": [
            _event(when, str(msg.get("From", "")), f"{msg.get('Subject', '')} {body}", level)]})
    return Imported(path.name, "email", level, ids, warnings)


def parse_chat(text: str) -> list[tuple[str, str, str]]:
    """``(iso_time, sender, message)``. Day comes before month, as in Greek and most European exports."""
    messages: list[list[str]] = []
    for line in text.splitlines():
        m = _CHAT.match(line)
        if m:
            day, month, year, hour, minute, second, half, sender, body = m.groups()
            h = int(hour)
            if half:
                pm = half.lower().startswith("p") or half.startswith("μ")
                h = h % 12 + (12 if pm else 0)
            try:
                if int(month) > 12:
                    day, month = month, day
                when = datetime(int(year) + (2000 if len(year) == 2 else 0), int(month), int(day), h, int(minute),
                                int(second or 0)).isoformat()
            except ValueError:
                when = ""
            messages.append([when, sender.strip("\u200e "), body])
        elif messages:
            messages[-1][2] += "\n" + line
    return [(a, b, c) for a, b, c in messages]


def import_chat(case: Case, path: Path, packs: list) -> Imported:
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as z:
            infos = [i for i in z.infolist() if i.filename.lower().endswith(".txt")]
            info = max(infos, key=lambda i: i.file_size)
            if info.file_size > MAX_BYTES:
                raise InputTooLargeError(limit=MAX_BYTES)
            data = z.read(info)
    else:
        data = _read(path)
    rec = case.add_evidence(data, kind="whatsapp_chat", source=path.name, method="manual_import", media_type="text/plain")
    messages = parse_chat(data.decode("utf-8-sig", "replace"))
    index_evidence(case, rec.id)
    events, levels, worst_result = [], [], None
    for when, sender, body in messages:
        result = triage(body, packs)
        levels.append(result.level)
        if worst_result is None or LEVELS.index(result.level) > LEVELS.index(worst_result.level):
            worst_result = result
        event = _event(when, sender, body, result.level)
        if (event["indicators"] or result.level in ("medium", "high")) and len(events) < MAX_EVENTS:
            events.append(event)
    if worst_result is not None:
        case.save_analysis("triage", rec.id, worst_result.to_dict())
    case.save_analysis("timeline", rec.id, {"thread": path.name, "events": events})
    return Imported(path.name, "whatsapp", _worst(levels), [rec.id])


def import_file(case: Case, path: Path, packs: list | None = None) -> Imported:
    """Import one email, chat or ordinary file. Instagram exports are handled by the caller."""
    packs = packs or load_default_packs()
    kind = detect(path)
    if kind == "email":
        return import_email(case, path, packs)
    if kind == "whatsapp":
        return import_chat(case, path, packs)
    rec = case.add_evidence_file(path, kind="file", source=path.name, method="manual_import",
                                 media_type=mimetypes.guess_type(path.name)[0] or "application/octet-stream")
    level = "none"
    readable = is_texty(rec.media_type, rec.kind) and rec.size <= MAX_BYTES
    if readable:
        level = _check(case, rec.id, path.read_text(encoding="utf-8", errors="replace"), packs)
    return Imported(path.name, "file", level, [rec.id], analysed=readable)
