"""Everything the desktop UI does, as plain functions returning plain data (pure stdlib, no toolkit).

Design rules
* Reads open the case, copy what they need into frozen dataclasses and close it again, so no sqlite connection
  or file lock is ever held by the UI thread and every call is safe to run in a worker thread.
* Writes go through ``aletheia.cli.main`` with ``--json``: the UI can therefore never do something the command
  line cannot, and the policy gates (AUP acceptance, ``--confirm-active``, robots.txt, ``--reveal`` auditing,
  localised errors, exit codes) live in exactly one place.
* Audit entries made from the UI carry the actor ``<name>/gui`` so a later reader can tell them apart.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from .. import AUP_VERSION, cli
from ..correlate import correlate
from ..errors import AletheiaError, ValidationError
from ..fsutil import ensure_private_dir
from ..http import HttpClient
from ..i18n import Translator, detect_lang
from ..importers import LEVELS
from ..triage import triage, verdict_key
from ..indexing import is_texty
from ..indicators import accounts as _accounts
from ..indicators import iban as _iban
from ..indicators import phones as _phones
from ..models import Confidence, IndicatorType
from ..platform_info import resolve_home
from ..policy import AUP_KEYS, ReportProfile, mask_value
from ..report import build_model, model_json
from ..textnorm import decode_text
from ..vault import Case, Vault, utc_now
from .safe import clean_text
from .strings import normalize

PERSONAL = frozenset(t.value for t in (IndicatorType.EMAIL, IndicatorType.PHONE, IndicatorType.IBAN, IndicatorType.HANDLE))
PREVIEW_MAX_BYTES = 5_000_000
PREVIEW_MAX_CHARS = 20_000
_URL_SAFE = "/%:@!$&'()*+,;=-._~"


# --- view models -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class CaseCard:
    case_id: str
    title: str
    purpose: str
    created_at: str
    evidence_count: int


@dataclass(frozen=True)
class IntegrityView:
    ok: bool
    errors: int
    warnings: int
    issues: tuple[tuple[str, str, str], ...]  # (code, detail, severity)
    entries_checked: int
    evidence_checked: int


@dataclass(frozen=True)
class Overview:
    case_id: str
    title: str
    purpose: str
    created_at: str
    evidence_count: int
    indicator_count: int
    head_seq: int | None
    head_hash: str | None
    summary: dict[str, Any] | None = None


@dataclass(frozen=True)
class EvidenceView:
    id: str
    kind: str
    source: str
    method: str
    exposure: str
    collected_at: str
    size: int
    sha256: str
    media_type: str | None
    note: str | None
    previewable: bool


@dataclass(frozen=True)
class Preview:
    state: str  # text | none | big
    text: str = ""
    truncated: bool = False
    size: int = 0
    encoding: str = ""
    lossy: bool = False


@dataclass(frozen=True)
class IndicatorView:
    type: str
    value: str
    confidence: str
    observations: int
    evidence_ids: tuple[str, ...]
    personal: bool

    def shown(self, privacy: bool) -> str:
        return mask_value(self.type, self.value) if (privacy and self.personal) else self.value


@dataclass(frozen=True)
class SharedView:
    type: str
    value: str
    confidence: str
    evidence_count: int
    personal: bool

    def shown(self, privacy: bool) -> str:
        return mask_value(self.type, self.value) if (privacy and self.personal) else self.value


@dataclass(frozen=True)
class ClusterView:
    id: int
    confidence: str  # by indicator type (what the core reports)
    weakest: str  # lowest confidence among the shared indicators
    evidence_ids: tuple[str, ...]
    shared: tuple[SharedView, ...]


@dataclass(frozen=True)
class TriageView:
    evidence_id: str | None
    level: str
    score: int
    hits: tuple[str, ...]
    created_at: str = ""


@dataclass(frozen=True)
class Leak:
    type: str
    masked: str
    where: tuple[str, ...]  # URL indicators that contain the raw value (empty: found elsewhere)


@dataclass(frozen=True)
class ExportResult:
    path: Path
    tmpdir: Path
    files: int
    integrity_ok: bool
    audit_head: str | None


@dataclass(frozen=True)
class CliResult:
    rc: int
    data: dict[str, Any]
    out: str
    err: str


class ServiceError(Exception):
    """A command refused or failed; ``str(exc)`` is already localised and safe to show."""

    def __init__(self, message: str, *, code: str = "E_UNKNOWN", exit_code: int = 1) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


# --- pure helpers ----------------------------------------------------------------------------------


def ascii_url(url: str) -> str:
    """Return ``url`` in the ASCII form that goes on the wire (IDNA host, percent-encoded path and query).

    Scam pages often carry Greek text in the path; the core HTTP client expects an already-encoded request line.
    The fragment is dropped because it is never sent. Anything that is not a plain http(s) URL is returned
    untouched so the core can refuse it with its own, localised error.
    """
    text = url.strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return text
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return text
    try:
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        return text
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass  # keep the original; the core will report what is wrong
    if ":" in host:
        host = f"[{host}]"
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = (f"{userinfo}@" if userinfo else "") + host + port
    return urlunsplit((parts.scheme, netloc, quote(parts.path, safe=_URL_SAFE),
                       quote(parts.query, safe=_URL_SAFE + "?"), ""))


def _parse_json_object(text: str) -> dict[str, Any]:
    """Return the JSON object a command printed (some commands print a warning line first)."""
    for m in re.finditer(r"(?m)^\{", text):
        try:
            value = json.loads(text[m.start():])
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    return {}


def _parse_error(err_text: str, rc: int) -> ServiceError:
    for line in reversed(err_text.strip().splitlines()):
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
            e = obj["error"]
            return ServiceError(clean_text(e.get("message", ""), limit=600), code=str(e.get("code", "E_UNKNOWN")), exit_code=rc)
    m = re.search(r"\[(E_[A-Z_]+)\]:\s*(.*)", err_text)
    if m:
        return ServiceError(clean_text(m.group(2), limit=600), code=m.group(1), exit_code=rc)
    return ServiceError(clean_text(err_text.strip() or f"exit code {rc}", limit=600), exit_code=rc)


def _flag(name: str, value: str) -> str:
    """``--name=value``: the only form in which a value that starts with '-' cannot be mistaken for a flag."""
    return f"--{name}={value}"


def _positional(value: str, *, what: str = "value") -> str:
    text = str(value).strip()
    if not text or text.startswith("-"):
        raise ServiceError(f"Invalid {what}: {clean_text(text, limit=80)!r}", code="E_VALIDATION", exit_code=3)
    return text


def _contains_personal(itype: str, value: str, text: str) -> bool:
    """Does the raw personal ``value`` appear in ``text`` (in the shapes it takes inside links and reports)?"""
    if itype == "phone":
        digits = re.sub(r"\D", "", value)
        candidates = {digits}
        if digits.startswith("30") and len(digits) == 12:
            candidates.add(digits[2:])
        flat = re.sub(r"[\s().-]", "", text)
        return any(len(c) >= 9 and c in flat for c in candidates)
    if itype == "iban":
        flat = re.sub(r"\s", "", text.replace("%20", "")).upper()
        return value.upper() in flat
    if itype == "email":
        low, v = text.lower(), value.lower()
        return v in low or v.replace("@", "%40") in low
    if itype == "handle":
        name = value.split(":", 1)[-1].lower()
        return len(name) >= 3 and re.search(rf"(?<=[/@=?&]){re.escape(name)}(?![a-z0-9_])", text.lower()) is not None
    return False


def _personal_inside(text: str) -> list[tuple[str, str]]:
    """Personal values (type, canonical value) that sit inside ``text``, found with the strict per-type finders.

    The extractor lets a URL swallow anything inside it, so an IBAN or email in a query string is never listed
    as an indicator of its own; this looks for those directly.
    """
    plain = unquote(text)
    found: list[tuple[str, str]] = [("iban", info.iban) for _s, _e, info in _iban.find_ibans(plain)]
    for _s, _e, raw in _accounts.find_emails(plain):
        try:
            found.append(("email", _accounts.parse_email(raw).address))
        except ValidationError:
            continue
    for _s, _e, raw in _phones.find_phones(plain):
        try:
            info = _phones.normalize_phone(raw, "GR")
            if info is not None:
                found.append(("phone", info.e164))
        except ValidationError:
            continue
    return found


# --- the service -----------------------------------------------------------------------------------


class Service:
    def __init__(self, home: str | Path | None = None, *, lang: str | None = None, env: Mapping[str, str] | None = None,
                 client_factory: Callable[[], HttpClient] | None = None, now: Callable[[], Any] = utc_now) -> None:
        self._env: dict[str, str] = dict(os.environ if env is None else env)
        self.home = Path(resolve_home(str(home) if home else None, self._env)).expanduser().resolve()
        self.lang = normalize(lang or detect_lang(None, self._env))
        self.t = Translator("el" if self.lang == "el" else "en-US")
        base = self._env.get("ALETHEIA_ACTOR") or "operator"
        self.actor = base if base.endswith("/gui") else f"{base}/gui"
        self._client_factory = client_factory
        self._now = now

    # -- plumbing ------------------------------------------------------------------------------

    def vault(self) -> Vault:
        return Vault(self.home, clock=self._now, actor=self.actor)

    def _open(self, case_id: str) -> Case:
        return self.vault().open_case(case_id)

    def cache_dir(self) -> Path:
        base = Path(self._env.get("XDG_CACHE_HOME") or Path.home() / ".cache")
        return ensure_private_dir(base / "aletheia")

    def describe_error(self, exc: BaseException) -> str:
        """A message that is safe to show: localised for known errors, class name only for unexpected ones."""
        if isinstance(exc, ServiceError):
            return str(exc)
        if isinstance(exc, AletheiaError):
            return clean_text(exc.localized(self.t), limit=600)
        return clean_text(f"{self.t('error.internal', kind=exc.__class__.__name__)}", limit=300)

    def _run(self, *argv: str, stdin_text: str = "", accept: tuple[int, ...] = (0,)) -> CliResult:
        out, err = io.StringIO(), io.StringIO()
        env = dict(self._env)
        env["ALETHEIA_ACTOR"] = self.actor
        rc = cli.main(["--home", str(self.home), "--lang", self.lang, "--json", *argv], stdin=io.StringIO(stdin_text),
                      stdout=out, stderr=err, env=env, client_factory=self._client_factory)
        if rc not in accept:
            raise _parse_error(err.getvalue(), rc)
        return CliResult(rc, _parse_json_object(out.getvalue()), out.getvalue(), err.getvalue())

    # -- policy text -----------------------------------------------------------------------------

    def aup_items(self) -> list[str]:
        return [self.t(k) for k in AUP_KEYS]

    @property
    def aup_version(self) -> str:
        return AUP_VERSION

    # -- reads -----------------------------------------------------------------------------------

    def list_cases(self) -> list[CaseCard]:
        cards = [CaseCard(c.case_id, c.title, c.purpose, c.created_at, c.evidence_count) for c in self.vault().list_cases()]
        return sorted(cards, key=lambda c: c.created_at, reverse=True)

    def overview(self, case_id: str) -> Overview:
        with self._open(case_id) as case:
            meta = case.meta()
            head = case.anchor()
            return Overview(case_id, meta.get("title", ""), meta.get("purpose", ""), meta.get("created_at", ""),
                            len(case.list_evidence()), len(case.list_indicators()),
                            head["seq"] if head else None, head["entry_hash"] if head else None, self._summary(case))

    def verify(self, case_id: str) -> IntegrityView:
        with self._open(case_id) as case:
            rep = case.verify()
        errors = sum(1 for i in rep.issues if i.severity == "error")
        return IntegrityView(rep.ok, errors, len(rep.issues) - errors,
                             tuple((i.code, i.detail, i.severity) for i in rep.issues),
                             rep.entries_checked, rep.evidence_checked)

    def evidence(self, case_id: str) -> list[EvidenceView]:
        with self._open(case_id) as case:
            return [EvidenceView(e.id, e.kind, e.source, e.method, e.exposure, e.collected_at, e.size, e.sha256,
                                 e.media_type, e.note, is_texty(e.media_type, e.kind)) for e in case.list_evidence()]

    def preview(self, case_id: str, evidence_id: str) -> Preview:
        with self._open(case_id) as case:
            ev = case.get_evidence(evidence_id)
            if not is_texty(ev.media_type, ev.kind):
                return Preview("none", size=ev.size)
            if ev.size > PREVIEW_MAX_BYTES:
                return Preview("big", size=ev.size)
            text, encoding, lossy = decode_text(case.read_blob(ev.sha256))  # hash-verified read
        shown = clean_text(text[:PREVIEW_MAX_CHARS], limit=0, multiline=True, allow_joiners=True)
        return Preview("text", shown, len(text) > PREVIEW_MAX_CHARS, ev.size, encoding, lossy)

    def indicators(self, case_id: str) -> list[IndicatorView]:
        with self._open(case_id) as case:
            rows = case.list_indicators()
        return [IndicatorView(r.type, r.value, r.max_confidence, r.observations, tuple(r.evidence_ids), r.type in PERSONAL)
                for r in rows]

    def links(self, case_id: str) -> list[ClusterView]:
        with self._open(case_id) as case:
            result = correlate(case)
            by_key = {(i.type, i.value): i for i in case.list_indicators()}
        clusters = []
        for c in result["clusters"]:
            shared, weakest = [], Confidence.HIGH
            for s in c["shared"]:
                ind = by_key.get((s["type"], s["value"]))
                conf = Confidence(ind.max_confidence) if ind else Confidence.LOW
                if conf.rank < weakest.rank:
                    weakest = conf
                shared.append(SharedView(s["type"], s["value"], conf.value, int(s.get("evidence_count", 0)), s["type"] in PERSONAL))
            clusters.append(ClusterView(int(c["id"]), str(c["confidence"]), weakest.value, tuple(c["evidence_ids"]), tuple(shared)))
        return clusters

    def triage_results(self, case_id: str) -> list[TriageView]:
        with self._open(case_id) as case:
            rows = case.list_analyses("triage")
        latest: dict[str | None, dict[str, Any]] = {}
        for row in rows:  # rows are ordered by id: the last one per evidence wins
            latest[row["evidence_id"]] = row
        return [self._triage_view(r["evidence_id"], r["result"], r["created_at"]) for r in latest.values()]

    def _triage_view(self, evidence_id: str | None, result: dict[str, Any], created_at: str = "") -> TriageView:
        key = "el" if self.lang == "el" else "en"
        hits = tuple(clean_text(h.get("explain", {}).get(key) or h.get("explain", {}).get("en", ""), limit=240)
                     for h in result.get("hits", [])[:10])
        return TriageView(evidence_id, str(result.get("level", "none")), int(result.get("score", 0)), hits, created_at)

    # -- privacy check for the publication profile -----------------------------------------------

    def publication_leaks(self, case_id: str, reveal: Iterable[str] = ()) -> list[Leak]:
        """Build the publication model and report personal values that would still appear in clear text.

        The usual culprit is a link that embeds a phone number, IBAN or handle (``wa.me/30…``, ``?iban=…``,
        ``t.me/name``): the link is listed as a URL indicator and is not masked.
        """
        revealed = frozenset(reveal)
        with self._open(case_id) as case:
            model = build_model(case, ReportProfile.PUBLICATION, reveal=revealed, now=self._now())
            personal = [i for i in case.list_indicators() if i.type in PERSONAL and i.type not in revealed]
        blob = model_json(model)
        urls = [str(i.get("value", "")) for i in model.get("indicators", []) if i.get("type") == "url"]
        leaks: dict[tuple[str, str], Leak] = {}
        for ind in personal:  # values the case lists as indicators
            if _contains_personal(ind.type, ind.value, blob):
                where = tuple(u for u in urls if _contains_personal(ind.type, ind.value, u))[:3]
                leaks[(ind.type, ind.value)] = Leak(ind.type, mask_value(ind.type, ind.value), where)
        inside: dict[tuple[str, str], list[str]] = {}
        for url in urls:  # values that exist only inside a link
            for itype, value in _personal_inside(url):
                if itype not in revealed:
                    inside.setdefault((itype, value), []).append(url)
        for (itype, value), found_in in inside.items():
            leaks.setdefault((itype, value), Leak(itype, mask_value(itype, value), tuple(found_in[:3])))
        return list(leaks.values())

    # -- writes (through the CLI contract) ---------------------------------------------------------

    def create_case(self, title: str, purpose: str, *, accepted_aup: bool) -> str:
        argv = ["case", "new", _flag("title", title.strip()), _flag("purpose", purpose)]
        if accepted_aup:
            argv.append("--accept-aup")
        return str(self._run(*argv).data["case_id"])

    def create_demo_case(self) -> str:
        """A small case with Greek scam-style text, for ``aletheia-gui --self-test`` (always in a scratch directory)."""
        case_id = self.create_case("Self test", "journalism", accepted_aup=True)
        self.add_text(case_id, "ΕΛΤΑ: πληρώστε στο https://elta-gr.example.top/pay ή IBAN GR1601101250000000012300695 "
                               "τηλ. +306912345678", "demo")
        self.add_text(case_id, "Ξανά από το +306912345678 και @support_desk", "demo 2")
        return case_id

    def quick_check(self, text: str) -> dict[str, Any]:
        """Judge a pasted message without a case. Nothing is stored or sent anywhere."""
        result = triage(text)
        lang = "el" if self.lang == "el" else "en"
        reasons: dict[str, str] = {}
        for hit in result.hits:
            why = hit.explain.get(lang) or hit.explain.get("en", "")
            if why and why not in reasons:
                reasons[why] = hit.snippet
        return {"level": result.level if result.assessable else "unknown",
                "headline": self.t(verdict_key(result)),
                "reasons": list(reasons.items())[:6],
                "advice": [self.t("advice." + key) for key in result.advice]}

    def _summary(self, case) -> dict[str, Any]:
        """What the checks found, in plain words. Uses the latest result for each item."""
        latest = {a["evidence_id"]: a["result"] for a in case.list_analyses("triage")}
        emails = {a["evidence_id"]: a["result"] for a in case.list_analyses("email_checks")}
        levels = {key: r.get("level", "none") for key, r in latest.items()}
        for key, r in emails.items():
            levels[key] = max(levels.get(key, "none"), r.get("level", "none"), key=LEVELS.index)
        if not levels:
            return {"level": None, "headline": None, "flagged": 0, "advice": [], "warnings": []}
        worst = max(levels.values(), key=LEVELS.index)
        flagged = [k for k, v in levels.items() if v in ("medium", "high")]
        advice = sorted({a for k in flagged for a in latest.get(k, {}).get("advice", [])})
        warnings = sorted({w for r in emails.values() for w in r.get("warnings", [])})
        return {"level": worst, "headline": self.t("verdict." + worst), "flagged": len(flagged),
                "advice": [self.t("advice." + a) for a in advice], "warnings": [self.t("warn." + w) for w in warnings]}

    def import_files(self, case_id: str, paths: list[str | Path]) -> dict[str, Any]:
        """Recognise, store and check any supported files."""
        files = [_positional(str(p), what="path") for p in paths]
        return self._run("import", _positional(case_id, what="case id"), *files).data

    def add_text(self, case_id: str, text: str, source: str = "") -> dict[str, Any]:
        argv = ["add", _positional(case_id, what="case id"), "--stdin"]
        if source.strip():
            argv.append(_flag("source", source.strip()))
        data = self._run(*argv, stdin_text=text).data
        evidence_id = data.get("evidence", {}).get("id")
        if evidence_id:  # check it straight away: the person should not have to ask
            self._run("triage", _flag("case", case_id), _flag("evidence", evidence_id))
        return data

    def add_file(self, case_id: str, path: str | Path) -> dict[str, Any]:
        return self._run("add", _positional(case_id, what="case id"), _flag("file", str(path))).data

    def import_instagram(self, case_id: str, path: str | Path) -> dict[str, Any]:
        return self._run("ig-export", _positional(case_id, what="case id"), _positional(str(path), what="path")).data

    def run_triage(self, case_id: str, evidence_id: str) -> TriageView | None:
        data = self._run("triage", _flag("case", case_id), _flag("evidence", evidence_id)).data
        results = data.get("results", [])
        return self._triage_view(results[0].get("evidence_id"), results[0]) if results else None

    def capture(self, case_id: str, url: str, *, confirmed: bool, ignore_robots: bool = False,
                allow_invalid_tls: bool = False) -> dict[str, Any]:
        """``confirmed`` maps to ``--confirm-active``; the UI sets it only after the person has seen the host."""
        argv = ["capture", _positional(case_id, what="case id"), _positional(ascii_url(url), what="URL")]
        if confirmed:
            argv.append("--confirm-active")
        if ignore_robots:
            argv.append("--ignore-robots")
        if allow_invalid_tls:
            argv.append("--allow-invalid-tls")
        return self._run(*argv).data

    def check_domain(self, case_id: str, domain: str, *, offline: bool) -> list[str]:
        argv = ["domain", _positional(case_id, what="case id"), _positional(domain, what="domain")]
        if offline:
            argv.append("--offline")
        return self._domain_lines(self._run(*argv).data)

    def _domain_lines(self, data: dict[str, Any]) -> list[str]:
        t = self.t
        lines = [clean_text(f"{data.get('domain', '')} ({data.get('unicode', '')})", limit=300)]
        for flag in ("idn", "mixed_script"):
            if data.get(flag):
                lines.append(t("flag." + flag))
        for la in data.get("lookalikes", []):
            lines.append(clean_text(t("report.lookalike", brand=la["brand"], official=la["official"],
                                      kind=t("lookalike." + la["kind"])), limit=300))
        rd, age = data.get("rdap"), data.get("age_days")
        if rd and rd.get("found") is False:
            lines.append(t("report.rdap.not_found"))
        elif rd:
            text = t("report.rdap.summary", registrar=clean_text(rd.get("registrar") or "?", limit=120),
                     registered=clean_text(rd.get("registered") or "?", limit=40))
            lines.append(text + (f" ({t('report.rdap.age', days=age)})" if age is not None else ""))
        return lines

    # -- export ----------------------------------------------------------------------------------

    @staticmethod
    def suggested_export_name(case_id: str, profile: str) -> str:
        return f"aletheia-{case_id}-{profile}.zip"

    def export_to_temp(self, case_id: str, profile: str, report_lang: str, reveal: Iterable[str] = ()) -> ExportResult:
        """Build the ZIP bundle in a private temporary directory. The caller moves it to the chosen location
        (through the file portal where sandboxed) and then calls :meth:`discard`."""
        tmpdir = Path(tempfile.mkdtemp(prefix="export-", dir=self.cache_dir()))
        out = tmpdir / self.suggested_export_name(case_id, profile)
        argv = ["case", "export", _positional(case_id, what="case id"), _flag("out", str(out)), "--zip",
                _flag("profile", profile), _flag("report-lang", report_lang)]
        revealed = sorted(set(reveal))
        if revealed:
            argv.append(_flag("reveal", ",".join(revealed)))
        try:
            result = self._run(*argv, accept=(0, 4))  # 4: the files were written, but the case is damaged
            data = result.data
            if not data:  # 4 without a result means nothing was written
                raise _parse_error(result.err, result.rc)
        except BaseException:
            shutil.rmtree(tmpdir, ignore_errors=True)
            raise
        return ExportResult(out, tmpdir, int(data.get("files", 0)), bool(data.get("integrity_ok", False)), data.get("audit_head"))

    @staticmethod
    def discard(result: ExportResult) -> None:
        """Remove the temporary bundle (best effort; this is not a secure wipe)."""
        shutil.rmtree(result.tmpdir, ignore_errors=True)
