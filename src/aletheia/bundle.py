"""Export a case as a self-verifying bundle (directory or ZIP).

A recipient (police, lawyer, editor) can check integrity *without installing Aletheia*: the bundle
ships ``verify.py`` (standard library only, Python 3.6+) which recomputes every file hash and the
whole audit hash chain, and compares the chain head with the one printed in the report.

Contents::

    manifest.json     case info, evidence list, file hashes, audit head
    audit.jsonl       full hash-chained audit log        (handover profile only)
    evidence/<sha256> the original evidence files        (handover profile only)
    indicators.json   extracted indicators (masked in the publication profile)
    report.json       language-neutral report data
    report.<lang>.md / report.<lang>.html
    VERIFY.txt, verify.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import zipfile
import zlib
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .errors import OutputExistsError, OutputNotBundleError, VaultIntegrityError
from .fsutil import atomic_write_bytes, rmtree_force
from .i18n import Translator
from .policy import ReportProfile
from .report import build_model, model_json, render_html, render_markdown
from .vault import Case, canonical_json

BUNDLE_FORMAT = "aletheia-bundle/1"

VERIFY_SCRIPT = r'''#!/usr/bin/env python3
"""Standalone verifier for an Aletheia evidence bundle (Python 3.6+, standard library only).

Usage:  python3 verify.py [BUNDLE_DIR_OR_ZIP] [SAVED_AUDIT_HEAD]
Exit status: 0 = everything verified, 1 = problems found, 2 = cannot read the bundle.

A copy of this file travels inside every bundle, but whoever can alter a bundle can alter that
copy too. Prefer the one from the Aletheia repository (tools/verify.py).
"""
import hashlib
import json
import os
import sys
import zipfile

GENESIS = "0" * 64
FORMAT = "aletheia-bundle/1"
CLUTTER = (".DS_Store", "Thumbs.db", "desktop.ini", ".directory")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class Source:
    def __init__(self, path):
        self.zip = zipfile.ZipFile(path) if os.path.isfile(path) else None
        self.root = path
        self.problems = []
        if self.zip:
            self.names = self.zip.namelist()
        else:
            self.names = []
            for folder, dirs, files in os.walk(path):
                for name in dirs + files:
                    full = os.path.join(folder, name)
                    relative = os.path.relpath(full, path).replace(os.sep, "/")
                    if os.path.islink(full):
                        self.problems.append("symbolic link in bundle: " + relative)
                    elif os.path.isfile(full):
                        self.names.append(relative)

    def open(self, name):
        if self.zip:
            return self.zip.open(name)
        return open(os.path.join(self.root, *name.split("/")), "rb")


def sha256_of(fh):
    h = hashlib.sha256()
    size = 0
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


def safe(name):
    parts = name.split("/")
    return "\\" not in name and ":" not in name and all(p not in ("", ".", "..") for p in parts)


def check_audit(src, manifest, problems):
    """Check the hash chain and that the evidence listed is exactly the evidence it records."""
    with src.open("audit.jsonl") as fh:
        lines = [ln for ln in fh.read().decode("utf-8").split("\n") if ln.strip()]
    prev, head, recorded = GENESIS, None, {}
    for n, line in enumerate(lines, 1):
        e = json.loads(line)
        if e["seq"] != n:
            problems.append("audit sequence gap at entry %d" % n)
        if e["prev_hash"] != prev:
            problems.append("audit chain broken at entry %d" % n)
        body = {k: e[k] for k in ("seq", "ts", "actor", "action", "payload")}
        if hashlib.sha256(prev.encode("ascii") + b"\n" + canonical(body)).hexdigest() != e["entry_hash"]:
            problems.append("audit entry modified: %d" % n)
        if e["action"] == "evidence.add":
            if e["payload"]["id"] in recorded:
                problems.append("evidence recorded twice: " + e["payload"]["id"])
            recorded[e["payload"]["id"]] = e["payload"]
        prev, head = e["entry_hash"], {"seq": e["seq"], "entry_hash": e["entry_hash"]}
    declared = manifest.get("audit_head")
    if head is None or not declared or head["entry_hash"] != declared.get("entry_hash"):
        problems.append("audit head does not match the manifest")
    for ev in manifest["evidence"]:
        entry = recorded.pop(ev["id"], None)
        if entry is None:
            problems.append("evidence not in the audit log: " + ev["id"])
            continue
        for key in ("sha256", "size", "kind", "source", "method", "exposure", "media_type", "collected_at"):
            if key in entry and ev.get(key) != entry[key]:
                problems.append("evidence %s differs from the audit log: %s" % (ev["id"], key))
    for missing in sorted(recorded):
        problems.append("evidence in the audit log is missing from the manifest: " + missing)
    return len(lines), head


def verify(target, saved_head):
    src = Source(target)
    with src.open("manifest.json") as fh:
        manifest = json.loads(fh.read().decode("utf-8"))
    if manifest.get("format") != FORMAT:
        print("CANNOT READ BUNDLE: not an %s manifest" % FORMAT)
        return 2
    files, evidence = manifest["files"], manifest["evidence"]
    problems = list(src.problems)
    included = [ev for ev in evidence if ev.get("included")]
    allowed = set(files) | {"evidence/" + ev["sha256"] for ev in included} | {"manifest.json"}
    notes = []
    for name in sorted(set(src.names)):
        if src.names.count(name) > 1:
            problems.append("duplicate entry: " + name)
        if name not in allowed:
            if name.split("/")[-1] in CLUTTER:
                notes.append("ignored system file: " + name)
            else:
                problems.append("file not listed in the manifest: " + name)
    checked = 0
    for name, expected in sorted(files.items()):
        if not safe(name) or name not in src.names:
            problems.append("missing file: " + name)
            continue
        with src.open(name) as fh:
            checked += 1
            if sha256_of(fh)[0] != expected:
                problems.append("hash mismatch: " + name)
    for ev in included:
        name = "evidence/" + ev["sha256"]
        if not safe(name) or name not in src.names:
            problems.append("missing evidence file for " + ev["id"])
            continue
        with src.open(name) as fh:
            checked += 1
            if sha256_of(fh) != (ev["sha256"], ev["size"]):
                problems.append("evidence file does not match its hash: " + ev["id"])
    publication = manifest.get("profile") == "publication"
    entries, head = 0, None
    if publication:
        if included or manifest.get("audit_included"):
            problems.append("a publication bundle must not carry evidence or an audit log")
    elif not manifest.get("audit_included") or "audit.jsonl" not in files or "audit.jsonl" not in src.names:
        problems.append("audit.jsonl is missing from a hand-over bundle")
    else:
        entries, head = check_audit(src, manifest, problems)
    if manifest.get("integrity_ok") is False:
        problems.append("the case failed its own integrity check when this bundle was made")
    if saved_head and publication:
        problems.append("a publication bundle has no audit log to compare with your saved head")
    elif saved_head and (head is None or head["entry_hash"] != saved_head.strip().lower()):
        problems.append("the audit head differs from the one you saved")
    print("Files checked: %d, audit entries checked: %d" % (checked, entries))
    if head:
        print("Audit head: %s (#%s)" % (head["entry_hash"], head["seq"]))
    declared = manifest.get("audit_head")
    if publication and declared:
        print("Audit head: %s (#%s) - recorded in the manifest, not verifiable here" % (declared["entry_hash"], declared["seq"]))
    for note in notes:
        print("Note: " + note)
    if problems:
        print("VERIFICATION FAILED")
        for p in problems:
            print(" - " + p)
        return 1
    if publication:
        print("Publication bundle: it has no audit log, so this CANNOT show that nothing was altered.")
        print("VERIFICATION OK (files match their manifest only)")
    else:
        if not saved_head:
            print("Compare the audit head with the copy saved elsewhere, or pass it as a second argument.")
        print("VERIFICATION OK")
    return 0


def main(argv):
    target = argv[1] if len(argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    try:
        return verify(target, argv[2] if len(argv) > 2 else None)
    except Exception as exc:  # noqa: BLE001 - any malformed input must end in a plain refusal
        print("CANNOT READ BUNDLE: %s: %s" % (type(exc).__name__, exc))
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
'''


def _copy_verified(src: Path, dst: Path, expected_sha: str) -> None:
    h = hashlib.sha256()
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        for chunk in iter(lambda: fin.read(1 << 20), b""):
            h.update(chunk)
            fout.write(chunk)
    if h.hexdigest() != expected_sha:
        raise VaultIntegrityError(detail=f"evidence file {expected_sha[:12]} does not match its hash")


def _write_zip(staging: Path, dest: Path) -> None:
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(p for p in staging.rglob("*") if p.is_file()):
            info = zipfile.ZipInfo(path.relative_to(staging).as_posix(), date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            with open(path, "rb") as fin, zf.open(info, "w") as fout:
                shutil.copyfileobj(fin, fout, 1 << 20)


def _listed_files(manifest_bytes: bytes) -> set[str] | None:
    """The files that make up a bundle with this manifest, or None if the manifest is not ours."""
    try:
        manifest = json.loads(manifest_bytes)
        if manifest["format"] != BUNDLE_FORMAT:
            return None
        evidence = {f"evidence/{item['sha256']}" for item in manifest["evidence"] if item["included"]}
        return {"manifest.json", *manifest["files"], *evidence}
    except (ValueError, KeyError, TypeError):
        return None


def _is_bundle_folder(folder: Path) -> bool:
    manifest = folder / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        return False
    listed = _listed_files(manifest.read_bytes())
    if listed is None:
        return False
    evidence = folder / "evidence"
    entries = list(folder.iterdir())
    if evidence.is_dir() and not evidence.is_symlink():
        entries += evidence.iterdir()  # an unreadable folder raises here, so nothing gets removed
    return all(
        not entry.is_symlink()
        and ((entry == evidence and entry.is_dir())
             or (entry.is_file() and entry.relative_to(folder).as_posix() in listed))
        for entry in entries
    )


def _is_bundle_zip(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            listed = _listed_files(archive.read("manifest.json"))
    except (zipfile.BadZipFile, zlib.error, KeyError, ValueError, RuntimeError, NotImplementedError):
        return False
    return listed is not None and len(names) == len(set(names)) and set(names) <= listed


def _may_replace(path: Path) -> bool:
    """``--force`` may replace an empty folder, or an earlier bundle that holds nothing else."""
    if path.is_symlink():
        return False
    if path.is_dir():
        return not any(path.iterdir()) or _is_bundle_folder(path)
    return path.is_file() and _is_bundle_zip(path)


def _publish(built: Path, dest: Path, *, force: bool) -> None:
    """Move a finished bundle to ``dest``. An old one is set aside, checked again and only then removed."""
    if not os.path.lexists(dest):
        os.replace(built, dest)
        return
    if not force:
        raise OutputExistsError(path=str(dest))
    holding = Path(tempfile.mkdtemp(prefix=".aletheia-old-", dir=dest.parent))
    old = holding / dest.name
    try:
        os.replace(dest, old)
        if not _may_replace(old):  # it may have changed while the new bundle was being built
            raise OutputNotBundleError(path=str(dest))
        os.replace(built, dest)
    except BaseException:
        if os.path.lexists(old):
            os.replace(old, dest)
        holding.rmdir()
        raise
    rmtree_force(holding)


def export_bundle(
    case: Case,
    dest: Path,
    *,
    profile: ReportProfile,
    langs: Sequence[str],
    now: datetime,
    reveal: frozenset[str] = frozenset(),
    as_zip: bool = False,
    force: bool = False,
) -> tuple[Path, dict[str, Any]]:
    dest = Path(dest)
    # only a final "." or ".." is resolved early; elsewhere the system must follow links before ".."
    destination = Path(os.path.realpath(dest)) if dest.name in ("", "..") else dest.absolute()
    if os.path.lexists(destination):  # refuse early; _publish checks again before anything is removed
        if not force:
            raise OutputExistsError(path=str(dest))
        if not _may_replace(destination):
            raise OutputNotBundleError(path=str(dest))
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".aletheia-export-", dir=destination.parent))
    packed = staging.with_name(f"{staging.name}.zip")
    try:
        full = profile is ReportProfile.HANDOVER
        model = build_model(case, profile, reveal=reveal, now=now)
        files: dict[str, str] = {}

        def put(name: str, data: bytes) -> None:
            path = staging / name
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(path, data, mode=0o644)
            files[name] = hashlib.sha256(data).hexdigest()

        put("report.json", model_json(model).encode("utf-8"))
        put("indicators.json", (json.dumps(model["indicators"], indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
        for lang in langs:
            t = Translator(lang)
            tag = "el" if t.lang == "el" else "en"
            put(f"report.{tag}.md", render_markdown(model, t).encode("utf-8"))
            put(f"report.{tag}.html", render_html(model, t).encode("utf-8"))
        put("VERIFY.txt", "\n\n".join(Translator(lang)("bundle.verify_text") for lang in langs).encode("utf-8") + b"\n")
        put("verify.py", VERIFY_SCRIPT.encode("utf-8"))

        if full:
            lines = [canonical_json({"seq": e.seq, "ts": e.ts, "actor": e.actor, "action": e.action,
                                     "payload": e.payload, "prev_hash": e.prev_hash, "entry_hash": e.entry_hash}).decode("ascii")
                     for e in case.audit_entries()]
            put("audit.jsonl", ("\n".join(lines) + "\n").encode("ascii"))

        evidence_manifest = []
        for ev in case.list_evidence():
            if full:
                target = staging / "evidence" / ev.sha256
                if not target.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    _copy_verified(case.blob_path(ev.sha256), target, ev.sha256)
                    os.chmod(target, 0o644)
            evidence_manifest.append({
                "id": ev.id, "kind": ev.kind, "sha256": ev.sha256, "size": ev.size, "media_type": ev.media_type,
                "source": ev.source if full else None, "method": ev.method, "exposure": ev.exposure,
                "collected_at": ev.collected_at, "included": full,
            })
        manifest = {
            "format": BUNDLE_FORMAT,
            "tool_version": __version__,
            "generated_at": model["generated_at"],
            "profile": str(profile),
            "case": model["case"],
            "audit_included": full,
            "audit_head": model["integrity"]["audit_head"],
            "integrity_ok": model["integrity"]["ok"],
            "evidence": evidence_manifest,
            "files": dict(sorted(files.items())),
        }
        atomic_write_bytes(staging / "manifest.json", (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"), mode=0o644)
        if as_zip:
            _write_zip(staging, packed)
            os.chmod(packed, 0o600)  # a bundle holds evidence: owner only
            _publish(packed, destination, force=force)
            rmtree_force(staging)
        else:
            _publish(staging, destination, force=force)
        return dest, manifest
    except BaseException:
        if staging.exists():
            rmtree_force(staging)
        packed.unlink(missing_ok=True)
        raise
