#!/usr/bin/env python3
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
