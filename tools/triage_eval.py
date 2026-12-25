"""Measure the triage engine. Run: PYTHONPATH=src python3 tools/triage_eval.py [--errors]"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import triage_corpus
import triage_holdout
from aletheia.triage import load_default_packs, triage

PACKS = load_default_packs()
for title, mod in (("original set", triage_corpus), ("fresh set", triage_holdout)):
    for lang in ("EN", "EL"):
        data = getattr(mod, lang)
        flagged = {k: [triage(t, PACKS).level in ("medium", "high") for t in v] for k, v in data.items()}
        m, b = flagged["M"], flagged["B"]
        print(f"{title:<13} {lang}: caught {sum(m)}/{len(m)} scams, false alarms {sum(b)}/{len(b)} benign"
              + (f", disguised caught {sum(flagged['X'])}/{len(flagged['X'])}" if "X" in data else ""))
        if "--errors" in sys.argv:
            for k in ("M", "B"):
                for text, hit in zip(data[k], flagged[k]):
                    if hit != (k == "M"):
                        print(f"     {'MISSED' if k == 'M' else 'FALSE ALARM'}: {text[:90]} -> {sorted({h.rule_id for h in triage(text, PACKS).hits})}")
