"""Detection should err towards warning, read through disguises and never call anything safe."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

from aletheia.triage import triage, verdict_key

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import triage_corpus  # noqa: E402
import triage_holdout  # noqa: E402


class SeriousThreatTests(unittest.TestCase):
    def test_single_serious_tactics_are_high(self):
        for text in ("I know where you live. You will regret this.", "θα σε σκοτώσω", "tha se skotwsw",
                     "Hi mum my phone broke, this is my new number, send 850 today",
                     "Pay or I publish the video to all your contacts",
                     "Install AnyDesk so we can fix your computer",
                     "Στείλτε μας τον κωδικό που λάβατε", "see http://elta-fees.top/pay now"):
            self.assertEqual(triage(text).level, "high", text)

    def test_disguises_are_read_through(self):
        for text in ("Ver\u200bify your acc\u200bount now", "V3r1fy your acc0unt",
                     "P a y  t h e  r e d e l i v e r y  f e e  t o d a y",
                     "plirwste ta teli apostolis simera"):
            self.assertIn(triage(text).level, ("medium", "high"), text)

    def test_official_links_and_safe_wording_are_not_alarms(self):
        for text in ("Track your parcel at https://www.elta.gr", "We will never ask for your password or PIN.",
                     "Ο κωδικός σας είναι 4821. Μην τον δώσετε σε κανέναν."):
            self.assertIn(triage(text).level, ("none", "low"), text)

    def test_little_text_is_not_judged(self):
        result = triage("ok")
        self.assertFalse(result.assessable)
        self.assertEqual(verdict_key(result), "verdict.unknown")


class CorpusFloorTests(unittest.TestCase):
    """Synthetic sets: these floors catch regressions, they are not accuracy claims."""

    def test_recall_and_false_alarms(self):
        for data in (triage_corpus.EN, triage_corpus.EL, triage_holdout.EN, triage_holdout.EL):
            flagged = [triage(t).level in ("medium", "high") for t in data["M"]]
            alarms = [triage(t).level in ("medium", "high") for t in data["B"]]
            self.assertGreaterEqual(sum(flagged), len(flagged) - 1)
            self.assertLessEqual(sum(alarms), 1)


if __name__ == "__main__":
    unittest.main()


class CheckScreenTests(unittest.TestCase):
    """The first screen of the desktop app, driven through the fake toolkit."""

    def window(self, lang):
        import tempfile

        import gtk_fakes

        gtk_fakes.install()
        from aletheia.gui import app
        from aletheia.gui.service import Service
        from aletheia.gui.strings import Strings

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        service = Service(Path(tmp.name) / "vault", lang=lang, env={"HOME": tmp.name, "XDG_CACHE_HOME": tmp.name})
        window = app.MainWindow(app.Application(service, Strings(lang)), service, Strings(lang))
        gtk_fakes.pump(window)
        return gtk_fakes, service, window

    def test_example_gives_a_clear_verdict_reasons_and_next_steps(self):
        for lang in ("en", "el"):
            fakes, service, window = self.window(lang)
            check = window.cases.check
            check.try_example()
            fakes.pump(window, quiet=0.4)
            self.assertEqual(check.verdict["level"], "high", lang)
            self.assertTrue(check.verdict["reasons"] and check.verdict["advice"], lang)
            self.assertEqual(service.list_cases(), [], "checking must not store anything")
            check.reset()
            self.assertIsNone(check.verdict)

    def test_no_result_is_ever_worded_as_safe(self):
        _fakes, service, _window = self.window("en")
        verdict = service.quick_check("See you at lunch tomorrow then")
        self.assertEqual(verdict["level"], "none")
        self.assertIn("NOT mean it is safe", verdict["headline"])
