"""Check browser source excerpts and required decisions during a verified replay."""

from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from tools import qualify


class JourneyTests(unittest.TestCase):
    def test_removing_the_browser_return_invalidates_the_cited_excerpt(self):
        index = qualify.idx.checked()
        rows, _ = qualify.qualification(qualify.idx.ROOT, index, 143)
        row = rows["rfc9635:section-appendix.c.1-1:bcp14-1", "client"]["control"]
        self.assertEqual(row["kind"], "browser")
        self.assertIn("await session.finish()", row["excerpt"])
        original = (qualify.idx.ROOT / row["path"]).read_text()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root / row["path"]
            path.parent.mkdir(parents=True)
            path.write_text(original)
            qualify.file_source(root, row.copy())
            path.write_text(original.replace(row["excerpt"], ""))
            with self.assertRaisesRegex(ValueError, "Missing or ambiguous excerpt"):
                qualify.file_source(root, row.copy())

    def test_complete_replay_cannot_replace_either_browser_decision(self):
        # The real verifier checks the same synthetic C.1 and C.2 observations
        # on both sides of each change. Only the reviewed pair is removed.
        from tools.tests.test_normative_review import LocalObservation as replay
        replay.setUpClass()
        root = qualify.idx.ROOT
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = work / "sdk.json"
        path.write_text(qualify.ledger.canonical(replay.sample))
        with (patch.object(qualify.subprocess, "check_output", return_value=replay.inputs["revision"]),
              patch.object(qualify.review, "snapshot", return_value=(replay.index, replay.inputs)),
              patch.object(qualify.review, "environment", return_value=replay.host),
              patch.object(qualify.ledger, "apply_evidence"), patch.object(qualify, "committed")):
            intact = qualify.report(root, path)
            rows = {(r["occurrence"], r["role"]): r for r in intact["decisions"]}
            web = "rfc9635:section-appendix.c.1-1:bcp14-1"
            device = "rfc9635:section-appendix.c.2-1:bcp14-1"
            for topic, key, profile, observation, excerpt in [
                (143, web, "c1", web, "await session.finish()"),
                (144, "rfc9635:section-2.5.2.2-4:bcp14-1", "c2", device, "ready.push_finish.received"),
            ]:
                directory = work / str(topic)
                shutil.copytree(root / qualify.DIRECTORY, directory)
                with self.subTest(topic=topic), patch.object(qualify, "DIRECTORY", directory):
                    accepted = rows[observation, "client"]["acceptance"]
                    self.assertEqual(accepted["reference"], f"profile:{profile}:client")
                    self.assertEqual(accepted["execution"], "SDK test passed")
                    control = rows[key, "client"]["control"]
                    self.assertEqual(control["kind"], "browser")
                    self.assertIn(excerpt, control["excerpt"])
                    self.assertEqual(control["execution"], "unobserved")
                    table = directory / f"{topic}.tsv"
                    lines = table.read_text().splitlines(keepends=True)
                    kept = [line for line in lines if not line.startswith(f"{key}\tclient\t")]
                    self.assertEqual(len(lines) - len(kept), 2)
                    table.write_text("".join(kept))
                    _, seal = qualify.qualification(root, replay.index, topic, check=False)
                    (directory / f"{topic}.sha256").write_text(seal + "\n")
                    with self.assertRaises(qualify.ledger.LedgerError) as caught:
                        qualify.report(root, path)
                    self.assertEqual(str(caught.exception), f"Missing selected qualification for {topic} {key} client")
