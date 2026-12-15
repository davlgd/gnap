"""Exercise grant recovery from a separate Cargo consumer with the SDK compiler floor."""

import argparse
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_consumers import ROOT, dependency, project
from tools.check_contracts import run

CASES = (
    "a_store_can_restore_the_machine_without_the_event_history",
    "restored_grants_agree_with_uninterrupted_and_replayed_transitions",
    "waits_keep_their_full_range",
    "the_adapter_checks_the_same_budget_before_commit_and_restore",
)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--show-failures", action="store_true",
                        help="include local test diagnostics")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "downstream"
        dependencies = "".join(
            f"{name} = {{ {dependency(name, None)} }}\n" for name in ("gnap-core", "gnap-as")
        )
        project(path, dependencies + 'serde_json = "1"\n', "")
        (path / "tests").mkdir()
        shutil.copyfile(ROOT / "compatibility/recovery.rs", path / "tests/recovery.rs")
        run(path, "recovery", CASES, args.show_failures)
