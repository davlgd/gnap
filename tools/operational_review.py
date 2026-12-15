"""Reconcile local operational checks with the exact source revision."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from time import monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import conformance_ledger as ledger
from tools.peer_evidence import checked_files, checkout as peer_checkout, exits, install_exit_handlers, run_process, unique_fields
from tools.normative_review import diagnostics, workspace
from tools.sdk_evidence import check_output

BUILD_SECONDS = 900
TEST_SECONDS = 300
REVIEW_SECONDS = 3600
LAB = "--manifest-path apps/delegation-demo/Cargo.toml --bin gnap-delegation-demo"
# Keep recovery and cleanup independently observable even if all successes pass.
CHECKS = {
    "approval": ("-p gnap-as --test concurrent_management",
                 "approval_and_cancellation_consume_the_same_revision"),
    "cleanup": ("-p gnap-as --test user_codes",
                "removing_an_expired_interaction_leaves_the_later_session_usable"),
    "recovery": ("-p gnap-as --test storage_failures",
                 "lost_commit_acknowledgement_cannot_reissue_an_approved_grant"),
    "receipt": ("-p gnap-client --lib",
                "session::tests::receipt::each_method_can_use_the_offer_at_and_after_the_receipt_deadline"),
    "resource": ("-p gnap-rs --test authorize",
                 "policy_refusal_preserves_the_nonce_and_a_later_replay_is_refused"),
    "interrupt": ("-p gnap-conformance --test scenario",
                  "an_interrupt_stops_the_scenario_before_its_next_step"),
    "registration": (LAB, "registration_tests::bootstrap_retries_lost_commit_without_duplicate_sets_or_reused_signatures"),
    "downstream": (LAB, "derivation_tests::failed_downstream_still_deletes_once_and_lost_cleanup_is_not_success"),
    "identity": (LAB + " --features browser-tests", "identity::tests::browser::identity_redirect"),
    "secondary": (LAB + " --features browser-tests", "identity::tests::browser::secondary_device_push"),
    "workbench": ("--manifest-path apps/conformance-web/Cargo.toml --lib",
                  "tests::http_bad_envelope_does_not_echo_secret"),
    "outage": ("--manifest-path apps/biscuit-files/Cargo.toml --test processes",
               "three_process_flow_and_authority_outage_fail_closed"),
}


def verify(report, revision):
    ledger.fields(report, {"revision", "observations"}, "operational report")
    ledger.require(report["revision"] == revision, "different source revision")
    records = report["observations"]
    ledger.fields(records, set(CHECKS), "operational observations")
    for label, (_, test) in CHECKS.items():
        result = records[label]
        ledger.require(isinstance(result, dict) and isinstance(result.get("stdout"), str),
                       f"invalid output for {label}")
        check_observation(label, test, result)


def check_observation(label, test, result):
    try:
        check_output([test], result)
    except ledger.LedgerError as error:
        raise ledger.LedgerError(f"{label}: {error}") from error


def tracked_files(revision):
    tree = subprocess.check_output(
        ["git", "--no-replace-objects", "ls-tree", "-r", "-z", revision], cwd=ROOT,
    )
    return checked_files(ROOT, tree, label="tracked file")


def checkout():
    revision = peer_checkout()
    for _ in tracked_files(revision):
        pass
    return revision


def snapshot(revision, source):
    for relative, data, mode in tracked_files(revision):
        path = ledger.local_path(source, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if mode == b"100755":
            path.chmod(0o755)
    # This installed dependency belongs to the host, like Chromium itself.
    driver = Path("apps/delegation-demo/tests/browser/node_modules/playwright-core")
    shutil.copytree(ROOT / driver, source / driver)


def cargo(label, phase, command, source, env, deadline, limit):
    remaining = deadline - monotonic()
    ledger.require(remaining > 0, f"{label}: review deadline reached before {phase}")
    try:
        job = run_process(command, cwd=source, env=env, encoding="utf-8", timeout=min(limit, remaining))
    except subprocess.TimeoutExpired as error:
        if error.stdout:
            print(error.stdout.decode("utf-8", errors="replace"), file=sys.stderr)
        reason = "review deadline" if remaining <= limit else "timeout"
        raise ledger.LedgerError(f"{label}: {phase} {reason}") from error
    with diagnostics(job):
        ledger.require(job.returncode == 0, f"{label}: {phase} failed")
    return job


def collect(revision):
    observations = {}
    deadline = monotonic() + REVIEW_SECONDS
    with exits.defer(True), workspace() as directory:
        source = Path(directory) / "source"
        snapshot(revision, source)
        env = {**os.environ, "CARGO_TARGET_DIR": directory, "CARGO_BUILD_BUILD_DIR": directory,
               "TMPDIR": directory, "TEMP": directory, "TMP": directory}
        for label, (args, test) in CHECKS.items():
            print(f"Checking {label}", file=sys.stderr)
            command = ["cargo", "test", "--locked", *args.split()]
            cargo(label, "build", [*command, "--no-run"], source, env, deadline, BUILD_SECONDS)
            job = cargo(label, "test",
                        [*command, "--", "--exact", "--format", "pretty", "--test-threads=1", test],
                        source, env, deadline, TEST_SECONDS)
            result = {"exit": job.returncode, "stdout": job.stdout}
            with diagnostics(job):
                check_observation(label, test, result)
            observations[label] = result
    return {"revision": revision, "observations": observations}


def read_report(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError, OSError) as error:
        raise ledger.LedgerError("cannot read operational report") from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, help="check a saved local report without rerunning tests")
    args = parser.parse_args(argv)
    try:
        if not args.verify:
            install_exit_handlers()
        revision = checkout()
        report = read_report(args.verify) if args.verify else collect(revision)
        verify(report, revision)
        ledger.require(checkout() == revision, "sources changed during the review")
        if not args.verify:
            sys.stdout.write(ledger.canonical(report))
            sys.stdout.flush()
        caveat = " Execution was not authenticated or replayed." if args.verify else ""
        print(f"Verified {len(CHECKS)} observations on {revision}.{caveat}", file=sys.stderr)
        return 0
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError) as error:
        print(f"Operational review failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
