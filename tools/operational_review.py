"""Reconcile local operational checks with the exact source revision."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import conformance_ledger as ledger
from tools.peer_evidence import checkout, install_exit_handlers, run_process
from tools.normative_review import diagnostics
from tools.sdk_evidence import check_output

CARGO_TIMEOUT_SECONDS = 600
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
        check_output([test], result)


def collect(revision):
    observations = {}
    with tempfile.TemporaryDirectory(prefix="gnap-review-") as directory:
        env = {**os.environ, "CARGO_TARGET_DIR": directory, "CARGO_BUILD_BUILD_DIR": directory,
               "TMPDIR": directory, "TEMP": directory, "TMP": directory}
        for label, (args, test) in CHECKS.items():
            print(f"Checking {label}", file=sys.stderr)
            try:
                job = run_process(
                    ["cargo", "test", "--locked", *args.split(), "--", "--exact", "--format", "pretty", test],
                    cwd=ROOT, env=env, encoding="utf-8", timeout=CARGO_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired as error:
                if error.stdout:
                    print(error.stdout.decode("utf-8", errors="replace"), file=sys.stderr)
                raise
            result = {"exit": job.returncode, "stdout": job.stdout}
            with diagnostics(job):
                check_output([test], result)
            observations[label] = result
    return {"revision": revision, "observations": observations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, help="check a saved local report without rerunning tests")
    args = parser.parse_args()
    if not args.verify:
        install_exit_handlers()
    revision = checkout()
    report = ledger.read_json(args.verify) if args.verify else collect(revision)
    verify(report, revision)
    ledger.require(checkout() == revision, "sources changed during the review")
    if not args.verify:
        sys.stdout.write(ledger.canonical(report))
    print(f"Verified {len(CHECKS)} observations on {revision}", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Operational review failed: {error}")
