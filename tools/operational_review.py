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
from tools.peer_evidence import (
    DirtyInputs, checked_files, checkout as peer_checkout, environment, exits, install_exit_handlers,
    run_process, supports_openssl, unique_fields,
)
from tools.normative_review import diagnostics, workspace
from tools.sdk_evidence import check_output

BUILD_OVERRIDES = {
    "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_INCREMENTAL", "CARGO_BUILD_TARGET", "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_INCREMENTAL",
}
DRIVER = Path("apps/delegation-demo/tests/browser/node_modules/playwright-core")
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


def host(cwd=None, env=None):
    for key in sorted(os.environ if env is None else env):
        target_override = key.startswith("CARGO_TARGET_") and key.endswith(("_RUSTFLAGS", "_RUNNER", "_LINKER"))
        if key in BUILD_OVERRIDES or key.startswith("CARGO_PROFILE_") or target_override:
            raise ledger.LedgerError(f"unset build override {key!r} for the operational review")
    versions = environment(cwd=cwd or ROOT, env=env)
    fields = ("os", "arch", "python", "node", "rust", "cargo", "openssl")
    for field in fields:
        ledger.require(versions.get(field), f"missing operational environment field: {field}")
    ledger.require(supports_openssl(versions["openssl"]), "browser checks require OpenSSL 3 or later")
    return {field: versions[field] for field in fields}


def verify(report, revision):
    ledger.fields(report, {"revision", "environment", "observations"}, "operational report")
    ledger.require(report["revision"] == revision, "different source revision")
    ledger.require(report["environment"] == host(), "different operational environment")
    records = report["observations"]
    if isinstance(records, dict):
        missing = [label for label in CHECKS if label not in records]
        if missing:
            raise ledger.LedgerError(
                "Unexpected or missing fields in operational observations. Missing " + ", ".join(missing)
            )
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
    try:
        revision = peer_checkout()
    except DirtyInputs as error:
        raise ledger.LedgerError(
            f"operational review requires clean inputs, check {error.path!r}"
        ) from error
    for _ in tracked_files(revision):
        pass
    return revision


def check_driver(browser, driver):
    try:
        manifest = json.loads((browser / "package.json").read_text(encoding="utf-8"))
        installed = json.loads((driver / "package.json").read_text(encoding="utf-8"))
        pin = manifest["dependencies"]["playwright-core"]
        matches = installed["name"] == "playwright-core" and installed["version"] == pin
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise ledger.LedgerError("cannot read playwright-core manifests") from error
    ledger.require(isinstance(pin, str) and pin and matches, "playwright-core differs from tracked pin")


def snapshot(revision, source):
    for relative, data, mode in tracked_files(revision):
        path = ledger.local_path(source, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if mode == b"100755":
            path.chmod(0o755)
    # This installed dependency belongs to the host, like Chromium itself.
    driver = DRIVER
    browser = (source / driver).parents[1]
    check_driver(browser, ROOT / driver)

    def ignore_host_browser(directory, _names):
        return {".local-browsers"} if Path(directory) == ROOT / driver else set()

    shutil.copytree(ROOT / driver, source / driver, ignore=ignore_host_browser)
    check_driver(browser, source / driver)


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


def check_browser_directory():
    value = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if not value:
        return  # Playwright resolves its default cache.
    directory = ROOT / DRIVER / ".local-browsers" if value == "0" else Path(value)
    ledger.require(directory.is_absolute() and directory.is_dir(),
                   "check PLAYWRIGHT_BROWSERS_PATH and use an existing absolute browser directory")
    return directory


def collect(revision):
    browsers = check_browser_directory()
    observations = {}
    versions = host()
    deadline = monotonic() + REVIEW_SECONDS
    # Accept interrupts during copying and between commands. Protect setup and teardown.
    with exits.defer(True), workspace() as directory, exits.defer(False):
        source = Path(directory) / "source"
        snapshot(revision, source)
        env = {**os.environ, "CARGO_TARGET_DIR": directory, "CARGO_BUILD_BUILD_DIR": directory,
               "TMPDIR": directory, "TEMP": directory, "TMP": directory}
        if browsers is not None:
            env["PLAYWRIGHT_BROWSERS_PATH"] = str(browsers)
        ledger.require(host(source, env) == versions, "different toolchain in isolated copy")
        lab = source / "apps/delegation-demo"
        browser = environment(cwd=lab, env=env)
        for key, name in (("node", "Node.js"), ("openssl", "OpenSSL")):
            ledger.require(browser[key] == versions[key], f"different {name} in browser test directory")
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
    return {"revision": revision, "environment": versions, "observations": observations}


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
