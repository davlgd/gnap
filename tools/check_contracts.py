"""Run wire and integration cases as a standalone Rust consumer."""

import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.check_consumers import (CARGO, PUBLISHED, ROLES, SDK, SHARED, crate, dependency, project,
                                   requires_migration, resolved)
from tools.conformance_ledger import LedgerError
from tools.sdk_evidence import check_output

WIRE = (
    "direct_and_facade_share_identity_and_extension_data",
    "detailed_start_has_an_independent_wire_oracle",
    "malformed_forms_are_distinct_from_unknown_values",
    "typed_errors_keep_codes_and_canonicalize_descriptions",
    "local_name_type_preserves_method",
)
WIRE_024 = "the_024_reader_normalizes_non_object_fields"
WIRE_NAMED = "present_response_fields_require_objects"

BASE_CALLS = ("owned_messages_and_typed_errors",)
ROLE_CALLS = (
    "roles::client_distinguishes_local_error_from_server_refusal",
    "roles::stale_grant_write_preserves_the_committed_extension",
    "roles::resource_distinguishes_outage_denial_and_authorized_content",
)
SESSION_CALLS = ("roles::a_partial_grant_sends_only_the_named_read",)


def consumers(published):
    """Keep earlier releases on the checks for their own public contract."""
    version = tuple(map(int, published.split("."))) if published else None
    wire = WIRE
    if version is not None and version[:2] == (0, 24):
        wire += (WIRE_024,)
    elif version is None or version >= (0, 25, 0):
        wire += (WIRE_NAMED,)
    calls = BASE_CALLS
    if version is None or version >= (0, 18, 0):
        calls += ROLE_CALLS
    if version is None or version >= (0, 24, 0):
        calls += SESSION_CALLS
    return {"wire": wire, "calls": calls}


# Reuse the public integration examples, without their workspace, dev dependencies
# or any crate-private modules. Each selected test must run by its exact name.
ADAPTERS = {
    "scenario": ("gnap-conformance", (
        "a_pending_grant_is_polled_until_the_operator_approves",
        "an_unanswered_or_denied_interaction_is_not_a_deviation",
        "an_interrupt_stops_the_scenario_before_its_next_step",
    )),
    "key_types": ("gnap-as", ("every_key_type_runs_a_grant_and_changes_to_every_other",)),
    "storage_failures": ("gnap-as", ("lost_commit_acknowledgement_cannot_reissue_an_approved_grant",)),
    "authorize": ("gnap-rs", (
        "policy_refusal_preserves_the_nonce_and_a_later_replay_is_refused",
        "network_status_mime_json_and_body_limits_are_redacted_unavailability",
    )),
    "id_token": ("gnap-subject", ("issuance_verification_and_redacted_identity_agree",)),
    "file_profile": ("gnap-biscuit", ("mint_attenuate_sign_authorize_then_revoke_parent",)),
}


def prepare(path, published):
    dependencies = f'gnap = {{ {dependency("gnap", published)}, features = ["full"] }}\n'
    for m in SHARED | ROLES:
        name = crate(m)
        dependencies += f"{name} = {{ {dependency(name, published)} }}\n"
    dependencies += """serde = { version = "1", features = ["derive"] }
serde_json = "1"
base64 = "0.23"
prost = "0.14"
biscuit-auth = { version = "=7.0.0", default-features = false, features = ["regex-full", "datalog-macro", "unsafe-protobuf-access"] }
"""
    # These features select tests in the temporary consumer. They change no SDK dependency.
    project(path, dependencies, 'role-calls = []\nsession-calls = ["role-calls"]\nwire-024 = []\n')
    resolved(path, published, SDK)
    digest = hashlib.sha256((path / "Cargo.lock").read_bytes()).hexdigest()
    print(f"{published or 'workspace'} consumer Cargo.lock SHA-256 {digest}", flush=True)
    tests = path / "tests"
    fixtures = tests / "fixtures"
    fixtures.mkdir(parents=True)
    for name in ("rfc9421-b12.pkcs1.pem", "rfc9421-b12.spki.pem"):
        shutil.copyfile(ROOT / "crates/gnap-crypto/tests" / name, fixtures / name)
    for target in consumers(published):
        name = target + ".rs"
        shutil.copyfile(ROOT / "compatibility" / name, tests / name)
    for target, (owner, _) in ADAPTERS.items():
        name = target + ".rs"
        shutil.copyfile(ROOT / "crates" / owner / "tests" / name, tests / name)
    # Cargo compiles the entire scenario target even when we select three tests.
    module = Path("scenario/reply_shapes.rs")
    (tests / module.parent).mkdir()
    shutil.copyfile(ROOT / "crates/gnap-conformance/tests" / module, tests / module)


def run(path, target, cases, show_failures=False):
    features = []
    if target == "wire" and WIRE_024 in cases:
        features = ["--features", "wire-024"]
    if target == "calls":
        if set(cases).intersection(SESSION_CALLS):
            features = ["--features", "session-calls"]
        elif set(cases).intersection(ROLE_CALLS):
            features = ["--features", "role-calls"]
    result = subprocess.run(
        [*CARGO, "test", "--locked", *features, "--test", target, "--", "--test-threads=1", "--exact", *cases],
        cwd=path, text=True, stdout=subprocess.PIPE,
    )
    if result.returncode:
        # CI logs are public. Keep even synthetic response bodies and panic
        # details out of those logs, and allow local inspection on request.
        failed = [name for name in cases if f"test {name} ... FAILED" in result.stdout.splitlines()]
        if show_failures:
            print(result.stdout, file=sys.stderr)
        sys.exit(f"{target} failed (exit {result.returncode}): {', '.join(failed) or 'check build output'}. "
                 "Rerun locally with --show-failures to inspect test diagnostics.")
    try:
        check_output(cases, {"exit": result.returncode, "stdout": result.stdout})
    except LedgerError as error:
        raise LedgerError(f"{target} ({', '.join(cases)}): {error}") from error
    print(f"{target}: {len(cases)} passed", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--published", choices=[v for v in PUBLISHED if requires_migration(v)])
    parser.add_argument("--toolchain", choices=("1.95.0", "1.98.0"), default="1.95.0")
    parser.add_argument("--show-failures", action="store_true",
                        help="include raw test output on failure for private local diagnosis")
    args = parser.parse_args(argv)
    # The lockfile and all test binaries must use the same Cargo.
    previous = CARGO[1]
    CARGO[1] = "+" + args.toolchain
    try:
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "downstream"
            prepare(path, args.published)
            for target, cases in consumers(args.published).items():
                run(path, target, cases, args.show_failures)
            for target, (_, cases) in ADAPTERS.items():
                run(path, target, cases, args.show_failures)
    finally:
        CARGO[1] = previous


if __name__ == "__main__":
    main()
