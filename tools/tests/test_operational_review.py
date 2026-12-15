"""Successful operations cannot stand in for recovery or cleanup."""

import copy
from contextlib import redirect_stderr
import hashlib
import io
import json
import os
import re
import tomllib
import tempfile
import subprocess
from unittest.mock import Mock, patch
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import operational_review as review, peer_evidence
from tools.tests.git_fixture import GitTestCase


LAB = "--manifest-path apps/delegation-demo/Cargo.toml --bin gnap-delegation-demo"
# An independent inventory. A selection change must also update the expected test.
EXPECTED = {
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

class OperationalReviewTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.snapshot = self.enterContext(patch.object(review, "snapshot"))
        observations = {}
        for label, (_, name) in EXPECTED.items():
            output = (f"running 1 test\ntest {name} ... ok\n\n"
                      "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.02s")
            observations[label] = {"exit": 0, "stdout": output}
        self.versions = {"os": "Linux", "arch": "x86_64", "python": "3.11",
                         "node": "v22", "rust": "rustc 1.98", "cargo": "cargo 1.98", "openssl": "OpenSSL 3.0.0"}
        self.environment = self.enterContext(patch.object(review, "environment", return_value=self.versions))
        self.report = {"revision": "local", "environment": self.versions.copy(), "observations": observations}

    def test_complete_report(self):
        review.verify(self.report, "local")

    def test_missing_cleanup_or_recovery_invalidates_the_review(self):
        for label in ("cleanup", "recovery"):
            report = copy.deepcopy(self.report)
            del report["observations"][label]
            with self.assertRaisesRegex(ValueError, f"operational observations.*Missing {label}$"):
                review.verify(report, "local")

    def test_only_known_missing_labels_are_printed(self):
        records = self.report["observations"]
        records["private marker"] = {}
        self.assertIn("operational observations", self.verify_file(json.dumps(self.report), 1))
        del records["cleanup"], records["recovery"]
        self.assertIn("Missing cleanup, recovery", self.verify_file(json.dumps(self.report), 1))
        self.report["observations"] = ["private marker"]
        self.assertIn("operational observations", self.verify_file(json.dumps(self.report), 1))

    def test_browser_directory_preflight_before_the_first_copy(self):
        self.snapshot.side_effect = AssertionError("unexpected source copy with invalid browser path")
        key = "PLAYWRIGHT_BROWSERS_PATH"
        with tempfile.TemporaryDirectory() as work, patch.object(review, "ROOT", Path(work).resolve()):
            root = review.ROOT
            file = root / "file"
            file.touch()
            for value in (".", str(root / "absent"), str(file), "0"):
                with self.subTest(value=value), patch.dict(os.environ, {key: value}):
                    with self.assertRaisesRegex(ValueError, key):
                        review.collect("local")
                    self.snapshot.assert_not_called()
            (root / review.DRIVER / ".local-browsers").mkdir(parents=True)
            for value in (str(root), "0", ""):
                with patch.dict(os.environ, {key: value}):
                    review.check_browser_directory()
            with patch.dict(os.environ, {key: "absent"}):
                self.assertIn("Verified", self.verify_file(json.dumps(self.report), 0))

    def test_browser_processes_use_the_host_installation(self):
        key = "PLAYWRIGHT_BROWSERS_PATH"
        with tempfile.TemporaryDirectory() as work, patch.object(review, "ROOT", Path(work).resolve()):
            local = review.ROOT / review.DRIVER / ".local-browsers"
            local.mkdir(parents=True)
            for value, expected in (("0", str(local)), (str(review.ROOT), str(review.ROOT)), ("", "")):
                jobs = []
                for record in self.report["observations"].values():
                    jobs.extend([subprocess.CompletedProcess([], 0, ""),
                                 subprocess.CompletedProcess([], 0, record["stdout"])])
                with (self.subTest(value=value), patch.dict(os.environ, {key: value}),
                      patch.object(review, "run_process", side_effect=jobs) as run, redirect_stderr(io.StringIO())):
                    review.collect("local")
                    self.assertEqual(os.environ[key], value)
                    self.assertEqual(run.call_count, 24)
                    for call in run.call_args_list:
                        self.assertEqual(call.kwargs["env"][key], expected)

    def test_substituted_or_failed_observation_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "different source"):
            review.verify(self.report, "different")
        records = self.report["observations"]
        records["cleanup"] = records["approval"]
        with self.assertRaisesRegex(ValueError, "Wrong or missing"):
            review.verify(self.report, "local")
        records["approval"]["exit"] = 1
        with self.assertRaisesRegex(ValueError, "Cargo failed"):
            review.verify(self.report, "local")

    def test_host_or_toolchain_changes_invalidate_the_report(self):
        for key in self.versions:
            with self.subTest(field=key):
                report = copy.deepcopy(self.report)
                report["environment"][key] = "different"
                with self.assertRaisesRegex(ValueError, "different operational environment"):
                    review.verify(report, "local")
                with patch.dict(self.versions, {key: None}):
                    with self.assertRaisesRegex(ValueError, "missing operational environment field: " + key):
                        review.collect("local")

    def test_signal_during_copy_or_between_commands_stops_before_the_next_launch(self):
        for phase in ("copy", "build", "test"):
            signals = type(review.exits)()
            jobs = []
            def stop(*_, **kwargs):
                jobs.append(kwargs["cwd"])
                if len(jobs) == 1 and phase == "test":
                    return subprocess.CompletedProcess([], 0, "")
                signals.stop(15, None)
                return subprocess.CompletedProcess([], 0, self.report["observations"]["approval"]["stdout"])

            self.snapshot.side_effect = (lambda *_: signals.stop(15, None)) if phase == "copy" else None
            with (self.subTest(phase=phase), patch.object(review, "exits", signals),
                  patch.object(review, "run_process", side_effect=stop),
                  redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised):
                review.collect("local")
            self.assertEqual(raised.exception.code, 143)
            self.assertEqual(len(jobs), {"copy": 0, "build": 1, "test": 2}[phase])
            self.assertFalse(self.snapshot.call_args.args[1].parent.exists())

    def test_build_overrides_are_refused_by_name_without_values(self):
        self.snapshot.side_effect = AssertionError("unexpected source copy with a build override")
        for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC", "RUSTC_WRAPPER",
                    "RUSTC_WORKSPACE_WRAPPER", "CARGO_INCREMENTAL", "CARGO_BUILD_INCREMENTAL", "CARGO_BUILD_TARGET",
                    "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
                    "CARGO_BUILD_RUSTFLAGS", "CARGO_PROFILE_RELEASE_LTO", "CARGO_TARGET_FIXTURE_RUSTFLAGS",
                    "CARGO_TARGET_FIXTURE_RUNNER", "CARGO_TARGET_FIXTURE_LINKER"):
            with self.subTest(key=key), patch.dict(os.environ, {key: "private marker"}):
                self.snapshot.reset_mock()
                with self.assertRaisesRegex(ValueError, f"unset build override '{key}'") as raised:
                    review.collect("local")
                self.assertNotIn("private marker", str(raised.exception))
                self.snapshot.assert_not_called()
                with self.assertRaisesRegex(ValueError, f"unset build override '{key}'"):
                    review.verify(self.report, "local")
        self.assertEqual(review.host(env={"CARGO_BUILD_BUILD_DIR": "dir", "CARGO_TARGET_DIR": "dir",
                                          "CARGO_BUILD_JOBS": "2"}), self.versions)

    def test_browser_openssl_requirement_is_checked_before_copying(self):
        self.snapshot.side_effect = AssertionError("unexpected source copy with unsupported OpenSSL")
        for version in ("LibreSSL 3.9", "OpenSSL 2.0", "OpenSSL 1.1.1"):
            with patch.dict(self.versions, {"openssl": version}):
                with self.assertRaisesRegex(ValueError, "browser checks require OpenSSL 3 or later"):
                    review.collect("local")
                self.snapshot.assert_not_called()
        for version in ("OpenSSL 3.0.0", "OpenSSL 4.1.1"):
            with patch.dict(self.versions, {"openssl": version}):
                self.assertEqual(review.host()["openssl"], version)

    def test_scoped_toolchains_must_match_before_the_first_build(self):
        for location, key, reason in [
            ("copy", "rust", "different toolchain in isolated copy"),
            ("lab", "node", "different Node.js in browser test directory"),
            ("lab", "openssl", "different OpenSSL in browser test directory"),
            ("copy", "openssl", "different toolchain in isolated copy"),
        ]:
            def versions(*, cwd, env):
                if cwd == review.ROOT:
                    return self.versions
                source = self.snapshot.call_args.args[1]
                target = source if location == "copy" else source / "apps/delegation-demo"
                self.assertEqual(env["CARGO_TARGET_DIR"], str(source.parent))
                changed = "OpenSSL 4.1.1" if key == "openssl" else "changed"
                return dict(self.versions, **{key: changed}) if cwd == target else self.versions

            self.environment.side_effect = versions
            with self.subTest(location=location), patch.object(review, "run_process") as run:
                with self.assertRaisesRegex(ValueError, reason):
                    review.collect("local")
                run.assert_not_called()

    def test_inventory(self):
        self.assertEqual(review.CHECKS, EXPECTED)

    def test_inventory_points_to_test_functions_and_features(self):
        # Catch a renamed fixture early. Only Cargo can confirm the compiled selection.
        files = {
            "approval": "crates/gnap-as/tests/concurrent_management.rs",
            "cleanup": "crates/gnap-as/tests/user_codes.rs",
            "recovery": "crates/gnap-as/tests/storage_failures.rs",
            "receipt": "crates/gnap-client/src/session/tests/receipt.rs",
            "resource": "crates/gnap-rs/tests/authorize.rs",
            "interrupt": "crates/gnap-conformance/tests/scenario.rs",
            "registration": "apps/delegation-demo/src/registration_tests.rs",
            "downstream": "apps/delegation-demo/src/derivation_tests.rs",
            "identity": "apps/delegation-demo/src/identity/tests/browser.rs",
            "secondary": "apps/delegation-demo/src/identity/tests/browser.rs",
            "workbench": "apps/conformance-web/src/lib.rs",
            "outage": "apps/biscuit-files/tests/processes.rs",
        }
        self.assertEqual(files.keys(), review.CHECKS.keys())
        for label, (args, test) in review.CHECKS.items():
            text = (review.ROOT / files[label]).read_text(encoding="utf-8")
            name = re.escape(test.split("::")[-1])
            pattern = rf"(?m)^\s*#\[(?:tokio::)?test(?:\(.*\))?\]\s*(?:async )?fn {name}\("
            self.assertEqual(len(re.findall(pattern, text)), 1, label)
            if "--features" in args:
                manifest = review.ROOT / args.split("--manifest-path ")[1].split()[0]
                features = tomllib.loads(manifest.read_text(encoding="utf-8"))["features"]
                self.assertIn(args.split("--features ")[1], features, label)

    def test_collection_retains_local_diagnostics_and_cleans_the_directory(self):
        for result in (subprocess.CompletedProcess([], 101, "failed assertion"),
                       subprocess.TimeoutExpired("cargo", 600, output=b"failed assertion")):
            errors = io.StringIO()
            with patch.object(review, "run_process", side_effect=[result]) as run, redirect_stderr(errors):
                with self.assertRaisesRegex(ValueError, "approval: build"):
                    review.collect("local")
            self.assertIn("failed assertion", errors.getvalue())
            env = run.call_args.kwargs["env"]
            self.assertEqual(env["CARGO_TARGET_DIR"], env["TMPDIR"])
            self.assertFalse(Path(env["TMPDIR"]).exists())

    def verify_file(self, contents, expected, revisions=("local", "local")):
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(contents, encoding="utf-8")
            with patch.object(review, "checkout", side_effect=revisions), redirect_stderr(errors):
                self.assertEqual(review.main(["--verify", str(path)]), expected)
        self.assertNotIn("private marker", errors.getvalue())
        self.assertNotIn("Traceback", errors.getvalue())
        return errors.getvalue()

    def test_verifier_handles_malformed_files_without_echoing_input(self):
        for wire in ('{"nested":{"private marker":1,"private marker":2}}', "[" * 10000, "{"):
            self.assertIn("cannot read operational report", self.verify_file(wire, 1))
        for value in ("private marker", {"stdout": ["private marker"]}):
            self.report["observations"]["cleanup"] = value
            self.assertIn("invalid output for cleanup", self.verify_file(json.dumps(self.report), 1))

    def test_verifier_checks_revision_and_names_the_failed_observation(self):
        wire = json.dumps(self.report)
        self.assertIn("not authenticated or replayed", self.verify_file(wire, 0))
        self.assertIn("sources changed", self.verify_file(wire, 1, ("local", "changed")))
        self.report["observations"]["recovery"]["stdout"] = "private marker"
        self.assertIn("recovery: Unexpected", self.verify_file(json.dumps(self.report), 1))

    def test_signal_is_deferred_until_directory_removal(self):
        signals = type(review.exits)()
        removed = []

        class InterruptedDirectory(tempfile.TemporaryDirectory):
            def cleanup(self):
                signals.stop(15, None)
                super().cleanup()
                removed.append(not Path(self.name).exists())

        with patch.object(review, "exits", signals), patch.object(tempfile, "TemporaryDirectory", InterruptedDirectory):
            with patch.object(review, "CHECKS", {}), self.assertRaises(SystemExit) as raised:
                review.collect("local")
        self.assertEqual(raised.exception.code, 143)
        self.assertEqual(removed, [True])

    def test_cold_build_and_test_have_separate_budgets(self):
        built = subprocess.CompletedProcess([], 0, "")
        with patch.object(review, "run_process", side_effect=[built, subprocess.TimeoutExpired("cargo", 1)]) as run:
            with self.assertRaisesRegex(ValueError, "approval: test timeout"):
                review.collect("local")
        build, execute = run.call_args_list
        self.assertIn("--no-run", build.args[0])
        self.assertEqual(build.kwargs["timeout"], review.BUILD_SECONDS)
        self.assertIn("--exact", execute.args[0])
        self.assertEqual(execute.kwargs["timeout"], review.TEST_SECONDS)
        with patch.object(review, "monotonic", side_effect=[0, review.REVIEW_SECONDS]):
            with self.assertRaisesRegex(ValueError, "approval: review deadline reached before build"):
                review.collect("local")

        with patch.object(review, "monotonic", side_effect=[0, review.REVIEW_SECONDS - 10]):
            with patch.object(review, "run_process", side_effect=subprocess.TimeoutExpired("cargo", 10)) as run:
                with self.assertRaisesRegex(ValueError, "^approval: build review deadline$"):
                    review.collect("local")
            self.assertEqual(run.call_args.kwargs["timeout"], 10)

    def test_collection_selects_one_serial_test_per_observation_from_the_copy(self):
        jobs = []
        for record in self.report["observations"].values():
            jobs.extend([subprocess.CompletedProcess([], 0, ""),
                         subprocess.CompletedProcess([], 0, record["stdout"])])
        with patch.object(review, "run_process", side_effect=jobs) as run, redirect_stderr(io.StringIO()):
            report = review.collect("local")
        self.assertEqual(report, self.report)
        review.verify(report, "local")
        self.assertEqual(run.call_count, 24)
        self.snapshot.assert_called_once()
        revision, source = self.snapshot.call_args.args
        self.assertEqual(revision, "local")
        self.assertNotEqual(source, review.ROOT)
        for i, (args, name) in enumerate(EXPECTED.values()):
            build, test = run.call_args_list[2*i:2*i+2]
            self.assertEqual(build.kwargs["cwd"], source)
            self.assertEqual(test.kwargs["cwd"], source)
            command = ["cargo", "test", "--locked", *args.split()]
            self.assertEqual(build.args[0], [*command, "--no-run"])
            self.assertEqual(test.args[0], [*command, "--", "--exact", "--format", "pretty",
                                            "--test-threads=1", name])
        self.assertFalse(source.exists())

    def test_failed_output_names_the_selection(self):
        jobs = [subprocess.CompletedProcess([], 0, text) for text in ("", "running 0 tests")]
        with patch.object(review, "run_process", side_effect=jobs), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "approval: Unexpected"):
                review.collect("local")

    def test_cleanup_error_preserves_failed_operation(self):
        class RemovalFailure(tempfile.TemporaryDirectory):
            def cleanup(self):
                super().cleanup()
                raise OSError("fixture removal failure")

        errors = io.StringIO()
        with patch.object(tempfile, "TemporaryDirectory", RemovalFailure), redirect_stderr(errors):
            with patch.object(review, "run_process", side_effect=subprocess.TimeoutExpired("cargo", 1)):
                with self.assertRaisesRegex(ValueError, "approval: build timeout"):
                    review.collect("local")
            with patch.object(review, "CHECKS", {}), self.assertRaisesRegex(OSError, "fixture removal"):
                review.collect("local")
        self.assertIn("Could not remove review workspace", errors.getvalue())

    def test_flush_fails_before_success_is_announced(self):
        output = Mock()
        output.flush.side_effect = OSError("full disk")
        errors = io.StringIO()
        with patch.object(review, "collect", return_value=self.report), patch.object(review, "install_exit_handlers"):
            with patch.object(review, "checkout", return_value="local"), patch.object(sys, "stdout", output):
                with redirect_stderr(errors):
                    self.assertEqual(review.main([]), 1)
        output.write.assert_called_once_with(review.ledger.canonical(self.report))
        self.assertIn("Operational review failed: full disk", errors.getvalue())
        self.assertNotIn("Verified", errors.getvalue())


class SnapshotTests(unittest.TestCase):
    def test_driver_requires_the_package_name_and_a_nonempty_string_pin(self):
        with tempfile.TemporaryDirectory() as work:
            browser = Path(work)
            driver = browser / "driver"
            driver.mkdir()
            for name, pin in [("other", "1.0.0"), ("playwright-core", None),
                              ("playwright-core", ""), ("playwright-core", 1)]:
                with self.subTest(name=name, pin=pin):
                    manifest = {"dependencies": {"playwright-core": pin}}
                    installed = {"name": name, "version": pin}
                    (browser / "package.json").write_text(json.dumps(manifest), encoding="utf-8")
                    (driver / "package.json").write_text(json.dumps(installed), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "playwright-core differs from tracked pin"):
                        review.check_driver(browser, driver)

    def test_snapshot_uses_checked_bytes_and_the_installed_driver(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "original"
            source = Path(work) / "snapshot"
            driver = Path("apps/delegation-demo/tests/browser/node_modules/playwright-core")
            (root / driver).mkdir(parents=True)
            (root / driver / "index.js").write_bytes(b"fixture")
            cache = root / driver / ".local-browsers"
            cache.mkdir()
            (cache / "fixture").write_bytes(b"browser")
            (root / driver / "nested" / ".local-browsers").mkdir(parents=True)
            package = driver.parents[1] / "package.json"
            manifest = b'{"dependencies":{"playwright-core":"1.0.0"}}'
            (root / package).write_bytes(manifest)
            installed = root / driver / "package.json"
            installed.write_text('{"name":"playwright-core","version":"1.0.0"}')
            (root / "tracked").write_bytes(b"one")
            (root / "executable").write_bytes(b"one")
            (root / "untracked").write_bytes(b"extra")
            digest = hashlib.sha1(b"blob 3\0one").hexdigest().encode()
            tree = b"100644 blob " + digest + b"\ttracked\0"
            tree += b"100755 blob " + digest + b"\texecutable\0"
            header = f"blob {len(manifest)}\0".encode()
            blob = hashlib.sha1(header + manifest).hexdigest().encode()
            tree += b"100644 blob " + blob + b"\t" + package.as_posix().encode() + b"\0"
            with patch.object(review, "ROOT", root), patch.object(subprocess, "check_output", return_value=tree) as git:
                review.snapshot("revision", source)
                git.assert_called_once_with(
                    ["git", "--no-replace-objects", "ls-tree", "-r", "-z", "revision"], cwd=root)
                self.assertFalse((source / driver / ".local-browsers").exists())
                self.assertTrue((source / driver / "nested" / ".local-browsers").is_dir())
                self.assertEqual((cache / "fixture").read_bytes(), b"browser")

                def stale_copy(_, destination, **_kwargs):
                    destination.mkdir(parents=True)
                    (destination / "package.json").write_text('{"name":"playwright-core","version":"0.9.0"}')

                with patch.object(review.shutil, "copytree", side_effect=stale_copy):
                    with self.assertRaisesRegex(ValueError, "playwright-core differs from tracked pin"):
                        review.snapshot("revision", Path(work) / "changed-copy")
                installed.write_text('{"name":"playwright-core","version":"0.9.0"}')
                stale = Path(work) / "stale"
                with self.assertRaisesRegex(ValueError, "playwright-core differs from tracked pin"):
                    review.snapshot("revision", stale)
                self.assertFalse((stale / driver).exists())
                installed.unlink()
                with self.assertRaisesRegex(ValueError, "cannot read playwright-core manifests"):
                    review.snapshot("revision", Path(work) / "missing")
                (root / "tracked").write_bytes(b"two")
                self.assertEqual((source / "tracked").read_bytes(), b"one")
                if os.name == "posix":
                    self.assertTrue((source / "executable").stat().st_mode & 0o100)
                    self.assertFalse((source / "tracked").stat().st_mode & 0o111)
                self.assertFalse((source / "untracked").exists())
                self.assertEqual((source / driver / "index.js").read_bytes(), b"fixture")
                with self.assertRaisesRegex(ValueError, "'tracked': tracked file differs from revision"):
                    review.snapshot("revision", Path(work) / "second")

    def test_collection_and_verification_both_require_unchanged_documentation(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root / "CHANGELOG.md"
            path.write_bytes(b"two")
            digest = hashlib.sha1(b"blob 3\0one").hexdigest().encode()
            tree = b"100644 blob " + digest + b"\tCHANGELOG.md\0"
            with (patch.object(review, "ROOT", root), patch.object(review, "install_exit_handlers"),
                  patch.object(review, "peer_checkout", return_value="revision"),
                  patch.object(subprocess, "check_output", return_value=tree),
                  patch.object(review, "collect") as collect, patch.object(review, "read_report") as read):
                for args in ([], ["--verify", "saved.json"]):
                    errors = io.StringIO()
                    with redirect_stderr(errors):
                        self.assertEqual(review.main(args), 1)
                    self.assertIn("'CHANGELOG.md': tracked file differs from revision", errors.getvalue())
                collect.assert_not_called()
                read.assert_not_called()
                path.unlink()
                with self.assertRaisesRegex(ValueError, "'CHANGELOG.md': expected a regular source file"):
                    review.checkout()


class OperationalCheckoutTests(GitTestCase):
    def test_dirty_inputs_name_the_offending_path_in_both_modes(self):
        tools = self.root / "tools"
        tools.mkdir()
        (tools / "sample").write_text("tracked")
        self.git("add", "tools")
        self.git("commit", "-qm", "test fixture")
        self.enterContext(patch.object(peer_evidence, "ROOT", self.root))
        self.enterContext(patch.object(review, "ROOT", self.root))
        self.enterContext(patch.object(review, "install_exit_handlers"))
        self.assertEqual(review.checkout(), self.git("rev-parse", "HEAD"))
        for relative in ("tools/scratch", "apps/demo/build.rs", "tools/sample"):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("changed")
            for args in ([], ["--verify", "saved.json"]):
                errors = io.StringIO()
                with redirect_stderr(errors):
                    self.assertEqual(review.main(args), 1)
                self.assertIn(f"operational review requires clean inputs, check '{relative}'", errors.getvalue())
            if relative != "tools/sample":
                path.unlink()

    def test_version_commands_use_the_requested_directory_and_environment(self):
        env = {"PROFILE": "fixture"}
        with patch.object(subprocess, "check_output", return_value="version") as run:
            peer_evidence.environment(cwd=self.root, env=env)
        self.assertEqual({call.args[0][0] for call in run.call_args_list}, {"cargo", "rustc", "node", "openssl"})
        for call in run.call_args_list:
            self.assertEqual(call.kwargs["cwd"], self.root)
            self.assertEqual(call.kwargs["env"], env)
