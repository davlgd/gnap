"""Build the visible SDK recipes in fresh Cargo projects, outside the checkout."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_migration as migration
from tools.check_consumers import CRATES_IO_INDEXES, PUBLISHED, REGISTRY, ROOT, SDK
from tools.check_published import verify_package
from tools.reader_recipes import STARTERS, Recipe, approval_exercise, inventory, package

CALLER = "tests::guide_helper_requires_an_agreed_subject"
APPROVALS = {
    "tests::guide_approval_selects_each_live_token_by_label",
    "tests::guide_approval_revokes_view_before_edit",
    "tests::guide_approval_requires_both_label_and_right_pairs",
}
TESTS = {
    "read": {"tests::" + name for name in (
        "both_constructors_send_the_expected_signed_read",
        "first_run_checks_approval_and_revocation",
        "only_a_write_grant_can_change_the_note",
        "replay_fails_while_the_token_remains_active",
        "revocation_changes_the_as_record_and_the_next_introspection",
        "missing_expiry_stops_before_either_policy",
        "finite_read_needs_the_right_but_no_subject",
        "subject_policy_denies_the_actual_as_response",
        "synthetic_subject_fixture_allows_the_same_policy",
        "the_route_conceals_an_unusable_as_response",
    )},
    "next": {
        "tests::owner_decisions_and_callbacks_follow_their_grants",
        "tests::replacement_waits_from_receipt_and_lost_replies_stop",
        "tests::files_never_falls_back_to_reports",
    },
    "https": {
        "https::tests::local_tls_target_and_body_limits",
        "https::tests::signed_content_reaches_the_listener",
        "https::tests::body_progress_cannot_extend_the_operation",
        "transport::tests::skip_expired_work_and_discard_a_late_result",
        "https::tests::an_outstanding_request_uses_the_original_deadline",
        "signed_requests_revocation_and_lost_grant",
        "worker::tests::cancellation_keeps_the_slot_until_completion",
    },
}


def manifest_for(manifest, candidate):
    if not candidate:
        return manifest
    # Change only SDK requirements, retaining serde_json and all other dependencies.
    before = tomllib.loads(manifest)
    for name, value in before["dependencies"].items():
        if name not in SDK:
            continue
        requirement = value["version"] if isinstance(value, dict) else value
        if requirement not in ("=" + PUBLISHED[-1], PUBLISHED[-1].rsplit(".", 1)[0]):
            raise ValueError(f"{name}: expected the current release")
        manifest = re.sub(rf'^{re.escape(name)} = (?:\{{ version = )?"[^"]+"',
                          lambda m: m[0].split('"')[0] + f'"={candidate}"', manifest, flags=re.M)
        if isinstance(value, dict):
            value["version"] = "=" + candidate
        else:
            before["dependencies"][name] = "=" + candidate
    if tomllib.loads(manifest) != before:
        raise ValueError("Unexpected change to the candidate manifest")
    return manifest


def verify_graph(path, data, stage, revision):
    """Match the lock, resolved sources and facade features before running any example."""
    manifest = tomllib.loads((path / "Cargo.toml").read_text(encoding="utf-8"))
    consumer = manifest["package"]["name"]
    lock = tomllib.loads((path / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    packages = data["packages"]
    roots = [p for p in packages if p["id"] == data["resolve"]["root"]]
    if (len(roots) != 1 or roots[0]["name"] != consumer
            or Path(roots[0]["manifest_path"]).resolve() != path / "Cargo.toml"):
        raise ValueError(f"{consumer}: unexpected consumer root")
    version = migration.CANDIDATE if stage else PUBLISHED[-1]
    if stage:
        checksums = migration.candidate_packages(path, stage, packages, revision, consumer=consumer)
    else:
        revision = migration.RELEASES[version]
    def identities(items):
        return sorted((p["name"], p["version"], p.get("source") or "") for p in items)
    if identities(packages) != identities(lock):
        raise ValueError(f"{consumer}: lockfile and dependency graph differ")
    direct = set(manifest["dependencies"]) & SDK
    sdk = [p for p in packages if p["name"] in SDK]
    names = {p["name"] for p in sdk}
    if (not direct or not direct <= names or len(names) != len(sdk)
            or any(p["name"].startswith("gnap-") and p["name"] not in SDK
                   for p in packages if p is not roots[0])):
        raise ValueError(f"{consumer}: missing or duplicate SDK packages")
    for package in packages:
        if package is not roots[0] and package["source"] != REGISTRY:
            raise ValueError(f"{consumer}: expected only registry dependencies")
    for p in sdk:
        name = p["name"]
        if p["version"] != version or p["rust_version"] != "1.95":
            raise ValueError(f"{name}: unexpected SDK version or compiler floor")
        digest = next(pkg["checksum"] for pkg in lock if pkg["name"] == name)
        if stage:
            if digest != checksums[name]:
                raise ValueError(f"{name}: staged checksum mismatch")
        else:
            source = Path(p["manifest_path"]).resolve().parent
            if (source.name != f"{name}-{version}" or source.parent.name not in CRATES_IO_INDEXES
                    or source.parent.parent.name != "src" or source.parent.parent.parent.name != "registry"):
                raise ValueError(f"{name}: expected unpacked crates.io source")
            verify_package(p, digest, revision)
        if name == "gnap":
            req = manifest["dependencies"]["gnap"]
            requested = set(req.get("features", [])) if isinstance(req, dict) else set()
            node, = [n for n in data["resolve"]["nodes"] if n["id"] == p["id"]]
            if set(node["features"]) != requested:
                raise ValueError(f"{consumer}: unexpected facade features")
    return len(sdk)


def transcript(name, output, expected):
    if output != expected:
        # Keep unexpected application output out of the report.
        raise ValueError(f"{name}: unexpected transcript")


def exercises(name, output, *, expected=None):
    passed = re.findall(r"^test (\S+) \.\.\. ok$", output, re.M)
    expected = TESTS[name] if expected is None else expected
    if (sorted(passed) != sorted(expected) or not passed
            or f"test result: ok. {len(passed)} passed; 0 failed; 0 ignored;" not in output):
        raise ValueError(f"{name}: incomplete exercise")
    return len(passed)


class Builder:
    def __init__(self, work, toolchain, stage=None, revision=None):
        self.work = work
        self.cargo = ["cargo", "+" + toolchain]
        self.stage = stage
        self.revision = revision
        self.env = migration.offline(work / "home", stage) if stage else os.environ.copy()
        self.env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        self.env["RUSTFLAGS"] = self.env.get("RUSTFLAGS", "") + " -D warnings"
        self.names = set()

    def run(self, path, *args):
        return subprocess.check_output([*self.cargo, *args], cwd=path, text=True, env=self.env, timeout=600)

    def program(self, path, expected):
        # Keep both output channels private, even on a failed application assertion.
        result = subprocess.run([*self.cargo, "run", "--quiet", "--locked"], cwd=path, text=True,
                                capture_output=True, timeout=600, env=self.env)
        if result.returncode or result.stderr:
            raise ValueError(f"{path.name}: expected a successful run with empty stderr")
        transcript(path.name, result.stdout, expected)

    def project(self, name, manifest, *, library=False):
        path = self.work / name
        crate = tomllib.loads(manifest)["package"]["name"]
        # Cargo can reuse a previous root binary with the same package name. Control both
        # directories even when CI sets a shared build directory outside the target tree.
        target = self.work / ("target" if crate not in self.names else "target-" + name)
        self.names.add(crate)
        self.env.update(CARGO_TARGET_DIR=str(target), CARGO_BUILD_BUILD_DIR=str(target))
        self.run(self.work, "new", "--vcs", "none", "--lib" if library else "--bin", path)
        (path / "Cargo.toml").write_text(manifest, encoding="utf-8")
        return path

    def check_reuse(self):
        manifest = package("same-name", "")
        for label in ("first", "second"):
            path = self.project(label, manifest)
            (path / "src/main.rs").write_text(f'fn main() {{ println!("{label}"); }}\n', encoding="utf-8")
            self.run(path, "generate-lockfile")
            self.program(path, label + "\n")
        print("Two projects with the same package name ran distinct binaries", flush=True)

    def start(self, recipe):
        manifest = manifest_for(recipe.manifest, migration.CANDIDATE if self.stage else None)
        path = self.project(recipe.name, manifest, library=recipe.library)
        for file, text in recipe.sources.items():
            (path / "src" / file).write_text(text, encoding="utf-8")
        self.run(path, "generate-lockfile")
        data = json.loads(self.run(path, "metadata", "--locked", "--format-version", "1"))
        count = verify_graph(path, data, self.stage, self.revision)
        return path, count

    def execute(self, recipe, helper):
        path, count = self.start(recipe)
        if recipe.library:
            self.run(path, "check", "--locked", "--lib")
            action = "checked function"
        else:
            self.program(path, recipe.output)
            action = "ran program"
        if recipe.name in STARTERS:
            if recipe.name == "read":
                self.run(path, "fmt", "--check")
                action += ", checked formatting"
            tests = self.run(path, "test", "--locked", "--", "--color", "never")
            passed = exercises(recipe.name, tests)
            if recipe.name == "read":
                # Each extension starts from the three original files.
                tests_file = path / "src/tests.rs"
                starter = recipe.sources["tests.rs"] + "\n"
                tests_file.write_text(starter + approval_exercise(), encoding="utf-8")
                self.run(path, "fmt", "--check")
                approvals = self.run(path, "test", "--locked", "guide_approval", "--", "--color", "never")
                passed += exercises(recipe.name, approvals, expected=APPROVALS)

                control = (ROOT / "compatibility/read_helper.rs").read_text(encoding="utf-8")
                tests_file.write_text(starter + "mod guide {\n" + helper + "\n}\n" + control, encoding="utf-8")
                caller = self.run(path, "test", "--locked", "--", CALLER, "--exact", "--color", "never")
                passed += exercises(recipe.name, caller, expected=[CALLER])
            action += f" and {passed} tests"
        print(f"{recipe.name}: {count} SDK packages, {action}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", choices=("1.95.0", "1.98.0"), default="1.95.0")
    parser.add_argument("--ci", action="store_true", help="Run the first read and both RS imports only")
    parser.add_argument("--stage", type=Path, help="Prepared candidate directory source and archives")
    parser.add_argument("--revision", help="Full staged revision")
    args = parser.parse_args()
    if args.stage or args.revision is not None:
        if (not args.stage or not re.fullmatch("[a-f0-9]{40}", args.revision or "")
                or not migration.CANDIDATE or migration.CANDIDATE in PUBLISHED):
            parser.error("Expected a private candidate, --stage and --revision")
        args.stage = args.stage.resolve()
        if args.stage.is_relative_to(ROOT):
            parser.error("Use a private stage outside the checkout")
    recipes = inventory()
    helper, = [r.sources["lib.rs"] for r in recipes if r.name == "guide-rs-facade"]
    if args.ci:
        recipes = [r for r in recipes if r.name in ("read", "guide-rs-direct", "guide-rs-facade")]
    version = migration.CANDIDATE if args.stage else PUBLISHED[-1]
    print(f"Rust {args.toolchain}, SDK {version}, {len(recipes)} recipes", flush=True)
    with tempfile.TemporaryDirectory(prefix="gnap-readers-") as directory:
        builder = Builder(Path(directory).resolve(), args.toolchain, args.stage, args.revision)
        builder.check_reuse()
        for recipe in recipes:
            builder.execute(recipe, helper)
            if recipe.name == "read":
                # Keep the original program-only run separate from the documented project.
                control = Recipe("read-two-files", recipe.manifest, {"main.rs": recipe.sources["main.rs"]},
                                 recipe.output)
                builder.execute(control, helper)


if __name__ == "__main__":
    main()
