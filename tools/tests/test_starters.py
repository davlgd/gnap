"""Verify the reader's inventory, exercise counts and independent Cargo outputs."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_starters as check
from tools import reader_recipes as recipes

READ = """AS approved files:read for 60 seconds
AS denied files:write for the same key
GET /notes -> 200 (original)
PUT /notes -> 403
GET /notes -> 200 (original)
AS revoked the token
GET /notes -> 403 (inactive)
"""


class Recipes(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        for pattern in ("crates/*/README.md", "crates/*/src/lib.rs", "crates/*/src/intro.rs",
                        "docs/getting-started.md", "docs/multiple-access-tokens.md", "compatibility/read_approval.rs",
                        "starters/*/Cargo.toml", "starters/*/README.md",
                        "starters/*/src/*.rs"):
            for path in recipes.ROOT.glob(pattern):
                dest = self.root / path.relative_to(recipes.ROOT)
                dest.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(path, dest)

    def rejected(self, name, old, new, diagnostic):
        path = self.root / name
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        try:
            path.write_text(text.replace(old, new, 1), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, diagnostic):
                recipes.inventory(self.root)
        finally:
            path.write_text(text, encoding="utf-8")

    def test_inventory(self):
        found = recipes.inventory(self.root)
        self.assertEqual(len(found), 19)
        self.assertEqual(len({r.name for r in found}), 19)
        self.assertEqual({r.name for r in found if r.library},
                         {"rustdoc-gnap-rs", "guide-rs-direct", "guide-rs-facade"})
        self.assertEqual({r.name for r in found if r.output}, {"read", "next", "https"})
        self.assertEqual(next(r.output for r in found if r.name == "read"), READ)
        self.assertEqual(set(next(r.sources for r in found if r.name == "https")),
                         {"main.rs", "https.rs", "messages.rs", "roles.rs", "transport.rs", "worker.rs"})
        for recipe in found:
            if recipe.library:
                self.assertIn("pub fn authorize_read<", recipe.sources["lib.rs"])
            elif not recipe.output:
                self.assertIn("fn main()", recipe.sources["main.rs"])

    def test_missing_duplicate_and_incomplete_instructions(self):
        doc = "crates/gnap-types/README.md"
        self.rejected(doc, "```rust", "```text", "Rust block.*found 0")
        self.rejected(doc, "```rust", "```rust,ignore\n```\n```rust", "Rust block.*found 2")
        self.rejected(doc, "cargo add gnap-types serde_json", "cargo add gnap-types", "serde_json")
        self.rejected(doc, "```rust", "```rust\n# fn main() {}", "hidden line")
        self.rejected(doc, "assert!(", "// assert!(", "executable assertion")
        self.rejected("crates/gnap-rs/src/lib.rs", 'include_str!("intro.rs")', '""', "same source")
        self.rejected("starters/read/README.md", "cargo run --quiet", "cargo check", "ordered setup")
        self.rejected("starters/read/README.md", "cargo test --locked", "cargo build", "ordered setup")
        self.rejected("starters/read/README.md", check.PUBLISHED[-1], "0.0.0", "published version")
        self.rejected("starters/next/README.md", "](src/labels.rs)", "](src/main.rs)", "labels.rs")
        self.rejected("starters/https/README.md", "```text", "```bash", "transcript")
        self.rejected("starters/https/README.md", "cargo test --locked", "cargo build", "ordered setup")

    def test_follow_the_documented_copy_and_command_order(self):
        helper = "crates/gnap-rs/src/lib.rs"
        for old, new in (("library project", "binary project"), ("`src/lib.rs`", "`src/main.rs`"),
                         ("`cargo check`", "`cargo run`")):
            self.rejected(helper, old, new, "project, destination and command")
        self.rejected("crates/gnap-registry/README.md", "`cargo run`", "`cargo check`", "destination")
        read = "starters/read/README.md"
        new, cd = "cargo new --bin first-read", "cd first-read"
        self.rejected(read, f"{new}\n{cd}", f"{cd}\n{new}", "ordered setup")
        self.rejected(read, "cargo fmt --check\n", "", "ordered setup")
        self.rejected(read, "[`src/tests.rs`](src/tests.rs)", "`src/tests.rs`", "instructions for src/tests.rs")
        self.rejected(read, "cargo test --locked", "cargo test --locked\ncargo test --locked", "ordered setup")
        self.rejected("starters/https/README.md", "[transport.rs](src/transport.rs)",
                      "[messages.rs](src/transport.rs)", "transport.rs")
        self.rejected("starters/https/README.md", "[messages.rs](src/messages.rs)",
                      "messages.rs", "messages.rs")
        self.rejected("starters/next/README.md", "[consent.rs](src/consent.rs), [continuation.rs](src/continuation.rs)",
                      "[consent.rs](src/continuation.rs), [continuation.rs](src/consent.rs)", "consent.rs")

    def test_missing_journey_or_file(self):
        (self.root / "starters/https/src/worker.rs").rename(self.root / "worker.rs")
        with self.assertRaisesRegex(ValueError, "https: check source inventory"):
            recipes.inventory(self.root)
        (self.root / "starters/https").rename(self.root / "https")
        with self.assertRaisesRegex(ValueError, "starter inventory"):
            recipes.inventory(self.root)

    def test_read_links_the_test_module_before_running(self):
        page = self.root / "starters/read/README.md"
        link = "[`src/tests.rs`](src/tests.rs)"
        text = page.read_text(encoding="utf-8")
        self.assertIn(link, text)
        run = "```bash\ncargo run --quiet\n```"
        self.assertIn(run, text)
        page.write_text(text.replace(link, "a file").replace(run, run + f"\n\nCopy {link}."), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "instructions for src/tests.rs"):
            recipes.inventory(self.root)

    def test_role_links_and_facade_instructions(self):
        page = "docs/getting-started.md"
        self.rejected(page, "Keep `serde_json`.", "Remove `serde_json`.", "facade instructions")
        self.rejected(page, "`gnap::server`", "`gnap::as`", "facade prefix")
        self.rejected(page, "prefixes `gnap_client`", "prefixes `gnap_my_client`", "facade prefix")
        self.rejected(page, "`gnap::client`, `gnap::crypto` and `gnap::types`.",
                      "`gnap::crypto`, `gnap::client` and `gnap::types`.", "facade prefix")
        path = self.root / page
        text = path.read_text(encoding="utf-8")
        a = "../crates/gnap-client/src/intro.rs"
        b = "../crates/gnap-as/src/intro.rs"
        path.write_text(text.replace(a, "PLACEHOLDER").replace(b, a).replace("PLACEHOLDER", b), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "wrong source link"):
            recipes.inventory(self.root)

    def test_role_features_and_registry_only(self):
        manifest = "starters/read/Cargo.toml"
        self.rejected(manifest, '"server", "rs"', '"server"', "role features")
        self.rejected(manifest, '[dependencies]', '[dependencies]\ngnap-client = "1"', "published facade")
        self.rejected(manifest, 'version = "=' + check.PUBLISHED[-1] + '"', 'path = "../gnap"', "published facade")
        self.rejected(manifest, 'serde_json = "1"', 'serde_json = { path = "../json" }', "registry dependency")

    def test_candidate_only_changes_sdk_requirements(self):
        for recipe in recipes.inventory(self.root):
            self.assertEqual(check.manifest_for(recipe.manifest, None), recipe.manifest)
            before = tomllib.loads(recipe.manifest)
            after = tomllib.loads(check.manifest_for(recipe.manifest, "0.0.1"))
            for name, dependency in before["dependencies"].items():
                if name in check.SDK:
                    if isinstance(dependency, dict):
                        dependency["version"] = "=0.0.1"
                    else:
                        before["dependencies"][name] = "=0.0.1"
            self.assertEqual(before, after)
        with self.assertRaisesRegex(ValueError, "current release"):
            check.manifest_for(recipes.package("stale", 'gnap = "=0.0.0"'), "0.0.1")

    def test_first_read_requires_more_than_a_flow_or_import(self):
        check.transcript("read", READ, READ)
        for value in ("", "grant approved\n", READ.replace("403", "200", 1), READ.replace("original", "changed"),
                      READ.rsplit("GET", 1)[0], READ + "private test value"):
            with self.assertRaisesRegex(ValueError, "^read: unexpected transcript$"):
                check.transcript("read", value, READ)

    def test_exercises_and_the_actual_helper_are_required(self):
        self.assertEqual(set(check.TESTS), set(recipes.STARTERS))
        self.assertEqual(len(check.TESTS["read"]), 10)
        helper = "test tests::guide_helper_requires_an_agreed_subject ... ok\n"
        one = "test result: ok. 1 passed; 0 failed; 0 ignored;"
        self.assertEqual(check.exercises("read", helper + one, expected=[check.CALLER]), 1)
        with self.assertRaisesRegex(ValueError, "incomplete exercise"):
            check.exercises("read", helper + one)
        for name, tests in check.TESTS.items():
            lines = [f"test {test} ... ok\n" for test in sorted(tests)]
            passed = f"test result: ok. {len(tests)} passed; 0 failed; 0 ignored;"
            self.assertEqual(check.exercises(name, "".join(lines) + passed), len(tests))
            for bad in ("", "".join(lines[1:]) + passed, "".join(lines) + passed.replace("0 ignored", "1 ignored"),
                        "".join(lines[:-1] + lines[:1]) + passed):
                with self.assertRaisesRegex(ValueError, "incomplete exercise"):
                    check.exercises(name, bad)

    def test_approval_exercise_uses_the_visible_policy_and_linked_tests(self):
        page = self.root / "docs/multiple-access-tokens.md"
        text = page.read_text(encoding="utf-8")
        code = text.split("```rust\n")[1].split("```")[0]
        tests = (self.root / "compatibility/read_approval.rs").read_text(encoding="utf-8")
        self.assertIn("Decision::ApproveTokens", code)
        self.assertEqual(recipes.approval_exercise(self.root), code + "\n" + tests)
        link = "](../compatibility/read_approval.rs)"
        command = "`cargo test --locked guide_approval`"
        for old, new, error in [
            ("```rust", "```text", "Rust block.*found 0"),
            ("```rust", "```rust,ignore\n```\n```rust", "Rust block.*found 2"),
            ("```rust", "```rust\n# struct Hidden;", "hidden line"),
        ]:
            with self.subTest(change=new):
                self.assertIn(old, text)
                page.write_text(text.replace(old, new, 1), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, error):
                    recipes.approval_exercise(self.root)

        policy = "approval: copy the policy once to src/tests.rs"
        target = "approval: copy the tests once to src/tests.rs"
        source = "approval: link once to compatibility/read_approval.rs"
        run = "approval: run cargo test --locked guide_approval once"
        order = "approval: give the test link, destination and command in that order"
        for old, new, error in [
            ("`src/tests.rs`", "`src/main.rs`", policy),
            ("`src/tests.rs`", "`src/tests.rs` and `src/tests.rs`", policy),
            (link + " to `src/tests.rs`", link + " to `src/main.rs`", target),
            (link + " to `src/tests.rs`", link + " to the same file", target),
            (link, "](../compatibility/read_helper.rs)", source),
            (link, link + " and [more]" + link, source),
            (link, "]", source),
            (command, "`cargo test --locked`", run),
            (command, command + " and `cargo run`", run),
            ("`src/tests.rs`. Run " + command, command + ". Copy them to `src/tests.rs`", order),
        ]:
            with self.subTest(change=new):
                self.assertIn(old, text)
                page.write_text(text.replace(old, new, 1), encoding="utf-8")
                with self.assertRaises(ValueError) as caught:
                    recipes.approval_exercise(self.root)
                self.assertEqual(str(caught.exception), error)

    def test_all_three_approval_tests_must_run(self):
        first = "test tests::guide_approval_selects_each_live_token_by_label ... ok\n"
        second = "test tests::guide_approval_requires_both_label_and_right_pairs ... ok\n"
        third = "test tests::guide_approval_revokes_view_before_edit ... ok\n"
        summary = "test result: ok. 3 passed; 0 failed; 0 ignored;"
        complete = second + third + first
        self.assertEqual(check.exercises("read", complete + summary, expected=check.APPROVALS), 3)
        for output in (
            first + second + summary, first + third + summary, second + third + summary,
            first + first + third + summary, complete, summary, complete + summary.replace("3 passed", "2 passed"),
        ):
            with self.subTest(output=output), self.assertRaisesRegex(ValueError, "incomplete exercise"):
                check.exercises("read", output, expected=check.APPROVALS)

    def test_repeat_name_isolates_both_output_directories(self):
        manifest = recipes.package("repeated", "")
        with patch.dict("os.environ", CARGO_TARGET_DIR="outer", CARGO_BUILD_BUILD_DIR="shared"):
            builder = check.Builder(self.root, "1.95.0")

        def new(path, *args):
            args[-1].mkdir()

        targets = set()
        with patch.object(builder, "run", side_effect=new):
            for name in ("one", "two", "three"):
                builder.project(name, manifest)
                output = builder.env["CARGO_TARGET_DIR"]
                self.assertEqual(builder.env["CARGO_BUILD_BUILD_DIR"], output)
                self.assertEqual(Path(output).parent, self.root)
                self.assertNotIn(output, targets)
                targets.add(output)

    def test_application_diagnostics_stay_out_of_the_report(self):
        builder = check.Builder(self.root, "1.95.0")
        for status, err in ((0, "private fixture"), (101, "")):
            result = subprocess.CompletedProcess([], status, READ, err)
            with patch.object(subprocess, "run", return_value=result) as run:
                with self.assertRaisesRegex(ValueError, "^read: expected a successful run with empty stderr$"):
                    builder.program(self.root / "read", READ)
                self.assertTrue(run.call_args.kwargs["capture_output"])


if __name__ == "__main__":
    unittest.main()
