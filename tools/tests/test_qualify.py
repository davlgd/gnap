"""Mutation checks for criterion-level source review and execution attribution."""

import copy
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import qualify as q
from tools.tests.git_fixture import GitTestCase

idx = q.idx
Error = q.ledger.LedgerError
WEB = "rfc9635:section-appendix.c.1-1:bcp14-1"
DEVICE = "rfc9635:section-3.3.4-5:bcp14-1"
FORMATS = "rfc9767:section-3.1-3.6.1:bcp14-2"


def accepted(key=FORMATS, role="AS", **changes):
    return dict({"occurrence": key, "role": role, "criterion": "acceptance", "extent": "partial",
                 "kind": "rust", "reference": "case:rs-publish", "excerpt": "@case",
                 "assertion": "Registration appears in the enabled response.", "reproduce": "@case",
                 "limit": "That field alone says nothing about supported formats."}, **changes)


def missing(key=FORMATS, role="AS"):
    return accepted(key, role, criterion="control", extent="missing", kind="none", reference="-",
                    excerpt="-", assertion="-", reproduce="-", limit="No comparison recorded.")


class Qualifications(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = idx.checked()

    def test_inventory_and_static_scope(self):
        document = q.build(idx.ROOT, self.index)
        rows = document["decisions"]
        self.assertEqual(len({(r["occurrence"], r["role"]) for r in rows}), 620)
        self.assertEqual(len(document["guidance"]), 7)
        ledger = document["historical_ledger"]
        self.assertEqual((ledger["blocks"], len(ledger["claimed_blocks"])), (339, 2))
        self.assertIsNone(ledger["receipt_states"])
        for criterion in q.CRITERIA:
            self.assertEqual(sum(document["totals"][criterion].values()), 620)
            self.assertTrue(all(r[criterion]["execution"] == "unobserved" for r in rows))
        by_role = {(r["occurrence"], r["role"]): r for r in rows}
        browser = by_role[DEVICE, "client"]
        self.assertEqual(browser["cases"], [])
        self.assertEqual(browser["acceptance"]["kind"], "browser")
        self.assertIn("secondary-device.mjs", browser["acceptance"]["path"])
        self.assertIn("rs-publish", by_role[FORMATS, "AS"]["cases"])
        deletion = by_role["rfc9635:section-6.2-6:bcp14-2", "AS"]
        self.assertEqual(deletion["acceptance"]["reference"], "case:token-delete")
        self.assertEqual(deletion["control"]["reference"], "case:token-delete-after-grant")
        self.assertEqual(deletion["control"]["extent"], "partial")
        self.assertEqual(deletion["control"]["test"],
                         "the_first_token_delete_after_grant_revocation_finds_no_binding")

    def test_selected_pair_is_required_even_after_resealing(self):
        # Work on real qualification files. An absent pair used to turn into
        # two implicit missing observations even for a selected decision.
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        directory = root / "qualification"
        shutil.copytree(idx.ROOT / q.DIRECTORY, directory)
        path = directory / "148.tsv"
        prefix = f"{FORMATS}\tAS\t"
        lines = path.read_text().splitlines(keepends=True)
        kept = [line for line in lines if not line.startswith(prefix)]
        self.assertEqual(len(lines) - len(kept), 2)

        def reseal(extra):
            path.write_text("".join(kept + extra))
            seal = q.qualification(idx.ROOT, self.index, 148, check=False)[1]
            (directory / "148.sha256").write_text(seal + "\n")

        with patch.object(q, "DIRECTORY", directory):
            reseal([])
            with self.assertRaisesRegex(Error, "Missing selected qualification for 148 " + FORMATS + " AS"):
                q.build(idx.ROOT, self.index)

            # A reviewer may instead document each gap explicitly. The Rust
            # link on this role cannot supply execution for those gaps.
            records = [dict(missing(), criterion=field) for field in q.CRITERIA]
            reseal(["\t".join(row.values()) + "\n" for row in records])
            rows = q.build(idx.ROOT, self.index, sdk="fixture")["decisions"]
            row = next(r for r in rows if r["occurrence"] == FORMATS and r["role"] == "AS")
            self.assertTrue(row["cases"])
            for field in q.CRITERIA:
                self.assertEqual(row[field]["extent"], "missing")
                self.assertEqual(row[field]["execution"], "unobserved")
                self.assertEqual(row[field]["limit"], missing()["limit"])

    def test_partial_case(self):
        batch = q.read_slice(idx.ROOT, self.index, 148, [accepted(), missing()])
        evidence = batch[FORMATS, "AS"]["acceptance"]
        self.assertIn("resource_registration_endpoint", evidence["excerpt"])
        self.assertIn("--test resource_registration -- --exact registration_is_opt_in", evidence["reproduce"])
        self.assertEqual(evidence["extent"], "partial")
        self.assertEqual(batch[FORMATS, "AS"]["control"]["extent"], "missing")

    def sibling_registration_excerpt(self):
        case = self.index["cases"]["rs-publish"]
        sibling = self.index["cases"]["rs-owner"]
        self.assertEqual(sibling["path"], case["path"])
        self.assertNotEqual(sibling["test"], case["test"])
        self.assertEqual((idx.ROOT / case["path"]).read_text().count(sibling["literal"]), 1)
        return sibling["literal"]

    def test_named_test_only(self):
        other = self.sibling_registration_excerpt()
        with self.assertRaisesRegex(Error, "Stale assertion for rs-publish"):
            q.read_slice(idx.ROOT, self.index, 148, [accepted(excerpt=other), missing()])

    def test_malformed_pairs(self):
        for records, error in [
            ([accepted()], "Missing acceptance or control"),
            ([accepted(), accepted()], "repeated criterion"),
            ([accepted(reference="case:rs-development"), missing()], "not linked to this role"),
            ([accepted(role="client"), missing()], "Wrong topic or role"),
            ([accepted(), dict(missing(), limit="-")], "Missing qualification limit"),
            ([accepted(), dict(missing(), excerpt="@case")], "missing result cannot cite evidence"),
            ([accepted(assertion="-"), missing()], "Incomplete evidence"),
            ([accepted(extent="passed"), missing()], "Invalid extent"),
            ([accepted(kind="browser"), missing()], "requires the rust kind"),
            ([accepted(excerpt="metadata.get("), missing()], "Ambiguous excerpt in case rs-publish"),
        ]:
            with self.subTest(error=error), self.assertRaisesRegex(Error, error):
                q.read_slice(idx.ROOT, self.index, 148, records)

    def test_right_profile_wrong_role(self):
        row = accepted(WEB, kind="cli", reference="profile:c1:AS", excerpt="c1-allow-as-start",
                       assertion="The AS reports redirect on approval.", reproduce="gnap-conformance c1 --json")
        result = q.read_slice(idx.ROOT, self.index, 143, [row, missing(WEB)])
        self.assertEqual(len(result[WEB, "AS"]["acceptance"]["findings"]), 18)
        profile = q.profiles.observations(self.index, "c1")
        self.assertEqual(result[WEB, "AS"]["acceptance"].get("source_sha256"), profile["details_sha256"])
        for changes, error in [({"reference": "profile:c1:client"}, "Wrong Appendix C"),
                               ({"kind": "browser"}, "Expected an Appendix C acceptance check"),
                               ({"reference": "profile:c2:AS"}, "Wrong Appendix C"),
                               ({"excerpt": "c1-allow-client-start"}, "exact finding ID")]:
            with self.subTest(changes=changes), self.assertRaisesRegex(Error, error):
                q.read_slice(idx.ROOT, self.index, 143, [dict(row, **changes), missing(WEB)])
        with self.assertRaisesRegex(Error, "Expected an Appendix C acceptance check"):
            q.read_slice(idx.ROOT, self.index, 143, [row, dict(row, criterion="control")])

    def sdk_source(self):
        path = self.index["cases"]["rs-publish"]["path"]
        row = accepted(kind="sdk", reference=path, excerpt='metadata.get("token_formats_supported").is_none()',
                       assertion="The enabled response omits the token format list.",
                       limit="Only the enabled response is checked here.",
                       reproduce="cargo test --locked -p gnap-as --test resource_registration")
        # Pin this direct citation to its line. test_file_excerpt covers ambiguous matches.
        lines = (idx.ROOT / path).read_text().splitlines()
        number = next(i for i, line in enumerate(lines, 1) if row["excerpt"] in line)
        row["reference"] = f"{path}#{number}"
        return row, number

    def test_sdk_source_is_distinct_from_a_linked_case(self):
        row, number = self.sdk_source()
        with self.assertRaisesRegex(Error, "must cite a linked case"):
            q.read_slice(idx.ROOT, self.index, 148, [dict(row, kind="rust"), missing()])
        with self.assertRaisesRegex(Error, "Expected an SDK source under crates/"):
            q.read_slice(idx.ROOT, self.index, 148,
                         [dict(row, reference="compatibility/wire.rs", excerpt="fn detailed_start_has_an_independent_wire_oracle("), missing()])
        result = q.read_slice(idx.ROOT, self.index, 148, [row, missing()])
        self.assertEqual(result[FORMATS, "AS"]["acceptance"]["lines"], [number])

    def test_exact_sdk_excerpt_belongs_to_the_named_test(self):
        row, _ = self.sdk_source()
        name = self.index["cases"]["rs-publish"]["test"]
        command = row["reproduce"] + " -- "
        for selector in ("--exact " + name, name + " --exact"):
            q.file_source(idx.ROOT, dict(row, reproduce=command + selector))
        for selector, reason in [
            ("--exact response_loss_fresh_proof_and_owner_aliases_reuse_the_immutable_set", "outside exact Rust test"),
            ("--exact", "one exact test name"),
            ("--exact --exact", "one exact test name"),
            ("--exact " + name + " other", "one exact test name"),
            ("--exact ::" + name, "Invalid exact test name"),
            ("--exact absent", "Expected one test function"),
        ]:
            with self.subTest(selector=selector), self.assertRaisesRegex(Error, reason):
                q.file_source(idx.ROOT, dict(row, reproduce=command + selector))
        # A unique match just beyond the function must fail even without a line pin.
        sibling = dict(row, reproduce=command + "--exact " + name,
                       reference=row["reference"].split("#")[0],
                       excerpt=self.sibling_registration_excerpt())
        with self.assertRaisesRegex(Error, "outside exact Rust test"):
            q.file_source(idx.ROOT, sibling)

    def test_exact_excerpt_must_be_inside_the_function_body(self):
        code = ["#[test]", "fn check_it() {", "    first();", "    last();", "}"]
        row = accepted(kind="sdk", reference="sample.rs", reproduce="cargo test -- --exact check_it")
        for line in (3, 4):
            q.exact_source(row, "sample.rs", code, line)
        for line in (2, 5):
            with self.subTest(line=line), self.assertRaisesRegex(Error, "outside exact Rust test"):
                q.exact_source(row, "sample.rs", code, line)

    def test_exact_browser_selector_matches_its_script(self):
        command = "cd apps/delegation-demo && cargo test --locked --features browser-tests -- "
        module = "identity::tests::browser::"
        for script, excerpt, test, other in [
            ("identity.mjs", "await session.finish()", "identity_redirect", "secondary_device_push"),
            ("secondary-device.mjs", "ready.push_finish.received", "secondary_device_push", "identity_redirect"),
        ]:
            with self.subTest(script=script):
                row = accepted(kind="browser", reference="apps/delegation-demo/tests/browser/" + script,
                               excerpt=excerpt, reproduce=command + module + test + " --exact")
                q.file_source(idx.ROOT, row)
                q.file_source(idx.ROOT, dict(row, reproduce=command + "--exact " + module + test))
                for incomplete in ("cargo test --locked", command + module + test, command + module + other,
                                   command + module + test + " --ignored"):
                    with self.subTest(command=incomplete), self.assertRaisesRegex(Error, "one exact test name"):
                        q.file_source(idx.ROOT, dict(row, reproduce=incomplete))
                for missing in ("cd apps/delegation-demo && ", "--features browser-tests "):
                    with self.assertRaisesRegex(Error, "Expected the delegation demo browser test command"):
                        q.file_source(idx.ROOT, dict(row, reproduce=row["reproduce"].replace(missing, "")))
                for wrong in (other, "absent"):
                    with self.assertRaisesRegex(Error, "Wrong browser script"):
                        q.file_source(idx.ROOT, dict(row, reproduce=command + module + wrong + " --exact"))

    def test_file_excerpt(self):
        name = "apps/delegation-demo/tests/browser/secondary-device.mjs"
        command = ("cd apps/delegation-demo && cargo test --locked --features browser-tests -- "
                   "identity::tests::browser::secondary_device_push --exact")
        row = accepted(DEVICE, "client", kind="browser", reference=name, reproduce=command,
                       excerpt="await screen(", assertion="The browser opens another screen.")
        with self.assertRaisesRegex(Error, "ambiguous excerpt"):
            q.read_slice(idx.ROOT, self.index, 144, [row, missing(DEVICE, "client")])
        lines = (idx.ROOT / name).read_text().splitlines()
        number = next(i for i, line in enumerate(lines, 1) if row["excerpt"] in line)
        row["reference"] = f"{name}#{number}"
        result = q.read_slice(idx.ROOT, self.index, 144, [row, missing(DEVICE, "client")])
        self.assertEqual(result[DEVICE, "client"]["acceptance"]["lines"], [number])
        with self.assertRaisesRegex(Error, "Only a linked Rust case may use @case"):
            q.read_slice(idx.ROOT, self.index, 144,
                         [dict(row, reproduce="@case"), missing(DEVICE, "client")])
        for reference, error in [(name + "#1", "Missing or ambiguous"),
                                 (name + "#0", "Invalid line"), ("../outside", "escapes repository"),
                                 ("docs/interop.md", "Unexpected browser source")]:
            with self.subTest(reference=reference), self.assertRaisesRegex(Error, error):
                q.read_slice(idx.ROOT, self.index, 144,
                             [dict(row, reference=reference), missing(DEVICE, "client")])

    def test_missing_pair_or_changed_qualification_invalidates_review(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        target = root / q.DIRECTORY
        target.mkdir(parents=True)
        path = target / "148.tsv"
        name = self.index["cases"]["rs-publish"]["path"]
        (root / name).parent.mkdir(parents=True)
        shutil.copyfile(idx.ROOT / name, root / name)
        header = q.COLUMNS.replace(" ", "\t") + "\n"
        data = header + "".join("\t".join(row.values()) + "\n" for row in (accepted(), missing()))
        path.write_text(data)
        seal = q.qualification(root, self.index, 148, check=False)[1]
        (target / "148.sha256").write_text(seal + "\n")
        self.assertEqual(q.qualification(root, self.index, 148)[1], seal)
        for changed in (header, data.replace("partial", "full"), data.replace("No comparison", "A comparison")):
            path.write_text(changed)
            with self.assertRaisesRegex(Error, "Review qualifications"):
                q.qualification(root, self.index, 148)

    def test_seal_covers_sources_beyond_the_excerpt(self):
        direct, _ = self.sdk_source()
        for row in (direct, accepted()):
            with self.subTest(kind=row["kind"]), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                target = root / q.DIRECTORY
                target.mkdir(parents=True)
                index = copy.deepcopy(self.index)
                case = index["cases"]["rs-publish"]
                source = root / case["path"]
                source.parent.mkdir(parents=True)
                shutil.copyfile(idx.ROOT / case["path"], source)
                data = [q.COLUMNS.split(), row.values(), missing().values()]
                (target / "148.tsv").write_text("".join("\t".join(fields) + "\n" for fields in data))
                before, seal = q.qualification(root, index, 148, check=False)
                (target / "148.sha256").write_text(seal + "\n")
                self.assertEqual(q.qualification(root, index, 148)[1], seal)
                # Edit only the function header. Re-index the test as a fresh review would.
                header = f'fn {case["test"]}() {{'
                self.assertEqual(source.read_text().count(header), 1)
                source.write_text(source.read_text().replace(header, header + " // changed"))
                case.update(idx.locate(root, case))
                after = q.qualification(root, index, 148, check=False)[0]
                old = before[FORMATS, "AS"]["acceptance"]
                new = after[FORMATS, "AS"]["acceptance"]
                with self.assertRaisesRegex(Error, "Review qualifications and sources for 148"):
                    q.qualification(root, index, 148)
                self.assertEqual([k for k in old if old[k] != new[k]], ["source_sha256"])

    def test_verified_execution_remains_distinct_from_scope(self):
        # Feed a synthetic replay through the real SDK verifier. No execution is being claimed.
        from tools.tests.test_normative_review import LocalObservation as fixture
        fixture.setUpClass()
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "replay.json"
        path.write_text(q.ledger.canonical(fixture.sample))
        # Keep the real inventory, substituting two pairs with known evidence.
        # The direct excerpt and the linked case even share the same source file.
        direct, _ = self.sdk_source()
        profile = accepted(WEB, kind="cli", reference="profile:c1:AS", excerpt="c1-allow-as-start",
                           assertion="The AS reports redirect on approval.", reproduce="gnap-conformance c1 --json",
                           limit="Local C.1 approval only.")
        pairs = {143: [profile, missing(WEB)],
                 148: [accepted(), dict(direct, criterion="control")]}
        original = q.qualification

        def examples(root, index, topic):
            batch, seal = original(root, index, topic)
            if topic in pairs:
                batch.update(q.read_slice(root, index, topic, pairs[topic]))
            return batch, seal

        with (patch.object(q.subprocess, "check_output", return_value=fixture.inputs["revision"]),
              patch.object(q, "qualification", side_effect=examples),
              patch.object(q.review, "snapshot", return_value=(fixture.index, fixture.inputs)),
              patch.object(q.review, "environment", return_value=fixture.host),
              patch.object(q.ledger, "apply_evidence"), patch.object(q, "committed")):
            result = q.report(idx.ROOT, path)
            self.assertEqual(result["sdk_sha256"], q.ledger.digest(path.read_bytes()))
            # Keep the valid replay and snapshot, moving only the revision read by report.
            with patch.object(q.subprocess, "check_output", return_value="b" * 40):
                with self.assertRaisesRegex(Error, "Wrong SDK revision"):
                    q.report(idx.ROOT, path)
            rows = {(r["occurrence"], r["role"]): r for r in result["decisions"]}
            formats = rows[FORMATS, "AS"]
            web = rows[WEB, "AS"]
            browser = rows[DEVICE, "client"]["acceptance"]
            self.assertEqual(formats["acceptance"]["execution"], "SDK test passed", "linked case")
            self.assertEqual(formats["control"]["execution"], "unobserved", "direct SDK source")
            self.assertEqual(web["acceptance"]["execution"], "SDK test passed", "C.1 AS observation")
            self.assertEqual(web["control"]["execution"], "unobserved", "missing control")
            self.assertEqual(browser["kind"], "browser")
            self.assertEqual(browser["execution"], "unobserved", "browser journey")
            direct_cli = rows["rfc9635:section-appendix.c-3:bcp14-1", "AS"]["acceptance"]
            self.assertEqual(direct_cli["kind"], "cli")
            self.assertEqual(direct_cli["reference"], "tools/tests/test_normative_profiles.py")
            self.assertEqual(direct_cli["execution"], "unobserved", "direct CLI source")
            path.write_text(q.ledger.canonical(dict(fixture.sample, revision="older")))
            with self.assertRaisesRegex(Error, "inconsistent local observation"):
                q.report(idx.ROOT, path)

    def test_stale_revision_or_inconsistent_report(self):
        result = dict(q.build(idx.ROOT, self.index), revision="a" * 40)
        raw = q.ledger.canonical(result).encode()
        q.verify(result, raw)
        old = dict(result, revision="b" * 40)
        missing_control = copy.deepcopy(result)
        del missing_control["decisions"][0]["control"]
        for altered in (old, missing_control, dict(result, sdk_sha256="b" * 64)):
            with self.assertRaisesRegex(Error, "differs from this revision"):
                q.verify(result, q.ledger.canonical(altered).encode())


class QualificationCheckout(GitTestCase):
    def committed_report(self):
        index = idx.checked()
        report = q.build(idx.ROOT, index)
        names = {r["source"] for r in report["decisions"]}
        names.update(report["case_sources"].values())
        names.update(r[c]["path"] for r in report["decisions"] for c in q.CRITERIA if "path" in r[c])
        for pattern in ("conformance/*.*", "conformance/sources/*", "conformance/captures/*",
                        "conformance/receipts/*", "conformance/scenarios/*.py", "conformance/review/*",
                        "conformance/qualification/*", "tools/*.py", idx.BASELINE):
            names.update(str(p.relative_to(idx.ROOT)) for p in idx.ROOT.glob(pattern) if p.is_file())
        for name in names:
            (self.root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(idx.ROOT / name, self.root / name)
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        report["revision"] = self.git("rev-parse", "HEAD")
        q.committed(self.root, report)
        return report

    def test_revision_changed(self):
        report = self.committed_report()
        self.git("commit", "--allow-empty", "-qm", "move HEAD only")
        self.assertNotEqual(report["revision"], self.git("rev-parse", "HEAD"))
        with self.assertRaisesRegex(Error, "Revision changed during qualification"):
            q.committed(self.root, report)

    def test_missing_committed_input(self):
        report = self.committed_report()
        name = "untracked.rs"
        (self.root / name).write_text("// not committed")
        report["case_sources"]["extra"] = name
        with self.assertRaisesRegex(Error, r"Missing committed qualification inputs: \['untracked\.rs'\]"):
            q.committed(self.root, report)

    def test_hidden_source_drift(self):
        report = self.committed_report()
        path = "apps/delegation-demo/tests/browser/secondary-device.mjs"
        self.git("update-index", "--assume-unchanged", path)
        (self.root / path).write_text("changed")
        self.assertEqual(self.git("status", "--porcelain"), "")
        with self.assertRaisesRegex(q.peers.EvidenceError, "qualification input differs from revision"):
            q.committed(self.root, report)
