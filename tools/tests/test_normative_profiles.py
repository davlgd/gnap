"""Appendix C parser fixtures. These tests never produce execution evidence."""

import copy
import contextlib
import io
import json
import subprocess
import tempfile
import tomllib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import normative_index as idx, normative_profiles as profiles, normative_review as review

# Distinct detail strings from the two SDK reports, grouped by the cases
# that share them. Reconstruct the wire shape in memory to mutate one item.
REDIRECT = {
    "client-start": "Send the intended redirect request once without extra fields and accept a valid offer.",
    "as-start": (
        "Return HTTP 200 with a JSON Content-Type and Cache-Control: no-store. Offer only redirect, with a "
        "finish nonce, no interaction extensions and the expected continuation URI and credential. Honor "
        "the announced wait, keep the redirect usable then and withhold identity and access."
    ),
    "client-finish": "Request redirect finish and continue once with the returned reference.",
    "as-finish": "Send the callback to the exact requested URI.",
}
CODE = {
    "client-start": (
        "Send the intended JSON grant request once without extra fields, requesting only the selected code "
        "mode. Accept a valid offer."
    ),
    "as-start": (
        "Return HTTP 200, no-store JSON with a nonempty finish nonce, no interaction extensions and the "
        "expected continuation URI and credential. Offer only a canonical code usable after the wait. "
        "Withhold access and identity."
    ),
    "client-finish": "Request push finish and continue once with the returned reference.",
    "as-finish": (
        "Prepare a JSON push callback for the exact requested URI with only the hash and the interaction "
        "reference."
    ),
}
CODE_URI = {
    "as-start": (
        "Return HTTP 200, no-store JSON with a nonempty finish nonce, no interaction extensions and the "
        "expected continuation URI and credential. Offer only a canonical code and its expected entry URI. "
        "Keep the code usable after the wait. Withhold access and identity."
    ),
}
SHARED = {
    "client-sha256": (
        "Reject an altered hash, refuse to continue locally before a valid callback, accept the SHA-256 "
        "callback once and reject its replay. Send no request during these checks."
    ),
    "as-sha256": "Bind both nonces, the reference and the grant endpoint with SHA-256.",
    "client-httpsig": "Send the string proof httpsig and sign both POSTs with distinct nonces.",
    "as-httpsig": "Accept both HTTP proofs and remember their nonces.",
    "client-jwk": "Present the client's single public JWK with alg PS256.",
    "as-jwk": "Import the presented JWK as the client's PS256 key.",
    "client-ps256": "Produce verifiable PS256 signatures on both requests.",
    "as-ps256": "Verify both signatures with the presented PS256 key.",
}
ALLOW = {
    "client-opaque": "Request and retain this AS's opaque identifier for the scenario owner.",
    "as-opaque": "Release the expected opaque identifier.",
    "client-id-token": "Request id_token and verify the identity with pinned trust and the session nonce.",
    "as-id-token": "Issue one valid ID Token for this subject, client and interaction.",
    "client-decision": "Accept one read token with a known signing key until its expiry.",
    "as-decision": (
        "Return HTTP 200 with a JSON Content-Type and Cache-Control: no-store. Issue one client-bound read "
        "token with the local lifetime and a value in the AS store. Include no error, interaction or "
        "continuation."
    ),
}
DENY = {
    "client-opaque": "Request opaque but retain no identifier on denial.",
    "as-opaque": "Withhold subject identifiers on denial.",
    "client-id-token": "Request id_token but retain no assertion on denial.",
    "as-id-token": "Withhold assertions on denial.",
    "client-decision": "Recognize user_denied and retain neither usable access nor a continuation.",
    "as-decision": (
        "Return HTTP 400 with a JSON Content-Type and Cache-Control: no-store. Include only the "
        "user_denied error, without a continuation, access or identity."
    ),
}
SCOPE = (
    "Selected local SDK checks with simulated consent and a single public JWK. "
    "A failure concerns a scenario requirement, which can be stricter than GNAP. "
    "No browser, network, independent peer or certification."
)
RFC = "https://www.rfc-editor.org/rfc/rfc9635.html#"


def fixture(command):
    modes = {"c1": REDIRECT} if command == "c1" else {"c2-user_code": CODE, "c2-user_code_uri": CODE | CODE_URI}
    findings = []
    for mode, interaction in modes.items():
        for decision, decision_checks, section in [("allow", ALLOW, "3.2.1"), ("deny", DENY, "3.6")]:
            for suffix, detail in (interaction | SHARED | decision_checks).items():
                ref = "section-" + section if suffix.endswith("-decision") else f"appendix-C.{command[1]}"
                findings.append({"id": f"{mode}-{decision}-{suffix}", "detail": detail,
                                 "reference": RFC + ref, "outcome": "passed"})
    return {
        "schema": "gnap-conformance/1", "tool": "gnap-conformance", "version": "test-version",
        "command": command, "target": "local-sdk-in-memory", "scope": SCOPE, "started": 123,
        "summary": {"passed": len(findings), "failed": 0, "inconclusive": 0, "skipped": 0, "not_applicable": 0},
        "findings": findings,
    }


def finding(report, name):
    return next(row for row in report["findings"] if row["id"] == name)


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows, blocks = idx.inventory(idx.ledger.ROOT)
        for issue in (143, 144):
            for decision in idx.table(idx.ROOT / idx.REVIEW / f"{issue}.tsv", idx.COLUMNS):
                rows[decision["occurrence"]]["roles"][decision["role"]] = decision
        cls.index = {"occurrences": rows, "blocks": blocks}

    def parse(self, report, command="c2"):
        return profiles.validate(self.index, command, "test-version", json.dumps(report).encode())

    def test_exact_matrix_and_all_id_bindings(self):
        for command, starts, count in (("c1", ["redirect"], 36), ("c2", ["user_code", "user_code_uri"], 72)):
            report = fixture(command)
            report["findings"].reverse()
            result = self.parse(report, command)
            self.assertEqual(result, profiles.observations(self.index, command))
            self.assertEqual(len(result["criteria"]), 8)
            self.assertEqual(set(result["roles"]), {"AS", "client"})
            self.assertIn("jwks", result["criteria"]["jwk"]["text"])
            self.assertIn("single jwk", result["limit"])
            by_id = {}
            for role, modes in result["roles"].items():
                self.assertEqual(sorted(modes), starts)
                for start, decisions in modes.items():
                    self.assertEqual(set(decisions), {"allow", "deny"})
                    for decision, case in decisions.items():
                        prefix = "c1" if start == "redirect" else "c2-" + start
                        base = f"{prefix}-{decision}-{role.lower()}-"
                        self.assertEqual(case["features"].keys(), result["criteria"].keys())
                        for name, label in case["features"].items():
                            self.assertEqual(label, base + name)
                            by_id[label] = result["reference"]
                        self.assertEqual(case["decision"]["id"], base + "decision")
                        by_id[case["decision"]["id"]] = case["decision"]["reference"]
                        if role == "client" and command == "c2":
                            self.assertEqual(case["receiver"]["method"], "push")
                            self.assertEqual(case["receiver"]["ids"], [base + "finish", base + "sha256"])
                            self.assertIn("in memory", case["receiver"]["limit"])
                        else:
                            self.assertNotIn("receiver", case)
            self.assertEqual(len(by_id), count)
            self.assertEqual(by_id, {item["id"]: item["reference"] for item in report["findings"]})

    def test_role_omissions_and_crossed_modes(self):
        for command, missing in (("c1", "c1-allow-as-start"), ("c1", "c1-deny-client-opaque"),
                                 ("c2", "c2-user_code_uri-allow-client-finish"),
                                 ("c2", "c2-user_code-deny-as-decision")):
            report = fixture(command)
            report["findings"].remove(finding(report, missing))
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "missing findings.*" + missing):
                self.parse(report, command)
        report = fixture("c2")
        finding(report, "c2-user_code_uri-deny-as-start")["id"] = "c2-user_code-deny-as-start"
        with self.assertRaisesRegex(ValueError, "duplicate finding"):
            self.parse(report)
        report = fixture("c2")
        report["findings"] = report["findings"][:36]
        report["summary"]["passed"] = 36
        with self.assertRaisesRegex(ValueError, "missing findings.*user_code_uri"):
            self.parse(report)

    def test_poll_cannot_supply_a_push_observation(self):
        for role in ("client", "as"):
            report = fixture("c2")
            row = finding(report, f"c2-user_code-allow-{role}-finish")
            row["detail"] = "Poll for a decision."
            with self.assertRaisesRegex(ValueError, "finding details changed"):
                self.parse(report)
            row["id"] = row["id"].replace("finish", "poll")
            with self.assertRaisesRegex(ValueError, "unexpected finding ID"):
                self.parse(report)

    def test_real_descriptions_cannot_trade_places(self):
        report = fixture("c2")
        a = finding(report, "c2-user_code-deny-as-start")
        b = finding(report, "c2-user_code_uri-deny-as-start")
        a["detail"], b["detail"] = b["detail"], a["detail"]
        with self.assertRaisesRegex(ValueError, "finding details changed"):
            self.parse(report)

    def test_xml_and_applicability_are_independent_inputs(self):
        index = copy.deepcopy(self.index)
        key = "rfc9635:section-appendix.c.2-1"
        items = index["blocks"][key]["list_context"][0]["items"]
        for n, field, value in ((0, "text", "Interaction Start Methods: user_code"),
                                (1, "text", "Interaction Finish Methods: poll"),
                                (7, "anchor", items[6]["anchor"])):
            saved = items[n][field]
            items[n][field] = value
            with self.assertRaisesRegex(ValueError, "eight reviewed XML"):
                profiles.observations(index, "c2")
            items[n][field] = saved
        roles = index["occurrences"][key + ":bcp14-1"]["roles"]
        roles["AS"], roles["client"] = roles["client"], roles["AS"]
        with self.assertRaisesRegex(ValueError, "both reviewed roles"):
            profiles.observations(index, "c2")
        del roles["AS"]
        with self.assertRaisesRegex(ValueError, "both reviewed roles"):
            profiles.observations(index, "c2")

    def test_exact_header_and_summary(self):
        for key, value in [("command", "c2"), ("version", "another"), ("target", "remote"),
                           ("tool", "other"), ("schema", "gnap-conformance/2"), ("scope", ""),
                           ("started", True), ("started", -1), ("started", 2**64), ("extra", None)]:
            report = fixture("c1")
            report[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.parse(report, "c1")
        for field, value in (("passed", 36.0), ("failed", False), ("skipped", 1), ("unknown", 0)):
            report = fixture("c1")
            report["summary"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "36 passes"):
                self.parse(report, "c1")

    def test_exact_finding_shape_outcome_and_references(self):
        for suffix, field, value in [("decision", "reference", RFC + "appendix-C.2"),
                                     ("decision", "reference", RFC + "section-3.2.1"),
                                     ("finish", "reference", RFC + "appendix-C.1"),
                                     ("finish", "outcome", "inconclusive"), ("opaque", "extra", None),
                                     ("jwk", "id", []), ("sha256", "detail", 0)]:
            report = fixture("c2")
            finding(report, "c2-user_code_uri-deny-client-" + suffix)[field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.parse(report)

    def test_duplicate_keys_and_invalid_bytes(self):
        raw = json.dumps(fixture("c1")).encode()
        duplicate = raw.replace(b'"outcome":', b'"outcome": "failed", "outcome":', 1)
        with self.assertRaisesRegex(ValueError, "Duplicate JSON field"):
            profiles.validate(self.index, "c1", "test-version", duplicate)
        for damaged in (raw + b"{}", raw[:-1], b"\xff", b"[]", raw.decode()):
            with self.assertRaises(ValueError):
                profiles.validate(self.index, "c1", "test-version", damaged)


def harness(tests):
    count = len(tests)
    lines = [f"running {count} test" + ("s" if count != 1 else "")]
    lines.extend(f"test {test} ... ok" for test in tests)
    lines.extend(["", f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; "
                  "0 filtered out; finished in 0.01s"])
    return "\n".join(lines)


class RunnerTests(unittest.TestCase):
    def test_code_starts_cannot_replace_the_web_start_in_a_combined_report(self):
        index = idx.build()
        version = review.tool_version(idx.ROOT)
        reports = {}
        for command in ("c1", "c2"):
            report = fixture(command)
            report["version"] = version
            reports[command] = {"exit": 0, "stdout": json.dumps(report)}
        execution = {
            "harnesses": {key: {"exit": 0, "stdout": harness(tests)}
                          for key, _, _, tests in review.batches(index)},
            "reports": reports,
            "rs": {"resource_server_seen_by_policy": "files", "active": True},
        }

        def combined():
            return review.evidence(index, {"revision": "synthetic", "sources": {}}, {}, execution)

        profiles_seen = combined()["profiles"]
        web = profiles_seen["c1"]["roles"]["AS"]["redirect"]["allow"]["features"]["start"]
        self.assertEqual(web, "c1-allow-as-start")
        for mode in ("user_code", "user_code_uri"):
            features = profiles_seen["c2"]["roles"]["AS"][mode]["allow"]["features"]
            self.assertEqual(features["start"], f"c2-{mode}-allow-as-start")

        # Keep the entire code report and the other 35 Web findings.
        code = reports["c2"]["stdout"]
        altered = json.loads(reports["c1"]["stdout"])
        altered["findings"].remove(finding(altered, web))
        altered["summary"]["passed"] -= 1
        reports["c1"]["stdout"] = json.dumps(altered)
        with self.assertRaises(idx.ledger.LedgerError) as error:
            combined()
        self.assertEqual(str(error.exception), "c1: missing findings ['c1-allow-as-start']")
        self.assertEqual(reports["c2"]["stdout"], code)

    def test_cleanup_keeps_the_primary_failure_and_reports_a_standalone_error(self):
        cleanup = tempfile.TemporaryDirectory.cleanup

        def fail_after_cleanup(directory):
            cleanup(directory)
            raise OSError("synthetic cleanup error")

        failure = idx.ledger.LedgerError("c2: Cargo exceeded 600 seconds")
        with (patch.object(tempfile.TemporaryDirectory, "cleanup", fail_after_cleanup),
              patch.object(review, "environment", return_value={}),
              patch.object(review, "execute", side_effect=[failure, {}]),
              contextlib.redirect_stderr(io.StringIO()) as log):
            with self.assertRaisesRegex(idx.ledger.LedgerError, "c2: Cargo exceeded 600 seconds"):
                review.run(idx.ROOT, {}, {"sources": {}}, {})
            self.assertIn("synthetic cleanup error", log.getvalue())
            with self.assertRaisesRegex(OSError, "synthetic cleanup error"):
                review.run(idx.ROOT, {}, {"sources": {}}, {})

    def test_execution_checks_cargo_and_both_profile_results(self):
        index = idx.checked()
        manifest = idx.ROOT / "crates/gnap-conformance/Cargo.toml"
        version = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["version"]
        expected = review.targets(index)
        target = idx.ROOT / "target"

        def cargo(args, **kwargs):
            if fault == "deadline" and args[-2] == "c2":
                self.assertEqual(kwargs["timeout"], 3)
                raise subprocess.TimeoutExpired(args, kwargs["timeout"], stderr=b"last diagnostic")
            self.assertEqual(kwargs["timeout"], 600)
            self.assertEqual(kwargs["cwd"], idx.ROOT)
            self.assertEqual(kwargs["encoding"], "utf-8")
            if fault == "timeout-" + (args[-2] if args[1] == "run" else "test"):
                raise subprocess.TimeoutExpired(args, kwargs["timeout"], output=b"partial output")
            if args[:2] == ["cargo", "run"]:
                return report(args)
            self.assertEqual(args[:2], ["cargo", "test"])
            package = args[args.index("-p") + 1]
            name = "lib" if "--lib" in args else args[args.index("--test") + 1]
            tests = args[args.index("--test-threads=1") + 1:]
            identity = (package, name) == ("gnap-as", "rs") and tests == [review.RS_TEST]
            if not identity:
                names = expected[package, name]
                if (package, name) == ("gnap-as", "rs"):
                    names = [test for test in names if test != review.RS_TEST]
                self.assertEqual(tests, names)
                self.assertNotIn("--nocapture", args)
                self.assertIsNone(kwargs["stderr"])
            self.assertIn("--exact", args)
            if fault == "name":
                tests[0] = "different_test"
            stdout = harness(tests)
            if fault == "failure":
                stdout = stdout.replace(" ... ok", " ... FAILED", 1) + "\nsynthetic panic detail"
            stderr = None
            if identity:
                stderr = "synthetic build detail\n"
                self.assertIn("--nocapture", args)
                self.assertEqual(kwargs["stderr"], subprocess.PIPE)
                if fault == "rs-build":
                    return subprocess.CompletedProcess(args, 101, "", stderr)
                rs = {"resource_server_seen_by_policy": "files", "active": True}
                if fault == "anonymous":
                    del rs["resource_server_seen_by_policy"]
                if fault != "absent":
                    stderr += (review.RS_PREFIX + json.dumps(rs) + "\n") * (2 if fault == "duplicate" else 1)
            return subprocess.CompletedProcess(args, int(fault in ("exit", "failure")), stdout, stderr)

        def report(args):
            command = args[-2]
            value = fixture(command)
            value["version"] = version
            code = 0
            if fault == command:
                value["findings"].pop()
            if fault == "second" and command == "c2":
                code = 2
                value["findings"][0]["outcome"] = "inconclusive"
            if fault in ("failed", "inconclusive", "nonzero"):
                code = 2 if fault == "inconclusive" else 1
                if fault != "nonzero":
                    value["findings"][0]["outcome"] = fault
            return subprocess.CompletedProcess(args, code, "" if fault == "empty" else json.dumps(value))

        with patch.object(review.peers, "run_process", side_effect=cargo), contextlib.redirect_stderr(io.StringIO()):
            fault = None
            with contextlib.redirect_stderr(io.StringIO()) as log:
                results = review.execute(index, idx.ROOT, target)
            self.assertNotIn("synthetic build detail", log.getvalue())
            self.assertEqual(len(results["harnesses"]), len(expected) + 1)
            self.assertEqual(set(results["reports"]), {"c1", "c2"})
            self.assertEqual(results["rs"], {"resource_server_seen_by_policy": "files", "active": True})
            self.assertNotIn("synthetic build detail", json.dumps(results))
            self.assertIn("0.01s", json.dumps(results))
            fault = "deadline"
            # Both profiles share the deadline set before the first Rust batch.
            times = [100] * (len(expected) + 3) + [1597]
            with (patch.object(review, "monotonic", side_effect=times),
                  contextlib.redirect_stderr(io.StringIO()) as log):
                with self.assertRaisesRegex(idx.ledger.LedgerError, "c2: replay exceeded 1500 seconds"):
                    review.execute(index, idx.ROOT, target)
                self.assertIn("last diagnostic", log.getvalue())
            first = "/".join(next(iter(expected)))
            with (patch.object(review, "monotonic", side_effect=[100, 1600]),
                  patch.object(review.peers, "run_process") as process,
                  self.assertRaisesRegex(idx.ledger.LedgerError, f"{first}: replay exceeded 1500 seconds")):
                review.execute(index, idx.ROOT, target)
            process.assert_not_called()
            fault = "rs-build"
            with contextlib.redirect_stderr(io.StringIO()) as log:
                with self.assertRaisesRegex(idx.ledger.LedgerError, "gnap-as/rs#identity: Cargo failed"):
                    review.execute(index, idx.ROOT, target)
            self.assertIn("synthetic build detail", log.getvalue())
            fault = "failure"
            with contextlib.redirect_stderr(io.StringIO()) as log:
                with self.assertRaises(idx.ledger.LedgerError) as error:
                    review.execute(index, idx.ROOT, target)
            self.assertIn("synthetic panic detail", log.getvalue())
            package, name = next(iter(expected))
            self.assertEqual(str(error.exception), f"{package}/{name}: FAILED {expected[package, name][0]}")
            for fault, reason in [
                ("timeout-test", f"{package}/{name}: Cargo exceeded 600 seconds"),
                ("timeout-c1", "c1: Cargo exceeded 600 seconds"),
                ("timeout-c2", "c2: Cargo exceeded 600 seconds"),
                ("exit", "Cargo failed"), ("name", "Wrong or missing SDK tests"),
                ("c1", "c1: missing findings"), ("c2", "c2: missing findings"),
                ("failed", "c1-allow-client-start: expected passed"),
                ("inconclusive", "c1-allow-client-start: expected passed"),
                ("second", "c2-user_code-allow-client-start: expected passed"),
                ("nonzero", "c1: nonzero exit"), ("empty", "c1: no report"),
                ("anonymous", "RS observation"), ("absent", "Expected one RS observation"),
                ("duplicate", "Expected one RS observation"),
            ]:
                with self.subTest(fault=fault), contextlib.redirect_stderr(io.StringIO()) as log:
                    with self.assertRaisesRegex(idx.ledger.LedgerError, reason):
                        review.execute(index, idx.ROOT, target)
                    if fault in ("anonymous", "absent", "duplicate"):
                        self.assertIn("synthetic build detail", log.getvalue())
                        self.assertEqual(log.getvalue().count(review.RS_PREFIX),
                                         {"anonymous": 1, "absent": 0, "duplicate": 2}[fault])
                    if fault == "second":
                        self.assertIn('"outcome": "inconclusive"', log.getvalue())
                    if fault.startswith("timeout-"):
                        self.assertIn("partial output", log.getvalue())
