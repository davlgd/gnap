"""Check the boundary between a fixture import and an authenticated exchange."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.interop import template_imports as reader


class Imports(unittest.TestCase):
    def test_digest_covers_even_unused_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vectors.json"
            original = b'{"vectors":[{"id":"one"}]}'
            digest = hashlib.sha256(original).hexdigest()
            path.write_bytes(original)
            self.assertEqual(reader.vectors(path, digest), {"one": {"id": "one"}})
            path.write_bytes(original + b"\n")
            with self.assertRaisesRegex(reader.ComparisonRefused, "pinned input"):
                reader.vectors(path, digest)

    def test_size_limit_before_parsing_a_matching_input(self):
        self.assertEqual(reader.MAX_FILE_BYTES, 100_000)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vectors.json"
            largest = b'{"vectors":[{"id":"one"}]}'.ljust(reader.MAX_FILE_BYTES)
            path.write_bytes(largest)
            self.assertEqual(reader.vectors(path, hashlib.sha256(largest).hexdigest()),
                             {"one": {"id": "one"}})
            oversized = largest + b" "
            path.write_bytes(oversized)
            with self.assertRaisesRegex(reader.ComparisonRefused, "pinned input"):
                reader.vectors(path, hashlib.sha256(oversized).hexdigest())

    def test_read_only_one_byte_past_the_limit(self):
        path = Path("vectors.json")
        raw = b" " * (reader.MAX_FILE_BYTES + 2)
        stream = io.BytesIO(raw)
        with patch.object(Path, "open", return_value=contextlib.nullcontext(stream)):
            with self.assertRaisesRegex(reader.ComparisonRefused, "pinned input"):
                reader.vectors(path, hashlib.sha256(raw).hexdigest())
        self.assertEqual(stream.tell(), reader.MAX_FILE_BYTES + 1)

    def test_pairs_change_only_the_declared_field(self):
        grants = {name: {"client_key": "dpop", "request": {"sample": name}}
                  for name in reader.GRANTS}
        resource = {"rs-discovery-document": {"expect": {"assert": [
            {"op": "equals", "path": "/grant_request_endpoint", "value": "https://as.example.test/tx"},
            {"op": "equals", "path": "/introspection_endpoint", "value": "https://as.example.test/introspect"},
            {"op": "equals", "path": "/resource_registration_endpoint", "value": "https://as.example.test/register"},
            {"op": "equals", "path": "/token_formats_supported", "value": ["opaque"]},
            {"op": "absent", "path": "/key_proofs_supported"},
        ]}}}
        samples = dict(reader.inputs(grants, resource))
        self.assertEqual(len(samples), 8)
        for name in ("tx-access-direct", "tx-continue-offered", "tx-subject-only"):
            template = json.loads(samples[name + ".template"]["body"])
            self.assertEqual(template, {"sample": name})
            self.assertEqual(json.loads(samples[name + ".reference"]["body"]),
                             dict(template, client="reader"))
        opaque, biscuit = samples["format.opaque"], samples["format.biscuit"]
        self.assertEqual(opaque["rs_context"], {
            "grant_request_endpoint": "https://as.example.test/tx",
            "discovery_url": "https://as.example.test/.well-known/gnap-as-rs",
        })
        self.assertEqual(opaque["rs_context"], biscuit["rs_context"])
        self.assertEqual(json.loads(opaque["body"]), {
            "grant_request_endpoint": "https://as.example.test/tx",
            "introspection_endpoint": "https://as.example.test/introspect",
            "resource_registration_endpoint": "https://as.example.test/register",
            "token_formats_supported": ["opaque"],
        })
        self.assertEqual(json.loads(biscuit["body"]),
                         dict(json.loads(opaque["body"]), token_formats_supported=["biscuit"]))
        name = "tx-subject-only"
        for field in ({"request": {"client": "reader"}}, {"client_key": "httpsig"}):
            with self.subTest(field=field), patch.dict(grants[name], field):
                with self.assertRaisesRegex(reader.ComparisonRefused, "unexpected template for tx-subject-only"):
                    list(reader.inputs(grants, resource))
        formats = resource["rs-discovery-document"]["expect"]["assert"][3]
        with patch.dict(formats, value=["opaque", "biscuit"]):
            with self.assertRaisesRegex(reader.ComparisonRefused, "unexpected discovery assertions"):
                list(reader.inputs(grants, resource))

    def test_expected_checks_cover_unobserved_operations(self):
        with self.assertRaisesRegex(reader.ComparisonRefused, "unexpected transaction case"):
            reader.expected("tx-subject-only.altered")
        for case, exit_code, count in (("tx-subject-only.template", 1, 6),
                                       ("tx-subject-only.reference", 0, 10),
                                       ("format.opaque", 2, 13), ("format.biscuit", 0, 13)):
            code, checks = reader.expected(case)
            self.assertEqual((code, len(checks)), (exit_code, count))
            for key, status in checks.items():
                self.assertIn(status, ("pass", "fail", "not_tested"))
                if key in ("key-presentation", "rs-authentication-and-state", "request-proof"):
                    self.assertEqual(status, "not_tested")
            if case.startswith("format."):
                self.assertEqual(checks["rs-discovery-introspection-endpoint"], "pass")
                self.assertEqual(checks["rs-discovery-registration-endpoint"], "pass")
                self.assertEqual(checks["rs-discovery-key-proofs"], "not_tested")
                self.assertEqual(checks["rs-discovery-token-formats"],
                                 "pass" if case == "format.biscuit" else "not_tested")
            else:
                self.assertEqual(checks["message-shape"], "fail" if exit_code else "pass")

    @patch.object(reader, "vectors")
    @patch.object(reader, "inputs")
    @patch.object(reader, "observe")
    def test_no_missing_or_changed_check_can_count_as_observed(self, observe, inputs, _vectors):
        names = [name + "." + kind for name in reader.GRANTS for kind in ("template", "reference")]
        names += ["format.opaque", "format.biscuit"]
        inputs.return_value = [(case, case) for case in names]
        revision = next(iter(reader.TRANSACTIONS))

        def compare():
            return reader.compare("cli", Path("."), revision)["imports"]

        observe.side_effect = lambda _, case: reader.expected(case)
        self.assertEqual([x["status"] for x in compare().values()], ["observed"] * 8)
        for case in names:
            code, expected = reader.expected(case)
            for name in tuple(expected):
                for replacement in (None, "pass" if expected[name] != "pass" else "not_tested"):
                    changed = dict(expected)
                    if replacement is None:
                        del changed[name]
                    else:
                        changed[name] = replacement
                    observe.side_effect = lambda _, c: (code, changed) if c == case else reader.expected(c)
                    self.assertEqual(compare()[case]["status"], "mismatched")
            observe.side_effect = lambda _, c: ((code + 1) % 3, expected) if c == case else reader.expected(c)
            self.assertEqual(compare()[case]["status"], "mismatched")
            for status in ("pass", "fail", "not_tested"):
                with self.subTest(case=case, extra=status):
                    extra = dict(expected, unexpected=status)
                    observe.side_effect = lambda _, c: (code, extra) if c == case else reader.expected(c)
                    self.assertEqual(compare()[case], {
                        "status": "mismatched", "exit": code, "checks": extra,
                        "expected": {"exit": code, "checks": expected},
                    })
        inputs.return_value.pop()
        with self.assertRaisesRegex(reader.ComparisonRefused, "missing import case"):
            compare()
        inputs.return_value.append(inputs.return_value[-1])
        with self.assertRaisesRegex(reader.ComparisonRefused, "duplicate import case"):
            compare()

    @patch.object(reader, "observe")
    def test_keep_each_stopping_point(self, observe):
        wanted = reader.expected("tx-subject-only.template")
        for failure, status in (
            (subprocess.TimeoutExpired("private", 1), "unavailable"),
            (OSError("private"), "unavailable"), (ValueError("private"), "mismatched"),
            (RecursionError("private"), "mismatched"),
        ):
            observe.side_effect = failure
            result = reader.outcome("cli", {}, wanted)
            self.assertEqual(result["status"], status)
            self.assertNotIn("private", str(result))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reader"
            observe.side_effect = FileNotFoundError("private")
            self.assertEqual(reader.outcome(path, {}, wanted),
                             {"status": "missing", "reason": "reader absent"})
            path.touch()
            self.assertEqual(reader.outcome(path, {}, wanted),
                             {"status": "unavailable", "reason": "could not run reader"})
        observe.side_effect = None
        observe.return_value = (2, {})
        self.assertEqual(reader.outcome("cli", {}, wanted)["expected"],
                         {"exit": wanted[0], "checks": wanted[1]})

    @patch.object(reader, "compare")
    def test_fingerprints_are_bound_to_this_run(self, compare):
        revision = next(iter(reader.TRANSACTIONS))
        compare.return_value = {"imports": {}}
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            binary = folder / "test-reader"
            for invalid in ("unpublished", "0" * 40):
                with self.assertRaisesRegex(reader.ComparisonRefused, "full SDK"):
                    reader.run(binary, folder, revision, invalid)
            sdk = "f" * 40
            self.assertIsNone(reader.run(binary, folder, revision, sdk)["reader_sha256"])
            binary.write_bytes(b"first")
            report = reader.run(binary, folder, revision, sdk)
            self.assertEqual(report["reader_sha256"], hashlib.sha256(b"first").hexdigest())
            self.assertEqual(report["recorded_sdk_revision"], sdk)
            script = Path(reader.__file__).read_bytes()
            self.assertEqual(report["adapter_sha256"], hashlib.sha256(script).hexdigest())

            def replace_binary(*_):
                binary.write_bytes(b"second")
                return {"imports": {}}

            compare.side_effect = replace_binary
            with self.assertRaisesRegex(reader.ComparisonRefused, "changed"):
                reader.run(binary, folder, revision, sdk)

    @patch.object(reader.subprocess, "run")
    def test_a_failed_reader_is_unavailable_even_with_matching_output(self, run):
        wanted = reader.expected("tx-subject-only.template")
        report = {"schema_version": 1, "observation": {"source": "import"},
                  "kind": "grant_request", "certification": False, "profile": "gnap-import-diagnostics-v1",
                  "checks": [{"id": name, "status": status} for name, status in wanted[1].items()]}
        envelope = {"kind": "grant_request", "body": "{}"}
        valid = json.dumps(report).encode()
        run.return_value = subprocess.CompletedProcess([], wanted[0], valid, b"")
        self.assertEqual(reader.outcome("cli", envelope, wanted)["status"], "observed")
        for code, out, err in ((2, b"", b"usage"), (1, valid, b"private"), (-15, valid, b""), (3, valid, b"")):
            with self.subTest(code=code):
                run.return_value = subprocess.CompletedProcess([], code, out, err)
                self.assertEqual(reader.outcome("cli", envelope, wanted),
                                 {"status": "unavailable", "reason": "could not run reader"})

    def command(self, folder, sdk="f" * 40):
        argv = ["template_imports.py", next(iter(reader.TRANSACTIONS)), str(folder),
                "--reader", str(folder / "reader"), "--sdk", sdk]
        out, err = io.StringIO(), io.StringIO()
        with (patch.object(reader.sys, "argv", argv),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            code = reader.main()
        return code, out.getvalue(), err.getvalue()

    @patch.object(reader, "compare")
    def test_command_exit_and_report_follow_all_eight_results(self, compare):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for status, expected in (("observed", 0), ("mismatched", 1), ("missing", 1), ("unavailable", 1)):
                for index in ("0", "7"):
                    with self.subTest(status=status, index=index):
                        results = {str(n): {"status": "observed"} for n in range(8)}
                        results[index] = {"status": status}
                        compare.return_value = {"imports": results}
                        code, out, err = self.command(folder)
                        self.assertEqual((code, err), (expected, ""))
                        self.assertEqual(json.loads(out)["imports"], results)

    def test_command_names_the_unreadable_input_without_its_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.assertEqual(self.command(folder),
                             (2, "", "Could not compare the imports: could not read vectors.json\n"))
            raw = b'{"vectors":[]}'
            (folder / "vectors.json").write_bytes(raw)
            with patch.dict(reader.TRANSACTIONS, {next(iter(reader.TRANSACTIONS)):
                                                  hashlib.sha256(raw).hexdigest()}):
                self.assertEqual(self.command(folder),
                                 (2, "", "Could not compare the imports: could not read rs-vectors.json\n"))
                (folder / "rs-vectors.json").write_bytes(raw)
                with (patch.object(reader.json, "loads", wraps=json.loads) as parse,
                      patch.object(reader, "inputs", return_value=())):
                    self.assertEqual(self.command(folder),
                                     (2, "", "Could not compare the imports: rs-vectors.json differs "
                                             "from the pinned input\n"))
                    parse.assert_called_once_with(raw)

    @patch.object(reader, "compare", return_value={"imports": {}})
    def test_command_names_the_file_it_cannot_hash(self, compare):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory).resolve()
            binary = folder / "reader"
            binary.write_bytes(b"synthetic reader")
            open_file = Path.open
            files = ((Path(reader.__file__), "comparison script"), (binary, "reader executable"))
            for target, label in files:
                for after in (False, True):
                    compare.reset_mock()

                    def unreadable(path, *args, **kwargs):
                        if path == target and compare.called == after:
                            raise PermissionError(str(path))
                        return open_file(path, *args, **kwargs)

                    with self.subTest(file=label, after=after), patch.object(Path, "open", unreadable):
                        self.assertEqual(self.command(folder),
                                         (2, "", f"Could not compare the imports: could not read the {label} "
                                                 "for hashing\n"))
                        self.assertEqual(compare.call_count, int(after))

    def test_command_refuses_a_reader_loop_before_the_comparison(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder / "reader").symlink_to("reader")
            self.assertEqual(self.command(folder),
                             (2, "", "Could not compare the imports: could not resolve the reader path\n"))

    def test_follow_a_link_to_the_binary_but_keep_a_missing_reader(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            link = folder / "reader"
            self.assertEqual(reader.reader_path(link), link.absolute())
            link.symlink_to("cli")
            self.assertEqual(reader.reader_path(link), link.absolute())
            (folder / "cli").touch()
            self.assertEqual(reader.reader_path(link), (folder / "cli").resolve())

    def test_command_explains_only_known_input_refusals(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.assertEqual(self.command(folder, "abcdef0"),
                             (2, "", "Could not compare the imports: supply the full SDK commit\n"))
            (folder / "vectors.json").write_bytes(b"{}")
            self.assertEqual(self.command(folder),
                             (2, "", "Could not compare the imports: vectors.json differs "
                                     "from the pinned input\n"))
            with patch.object(reader, "compare", return_value={"imports": {}}):
                with patch.object(reader, "fingerprint", side_effect=["before", "after"]):
                    self.assertEqual(self.command(folder),
                                     (2, "", "Could not compare the imports: the reader or the adapter "
                                             "changed during comparison\n"))
            for error in (OSError("private"), ValueError("private")):
                with self.subTest(error=type(error)), patch.object(reader, "compare", side_effect=error):
                    self.assertEqual(self.command(folder),
                                     (2, "", f"Could not compare the imports ({type(error).__name__})\n"))

    @patch.object(reader.subprocess, "run")
    def test_discovery_requires_its_own_profile(self, run):
        wanted = reader.expected("format.biscuit")
        envelope = {"kind": "rs_discovery", "body": "{}"}
        report = {"schema_version": 1, "observation": {"source": "import"},
                  "kind": "rs_discovery", "certification": False,
                  "checks": [{"id": name, "status": status} for name, status in wanted[1].items()]}

        def result(profile):
            output = json.dumps(dict(report, profile=profile)).encode()
            run.return_value = subprocess.CompletedProcess([], wanted[0], output, b"")
            return reader.outcome("cli", envelope, wanted)

        self.assertEqual(result("gnap-import-diagnostics-v1"),
                         {"status": "mismatched", "reason": "unexpected import report"})
        self.assertEqual(result("gnap-rs-discovery-import-v1"),
                         {"status": "observed", "exit": 0, "checks": wanted[1]})

    @patch.object(reader.subprocess, "run")
    def test_ambiguous_or_invalid_reader_output_cannot_match_the_control(self, run):
        wanted = reader.expected("tx-subject-only.template")
        code, checks = wanted
        envelope = {"kind": "grant_request", "body": "{}"}
        report = {"schema_version": 1, "observation": {"source": "import"},
                  "kind": "grant_request", "certification": False, "profile": "gnap-import-diagnostics-v1",
                  "checks": [{"id": name, "status": status} for name, status in checks.items()]}
        valid = json.dumps(report)
        run.return_value.returncode = code
        run.return_value.stderr = b""

        def result(raw):
            run.return_value.stdout = raw
            return reader.outcome("cli", envelope, wanted)

        self.assertEqual(result(valid.encode())["status"], "observed")
        extra = report["checks"] + [{"id": "future-check", "status": "fail"}]
        self.assertEqual(result(json.dumps(dict(report, checks=extra)).encode()), {
            "status": "mismatched", "exit": code, "checks": {**checks, "future-check": "fail"},
            "expected": {"exit": code, "checks": checks},
        })

        invalid = {
            "duplicate kind": ('{"kind":"grant_response",' + valid[1:]).encode(),
            "duplicate status": valid.replace('"status": "fail"', '"status": "pass", "status": "fail"').encode(),
            "non-JSON number": ('{"started":NaN,' + valid[1:]).encode(),
            "wrong encoding": valid.encode("utf-16"),
            "invalid status": valid.replace('"status": "fail"', '"status": "unexpected"').encode(),
            "invalid identifier": valid.replace('"id": "message-shape"', '"id": 42').encode(),
            "empty identifier": valid.replace('"id": "message-shape"', '"id": ""').encode(),
            "invalid container": json.dumps(dict(report, checks={})).encode(),
            "missing checks": json.dumps({k: v for k, v in report.items() if k != "checks"}).encode(),
            "non-object root": b"[]",
        }
        for case, raw in invalid.items():
            with self.subTest(case=case):
                self.assertEqual(result(raw), {"status": "mismatched", "reason": "unexpected import report"})

    @patch.object(reader.subprocess, "run")
    def test_require_the_named_import_without_duplicate_results(self, run):
        report = {"schema_version": 1, "observation": {"source": "import"},
                  "kind": "grant_request", "certification": False, "profile": "gnap-import-diagnostics-v1",
                  "checks": [{"id": "message-shape", "status": "pass"}]}
        run.return_value.returncode = 0
        run.return_value.stderr = b""
        envelope = {"kind": "grant_request", "body": "{}"}

        def observe():
            run.return_value.stdout = json.dumps(report).encode()
            return reader.observe("cli", envelope)

        self.assertEqual(observe(), (0, {"message-shape": "pass"}))
        self.assertEqual(run.call_args.args[0], ["cli", "analyze", "--json"])
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), envelope)
        self.assertEqual(run.call_args.kwargs["timeout"], 10)
        for version in (True, 2):
            with self.subTest(version=version), patch.dict(report, schema_version=version):
                with self.assertRaisesRegex(ValueError, "unexpected import"):
                    observe()
        report["profile"] = "gnap-conformance/1"
        with self.assertRaisesRegex(ValueError, "unexpected import"):
            observe()
        report["profile"] = "gnap-import-diagnostics-v1"
        report["observation"]["source"] = "live"
        with self.assertRaisesRegex(ValueError, "unexpected import"):
            observe()
        report["observation"]["source"] = "import"
        for field, wrong in (("kind", "grant_response"), ("certification", True), ("certification", 0)):
            with self.subTest(field=field, wrong=wrong), patch.dict(report, {field: wrong}):
                with self.assertRaisesRegex(ValueError, "unexpected import"):
                    observe()
        report["checks"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicate check"):
            observe()
