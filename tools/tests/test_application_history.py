"""Exercise the application envelope and require diagnostics from the right reader."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_migration as migration
from tools import check_upgrade as upgrade


class ApplicationHistory(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.old = "0.18.0"
        self.new = "0.19.0"
        self.document = {"schema": "export/1", "writer": self.old, "refusal": "request_denied",
                         "checkpoint": [0, 100, 255], "request": {
                             "access_token": {"access": ["read"]}, "client": "reporter",
                             "export": {"destination": "external", "writer": self.old}}}

    def test_exact_record_and_first_writer(self):
        file = self.folder / "export.json"
        self.assertIsNone(migration.export_record(self.folder, "0.17.0"))
        with self.assertRaises(FileNotFoundError):
            migration.export_record(self.folder, self.old)
        file.write_bytes(json.dumps(self.document).encode())
        self.assertEqual(migration.export_record(self.folder, self.old), self.document)
        for version in ("0.9.0", "0.17.0", self.new):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "unexpected export record"):
                migration.export_record(self.folder, version)
        for change in ({"schema": "export/2"}, {"writer": self.new}, {"request": {}},
                       {"refusal": "user_denied"}, {"extra": 1}):
            file.write_bytes(json.dumps(self.document | change).encode())
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "unexpected export record"):
                migration.export_record(self.folder, self.old)
        for value in (None, [], [True], [-1], [256], [0.0], "abc"):
            file.write_bytes(json.dumps(self.document | {"checkpoint": value}).encode())
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "expected checkpoint bytes"):
                migration.export_record(self.folder, self.old)

    def test_each_reader_checks_every_prior_export(self):
        versions = ["0.17.0", self.old, self.new, "0.20.0"]
        documents = {}
        for index, version in enumerate(versions):
            folder = self.folder / version
            folder.mkdir()
            if not index:
                continue
            request = self.document["request"]
            request = request | {"export": request["export"] | {"writer": version}}
            documents[version] = self.document | {"writer": version, "request": request}
            (folder / "export.json").write_bytes(json.dumps(documents[version]).encode())
            (folder / "checkpoint").write_bytes(bytes([index, 42]))

        binary = self.folder / "downstream"
        original = {v: migration.snapshot(self.folder / v) for v in versions}
        observed = {}

        def observe(executable, root, pair, *, refusal=None):
            self.assertEqual(executable, binary)
            old, reader = pair
            self.assertEqual(reader, current)
            self.assertNotEqual(root.resolve(), self.folder)
            self.assertEqual(migration.snapshot(self.folder / old), original[old])
            self.assertEqual(migration.snapshot(root / reader), original[reader])
            file = root / old / "export.json"
            sample = file.read_bytes() if file.exists() else None
            observed.setdefault((old, reader), []).append((sample, refusal))

        with patch.object(migration, "replay", side_effect=observe), redirect_stdout(io.StringIO()):
            for index, current in enumerate(versions):
                migration.check_exports(binary, self.folder, versions[:index + 1])

        pairs = [(self.old, self.new), (self.old, "0.20.0"), (self.new, "0.20.0")]
        self.assertCountEqual(observed, pairs)
        for writer, reader in pairs:
            with self.subTest(writer=writer, reader=reader):
                record = documents[writer]
                request = record["request"]
                changed = request | {"export": request["export"] | {"destination": "local"}}
                pending = list((self.folder / writer / "checkpoint").read_bytes())

                # Compare the inputs as bytes because False and 0 compare equal in Python.
                def sample(**change):
                    return json.dumps(record | change).encode()

                first, *controls, last = observed[writer, reader]
                self.assertEqual(first, (sample(), None))
                self.assertEqual(last, first)
                self.assertCountEqual(controls, [
                    (sample(request=changed), "changed request"),
                    (sample(request="unknown"), "invalid request"),
                    (sample(writer=reader), "wrong schema or writer"),
                    (sample(schema="export/2"), "wrong schema or writer"),
                    (sample(refusal="user_denied"), "changed decision"),
                    (sample(checkpoint=[False]), "invalid checkpoint"),
                    (sample(checkpoint=[0]), "invalid checkpoint"),
                    (sample(checkpoint=pending), "unexpected recovery"),
                    (sample()[:-1], "invalid record"),
                    (None, "missing record"),
                ])
        self.assertEqual({v: migration.snapshot(self.folder / v) for v in versions}, original)

    def test_success_and_failure_require_exact_process_results(self):
        binary = self.folder / "downstream"
        history = [self.old, self.new]
        for refusal, expected in ((None, (0, b"0.19.0 read 0.18.0\n0.19.0 read 0.19.0\n", b"")),
                                  ("changed decision", (1, b"", b"Application record: changed decision\n"))):
            code, out, err = expected
            with patch.object(subprocess, "run") as call:
                call.return_value = subprocess.CompletedProcess([], *expected)
                migration.replay(binary, self.folder, history, refusal=refusal)
                call.assert_called_once_with([binary, *history], cwd=self.folder, capture_output=True, timeout=90)
                for result in ((101, out, err), (code, out + b"x", err), (code, out, err + b"x"),
                               (code, b"", b""), (code, out, b"Application record: missing record\n")):
                    call.return_value = subprocess.CompletedProcess([], *result)
                    with self.subTest(result=result), self.assertRaisesRegex(
                            ValueError, "expected changed decision" if refusal else "incomplete history"):
                        migration.replay(binary, self.folder, history, refusal=refusal)

    def test_partial_upgrade_requires_one_error_at_the_assignment(self):
        home = {"CARGO_NET_OFFLINE": "true", "CARGO_HOME": str(self.folder / "home")}
        span = {"file_name": "src/main.rs", "is_primary": True,
                "text": [{"text": "let current: GrantRequest = direct;"}]}
        message = {"level": "error", "code": {"code": "E0308"}, "rendered": "gnap_types GrantRequest",
                   "spans": [span]}
        event = {"reason": "compiler-message", "target": {"name": "downstream"}, "message": message}

        def verify(*events, code=101):
            result = subprocess.CompletedProcess([], code, "\n".join(map(json.dumps, events)), "")
            with patch.object(subprocess, "run", return_value=result) as call:
                upgrade.expect_error(self.folder, "E0308", ("GrantRequest", "gnap_types"),
                                     ("let current:",), env=home, single=True)
                self.assertEqual(call.call_args.kwargs["env"], home)
                self.assertIn("--locked", call.call_args.args[0])

        verify(event)
        with self.assertRaisesRegex(SystemExit, "expected one compiler error"):
            verify(event, event | {"target": {"name": "another"}})
        with self.assertRaisesRegex(SystemExit, "expected E0308"):
            verify(event, code=0)
        for wrong in (event | {"target": {"name": "another"}},
                      event | {"message": message | {"code": {"code": "E0277"}}},
                      event | {"message": message | {"rendered": "some other type"}},
                      *(event | {"message": message | {"spans": [span | change]}}
                        for change in ({"file_name": "src/lib.rs"}, {"is_primary": False},
                                       {"text": [{"text": "unrelated()"}]}))):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(SystemExit, "expected E0308"):
                verify(wrong)
