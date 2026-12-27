"""Ensure the route checks really use the documented code, compiler and tests."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_reservations_apps as check


class Routes(unittest.TestCase):
    def test_outgoing_copies_only_need_the_client(self):
        base = check.starter("https")
        direct, facade = check.outgoing(base)
        self.assertEqual((direct.name, facade.name), ("outgoing-direct", "outgoing-facade"))
        for item, name, alias in ((direct, "gnap-client", "gnap_client"), (facade, "gnap", "gnap::client")):
            deps = tomllib.loads(item.manifest)["dependencies"]
            version = "=" + check.PUBLISHED[-1]
            self.assertEqual(deps.pop(name), version if name == "gnap-client" else
                             {"version": version, "features": ["client"]})
            self.assertEqual(set(deps), {"reqwest", "tokio", "tokio-rustls"})
            for key, settings in deps.items():
                self.assertEqual(settings, tomllib.loads(base.manifest)["dependencies"][key])
            self.assertEqual(item.sources, {"lib.rs": f"use {alias} as sdk;\npub mod transport;\n",
                                            "transport.rs": base.sources["transport.rs"]})

    def test_outgoing_observes_each_copy(self):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(StringIO()):
            path = Path(folder)
            (path / "src").mkdir()
            module = path / "src/transport.rs"
            module.write_bytes((check.ROOT / "starters/https/src/transport.rs").read_bytes())
            lock = path / "Cargo.lock"
            lock.write_text('[[package]]\nname = "gnap-client"\n')
            ok = f"test {check.DEADLINE} ... ok\ntest result: ok. 1 passed;\n"
            builder = Mock()
            builder.start.return_value = path, 6
            builder.run.side_effect = [ok, ok]
            check.check_outgoing(builder)
            self.assertEqual([x.args[0].name for x in builder.start.call_args_list],
                             ["outgoing-direct", "outgoing-facade"])
            for fault in ("", ok + ok, ok.replace(check.DEADLINE, "other"), ok + "test other ... ok\n",
                          ok.replace("1 passed", "0 passed")):
                builder.run.side_effect = [ok, fault]
                with self.assertRaisesRegex(ValueError, "outgoing-facade: missing deadline"):
                    check.check_outgoing(builder)
            builder.run.side_effect = None
            builder.run.return_value = ok
            for name in ("gnap-as", "gnap-rs"):
                lock.write_text(f'[[package]]\nname = "{name}"\n')
                with self.subTest(server=name), self.assertRaisesRegex(ValueError, "unexpected server dependency"):
                    check.check_outgoing(builder)
            lock.write_text('[[package]]\nname = "gnap-client"\n')
            module.write_text("// stale copy\n")
            with self.assertRaisesRegex(ValueError, "transport differs"):
                check.check_outgoing(builder)

    def test_outgoing_requires_each_http_dependency(self):
        base = check.starter("https")
        for dep in ("reqwest", "tokio", "tokio-rustls"):
            lines = [line for line in base.manifest.splitlines() if not line.startswith(dep + " = ")]
            short = check.Recipe(base.name, "\n".join(lines), base.sources)
            with self.subTest(dep=dep), self.assertRaisesRegex(ValueError, "three transport dependencies"):
                list(check.outgoing(short))

    def test_only_the_optional_copy_adds_sqlite(self):
        base = check.starter("https")
        extra = check.recipe()
        self.assertNotIn("rusqlite", base.manifest)
        manifest = tomllib.loads(extra.manifest)
        self.assertEqual(manifest.pop("dev-dependencies"),
                         {"rusqlite": {"version": "0.44", "default-features": False, "features": ["bundled", "fallible_uint"]}})
        self.assertEqual(manifest, tomllib.loads(base.manifest))
        self.assertEqual(set(extra.sources) - set(base.sources), {"sqlite.rs", "observer.rs", "reopen.rs"})
        for name, source in base.sources.items():
            suffix = "\n#[cfg(test)]\nmod reopen;\n" if name == "main.rs" else ""
            self.assertEqual(extra.sources[name], source + suffix)

    def test_modified_copy_cannot_pass(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "src").mkdir()
            (path / "src/sqlite.rs").write_text("// stale copy\n")
            with self.assertRaisesRegex(ValueError, "unexpected contents of sqlite.rs"):
                check.copied(path, check.ADAPTERS)

    def test_require_the_named_test_once(self):
        case = check.HTTPS_TEST
        result = f"running 1 test\ntest {case} ... ok\n"
        success = "HTTP 200 | client Reserved | introspection Reserved\n"
        replay = "HTTP 403 | client Replay | introspection Reserved\n"
        unavailable = "HTTP 403 | client Unavailable | introspection Reserved\n"
        transcript = result + success + replay + success + unavailable + success
        with redirect_stdout(StringIO()):
            check.verify_case(transcript, case)
            check.verify_case(transcript.replace(case, check.LAB_TEST).replace("403", "401"), check.LAB_TEST)
            for changed in (result, transcript.replace("Replay", "Unavailable"),
                            transcript.replace("403", "401"), transcript.replace(unavailable, ""),
                            transcript.replace("introspection Reserved", "introspection Replay")):
                with self.assertRaisesRegex(ValueError, "unexpected HTTP or reservation sequence"):
                    check.verify_case(changed, case)
            for changed in ("", result * 2, result.replace(case, "other"),
                            result.replace("ok", "ignored"), result.replace("1 test", "0 tests")):
                with self.assertRaisesRegex(ValueError, "one passing route test"):
                    check.verify_case(changed, case)

    def test_require_the_selected_toolchain(self):
        for cargo, compiler in (("1.95.0", "1.98.0"), ("1.98.0", "1.95.0")):
            builder = Mock(env={})
            builder.run.return_value = f"cargo {cargo} (snapshot)"
            with patch.object(check.subprocess, "check_output",
                              side_effect=["selected-rustc", f"rustc {compiler} (snapshot)"]):
                with self.assertRaisesRegex(ValueError, "Unexpected Cargo or rustc"):
                    check.select_compiler(builder, "1.98.0")
                self.assertEqual(builder.env["RUSTC"], "selected-rustc")

    def test_worker_must_come_from_the_fresh_project(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve()
            target = path / "target"
            binary = target / "debug" / check.WORKER
            artifact = {"reason": "compiler-artifact", "fresh": False, "executable": str(binary),
                        "manifest_path": str(path / "Cargo.toml"), "target": {"name": check.WORKER}}
            output = json.dumps(artifact)
            self.assertEqual(check.worker_binary(path, output, target), binary)
            with self.assertRaisesRegex(ValueError, "one fresh verifier"):
                check.worker_binary(path, output, target, "different")
            other = json.dumps(dict(artifact, target={"name": "different"}))
            self.assertEqual(check.worker_binary(path, other, target, "different"), binary)
            for changed in ("", output + "\n" + output, json.dumps(dict(artifact, fresh=True)),
                            json.dumps(dict(artifact, manifest_path=str(path / "other"))),
                            json.dumps(dict(artifact, executable=str(path / "old")))):
                with self.assertRaisesRegex(ValueError, "one fresh verifier"):
                    check.worker_binary(path, changed, target)


if __name__ == "__main__":
    unittest.main()
