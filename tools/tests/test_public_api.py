"""Contract checks for the SDK inventory and downstream import matrix."""

import io
import json
import subprocess
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_consumers as consumers
from tools import check_contracts as contracts
from tools import check_upgrade as upgrade
from tools import public_api as api

DEFAULT = {"gnap", "gnap-core", "gnap-crypto", "gnap-registry", "gnap-types"}
SDK = DEFAULT | {"gnap-as", "gnap-biscuit", "gnap-client", "gnap-conformance",
                 "gnap-net", "gnap-rs", "gnap-subject"}


class PublicApi(unittest.TestCase):
    def test_failed_comparison_prints_the_actual_delta(self):
        symbol = "gnap_rs::Authorized ⓘ"
        stream = io.BytesIO()
        with io.TextIOWrapper(stream, encoding="ascii") as output:
            with patch.object(api.sys, "argv", ["public_api.py"]), patch.object(api.sys, "stderr", output), \
                    patch.object(api.subprocess, "run"), patch.object(api, "inventory", return_value=[symbol]), \
                    patch.object(Path, "read_text", return_value=""), self.assertRaisesRegex(SystemExit, "changed"):
                api.main()
            expected = f"--- 0.3.0\n+++ workspace\n@@ -0,0 +1 @@\n+{symbol}\n"
            self.assertEqual(stream.getvalue(), expected.encode("utf-8"))

    def test_published_requirement_is_exact(self):
        self.assertEqual(consumers.dependency("gnap", "0.3.0"), 'version = "=0.3.0"')

    def test_redirected_index_is_utf8_with_lf(self):
        symbol = "gnap_rs::Authorized ⓘ"
        stream = io.BytesIO()
        with io.TextIOWrapper(stream, encoding="ascii", newline="\r\n") as output:
            with patch.object(api.sys, "argv", ["public_api.py", "--print", "index"]), \
                    patch.object(api.sys, "stdout", output), patch.object(api.subprocess, "run"), \
                    patch.object(api, "inventory", return_value=[symbol]):
                api.main()
            output.flush()
            self.assertEqual(stream.getvalue(), (symbol + "\n").encode("utf-8"))

    def test_inventory_comparison_uses_utf8_for_both_files(self):
        symbol = "gnap_rs::Authorized ⓘ"

        def read(path, encoding=None):
            self.assertEqual(encoding, "utf-8", path.name)
            return {"0.3.0.txt": symbol + "\n", "changes.txt": ""}[path.name]

        with patch.object(api.sys, "argv", ["public_api.py"]), patch.object(api.subprocess, "run"), \
                patch.object(api, "inventory", return_value=[symbol]), patch.object(Path, "read_text", read):
            with patch("builtins.print"):
                api.main()

    def test_feature_and_compiler_guard(self):
        packages = [{"name": name.replace("_", "-"), "rust_version": "1.95", "features": {}}
                    for name in sorted(api.CRATES)]
        facade = next(p for p in packages if p["name"] == "gnap")
        facade["features"] = {
            "client": ["dep:gnap-client"], "server": ["dep:gnap-as"], "rs": ["dep:gnap-rs"],
            "biscuit": ["dep:gnap-biscuit"], "subject": ["dep:gnap-subject"],
            "net": ["dep:gnap-net"], "conformance": ["dep:gnap-conformance"],
            "full": ["client", "server", "rs", "biscuit", "subject", "net", "conformance"],
        }
        consumers.validate(packages)
        packages[-1]["rust_version"] = "1.96"
        with self.assertRaisesRegex(ValueError, "gnap-types"):
            consumers.validate(packages)
        packages[-1]["rust_version"] = "1.95"
        with self.assertRaisesRegex(ValueError, "inventory"):
            consumers.validate(packages[:-1])
        del facade["features"]["server"]
        with self.assertRaisesRegex(ValueError, "gnap:"):
            consumers.validate(packages)

    def test_cargo_receives_the_selected_features(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            (path / "src").mkdir()
            with patch.object(consumers.subprocess, "run") as invoke:
                consumers.check(path, ["gnap::client::ClientError"], ("client", "rs"))
            self.assertEqual((path / "src/lib.rs").read_text(), "pub use gnap::client::ClientError;\n")
            command = invoke.call_args.args[0]
            self.assertIn("--features", command)
            self.assertEqual(command[command.index("--features") + 1], "client,rs")
            self.assertIn("--locked", command)
            self.assertTrue(invoke.call_args.kwargs["check"])

    def test_inventory_keeps_reexports_types_and_bounds_but_skips_redirects(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in api.CRATES:
                owner = root / name
                owner.mkdir()
                (owner / "all.html").touch()
                (owner / "index.html").touch()
            facade = root / "gnap/index.html"
            facade.write_text('<dt id="reexport.server"><code>pub use <a>gnap_as</a> as server;</code></dt>')
            (root / "gnap_as/struct.Private.html").write_text('<meta http-equiv="refresh" content="0">')
            item = root / "gnap_as/struct.State.html"
            item.write_text(
                '<pre class="rust item-decl"><code>pub struct State&lt;T&gt;;</code></pre>'
                '<h3 class="code-header">impl&lt;T: Clone&gt; State&lt;T&gt;</h3>'
                '<h4 class="code-header">pub fn new() -&gt; Self</h4>'
                '<h4 class="code-header">fn sign(&amp;self)</h4>'
                '<h4 class="code-header">type Error = String;</h4>'
                '<h2 id="blanket-implementations"></h2><h3 class="code-header">impl Other</h3>'
            )
            lines = api.inventory(root)
            self.assertIn("gnap pub use gnap_as as server;", lines)
            self.assertIn("gnap_as::State pub struct State<T>;", lines)
            self.assertIn("gnap_as::State impl<T: Clone> State<T>", lines)
            self.assertIn("gnap_as::State pub fn new() -> Self", lines)
            self.assertNotIn("gnap_as::State fn sign(&self)", lines)
            self.assertNotIn("gnap_as::State type Error = String;", lines)
            self.assertEqual(len(lines), 16)
            facade.write_text("")
            self.assertNotEqual(api.delta(lines), api.delta(api.inventory(root)))
            item.write_text("<pre>different rustdoc format</pre>")
            with self.assertRaisesRegex(ValueError, "No declaration"):
                api.inventory(root)

    def test_requires_all_crates(self):
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaisesRegex(ValueError, "gnap_client"):
                api.inventory(Path(work))
            for name in api.CRATES:
                owner = Path(work) / name
                owner.mkdir()
                if name != "gnap_client":
                    (owner / "all.html").touch()
            with self.assertRaisesRegex(ValueError, "Missing item index for gnap_client"):
                api.inventory(Path(work))

    def test_refusals_require_the_exact_site_role_and_diagnostic(self):
        selected = tuple(role for role in consumers.ROLES if role != "client")
        line = "pub use gnap::client;"

        def verify(path, code="E0432", message="unresolved import `gnap::client`",
                   source="src/lib.rs", site=1, status=101, count=1, target="downstream",
                   text=line, primary=True, spans=1, lines=1, level="error"):
            span = {"file_name": source, "is_primary": primary, "line_start": site,
                    "text": [{"text": text}] * lines}
            event = {"reason": "compiler-message", "target": {"name": target},
                     "message": {"code": {"code": code}, "message": message, "level": level,
                                 "spans": [span] * spans}}
            result = subprocess.CompletedProcess([], status, stdout=(json.dumps(event) + "\n") * count,
                                                 stderr="cargo output")
            with patch.object(consumers.subprocess, "run", return_value=result) as invoke:
                consumers.check_absent(path, selected)
            self.assertIn(",".join(selected), invoke.call_args.args[0])
            self.assertEqual((path / "src/lib.rs").read_text(), line + "\n")

        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            (path / "src").mkdir()
            verify(path)
            for status in (0, 1):
                reason = rf"expected disabled imports.*\(exit {status}\)\ncargo output"
                with self.subTest(status=status), self.assertRaisesRegex(ValueError, reason):
                    verify(path, status=status)
            for reason, changes in [
                ("unexpected compiler error", [dict(code="E0433"), dict(target="dependency"),
                                               dict(source="src/other.rs"), dict(primary=False),
                                               dict(spans=2), dict(lines=2)]),
                ("unexpected diagnostic", [dict(site=2), dict(text="pub use gnap::net;"),
                                           dict(message="unresolved import `gnap::net`"), dict(count=2)]),
                ("missing disabled imports", [dict(count=0), dict(level="warning")]),
            ]:
                for change in changes:
                    with self.subTest(change=change), self.assertRaisesRegex(ValueError, reason):
                        verify(path, **change)
            with patch.object(consumers.subprocess, "run") as invoke:
                consumers.check_absent(path, ("full",))
                consumers.check_absent(path, tuple(consumers.ROLES))
                invoke.assert_not_called()

    def test_disabled_roles_must_match_their_own_lines_in_any_diagnostic_order(self):
        def diagnostic(role, number):
            span = {"file_name": "src/lib.rs", "is_primary": True, "line_start": number,
                    "text": [{"text": f"pub use gnap::{role};"}]}
            return json.dumps({"reason": "compiler-message", "target": {"name": "downstream"},
                               "message": {"code": {"code": "E0432"}, "level": "error",
                                           "message": f"unresolved import `gnap::{role}`", "spans": [span]}})

        selected = tuple(role for role in consumers.ROLES if role not in {"client", "server"})
        with tempfile.TemporaryDirectory() as work, patch.object(consumers.subprocess, "run") as invoke:
            path = Path(work)
            (path / "src").mkdir()
            result = subprocess.CompletedProcess([], 101, stderr="")
            invoke.return_value = result
            result.stdout = diagnostic("server", 2) + "\n" + diagnostic("client", 1)
            consumers.check_absent(path, selected)
            self.assertEqual((path / "src/lib.rs").read_text(), "pub use gnap::client;\npub use gnap::server;\n")
            result.stdout = diagnostic("server", 1) + "\n" + diagnostic("client", 2)
            with self.assertRaisesRegex(ValueError, "unexpected diagnostic"):
                consumers.check_absent(path, selected)

    def test_consumer_manifests_forward_each_feature_individually(self):
        names = ("client", "server", "rs", "biscuit", "subject", "net", "conformance", "full")
        for version in (None, "0.3.0"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                with patch.object(consumers.subprocess, "run"), patch.object(consumers, "check"), \
                        patch.object(consumers, "resolved") as resolved, patch.object(consumers, "check_absent"):
                    consumers.run(root, version)
                self.assertEqual(resolved.call_args_list, [
                    call(root / "direct", version, SDK - {"gnap"}),
                    call(root / "default", version, DEFAULT),
                    call(root / "gnap", version, SDK),
                ])
                facade = tomllib.loads((root / "gnap/Cargo.toml").read_text(encoding="utf-8"))
                default = tomllib.loads((root / "default/Cargo.toml").read_text(encoding="utf-8"))
                source = ({"version": "=0.3.0"} if version else
                          {"path": str(consumers.ROOT / "crates/gnap")})
                self.assertEqual(default["dependencies"], {"gnap": source})
                self.assertEqual(facade["dependencies"], {"gnap": {**source, "default-features": False}})
                self.assertEqual(facade["features"], {name: [f"gnap/{name}"] for name in names})

    def test_contract_and_upgrade_package_sets(self):
        def project(path, dependencies, features):
            (path / "src").mkdir(parents=True)
            (path / "Cargo.lock").write_text("version = 4\n")

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            with patch.object(contracts, "project", project), patch.object(contracts, "resolved") as resolved:
                for version in (None, "0.9.0"):
                    contracts.prepare(root / ("contracts-" + str(version)), version)
                self.assertEqual(resolved.call_args_list, [
                    call(root / "contracts-None", None, SDK),
                    call(root / "contracts-0.9.0", "0.9.0", SDK),
                ])
            expected = SDK - {"gnap-rs", "gnap-biscuit"}
            with patch.object(upgrade, "project", project), patch.object(upgrade, "resolved") as resolved:
                upgrade.prepare(root, None, None)
                upgrade.prepare(root, "0.3.0", "0.3.0")
                upgrade.prepare(root, "0.8.0", "0.3.0")
                self.assertEqual(resolved.call_args_list, [
                    call(root / "workspace", None, expected, mixed=False),
                    call(root / "0.3.0", "0.3.0", expected, mixed=False),
                    call(root / "mixed", "0.8.0", expected, mixed=True),
                ])

    def test_all_subsets_and_full_check_their_own_imports(self):
        with patch.object(consumers, "project"), patch.object(consumers, "resolved"), \
                patch.object(consumers, "check") as check, patch.object(consumers, "check_absent") as absent:
            consumers.run(Path("."), None)
        direct, default, *facade = check.call_args_list
        self.assertEqual(absent.call_args_list[0].args, (default.args[0],))
        self.assertEqual([call.args for call in absent.call_args_list[1:]],
                         [(call.args[0], call.args[2]) for call in facade])
        self.assertIn("gnap_as::MemoryStorage", list(direct.args[1]))
        self.assertEqual(len(list(default.args[1])), 4)
        roles = {"client", "server", "rs", "biscuit", "subject", "net", "conformance"}
        self.assertEqual(len(facade), 129)
        self.assertEqual(len({frozenset(call.args[2]) for call in facade}), 129)
        for call in facade:
            selected = set(call.args[2])
            if selected == {"full"}:
                selected = roles
            self.assertLessEqual(selected, roles)
            self.assertEqual({name.split("::")[1] for name in call.args[1]},
                             selected | {"core", "crypto", "types", "registry"})


if __name__ == "__main__":
    unittest.main()
