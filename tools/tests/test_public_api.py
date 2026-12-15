"""Contract checks for the SDK inventory and downstream import matrix."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import check_consumers as consumers
from tools import public_api as api


class PublicApi(unittest.TestCase):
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
                '<h2 id="blanket-implementations"></h2><h3 class="code-header">impl Other</h3>'
            )
            lines = api.inventory(root)
            self.assertIn("gnap pub use gnap_as as server;", lines)
            self.assertIn("gnap_as::State pub struct State<T>;", lines)
            self.assertIn("gnap_as::State impl<T: Clone> State<T>", lines)
            self.assertIn("gnap_as::State pub fn new() -> Self", lines)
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

    def test_all_subsets_and_full_check_their_own_imports(self):
        with patch.object(consumers, "project"), patch.object(consumers, "check") as check:
            consumers.run(Path("."), None)
        direct, default, *facade = check.call_args_list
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
