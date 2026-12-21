"""Guard the installation examples and the origin of the SDK Cargo resolves."""

import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_consumers as consumers
from tools import check_published as published


class Installation(unittest.TestCase):
    def test_guide_matches_the_latest_supported_publication(self):
        guide = (published.ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
        current = consumers.PUBLISHED[-1]
        previous = next(v for v in reversed(consumers.PUBLISHED)
                        if v.rsplit(".", 1)[0] != current.rsplit(".", 1)[0])
        direct, facade = published.snippets(guide, current)
        for snippet in (direct, facade):
            for requirement in ('"' + previous.rsplit(".", 1)[0] + '"', '{ path = "crates/gnap-client" }'):
                edited = snippet.replace('"' + current.rsplit(".", 1)[0] + '"', requirement, 1)
                self.assertNotEqual(snippet, edited)
                with self.assertRaisesRegex(ValueError, "crates.io"):
                    published.snippets(guide.replace(snippet, edited), current)
        with self.assertRaisesRegex(ValueError, "one direct"):
            published.snippets(guide + guide, current)

    def test_role_examples_are_unique_and_bound_to_their_task(self):
        guide = (published.ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
        current = consumers.PUBLISHED[-1]
        roles = published.installations(guide, current)
        self.assertEqual(set(roles), {"client", "server", "rs"})
        for task, (direct, facade) in roles.items():
            title = published.ROLES[task][0]
            blocks = (("direct", "```toml\n[dependencies]\n" + direct + "```"),
                      ("facade", "`" + facade + "`"))
            for kind, block in blocks:
                self.assertEqual(guide.count(block), 1)
                for replacement in ("", block + "\n\n" + block):
                    with self.subTest(task=task, kind=kind, copies=bool(replacement)), \
                            self.assertRaisesRegex(ValueError, title + ": expected one direct and one facade"):
                        published.installations(guide.replace(block, replacement), current)
                with self.subTest(task=task, kind=kind, change="outside"), \
                        self.assertRaisesRegex(ValueError, "outside the three role sections"):
                    published.installations(guide + "\n## Other\n\n" + block + "\n", current)
                stale = block.replace(current.rsplit(".", 1)[0], "0.1")
                with self.subTest(task=task, kind=kind, change="stale"), \
                        self.assertRaisesRegex(ValueError, title + ": expected .*crates.io"):
                    published.installations(guide.replace(block, stale), current)
        with self.assertRaisesRegex(ValueError, "resource server: expected the crates.io facade"):
            published.installations(guide.replace('["client", "rs"]', '["rs"]'), current)

    def test_only_the_latest_release_and_a_full_lowercase_revision_can_start(self):
        with (patch.object(published, "PUBLISHED", ("0.9.0", "0.9.1")),
              patch.object(Path, "read_text", side_effect=AssertionError("unexpected guide read"))):
            for version, revision in [
                ("0.9.0", "a" * 40), ("0.9.2", "a" * 40), ("0.9.1", "a" * 39),
                ("0.9.1", "a" * 41), ("0.9.1", "A" * 40), ("0.9.1", "g" * 40),
            ]:
                with self.subTest(version=version, revision=revision), self.assertRaisesRegex(ValueError, "latest supported"):
                    published.run(Path("unused"), version, revision)

    def test_docs_require_the_requested_version_and_rust_module(self):
        url = "https://docs.rs/gnap-client/0.9.1/gnap_client/"
        html = b"<title>gnap_client - Rust</title><span>gnap-client-0.9.1</span>"
        with patch.object(published, "urlopen") as fetch:
            page = fetch.return_value.__enter__.return_value
            page.status, page.url = 200, url
            page.read.return_value = html
            published.check_docs("gnap-client", "0.9.1")
            fetch.assert_called_once_with(url, timeout=30)
            for status, location, content in [
                (404, url, html),
                (200, url.replace("0.9.1", "latest"), html),
                (200, url, html.replace(b"gnap_client", b"gnap_core")),
                (200, url, html.replace(b"0.9.1", b"0.9.0")),
            ]:
                page.status, page.url = status, location
                page.read.return_value = content
                with self.subTest(status=status, location=location, content=content), \
                        self.assertRaisesRegex(ValueError, "expected the versioned rustdoc"):
                    published.check_docs("gnap-client", "0.9.1")

    def test_patch_publication_keeps_guide_ranges_but_checks_the_exact_patch(self):
        for version in ("0.3.1", "0.6.1"):
            self.assertFalse(consumers.requires_migration(version))
        for version in ("0.7.1", "0.9.1", "0.10.0", None):
            self.assertTrue(consumers.requires_migration(version))
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "release").mkdir()
            packages = [self.package("gnap", "0.9.1"), self.package("gnap-types", "0.9.1")]
            lock = ""
            for name, version, digit in [
                ("gnap-types", "0.9.1", "2"), ("gnap", "0.9.1", "1"),
                ("gnap", "0.9.0", "3"), ("gnap-types", "0.9.0", "4"),
            ]:
                lock += (f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
                         f'source = "{consumers.REGISTRY}"\nchecksum = "{digit * 64}"\n')
            (root / "release/Cargo.lock").write_text(lock)
            guide = (published.ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
            major_minor = consumers.PUBLISHED[-1].rsplit(".", 1)[0]
            guide = guide.replace(f'"{major_minor}"', '"0.9"')
            (root / "docs").mkdir()
            (root / "docs/getting-started.md").write_text(guide)
            with (patch.object(published, "PUBLISHED", ("0.9.0", "0.9.1")),
                  patch.object(published, "ROOT", root), patch.object(published, "project") as project,
                  patch.object(published, "resolved", return_value=packages) as resolved,
                  patch.object(published, "validate") as validate, patch.object(published, "check") as check,
                  patch.object(published, "verify_package") as archive, patch.object(published, "check_docs") as docs,
                  patch("builtins.print")):
                published.run(root, "0.9.1", "a" * 40)
            validate.assert_called_once_with(packages)
            self.assertEqual(archive.call_args_list, [
                call(packages[0], "1" * 64, "a" * 40),
                call(packages[1], "2" * 64, "a" * 40),
            ])
            self.assertEqual(docs.call_args_list, [call("gnap", "0.9.1"), call("gnap-types", "0.9.1")])
            self.assertEqual(check.call_args_list, [
                call(root / "direct-guide", ["gnap_client::Session", "gnap_crypto::Ps256Signer",
                                             "gnap_types::GrantRequest", "serde_json::Value"]),
                call(root / "facade-guide", ["gnap::client::Session", "gnap::crypto::Ps256Signer",
                                             "gnap::types::GrantRequest"]),
            ])
            direct = {"gnap-client", "gnap-crypto", "gnap-types", "gnap-registry", "gnap-core", "gnap-subject"}
            facade = direct | {"gnap"}
            release = facade | {"gnap-as", "gnap-rs", "gnap-biscuit", "gnap-net", "gnap-conformance"}
            self.assertEqual(resolved.call_args_list, [
                call(root / "release", "0.9.1", release),
                call(root / "direct-guide", "0.9.1", direct),
                call(root / "facade-guide", "0.9.1", facade),
            ])
            self.assertIn('version = "=0.9.1"', project.call_args_list[0].args[1])
            self.assertIn('gnap-client = "0.9"', project.call_args_list[1].args[1])
            self.assertIn('version = "0.9"', project.call_args_list[2].args[1])

    @staticmethod
    def package(name, version="0.9.0"):
        return {"id": f"{name}@{version}", "name": name, "version": version,
                "source": consumers.REGISTRY,
                "manifest_path": f"/registry/src/index.crates.io-1949cf8c6b5b557f/{name}-{version}/Cargo.toml"}

    def consumer(self):
        return Path(self.enterContext(tempfile.TemporaryDirectory()))

    @staticmethod
    def metadata(path, packages, *, locked=None, nodes=()):
        entries = []
        for package in packages if locked is None else locked:
            entries.append("[[package]]")
            for key in ("name", "version", "source"):
                if package.get(key) is not None:
                    entries.append(f"{key} = {json.dumps(package[key])}")
        (path / "Cargo.lock").write_text("\n".join(entries), encoding="utf-8")
        return json.dumps({"packages": packages, "resolve": {"nodes": nodes}})

    def resolve(self, rows, release="0.9.0", mixed=False, *, locked=None):
        path = self.consumer()
        with patch.object(consumers.subprocess, "check_output",
                          return_value=self.metadata(path, rows, locked=locked)) as cargo:
            result = consumers.resolved(path, release, {"gnap", "gnap-types"}, mixed)
        self.assertIn("--locked", cargo.call_args.args[0])
        self.assertIn("--all-features", cargo.call_args.args[0])
        return result

    def test_locked_sdk_inventory_must_match_before_pinning(self):
        active = [self.package("gnap"), self.package("gnap-types")]
        unrelated = self.package("third-party")
        self.assertEqual(self.resolve(active, locked=active + [unrelated]), active)
        newer = self.package("gnap-types", "0.9.1")
        hidden = self.package("gnap-rs", "0.9.1")
        with patch.object(consumers.subprocess, "run") as update:
            for rows, locked in [
                ([active[0], newer], [active[0], newer, hidden]),
                (active, active + [hidden]), (active, active[:1]), (active, active + active[:1]),
                (active, [active[0], newer]), (active, [active[0], active[1] | {"source": None}]),
            ]:
                with self.subTest(locked=locked), self.assertRaisesRegex(ValueError, "Cargo.lock differ from metadata"):
                    self.resolve(rows, locked=locked)
            update.assert_not_called()

    def test_lock_is_rechecked_after_the_last_pin(self):
        path = self.consumer()
        newer = self.package("gnap-types", "0.9.1")
        pinned = self.package("gnap-types")

        def snapshots():
            yield self.metadata(path, [newer], nodes=[{"id": newer["id"], "dependencies": []}])
            yield self.metadata(path, [pinned], locked=[pinned, self.package("gnap-rs", "0.9.1")])

        with (patch.object(consumers.subprocess, "check_output", side_effect=snapshots()),
              patch.object(consumers.subprocess, "run") as update,
              self.assertRaisesRegex(ValueError, "Cargo.lock differ from metadata")):
            consumers.resolved(path, "0.9.0", {"gnap-types"})
        update.assert_called_once_with([*consumers.CARGO, "update", "-p", "gnap-types@0.9.1",
                                        "--precise", "0.9.0"], cwd=path, check=True)

    def test_resolved_sources_and_versions_include_transitive_dependencies(self):
        packages = [self.package("gnap"), self.package("gnap-types")]
        self.assertEqual(self.resolve(packages), packages)
        for change in ({"source": None}, {"source": "git+https://example.org"},
                       {"version": "0.8.0"}):
            with self.assertRaisesRegex(ValueError, "crates.io|resolution"):
                self.resolve([packages[0], packages[1] | change])
        with self.assertRaisesRegex(ValueError, "unexpected SDK resolution"):
            self.resolve(packages[:1])
        with self.assertRaisesRegex(ValueError, "duplicate SDK resolution"):
            self.resolve(packages + packages[:1])

    def test_published_source_layout_checks_each_component(self):
        facade = self.package("gnap")
        types = self.package("gnap-types")
        for index in ("index.crates.io-1949cf8c6b5b557f", "github.com-25cdd57fae9f0462"):
            path = f"/registry/src/{index}/gnap-types-0.9.0/Cargo.toml"
            rows = [facade, types | {"manifest_path": path}]
            self.assertEqual(self.resolve(rows), rows)
        for directory in ("/registry/src/index.crates.io-1949cf8c6b5b557f/other-0.9.0",
                          "/registry/src/vendor/gnap-types-0.9.0",
                          "/registry/src/github.com-25cdd57fae9f0463/gnap-types-0.9.0",
                          "/registry/src/index.crates.io-1949cf8c6b5b5570/gnap-types-0.9.0",
                          "/registry/vendor/index.crates.io-1949cf8c6b5b557f/gnap-types-0.9.0",
                          "/cache/src/index.crates.io-1949cf8c6b5b557f/gnap-types-0.9.0"):
            with self.subTest(directory=directory), self.assertRaisesRegex(ValueError, "crates.io source"):
                self.resolve([facade, types | {"manifest_path": f"{directory}/Cargo.toml"}])

    def test_workspace_sources_must_be_unique_and_local(self):
        packages = [dict(self.package(name), source=None,
                         manifest_path=str(consumers.ROOT / "crates" / name / "Cargo.toml"))
                    for name in ("gnap", "gnap-types")]
        self.assertEqual(self.resolve(packages, None), packages)
        for change in ({"source": consumers.REGISTRY}, {"manifest_path": "/other/gnap-types/Cargo.toml"}):
            with self.assertRaisesRegex(ValueError, "workspace source"):
                self.resolve([packages[0], packages[1] | change], None)
        with self.assertRaisesRegex(ValueError, "duplicate SDK resolution"):
            self.resolve([*packages, self.package("gnap-types")], None)

    def test_mixed_requires_both_legacy_crates_and_checks_their_sources(self):
        packages = [self.package("gnap"), self.package("gnap-types"),
                    self.package("gnap-types", "0.3.0"), self.package("gnap-registry", "0.3.0")]
        self.assertEqual(self.resolve(packages, mixed=True), packages)
        for index in (2, 3):
            with self.assertRaisesRegex(ValueError, "unexpected SDK resolution"):
                self.resolve(packages[:index] + packages[index + 1:], mixed=True)
            with self.assertRaisesRegex(ValueError, "crates.io source"):
                self.resolve(packages[:index] + [packages[index] | {"source": None}] + packages[index + 1:],
                             mixed=True)

    def test_patch_release_pins_parents_before_their_dependencies(self):
        # The guide allows a newer facade. Its conformance crate in turn
        # requires the newer types. Cargo cannot downgrade the leaf first.
        names = ["gnap", "gnap-conformance", "gnap-types", "gnap-registry"]

        def graph(pinned):
            packages = [self.package(name, "0.9.0" if i < pinned else "0.9.1")
                        for i, name in enumerate(names)]
            nodes = [{"id": package["id"], "dependencies": [p["id"] for p in packages[i+1:i+2]]}
                     for i, package in enumerate(packages)]
            return self.metadata(path, packages[::-1], nodes=nodes)

        path = self.consumer()
        with patch.object(consumers.subprocess, "check_output", side_effect=map(graph, range(5))), \
                patch.object(consumers.subprocess, "run") as update:
            packages = consumers.resolved(path, "0.9.0", set(names))
        self.assertEqual([p["version"] for p in packages], ["0.9.0"] * 4)
        self.assertEqual(update.call_args_list, [
            call([*consumers.CARGO, "update", "-p", name + "@0.9.1", "--precise", "0.9.0"],
                 cwd=path, check=True) for name in names
        ])

    def test_mixed_patch_keeps_the_two_registry_versions_distinct(self):
        current = [self.package(name) for name in ("gnap", "gnap-types", "gnap-registry")]
        old = [self.package(name, "0.3.0") for name in ("gnap-types", "gnap-registry")]
        newer = self.package("gnap-registry", "0.3.1")
        path = self.consumer()
        graphs = ([*current, old[0], newer], current + old)
        snapshots = (self.metadata(path, rows, nodes=[{"id": newer["id"], "dependencies": []}])
                     for rows in graphs)
        with patch.object(consumers.subprocess, "check_output", side_effect=snapshots), \
                patch.object(consumers.subprocess, "run") as update:
            consumers.resolved(path, "0.9.0", {p["name"] for p in current}, mixed=True)
        update.assert_called_once_with([*consumers.CARGO, "update", "-p", "gnap-registry@0.3.1",
                                        "--precise", "0.3.0"], cwd=path, check=True)

    def test_unsuccessful_pin_cannot_pass_or_loop(self):
        newer = self.package("gnap-types", "0.9.1")
        path = self.consumer()
        graph = self.metadata(path, [newer], nodes=[{"id": newer["id"], "dependencies": []}])
        with patch.object(consumers.subprocess, "check_output", return_value=graph), \
                patch.object(consumers.subprocess, "run") as update, \
                self.assertRaisesRegex(ValueError, "cannot pin"):
            consumers.resolved(path, "0.9.0", {"gnap-types"})
        self.assertEqual(update.call_count, 1)

    def test_archive_sha_revision_and_unpacked_source(self):
        with tempfile.TemporaryDirectory() as work:
            base = "gnap-0.9.0"
            root = Path(work)
            source = root / "src/index" / base
            source.mkdir(parents=True)
            package = {"name": "gnap", "version": "0.9.0", "manifest_path": str(source / "Cargo.toml")}
            archive = root / f"cache/index/{base}.crate"
            archive.parent.mkdir(parents=True)

            def make_archive(vcs, extra=None):
                with tarfile.open(archive, "w:gz") as bundle:
                    for name, body in ((".cargo_vcs_info.json", json.dumps(vcs).encode()),
                                       ("Cargo.toml", b"[package]")):
                        info = tarfile.TarInfo(f"{base}/{name}")
                        info.size = len(body)
                        bundle.addfile(info, io.BytesIO(body))
                        (source / name).write_bytes(body)
                    if extra:
                        # Write only a tar entry. Never extract the synthetic bad paths.
                        name, kind, body = extra
                        info = tarfile.TarInfo(f"{base}/{name}")
                        info.type = kind
                        info.size = len(body)
                        bundle.addfile(info, io.BytesIO(body))
                return hashlib.sha256(archive.read_bytes()).hexdigest()

            vcs = {"git": {"sha1": "a" * 40}, "path_in_vcs": "crates/gnap"}
            for invalid in [vcs | {"path_in_vcs": "crates/other"}, vcs | {"git": vcs["git"] | {"dirty": True}}]:
                checksum = make_archive(invalid)
                with self.assertRaisesRegex(ValueError, "revision or path"):
                    published.verify_package(package, checksum, "a" * 40)
            # A matching sibling keeps the parent-path case independent of missing files.
            (source.parent / "x").write_bytes(b"fixture")
            for extra in (("subdir", tarfile.DIRTYPE, b""),
                          ("Cargo.toml", tarfile.REGTYPE, b"[package]"),
                          ("../x", tarfile.REGTYPE, b"fixture")):
                checksum = make_archive(vcs, extra)
                with self.subTest(member=extra[0]), self.assertRaisesRegex(ValueError, "unexpected archive member"):
                    published.verify_package(package, checksum, "a" * 40)
            checksum = make_archive(vcs)
            (source / ".cargo-ok").touch()
            published.verify_package(package, checksum, "a" * 40)
            with self.assertRaisesRegex(ValueError, "checksum"):
                published.verify_package(package, "0" * 64, "a" * 40)
            with self.assertRaisesRegex(ValueError, "revision"):
                published.verify_package(package, checksum, "b" * 40)
            (source / "src").mkdir()
            extra = source / "src/added.rs"
            extra.touch()
            with self.assertRaisesRegex(ValueError, "unexpected unpacked"):
                published.verify_package(package, checksum, "a" * 40)
            extra.unlink()
            manifest = source / "Cargo.toml"
            identical = manifest.rename(root / "same-bytes")
            manifest.symlink_to(identical)
            with self.assertRaisesRegex(ValueError, "unexpected unpacked files"):
                published.verify_package(package, checksum, "a" * 40)
            manifest.unlink()
            manifest.write_text("different")
            with self.assertRaisesRegex(ValueError, "unpacked Cargo.toml"):
                published.verify_package(package, checksum, "a" * 40)


if __name__ == "__main__":
    unittest.main()
