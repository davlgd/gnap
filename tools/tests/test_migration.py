"""Check the staged archives independently of the application's smaller dependency graph."""

import hashlib
import io
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_migration as migration


class StagedPackage(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(migration, "CANDIDATE", "0.99.0"))
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.stage = root / "stage"
        self.app = root / "application"
        self.app.mkdir()
        (self.stage / "build/package").mkdir(parents=True)
        (self.stage / "vendor").mkdir()
        self.revision = "a" * 40
        self.inventory = []
        self.packages = []
        for name in sorted(migration.SDK):
            source, digest = self.package(name, migration.CANDIDATE, self.revision)
            self.inventory.append({"name": name, "sha256": digest})
            if name in migration.REQUIRED:
                self.packages.append({"name": name, "version": migration.CANDIDATE,
                                      "manifest_path": str(source / "Cargo.toml"), "source": migration.REGISTRY})
        self.assertEqual(len(self.inventory), 12)
        self.assertEqual(len(self.packages), 10)
        self.assertNotIn("gnap-rs", {p["name"] for p in self.packages})
        self.write_inventory(self.inventory)
        self.assertEqual(self.check(), {row["name"]: row["sha256"] for row in self.inventory})

    def package(self, name, version, revision):
        source = self.stage / "vendor" / f"{name}-{version}"
        source.mkdir()
        vcs = {"git": {"sha1": revision}, "path_in_vcs": f"crates/{name}"}
        archive = self.stage / "build/package" / f"{source.name}.crate"
        files = {}
        with tarfile.open(archive, "w:gz") as bundle:
            for path, data in ((".cargo_vcs_info.json", json.dumps(vcs).encode()),
                               ("Cargo.toml", b"[package]")):
                info = tarfile.TarInfo(f"{source.name}/{path}")
                info.size = len(data)
                bundle.addfile(info, io.BytesIO(data))
                (source / path).write_bytes(data)
                files[path] = hashlib.sha256(data).hexdigest()
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        marker = {"package": digest, "files": files}
        (source / ".cargo-checksum.json").write_text(json.dumps(marker), encoding="utf-8")
        return source, digest

    def source(self, name):
        return self.stage / "vendor" / f"{name}-{migration.CANDIDATE}"

    def write_inventory(self, rows):
        (self.stage / "inventory.json").write_text(json.dumps(rows), encoding="utf-8")

    def check(self):
        return migration.candidate_packages(self.app, self.stage, self.packages, self.revision)

    def test_unused_resource_server_is_still_checked(self):
        marker = self.source("gnap-rs") / ".cargo-checksum.json"
        valid = json.loads(marker.read_bytes())
        marker.unlink()
        for case, invalid in (("absent", None), ("stale", valid | {"package": "b" * 64}),
                              ("incomplete", valid | {"files": {}})):
            if invalid is not None:
                marker.write_text(json.dumps(invalid), encoding="utf-8")
            with self.subTest(case=case), self.assertRaisesRegex(
                    ValueError, "^gnap-rs-.*: incorrect directory checksum file$"):
                self.check()

    def test_unused_resource_server_requires_a_direct_path(self):
        source = self.source("gnap-rs")
        alternate = source.rename(self.stage / "other")
        source.symlink_to(alternate, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "^gnap-rs-.*: expected a direct path to staged files$"):
            self.check()

    def test_inventory_must_contain_each_archive_once(self):
        rows = self.inventory
        for case, changed in (("missing", rows[:-1]), ("duplicate", rows + rows[:1]),
                              ("same count", rows[:-1] + rows[:1])):
            self.write_inventory(changed)
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "^Expected the full candidate inventory$"):
                self.check()

    def test_resolved_package_must_use_the_prepared_registry_source(self):
        package = self.packages[0]
        self.assertEqual(package["name"], "gnap")
        other = shutil.copytree(self.source("gnap"), self.app / self.source("gnap").name)
        for change in ({"manifest_path": str(other / "Cargo.toml")}, {"source": None}):
            self.packages[0] = package | change
            with self.subTest(field=next(iter(change))), self.assertRaisesRegex(
                    ValueError, "^gnap: expected the prepared directory source$"):
                self.check()

    def test_archive_itself_requires_a_direct_path(self):
        archive = self.stage / "build/package" / f"gnap-rs-{migration.CANDIDATE}.crate"
        alternate = archive.rename(self.stage / archive.name)
        archive.symlink_to(alternate)
        with self.assertRaisesRegex(ValueError, "^gnap-rs-.*: expected a direct path to staged files$"):
            self.check()

    def test_third_party_packages_also_require_the_prepared_source(self):
        source = self.stage / "vendor/example-1.0.0"
        source.mkdir()
        manifest = source / "Cargo.toml"
        manifest.write_text("[package]", encoding="utf-8")
        package = {"name": "example", "version": "1.0.0", "source": migration.REGISTRY,
                   "manifest_path": str(manifest)}
        self.packages.append(package)
        self.assertEqual(len(self.check()), 12)
        other = shutil.copyfile(manifest, self.app / "Cargo.toml")
        for change in ({"manifest_path": str(other)}, {"source": None}):
            self.packages[-1] = package | change
            with self.subTest(field=next(iter(change))), self.assertRaisesRegex(
                    ValueError, "^example: expected the prepared directory source$"):
                self.check()

    def test_only_the_application_can_use_its_local_manifest(self):
        manifest = self.app / "Cargo.toml"
        manifest.write_text("[package]", encoding="utf-8")
        self.packages.append({"name": "downstream", "version": "0.0.0", "source": None,
                              "manifest_path": str(manifest)})
        self.assertEqual(len(self.check()), 12)
        other = shutil.copytree(self.app, self.stage / "other")
        self.packages[-1]["manifest_path"] = str(other / "Cargo.toml")
        with self.assertRaisesRegex(ValueError, "^downstream: expected the prepared directory source$"):
            self.check()

    def inspect(self, packages, checksums):
        entries = (
            f'[[package]]\nname="{name}"\nversion="{migration.CANDIDATE}"\n'
            f'source="{migration.REGISTRY}"\nchecksum="{digest}"\n'
            for name, digest in sorted(checksums.items())
        )
        (self.app / "Cargo.lock").write_text("".join(entries), encoding="utf-8")
        with patch.object(migration, "metadata", return_value=packages):
            return migration.inspect(self.app, migration.CANDIDATE, self.revision, self.stage, {})

    def test_candidate_lock_uses_the_archive_checksums(self):
        lock = {r["name"]: r["sha256"] for r in self.inventory if r["name"] in migration.REQUIRED}
        self.assertEqual(self.inspect(self.packages, lock), self.source("gnap-conformance"))
        with self.assertRaisesRegex(ValueError, "^gnap-types: lockfile differs from candidate archive$"):
            self.inspect(self.packages, lock | {"gnap-types": "b" * 64})

    def test_candidate_graph_is_checked_in_metadata_and_lock_independently(self):
        inventory = {r["name"]: r["sha256"] for r in self.inventory}
        lock = {name: inventory[name] for name in migration.REQUIRED}
        self.assertEqual(self.inspect(self.packages, lock), self.source("gnap-conformance"))
        # This archive is present and valid but outside this application's graph.
        extra = {"name": "gnap-rs", "version": migration.CANDIDATE, "source": migration.REGISTRY,
                 "manifest_path": str(self.source("gnap-rs") / "Cargo.toml")}
        for source, packages, checksums in (
            ("metadata", self.packages + [extra], lock),
            ("lock", self.packages, lock | {"gnap-rs": inventory["gnap-rs"]}),
        ):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, ": unexpected SDK graph$"):
                self.inspect(packages, checksums)

    @patch.object(migration, "RELEASES", {"0.98.0": "b" * 40})
    def test_partial_upgrade_verifies_both_versions_of_each_direct_type_package(self):
        # Give each previous archive a distinct commit, path and checksum.
        versions = [("0.99.0", row["name"], row["sha256"]) for row in self.inventory
                    if row["name"] in migration.REQUIRED]
        old = {}
        packages = list(self.packages)
        for name in ("gnap-registry", "gnap-types"):
            source, digest = self.package(name, "0.98.0", "b" * 40)
            old[name] = digest
            versions.insert(0, ("0.98.0", name, digest))
            packages.append({"name": name, "version": "0.98.0", "source": migration.REGISTRY,
                             "manifest_path": str(source / "Cargo.toml")})

        def verify(rows=versions, graph=packages, previous=old):
            entries = (f'[[package]]\nname="{name}"\nversion="{version}"\n'
                       f'source="{migration.REGISTRY}"\nchecksum="{digest}"\n'
                       for version, name, digest in rows)
            (self.app / "Cargo.lock").write_text("".join(entries), encoding="utf-8")
            with patch.object(migration, "metadata", return_value=graph):
                return migration.inspect(self.app, "0.99.0", self.revision, self.stage, {}, earlier=previous)

        self.assertEqual(verify(), self.source("gnap-conformance"))
        with self.assertRaisesRegex(ValueError, "two previous packages"):
            verify(previous={"gnap-types": old["gnap-types"]})
        with self.assertRaisesRegex(ValueError, "unexpected SDK graph"):
            verify(graph=packages[:-1])
        with self.assertRaisesRegex(ValueError, "unexpected SDK graph"):
            verify(rows=versions[1:])
        with self.assertRaisesRegex(ValueError, "gnap-types: lockfile differs from previous archive"):
            verify(rows=[("0.98.0", "gnap-types", old["gnap-registry"]), *versions[1:]])
        with patch.object(migration, "RELEASES", {"0.98.0": "c" * 40}), self.assertRaisesRegex(
                ValueError, "gnap-registry-0.98.0: unexpected source revision"):
            verify()
        archive = self.stage / "build/package/gnap-types-0.98.0.crate"
        archive.write_bytes(archive.read_bytes() + b"x")
        with self.assertRaisesRegex(ValueError, "gnap-types-0.98.0: archive checksum mismatch"):
            verify()
