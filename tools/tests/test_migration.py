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

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_migration as migration


class StagedPackage(unittest.TestCase):
    def setUp(self):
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
            source = self.source(name)
            source.mkdir()
            vcs = {"git": {"sha1": self.revision}, "path_in_vcs": f"crates/{name}"}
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
            self.inventory.append({"name": name, "sha256": digest})
            if name in migration.REQUIRED:
                self.packages.append({"name": name, "version": migration.CANDIDATE,
                                      "manifest_path": str(source / "Cargo.toml"), "source": migration.REGISTRY})
        self.assertEqual(len(self.inventory), 12)
        self.assertEqual(len(self.packages), 10)
        self.assertNotIn("gnap-rs", {p["name"] for p in self.packages})
        self.write_inventory(self.inventory)
        self.assertEqual(self.check(), {row["name"]: row["sha256"] for row in self.inventory})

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
