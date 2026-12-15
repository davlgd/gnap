"""Guard the installation examples and the origin of the SDK Cargo resolves."""

import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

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

    def test_resolved_sources_and_versions_include_transitive_dependencies(self):
        with tempfile.TemporaryDirectory() as work:
            required = {"gnap", "gnap-types"}
            packages = [{"name": name, "version": "0.9.0", "source": consumers.REGISTRY,
                         "manifest_path": f"/registry/src/index.crates.io-abc/{name}-0.9.0/Cargo.toml"}
                        for name in sorted(required)]

            def resolve(rows):
                with patch.object(consumers.subprocess, "check_output",
                                  return_value=json.dumps({"packages": rows})) as cargo:
                    result = consumers.resolved(Path(work), "0.9.0", required)
                self.assertIn("--locked", cargo.call_args.args[0])
                self.assertIn("--all-features", cargo.call_args.args[0])
                return result

            self.assertEqual(resolve(packages), packages)
            for change in ({"source": None}, {"source": "git+https://example.org"},
                           {"version": "0.8.0"}, {"manifest_path": "/vendor/gnap-types-0.9.0/Cargo.toml"}):
                with self.assertRaisesRegex(ValueError, "crates.io|resolution"):
                    resolve([packages[0], packages[1] | change])
            with self.assertRaisesRegex(ValueError, "unexpected SDK resolution"):
                resolve(packages[:1])
            with self.assertRaisesRegex(ValueError, "duplicate SDK resolution"):
                resolve(packages + packages[:1])

    def test_archive_sha_revision_and_unpacked_source(self):
        with tempfile.TemporaryDirectory() as work:
            base = "gnap-0.9.0"
            root = Path(work)
            source = root / "src/index" / base
            source.mkdir(parents=True)
            package = {"name": "gnap", "version": "0.9.0", "manifest_path": str(source / "Cargo.toml")}
            archive = root / f"cache/index/{base}.crate"
            archive.parent.mkdir(parents=True)
            vcs = json.dumps({"git": {"sha1": "a" * 40}, "path_in_vcs": "crates/gnap"}).encode()
            with tarfile.open(archive, "w:gz") as bundle:
                for name, body in ((".cargo_vcs_info.json", vcs), ("Cargo.toml", b"[package]")):
                    info = tarfile.TarInfo(f"{base}/{name}")
                    info.size = len(body)
                    bundle.addfile(info, io.BytesIO(body))
                    (source / name).write_bytes(body)
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            published.verify_package(package, checksum, "a" * 40)
            with self.assertRaisesRegex(ValueError, "checksum"):
                published.verify_package(package, "0" * 64, "a" * 40)
            with self.assertRaisesRegex(ValueError, "revision"):
                published.verify_package(package, checksum, "b" * 40)
            (source / "Cargo.toml").write_text("different")
            with self.assertRaisesRegex(ValueError, "unpacked Cargo.toml"):
                published.verify_package(package, checksum, "a" * 40)


if __name__ == "__main__":
    unittest.main()
