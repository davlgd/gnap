"""Check an archive outside the application's graph, including the directory checksum."""

import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

from tools.check_published import verify_package


class StagedPackage(unittest.TestCase):
    def test_unused_resource_server_is_still_checked(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Path(work).resolve()
            source = stage / "gnap-rs-0.11.0"
            source.mkdir()
            revision = "a" * 40
            package = {"name": "gnap-rs", "version": "0.11.0", "manifest_path": source / "Cargo.toml"}
            vcs = {"git": {"sha1": revision}, "path_in_vcs": "crates/gnap-rs"}
            archive = stage / "gnap-rs-0.11.0.crate"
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
            marker = source / ".cargo-checksum.json"

            def check():
                verify_package(package, digest, revision, staged=stage)

            valid = {"package": digest, "files": files}
            for invalid in [None, valid | {"package": "b" * 64}, valid | {"files": {}}]:
                if invalid is not None:
                    marker.write_text(json.dumps(invalid), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "incorrect directory checksum"):
                    check()
            marker.write_text(json.dumps(valid), encoding="utf-8")
            check()
            alternate = source.rename(stage / "other")
            source.symlink_to(alternate, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "direct path"):
                check()
