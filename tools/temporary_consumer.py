"""Build a fresh SQLite test consumer in a private Cargo target."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess

from tools.check_consumers import CARGO


@contextmanager
def private_cargo(work):
    # Metadata can already write compiler information before the build.
    # The supervisor starts no concurrent workers inside this scope.
    paths = {"CARGO_TARGET_DIR": work / "target", "CARGO_BUILD_BUILD_DIR": work / "intermediates"}
    for path in paths.values():
        path.mkdir()
    previous = {key: os.environ.get(key) for key in paths}
    try:
        os.environ.update({key: str(path.resolve()) for key, path in paths.items()})
        yield paths["CARGO_TARGET_DIR"]
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def compile_consumer(path, target, name="downstream"):
    output = subprocess.check_output(
        [*CARGO, "build", "--locked", "--bin", name, "--target-dir", target,
         "--message-format=json-render-diagnostics"],
        cwd=path, text=True,
    )
    binaries = [Path(item["executable"]).resolve() for item in map(json.loads, output.splitlines())
                if item["reason"] == "compiler-artifact" and item["target"]["name"] == name
                and item["executable"] and not item["fresh"]
                and Path(item["manifest_path"]).resolve() == (path / "Cargo.toml").resolve()]
    if len(binaries) != 1 or not binaries[0].is_relative_to(target.resolve()):
        raise RuntimeError("Expected one newly built consumer in the private target")
    return binaries[0]
