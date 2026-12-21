"""Rehearse the detailed-start migration in standalone Rust 1.95 projects."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_consumers import CARGO, PUBLISHED, ROOT, SDK, dependency, project, requires_migration, resolved


def prepare(directory, version, direct):
    path = directory / ("mixed" if direct != version else version or "workspace")
    dependencies = f"""
gnap = {{ {dependency("gnap", version)}, features = ["conformance"] }}
gnap-types = {{ {dependency("gnap-types", direct)} }}
serde = {{ version = "1", features = ["derive"] }}
serde_json = "1"
"""
    project(path, dependencies, "migrated = []\n")
    resolved(path, version, SDK - {"gnap-rs", "gnap-biscuit"}, mixed=direct != version)
    shutil.copyfile(ROOT / "compatibility/upgrade.rs", path / "src/main.rs")
    digest = hashlib.sha256((path / "Cargo.lock").read_bytes()).hexdigest()
    print(f"{path.name} Cargo.lock SHA-256 {digest}", flush=True)
    return path


def command(path, action, migrated):
    args = [*CARGO, action, "--locked", "--target-dir", str(path.parent / "target")]
    if migrated:
        args.extend(["--features", "migrated"])
    return args


def expect_error(path, code, terms, calls, *, env=None, single=False):
    result = subprocess.run(
        [*command(path, "check", False), "--message-format=json"],
        cwd=path, text=True, capture_output=True, env=env,
    )
    missing = set(calls)
    errors = 0
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event["reason"] != "compiler-message":
            continue
        message = event["message"]
        if message["level"] != "error":
            continue
        errors += 1
        if (result.returncode == 101 and event["target"]["name"] == "downstream"
                and (message["code"] or {}).get("code") == code
                and all(term in message["rendered"] for term in terms)):
            for span in message["spans"]:
                if span["is_primary"] and span["file_name"] == "src/main.rs":
                    for source in span["text"]:
                        missing.difference_update(call for call in calls if call in source["text"])
    if missing:
        raise SystemExit(f"{result.stderr}\n{path.name}: expected {code} mentioning {terms} at {sorted(missing)}")
    if single and errors != 1:
        raise SystemExit(f"{path.name}: expected one compiler error, got {errors}")
    print(f"{path.name} rejected as expected: {code} at {len(calls)} required sites", flush=True)


def run(directory):
    for version in (*PUBLISHED, None):
        path = prepare(directory, version, version)
        migrated = requires_migration(version)
        output = subprocess.check_output(command(path, "run", migrated), cwd=path, text=True)
        if output.strip() != "consumer passed including both C.1 denial decisions":
            raise SystemExit(f"{path.name}: missing consumer result")
        print(output.strip(), flush=True)
        if migrated:
            expect_error(path, "E0277", ("Local: NameField",), ("from_value(", "to_value("))
    mixed = prepare(directory, "0.8.0", "0.3.0")
    expect_error(mixed, "E0308", ("StartMode", "gnap_types"), ("let current:",))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))
