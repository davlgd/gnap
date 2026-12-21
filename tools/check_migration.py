"""Upgrade one independent application, including its lockfile and previous data."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_cli
from tools.check_consumers import CARGO, ROOT, SDK, REGISTRY, project, resolved, sdk_inventory
from tools.check_published import verify_package
from tools.check_upgrade import expect_error

RELEASES = {
    "0.9.0": "e8ba9dbd6c6047428472801e0159ecf5ddcd9e84",
    "0.10.0": "202760835cc52a1d77d42e605c4704c4f39204ac",
    "0.11.0": "5f395693d1d7677179e6225d1e51c1b61fa11a72",
    "0.12.0": "f4c73943fa2b6955609106bdc0cf3f5d708fb288",
    "0.13.0": "d47da90a80f87284b16e3976f60cdd610b896d18",
    "0.14.0": "3090e0d855b62c45b19114afc97a66cd947a5fa4",
    "0.15.0": "7bd36cf7395ff2103c9181d3d98f0db200e4388c",
    "0.16.0": "548bff3944240b13fbb3bbafff844a8bfdae5ee8",
    "0.17.0": "10d801f4d33b5889deaf13ee1ddf24fa0bda1065",
    "0.18.0": "bfbba1b5f272b030fdc74d90a1839e67e4833d0a",
    "0.19.0": "c7fd4c50252fa572d7c86dbed0f7682cbfdb5c29",
    "0.20.0": "811fa7efd375fe45b10514104f6fabaeb07f3ff4",
    "0.21.0": "8fd0651fe23ff51d1a425390300b6ceea6d61fb5",
    "0.22.0": "1dcc4646fa02f426d49c69fb0037e1ffaa332757",
}
CANDIDATE = "0.23.0"
REQUIRED = SDK - {"gnap-rs", "gnap-biscuit"}


def edit(path, old, new, *, mixed=False):
    manifest = path / "Cargo.toml"
    before = manifest.read_text(encoding="utf-8")
    if before.count(f'"={old}"') != 2:
        raise ValueError("Expected the facade and one direct SDK dependency")
    manifest.write_text(before.replace(f'"={old}"', f'"={new}"', 1 if mixed else 2), encoding="utf-8")


def third_party(path):
    lock = tomllib.loads((path / "Cargo.lock").read_text(encoding="utf-8"))
    return {(p["name"], p["version"], p["source"], p["checksum"]) for p in lock["package"]
            if p["name"] not in SDK and p["name"] != "downstream"}


def check_lock(before, after):
    """These SDK steps require no changes to third-party packages."""
    if before != after:
        raise ValueError(f"Third-party lock changed: removed {sorted(before - after)}, "
                         f"added {sorted(after - before)}")
    print(f"Preserved {len(after)} third-party package versions, sources and checksums", flush=True)


def metadata(path, env, *, locked=False):
    return json.loads(subprocess.check_output(
        [*CARGO, "metadata", "--format-version", "1", "--all-features",
         *(["--locked"] if locked else [])], cwd=path, env=env
    ))["packages"]


def offline(home, stage):
    home.mkdir()
    source = json.dumps(str(stage / "vendor"))
    (home / "config.toml").write_text(
        '[source.crates-io]\nreplace-with = "prepared"\n[source.prepared]\n'
        f'directory = {source}\n', encoding="utf-8")
    return dict(os.environ, CARGO_HOME=str(home), CARGO_NET_OFFLINE="true",
                CARGO_BUILD_BUILD_DIR=str(home / "build"))


def candidate_packages(path, stage, packages, revision, *, consumer="downstream"):
    """Check all twelve archives and require every dependency to resolve inside vendor."""
    inventory = json.loads((stage / "inventory.json").read_bytes())
    checksums = {row["name"]: row["sha256"] for row in inventory}
    if set(checksums) != SDK or len(inventory) != len(SDK):
        raise ValueError("Expected the full candidate inventory")
    for name in sorted(SDK):
        source = stage / "vendor" / f"{name}-{CANDIDATE}"
        package = {"name": name, "version": CANDIDATE, "manifest_path": source / "Cargo.toml"}
        verify_package(package, checksums[name], revision, staged=stage / "build/package")
    for p in packages:
        source = Path(p["manifest_path"]).resolve().parent
        if p["name"] == consumer and source == path and p.get("source") is None:
            continue
        if p["source"] != REGISTRY or source != stage / "vendor" / f"{p['name']}-{p['version']}":
            raise ValueError(f"{p['name']}: expected the prepared directory source")
    return checksums


def inspect(path, version, revision, stage, env):
    # Re-resolve the existing lock after both requirements change.
    packages = metadata(path, env, locked=version == "0.9.0")
    if stage:
        checksums = candidate_packages(path, stage, packages, revision)
    else:
        packages = resolved(path, version, REQUIRED)
    lock = tomllib.loads((path / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    expected = {(name, version, REGISTRY): 1 for name in REQUIRED}
    if sdk_inventory(lock) != expected or sdk_inventory(packages) != expected:
        raise ValueError(f"{version}: unexpected SDK graph")
    for package in packages:
        name = package["name"]
        if name not in REQUIRED:
            continue
        digest = next(p["checksum"] for p in lock if p["name"] == name)
        if stage:
            if digest != checksums[name]:
                raise ValueError(f"{name}: lockfile differs from candidate archive")
        else:
            verify_package(package, digest, revision)
        if name == "gnap-conformance":
            cli = Path(package["manifest_path"]).parent
    print(f"{version} verified {len(expected)} SDK dependencies at {revision}", flush=True)
    return cli


def build(path, target, env, name, *features):
    subprocess.run([*CARGO, "build", "--locked", "--quiet", "--target-dir", target,
                    "--bin", name, *features], cwd=path, check=True, env=env)
    return target / "debug" / name


def capture(cli, target, env, folder, version, index):
    # Build the CLI from a private copy with its own packaged lockfile.
    source = shutil.copytree(cli, target.parent / f"cli-{version}")
    binary = build(source, target, env, "gnap-conformance")
    check_cli.usage(binary, folder, version)
    for command in ("c1", "c2"):
        report = check_cli.live(binary, folder, command, "--json")
        check_cli.local(index, command, version, report)
        (folder / f"{command}.json").write_bytes(report["stdout"].encode())


def snapshot(folder):
    return {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(folder.iterdir())}


def run(work, output, stage=None, revision=None, seed_lock=None):
    if stage and CANDIDATE is None:
        raise ValueError("No private candidate is configured")
    index = check_cli.idx.build()
    versions = dict(RELEASES)
    if stage:
        versions[CANDIDATE] = revision
    path = work / "application"
    project(path, 'gnap = { version = "=0.9.0", features = ["server", "conformance"] }\n'
            'gnap-types = "=0.9.0"\nserde_json = "1"\n', "checkpoint = []\n", seed_lock=seed_lock)
    shutil.copyfile(ROOT / "compatibility/migration.rs", path / "src/main.rs")
    saved = {}
    for version, revision in versions.items():
        candidate = stage if version == CANDIDATE else None
        env = offline(work / "home", stage) if candidate else None
        target = work / ("offline" if candidate else "target")
        if version == "0.10.0":
            mixed = shutil.copytree(path, work / "mixed")
            edit(mixed, "0.9.0", version, mixed=True)
            metadata(mixed, env)
            expect_error(mixed, "E0308", ("GrantRequest", "gnap_types"), ("let current:",))
        if saved:
            previous = third_party(path)
            edit(path, next(reversed(saved)), version)
        cli = inspect(path, version, revision, candidate, env)
        if saved:
            check_lock(previous, third_party(path))
        elif seed_lock is not None and (path / "Cargo.lock").read_bytes() != seed_lock:
            raise ValueError("The initial 0.9.0 lock changed")
        folder = output / version
        folder.mkdir()
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(path / name, folder / name)
        capture(cli, target, env, folder, version, index)
        features = ["--features", "checkpoint"] if saved else []
        binary = build(path, target, env, "downstream", *features)
        history = [*saved, version]
        actual = subprocess.check_output([binary, *history], cwd=output, text=True, timeout=90)
        if actual != "".join(f"{version} read {v}\n" for v in history):
            raise ValueError(f"{version}: incomplete history")
        for old, files in saved.items():
            if snapshot(output / old) != files:
                raise ValueError(f"{version} changed data saved by {old}")
        saved[version] = snapshot(folder)
        print(actual, json.dumps(saved[version]), sep="", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the checkout")
    parser.add_argument("--toolchain", choices=("1.95.0", "1.98.0"), default="1.95.0")
    parser.add_argument("--stage", type=Path, help="prepared candidate archives and directory source")
    parser.add_argument("--revision", help="40-character Git revision of the staged archives")
    parser.add_argument("--seed-lock", type=Path, help="published run's 0.9.0 Cargo.lock")
    args = parser.parse_args()
    candidate = (args.stage is not None, args.revision is not None, args.seed_lock is not None)
    if any(candidate) and (not all(candidate) or not re.fullmatch("[0-9a-f]{40}", args.revision)):
        parser.error("Pass --stage, the full --revision and --seed-lock together")
    if args.stage is not None and CANDIDATE is None:
        parser.error("No private candidate is configured")
    output = args.output.resolve()
    stage = args.stage.resolve(strict=True) if args.stage else None
    if output.is_relative_to(ROOT) or (stage and (output.is_relative_to(stage) or stage.is_relative_to(ROOT))):
        parser.error("Keep the checkout, evidence and prepared source separate")
    # All the standalone consumer helpers share this rustup command.
    CARGO[1] = "+" + args.toolchain
    print(subprocess.check_output([*CARGO, "--version"], text=True).strip(), flush=True)
    seed = args.seed_lock.read_bytes() if args.seed_lock else None
    if seed is not None:
        print("Starting Cargo.lock SHA-256", hashlib.sha256(seed).hexdigest(), flush=True)
    output.mkdir()
    with tempfile.TemporaryDirectory() as work:
        run(Path(work).resolve(), output, stage, args.revision, seed)


if __name__ == "__main__":
    main()
