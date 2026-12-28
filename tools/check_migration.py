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
from tools.check_upgrade import command, expect_error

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
    "0.23.0": "9ffb6ffd3dce142f374ca06f77983e14ff74b146",
    "0.24.0": "3ddd7f3a60e5e7aa8895428de3d070b1275fc509",
    "0.25.0": "81870efa3da7701091aec2470925ec78d6dedd80",
}
CANDIDATE = None
REQUIRED = SDK - {"gnap-rs", "gnap-biscuit"}
PREVIOUS_TYPES = {"gnap-types", "gnap-registry"}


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


def check_lock(before, after, *, report=True):
    """These SDK steps require no changes to third-party packages."""
    if before != after:
        raise ValueError(f"Third-party lock changed: removed {sorted(before - after)}, "
                         f"added {sorted(after - before)}")
    if report:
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


def inspect(path, version, revision, stage, env, *, earlier=None):
    # Re-resolve the existing lock after both requirements change.
    packages = metadata(path, env, locked=version == "0.9.0")
    if stage:
        checksums = candidate_packages(path, stage, packages, revision)
    else:
        packages = resolved(path, version, REQUIRED)
    lock = tomllib.loads((path / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    expected = {(name, version, REGISTRY): 1 for name in REQUIRED}
    if earlier is not None:
        if not stage or set(earlier) != PREVIOUS_TYPES:
            raise ValueError("Expected the two previous packages in a private stage")
        previous = next(reversed(RELEASES))
        expected.update({(name, previous, REGISTRY): 1 for name in earlier})
    if sdk_inventory(lock) != expected or sdk_inventory(packages) != expected:
        raise ValueError(f"{version}: unexpected SDK graph")
    for package in packages:
        name = package["name"]
        if name not in REQUIRED:
            continue
        number = package["version"]
        digest = next(p["checksum"] for p in lock if (p["name"], p["version"]) == (name, number))
        if number != version:
            if digest != earlier[name]:
                raise ValueError(f"{name}: lockfile differs from previous archive")
            verify_package(package, digest, RELEASES[number], staged=stage / "build/package")
        elif stage:
            if digest != checksums[name]:
                raise ValueError(f"{name}: lockfile differs from candidate archive")
        else:
            verify_package(package, digest, revision)
        if name == "gnap-conformance":
            cli = Path(package["manifest_path"]).parent
    if earlier is None:
        print(f"{version} verified {len(expected)} SDK dependencies at {revision}", flush=True)
    else:
        print(f"Verified the mixed graph for {previous} and {version}", flush=True)
    return cli


def add_previous(path, stage, version):
    """Copy the two direct-type packages from the verified registry installation."""
    packages = resolved(path, version, REQUIRED)
    lock = tomllib.loads((path / "Cargo.lock").read_text(encoding="utf-8"))["package"]
    checksums = {}
    for package in packages:
        name = package["name"]
        if name not in PREVIOUS_TYPES:
            continue
        digest = next(p["checksum"] for p in lock if p["name"] == name)
        verify_package(package, digest, RELEASES[version])
        source = Path(package["manifest_path"]).parent
        archive = source.parents[2] / "cache" / source.parent.name / (source.name + ".crate")
        shutil.copyfile(archive, stage / "build/package" / archive.name)
        dest = shutil.copytree(source, stage / "vendor" / source.name, ignore=shutil.ignore_patterns(".cargo-ok"))
        files = {f.relative_to(dest).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest()
                 for f in dest.rglob("*") if f.is_file()}
        marker = {"package": digest, "files": files}
        (dest / ".cargo-checksum.json").write_text(json.dumps(marker), encoding="utf-8")
        verify_package(package | {"manifest_path": dest / "Cargo.toml"}, digest, RELEASES[version],
                       staged=stage / "build/package")
        checksums[name] = digest
    if set(checksums) != PREVIOUS_TYPES:
        raise ValueError("Missing previous direct-type packages")
    return checksums


def check_transition(work, path, stage, revision):
    """Rehearse a partial upgrade and its repair outside the one application history."""
    root = work / "transition"
    previous = next(reversed(RELEASES))
    copy = root / "stage"
    (copy / "build/package").mkdir(parents=True)
    shutil.copyfile(stage / "inventory.json", copy / "inventory.json")
    shutil.copytree(stage / "vendor", copy / "vendor", symlinks=True)
    for name in sorted(SDK):
        file = f"{name}-{CANDIDATE}.crate"
        shutil.copyfile(stage / "build/package" / file, copy / "build/package" / file)
    app = shutil.copytree(path, root / "transition")
    manifest = (app / "Cargo.toml").read_bytes()
    before = third_party(app)
    earlier = add_previous(app, copy, previous)
    env = offline(root / "home", copy)
    edit(app, previous, CANDIDATE, mixed=True)
    inspect(app, CANDIDATE, revision, copy, env, earlier=earlier)
    check_lock(before, third_party(app), report=False)
    expect_error(app, "E0308", ("GrantRequest", "gnap_types"), ("let current:",), env=env, single=True)

    # Keep the mixed lock, source, directory registry, toolchain and build cache.
    (app / "Cargo.toml").write_bytes(manifest)
    edit(app, previous, CANDIDATE)
    inspect(app, CANDIDATE, revision, copy, env)
    check_lock(before, third_party(app), report=False)
    subprocess.run(command(app, "check", False), cwd=app, env=env, check=True)
    print(f"Aligned {previous} to {CANDIDATE} in the same offline Cargo environment", flush=True)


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


def export_record(folder, version):
    """Check the application's wire format independently of the Rust reader."""
    file = folder / "export.json"
    if tuple(map(int, version.split("."))) < (0, 18, 0):
        if file.exists():
            raise ValueError(f"{version}: unexpected export record")
        return None
    data = json.loads(file.read_bytes())
    checkpoint = data.get("checkpoint")
    if not isinstance(checkpoint, list) or not checkpoint or any(
            type(b) is not int or not 0 <= b <= 255 for b in checkpoint):
        raise ValueError(f"{version}: expected checkpoint bytes")
    request = {"client": "reporter", "access_token": {"access": ["read"]},
               "export": {"destination": "external", "writer": version}}
    if data != {"schema": "export/1", "writer": version, "request": request,
                "refusal": "request_denied", "checkpoint": checkpoint}:
        raise ValueError(f"{version}: unexpected export record")
    return data


def replay(binary, root, history, *, refusal=None):
    version = history[-1]
    result = subprocess.run([binary, *history], cwd=root, capture_output=True, timeout=90)
    if refusal is None:
        expected = "".join(f"{version} read {v}\n" for v in history)
        if result.returncode or result.stdout != expected.encode() or result.stderr:
            raise ValueError(f"{version}: incomplete history or unexpected diagnostic")
        return expected
    # Each control puts the changed historical sample first.
    if (result.returncode != 1 or result.stdout
            or result.stderr != f"Application record: {refusal}\n".encode()):
        raise ValueError(f"{version}: expected {refusal} for {history[0]}")


def check_exports(binary, output, history):
    """Require each later reader to process every saved application record."""
    current = history[-1]
    export_record(output / current, current)
    for old in history[:-1]:
        data = export_record(output / old, old)
        if data is None:
            continue
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            shutil.copytree(output / current, root / current)
            folder = shutil.copytree(output / old, root / old)
            before = snapshot(folder)
            file = folder / "export.json"
            original = file.read_bytes()
            replay(binary, root, [old, current])
            request = data["request"] | {"export": data["request"]["export"] | {"destination": "local"}}
            changes = (
                ({"request": request}, "changed request"),
                ({"request": "unknown"}, "invalid request"),
                ({"writer": current}, "wrong schema or writer"),
                ({"schema": "export/2"}, "wrong schema or writer"),
                ({"refusal": "user_denied"}, "changed decision"),
                ({"checkpoint": [False]}, "invalid checkpoint"),
                ({"checkpoint": [0]}, "invalid checkpoint"),
                ({"checkpoint": list((folder / "checkpoint").read_bytes())}, "unexpected recovery"),
            )
            for change, reason in changes:
                file.write_bytes(json.dumps(data | change).encode())
                replay(binary, root, [old, current], refusal=reason)
            file.write_bytes(original[:-1])
            replay(binary, root, [old, current], refusal="invalid record")
            file.unlink()
            replay(binary, root, [old, current], refusal="missing record")
            file.write_bytes(original)
            replay(binary, root, [old, current])
            if snapshot(folder) != before:
                raise ValueError(f"{current} changed the control for {old}")
        print(f"{current} verified the {old} export with {len(changes) + 2} refusals", flush=True)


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
            if candidate:
                check_transition(work, path, candidate, revision)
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
        actual = replay(binary, output, history)
        check_exports(binary, output, history)
        checked = check_cli.check_reader(binary, folder, version)
        if checked != 84:
            raise ValueError(f"{version}: unexpected CLI reader inventory of {checked} cases")
        print(f"{version} verified {checked} CLI reader cases", flush=True)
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
