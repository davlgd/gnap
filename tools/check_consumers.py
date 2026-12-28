"""Compile downstream imports at the SDK compiler floor, outside the workspace."""

import argparse
from collections import Counter
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "+1.95.0"]
PUBLISHED = ("0.3.0", "0.4.0", "0.5.0", "0.6.0", "0.7.0", "0.8.0", "0.9.0", "0.10.0", "0.11.0", "0.12.0", "0.13.0", "0.14.0", "0.15.0", "0.16.0", "0.17.0", "0.18.0", "0.19.0", "0.20.0", "0.21.0", "0.22.0", "0.23.0", "0.24.0", "0.25.0")

SHARED = {"registry": "ErrorCode", "types": "GrantRequest",
          "crypto": "ProofError", "core": "State"}
ROLES = {"client": "ClientError", "server": "MemoryStorage", "rs": "AuthorizationError",
         "biscuit": "Error", "subject": "AssertionError", "net": "public_ip",
         "conformance": "cli::Report"}


def requires_migration(version):
    return version is None or tuple(map(int, version.split("."))) >= (0, 7, 0)


def crate(module):
    return "gnap-as" if module == "server" else f"gnap-{module}"


SDK = {"gnap", *(crate(m) for m in SHARED | ROLES)}
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
# Cargo 1.95.0 uses these directory names for the crates.io sparse and Git indexes.
CRATES_IO_INDEXES = {"index.crates.io-1949cf8c6b5b557f", "github.com-25cdd57fae9f0462"}


def sdk_inventory(packages):
    return Counter((p["name"], p["version"], p.get("source")) for p in packages
                   if p["name"] == "gnap" or p["name"].startswith("gnap-"))


def locked_packages(path, expected):
    """Pin compatible SDK patches in this consumer's lockfile, leaving the manifest intact."""
    targets = {(name, version.rsplit(".", 1)[0]): version for name, version in expected if version}
    attempted = set()
    while True:
        data = json.loads(subprocess.check_output(
            [*CARGO, "metadata", "--locked", "--format-version", "1", "--all-features"], cwd=path
        ))
        # These standalone consumers enable every root feature. Stop before
        # choosing a parent if the graph ever omits a locked SDK package.
        lock = tomllib.loads((path / "Cargo.lock").read_text(encoding="utf-8"))
        if sdk_inventory(lock["package"]) != sdk_inventory(data["packages"]):
            raise ValueError(f"{path.name}: SDK packages in Cargo.lock differ from metadata")
        pending = {}
        for package in data["packages"]:
            name, version = package["name"], package["version"]
            target = targets.get((name, version.rsplit(".", 1)[0]))
            if target and version != target and package["source"] == REGISTRY:
                pending[package["id"]] = (f"{name}@{version}", target)
        if not pending:
            return data["packages"]

        # A newer parent can require the newer child. Pin parents first
        # and re-read Cargo's graph after every change, including removals.
        children = {child for node in data["resolve"]["nodes"] if node["id"] in pending
                    for child in node["dependencies"]}
        choices = sorted(value for key, value in pending.items() if key not in children)
        if not choices or choices[0] in attempted:
            raise ValueError(f"{path.name}: cannot pin SDK packages {sorted(pending.values())}")
        package, target = choices[0]
        attempted.add((package, target))
        subprocess.run([*CARGO, "update", "-p", package, "--precise", target], cwd=path, check=True)


def resolved(path, published, required, mixed=False):
    """Check Cargo's resolved graph, including transitive SDK packages."""
    expected = {(name, published) for name in required}
    if mixed:
        # The 0.3.0 direct type also brings in its own registry.
        expected.update({("gnap-types", "0.3.0"), ("gnap-registry", "0.3.0")})
    packages = [p for p in locked_packages(path, expected)
                if p["name"] == "gnap" or p["name"].startswith("gnap-")]
    actual = {(p["name"], p["version"] if published else None) for p in packages}
    if actual != expected:
        raise ValueError(f"{path.name}: unexpected SDK resolution {actual ^ expected}")
    if len(packages) != len(expected):
        raise ValueError(f"{path.name}: duplicate SDK resolution across sources")
    for p in packages:
        name = p["name"]
        if published:
            # Source replacement can retain the original registry ID in metadata.
            # These checks require Cargo's unpacked crates.io sources.
            source = Path(p["manifest_path"]).resolve().parent
            if (p["source"] != REGISTRY or source.name != f"{name}-{p['version']}"
                    or source.parent.name not in CRATES_IO_INDEXES
                    or source.parent.parent.name != "src" or source.parent.parent.parent.name != "registry"):
                raise ValueError(f"{name}: expected crates.io source")
        elif p["source"] is not None or Path(p["manifest_path"]).resolve() != (
                ROOT / "crates" / name / "Cargo.toml").resolve():
            raise ValueError(f"{name}: expected workspace source")
    print(f"{path.name}: verified {len(packages)} SDK packages from "
          f"{'crates.io ' + published if published else 'the workspace'}"
          f"{' with 0.3.0 types' if mixed else ''}", flush=True)
    return packages


def validate(packages):
    expected = {"gnap": {role: [f"dep:{crate(role)}"] for role in ROLES}}
    expected["gnap"]["full"] = list(ROLES)
    expected.update({crate(module): {} for module in SHARED | ROLES})
    if {p["name"] for p in packages} != expected.keys():
        raise ValueError("Check the SDK crate inventory")
    for package in packages:
        name = package["name"]
        if package["rust_version"] != "1.95" or package["features"] != expected[name]:
            raise ValueError(f"{name}: review the compiler floor or features")


def dependency(name, published):
    if published:
        return f'version = "={published}"'
    return "path = " + json.dumps(str(ROOT / "crates" / name))


def project(path, dependencies, features, *, seed_lock=None):
    (path / "src").mkdir(parents=True)
    (path / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname = "downstream"\nversion = "0.0.0"\n'
        'edition = "2024"\nrust-version = "1.95"\n[dependencies]\n'
        + dependencies + "\n[features]\n" + features, encoding="utf-8"
    )
    (path / "src/lib.rs").touch()
    if seed_lock is None:
        subprocess.run([*CARGO, "generate-lockfile"], cwd=path, check=True)
    else:
        (path / "Cargo.lock").write_bytes(seed_lock)


def command(path, features):
    args = [*CARGO, "check", "--quiet", "--locked", "--target-dir", str(path.parent / "target")]
    if features:
        args.extend(["--features", ",".join(features)])
    return args


def check_absent(path, selected=()):
    """Require one missing-module diagnostic per disabled facade path."""
    disabled = [role for role in ROLES if role not in selected and "full" not in selected]
    if not disabled:
        return
    lines = [f"pub use gnap::{name};" for name in disabled]
    (path / "src/lib.rs").write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = subprocess.run([*command(path, selected), "--message-format=json"],
                            cwd=path, text=True, capture_output=True)
    label = f"{path.name} {','.join(selected) or '(none)'}"
    if result.returncode != 101:
        raise ValueError(f"{label}: expected disabled imports to fail: {disabled} "
                         f"(exit {result.returncode})\n{result.stderr}")
    expected = {(n, line, f"unresolved import `gnap::{name}`")
                for n, (line, name) in enumerate(zip(lines, disabled), 1)}
    for raw in result.stdout.splitlines():
        event = json.loads(raw)
        if event["reason"] != "compiler-message" or event["message"]["level"] != "error":
            continue
        message = event["message"]
        spans = [s for s in message["spans"] if s["is_primary"]]
        if (event["target"]["name"] != "downstream" or (message["code"] or {}).get("code") != "E0432"
                or len(spans) != 1 or spans[0]["file_name"] != "src/lib.rs" or len(spans[0]["text"]) != 1):
            raise ValueError(f"{label}: unexpected compiler error: {message['message']}")
        site = spans[0]
        observation = (site["line_start"], site["text"][0]["text"], message["message"])
        if observation not in expected:
            raise ValueError(f"{label}: unexpected diagnostic: {observation}")
        expected.remove(observation)
    if expected:
        raise ValueError(f"{label}: missing disabled imports: {sorted(expected)}\n{result.stderr}")
    print(f"{label}: hidden {','.join(disabled)}", flush=True)


def check(path, imports, features=()):
    # A missing import must fail compilation, even if a transitive dependency
    # supplies the same item through a different module.
    (path / "src/lib.rs").write_text("".join(f"pub use {item};\n" for item in imports))
    print(f"{path.name}: {','.join(features) or '(none)'}", flush=True)
    subprocess.run(command(path, features), cwd=path, check=True)


def configurations():
    for size in range(len(ROLES) + 1):
        yield from itertools.combinations(ROLES, size)
    yield ("full",)


def run(directory, published):
    direct = directory / "direct"
    project(direct, "".join(
        f"{crate(m)} = {{ {dependency(crate(m), published)} }}\n" for m in SHARED | ROLES
    ), "")
    resolved(direct, published, SDK - {"gnap"})
    check(direct, (f"{crate(m).replace('-', '_')}::{item}" for m, item in (SHARED | ROLES).items()))

    default = directory / "default"
    source = dependency("gnap", published)
    project(default, f"gnap = {{ {source} }}", "")
    resolved(default, published, {"gnap", *(crate(m) for m in SHARED)})
    check(default, (f"gnap::{m}::{item}" for m, item in SHARED.items()))

    check_absent(default)

    facade = directory / "gnap"
    features = "".join(f'{name} = ["gnap/{name}"]\n' for name in (*ROLES, "full"))
    project(facade, f"gnap = {{ {source}, default-features = false }}", features)
    resolved(facade, published, SDK)
    for selected in configurations():
        modules = ROLES if selected == ("full",) else selected
        items = SHARED | {m: ROLES[m] for m in modules}
        check(facade, (f"gnap::{m}::{item}" for m, item in items.items()), selected)
        check_absent(facade, selected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--published", choices=PUBLISHED)
    args = parser.parse_args()
    if not args.published:
        metadata = subprocess.check_output(
            [*CARGO, "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT
        )
        validate(json.loads(metadata)["packages"])
    with tempfile.TemporaryDirectory() as work:
        run(Path(work), args.published)
