"""Compile downstream imports at the SDK compiler floor, outside the workspace."""

import argparse
import itertools
import json
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CARGO = ["cargo", "+1.95.0"]
PUBLISHED = tuple(f"0.{minor}.0" for minor in range(3, 9))

SHARED = {"registry": "ErrorCode", "types": "GrantRequest",
          "crypto": "ProofError", "core": "State"}
ROLES = {"client": "ClientError", "server": "MemoryStorage", "rs": "AuthorizationError",
         "biscuit": "Error", "subject": "AssertionError", "net": "public_ip",
         "conformance": "cli::Report"}


def crate(module):
    return "gnap-as" if module == "server" else f"gnap-{module}"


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


def project(path, dependencies, features):
    (path / "src").mkdir(parents=True)
    (path / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname = "downstream"\nversion = "0.0.0"\n'
        'edition = "2024"\nrust-version = "1.95"\n[dependencies]\n'
        + dependencies + "\n[features]\n" + features, encoding="utf-8"
    )
    (path / "src/lib.rs").touch()
    subprocess.run([*CARGO, "generate-lockfile"], cwd=path, check=True)


def check(path, imports, features=()):
    # A missing import must fail compilation, even if a transitive dependency
    # supplies the same item through a different module.
    (path / "src/lib.rs").write_text("".join(f"pub use {item};\n" for item in imports))
    args = [*CARGO, "check", "--quiet", "--locked", "--target-dir", str(path.parent / "target")]
    if features:
        args.extend(["--features", ",".join(features)])
    print(f"{path.name}: {','.join(features) or '(none)'}", flush=True)
    subprocess.run(args, cwd=path, check=True)


def configurations():
    for size in range(len(ROLES) + 1):
        yield from itertools.combinations(ROLES, size)
    yield ("full",)


def run(directory, published):
    direct = directory / "direct"
    project(direct, "".join(
        f"{crate(m)} = {{ {dependency(crate(m), published)} }}\n" for m in SHARED | ROLES
    ), "")
    check(direct, (f"{crate(m).replace('-', '_')}::{item}" for m, item in (SHARED | ROLES).items()))

    default = directory / "default"
    source = dependency("gnap", published)
    project(default, f"gnap = {{ {source} }}", "")
    check(default, (f"gnap::{m}::{item}" for m, item in SHARED.items()))

    facade = directory / "gnap"
    features = "".join(f'{name} = ["gnap/{name}"]\n' for name in (*ROLES, "full"))
    project(facade, f"gnap = {{ {source}, default-features = false }}", features)
    for selected in configurations():
        modules = ROLES if selected == ("full",) else selected
        items = SHARED | {m: ROLES[m] for m in modules}
        check(facade, (f"gnap::{m}::{item}" for m, item in items.items()), selected)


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
