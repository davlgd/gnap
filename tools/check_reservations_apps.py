"""Reopen the same SQLite verifier on two local routes and across process boundaries."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_reservations as reservations
from tools.check_consumers import PUBLISHED, ROOT
from tools.check_starters import Builder
from tools.reader_recipes import Recipe, package, starter

SOURCES = ROOT / "compatibility/reservations"
LAB = ROOT / "apps/delegation-demo"
WORKER = "reservation-process"
HTTPS_TEST = "reopen::sqlite_verifiers_reopen_on_the_real_notes_route"
LAB_TEST = "introspection_tests::sqlite_verifiers_reopen_on_the_real_folder_route"
ADAPTERS = ("sqlite.rs", "observer.rs", "reopen.rs")
DEADLINE = "transport::tests::skip_expired_work_and_discard_a_late_result"


def outgoing(base):
    """Keep the published client and only the three HTTP dependencies."""
    libraries = {"reqwest", "tokio", "tokio-rustls"}
    lines = [line for line in base.manifest.splitlines() if line.partition("=")[0].strip() in libraries]
    deps = tomllib.loads(base.manifest)["dependencies"]
    if not libraries <= deps.keys() or tomllib.loads("\n".join(lines)) != {k: deps[k] for k in libraries}:
        raise ValueError("Check the three transport dependencies in the HTTPS manifest")
    version = PUBLISHED[-1]
    for form, alias, requirement in (
        ("direct", "gnap_client", f'gnap-client = "={version}"'),
        ("facade", "gnap::client", f'gnap = {{ version = "={version}", features = ["client"] }}'),
    ):
        name = "outgoing-" + form
        manifest = package(name, "\n".join([requirement, *lines]))
        library = f"use {alias} as sdk;\npub mod transport;\n"
        yield Recipe(name, manifest, {"lib.rs": library, "transport.rs": base.sources["transport.rs"]})


def check_outgoing(builder):
    for item in outgoing(starter("https")):
        path, count = builder.start(item)
        if (path / "src/transport.rs").read_bytes() != (ROOT / "starters/https/src/transport.rs").read_bytes():
            raise ValueError(f"{item.name}: transport differs from the HTTPS starter")
        packages = tomllib.loads((path / "Cargo.lock").read_text())["package"]
        if any(p["name"] in ("gnap-as", "gnap-rs") for p in packages):
            raise ValueError(f"{item.name}: unexpected server dependency")
        output = builder.run(path, "test", "--lib", "--locked", "--", "--exact", DEADLINE, "--color", "never")
        cases = [line for line in output.splitlines() if line.startswith("test ") and " ... " in line]
        if cases != [f"test {DEADLINE} ... ok"] or "test result: ok. 1 passed;" not in output:
            raise ValueError(f"{item.name}: missing deadline check")
        print(f"{item.name}: {count} SDK packages, deadline check passed", flush=True)


def sources(names):
    return {name: (SOURCES / name).read_text(encoding="utf-8") for name in names}


def copied(path, names):
    for name in names:
        if (path / "src" / name).read_bytes() != (SOURCES / name).read_bytes():
            raise ValueError(f"{path.name}: unexpected contents of {name}")
    digest = hashlib.sha256((path / "Cargo.lock").read_bytes()).hexdigest()
    print(f"{path.name}: Cargo.lock SHA-256 {digest}", flush=True)


def worker_binary(path, output, target, name=WORKER):
    binaries = [Path(row["executable"]).resolve() for row in map(json.loads, output.splitlines())
                if row["reason"] == "compiler-artifact" and row["target"]["name"] == name
                and row["executable"] and not row["fresh"]
                and Path(row["manifest_path"]).resolve() == path / "Cargo.toml"]
    if len(binaries) != 1 or not binaries[0].is_relative_to(target):
        raise ValueError("Expected one fresh verifier in the private target")
    return binaries[0]


def process(builder):
    recipe = Recipe(WORKER, package(WORKER, reservations.dependencies(PUBLISHED[-1])),
                    sources(reservations.FIXTURE))
    path, _ = builder.start(recipe)
    copied(path, reservations.FIXTURE)
    output = builder.run(path, "build", "--locked", "--bin", WORKER,
                         "--message-format=json-render-diagnostics")
    binary = worker_binary(path, output, builder.work / "target")
    reservations.exercise(binary, builder.work)


def verify_case(output, case):
    tests = [line for line in output.splitlines() if line.startswith("test ") and " ... " in line]
    if tests != [f"test {case} ... ok"] or output.splitlines().count("running 1 test") != 1:
        raise ValueError(f"Expected one passing route test: {case}")
    refused = {HTTPS_TEST: 403, LAB_TEST: 401}[case]
    expected = [(200, "Reserved"), (refused, "Replay"), (200, "Reserved"),
                (refused, "Unavailable"), (200, "Reserved")]
    trace = [line for line in output.splitlines() if line.startswith("HTTP ")]
    if trace != [f"HTTP {status} | client {decision} | introspection Reserved"
                 for status, decision in expected]:
        raise ValueError(f"{case}: unexpected HTTP or reservation sequence")
    print(case, *trace, sep="\n", flush=True)


def recipe():
    base = starter("https")
    manifest = base.manifest + '\n[dev-dependencies]\nrusqlite = { version = "0.44", default-features = false, features = ["bundled", "fallible_uint"] }\n'
    files = {**base.sources, **sources(ADAPTERS)}
    files["main.rs"] += "\n#[cfg(test)]\nmod reopen;\n"
    return Recipe("reopen-https", manifest, files)


def exercise(builder, ci):
    path, _ = builder.start(recipe())
    copied(path, ADAPTERS)
    projects = [(path, HTTPS_TEST)]
    if not ci:
        projects.append((LAB, LAB_TEST))
    for project, case in projects:
        output = builder.run(project, "test", "--locked", "--", "--exact", case, "--show-output", "--color", "never")
        verify_case(output, case)


def select_compiler(builder, version):
    rustc = subprocess.check_output(
        ["rustup", "which", "--toolchain", version, "rustc"], text=True
    ).strip()
    builder.env["RUSTC"] = rustc
    cargo = builder.run(builder.work, "--version").strip()
    compiler = subprocess.check_output([rustc, "--version"], text=True).strip()
    if not cargo.startswith(f"cargo {version} ") or not compiler.startswith(f"rustc {version} "):
        raise ValueError("Unexpected Cargo or rustc version")
    print(f"{cargo}, {compiler}, registry SDK {PUBLISHED[-1]}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", choices=("1.95.0", "1.98.0"), default="1.95.0")
    parser.add_argument("--ci", action="store_true", help="Run only the copied HTTPS route")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="gnap-reservation-routes-") as directory:
        builder = Builder(Path(directory).resolve(), args.toolchain)
        select_compiler(builder, args.toolchain)
        if not args.ci:
            check_outgoing(builder)
            process(builder)
        exercise(builder, args.ci)


if __name__ == "__main__":
    main()
