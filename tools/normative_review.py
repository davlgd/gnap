"""Replay the reviewed SDK cases and compare a local, canonical observation."""

import argparse
from collections import defaultdict
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import conformance_ledger as ledger, normative_index as idx
from tools import normative_profiles as profiles, sdk_evidence as sdk

require = ledger.require
COMMANDS = ("c1", "c2")


def snapshot(root):
    """Bind the SDK and all review inputs, including the cited application and guide files."""
    data = sdk.inputs(root)
    revision = data["revision"]
    sources = data["sources"]
    index = idx.checked(root)
    extra = {idx.BASELINE, idx.REVIEW, "conformance/clauses.json", "tools/normative_index.py",
             "tools/normative_review.py", "tools/normative_profiles.py"}
    extra.update(record["source"] for row in index["occurrences"].values()
                 for record in row["roles"].values() if record["source"] not in sources)

    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=root)

    require(not git("status", "--porcelain", "--untracked-files=all", "--", *sorted(extra)),
            "Commit the review sources first")
    listing = git("ls-tree", "-r", "-z", "--name-only", revision, "--", *sorted(extra))
    paths = set(listing.decode().split("\0")) - {""}
    require(extra - {idx.REVIEW} <= paths and
            {idx.REVIEW + "/" + p.name for p in (root / idx.REVIEW).iterdir()} <= paths,
            "Missing committed review input")
    for path in sorted(paths):
        contents = ledger.local_path(root, path).read_bytes()
        require(contents == git("cat-file", "blob", f"{revision}:{path}"), f"Uncommitted source {path}")
        sources[path] = ledger.digest(contents)
    return index, {"revision": revision, "sources": sources}


def environment(root):
    result = {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version()}
    for tool in ("cargo", "rustc"):
        result[tool] = subprocess.check_output([tool, "--version"], cwd=root, text=True).strip()
    return result


def targets(index):
    tests = defaultdict(set)
    for case in index["cases"].values():
        tests[case["package"], case["target"]].add(case["test"])
    require(tests, "Missing SDK cases")
    return {target: sorted(names) for target, names in sorted(tests.items())}


def evidence(index, inputs, host, results, scenarios):
    """A label can be a control shared by several roles. It never passes an entire row."""
    require(results == targets(index), "Unexpected SDK observations")
    require(scenarios == {name: profiles.observations(index, name) for name in COMMANDS},
            "Incomplete profile observations")
    cases = {}
    for key, case in index["cases"].items():
        cases[key] = {"test": "/".join(case[k] for k in ("package", "target", "test")),
                      "outcome": "passed", "assertion_sha256": idx.fingerprint(case)}
    # This identity comes from the fixed query and key controls in the reviewed test.
    # It cannot be inferred merely from a successful introspection response.
    cases["rs-authenticated"]["fixture"] = {"authenticated_resource_server": "files", "active": True}
    links = {key: {role: record["cases"] for role, record in row["roles"].items()}
             for key, row in index["occurrences"].items()}
    return {"schema": "gnap-review-observation/1", "scope": "local SDK tests and in-memory Appendix C",
            "revision": inputs["revision"], "sources_sha256": idx.fingerprint(inputs["sources"]),
            "environment": host, "index_sha256": idx.fingerprint(index), "links": links,
            "cases": cases, "profiles": scenarios}


def execute(index, source, target):
    results = {}
    for (package, name), tests in targets(index).items():
        print(f"Checking {package}/{name} ({len(tests)})", file=sys.stderr, flush=True)
        selection = ["--lib"] if name == "lib" else ["--test", name]
        run = subprocess.run(["cargo", "test", "--locked", "--target-dir", str(target),
                              "-p", package, *selection, "--", "--exact", "--format", "pretty",
                              "--test-threads=1", *tests], cwd=source, stdout=subprocess.PIPE, text=True)
        try:
            sdk.check_output(tests, {"exit": run.returncode, "stdout": run.stdout})
        except ledger.LedgerError as error:
            # Print only reviewed names from harness status lines, never panic text.
            lines = run.stdout.strip().splitlines()[1:len(tests) + 1]
            failed = [test for test in tests if f"test {test} ... FAILED" in lines]
            reason = "FAILED " + ", ".join(failed) if failed else str(error)
            raise ledger.LedgerError(f"{package}/{name}: {reason}") from error
        results[package, name] = tests
    manifest = source / "crates/gnap-conformance/Cargo.toml"
    version = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["version"]
    scenarios = {}
    for name in COMMANDS:
        raw = subprocess.check_output(["cargo", "run", "--quiet", "--locked", "--target-dir", str(target),
                                       "-p", "gnap-conformance", "--", name, "--json"], cwd=source)
        scenarios[name] = profiles.validate(index, name, version, raw)
    return results, scenarios


def run(root, index, inputs, host):
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / "source"
        for path, digest in inputs["sources"].items():
            data = ledger.local_path(root, path).read_bytes()
            require(ledger.digest(data) == digest, f"Source changed while copying {path}")
            dest = ledger.local_path(source, path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        require(environment(source) == host, "Build toolchain differs in isolated copy")
        results, scenarios = execute(index, source, Path(work) / "target")
    require(snapshot(root) == (index, inputs), "Review inputs changed during execution")
    return evidence(index, inputs, host, results, scenarios)


def verify(index, inputs, host, raw):
    scenarios = {name: profiles.observations(index, name) for name in COMMANDS}
    expected = evidence(index, inputs, host, targets(index), scenarios)
    require(raw == ledger.canonical(expected).encode(), "Missing, stale or inconsistent local observation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["run", "verify"])
    args = parser.parse_args()
    root = idx.ROOT
    index, inputs = snapshot(root)
    host = environment(root)
    if args.command == "run":
        sys.stdout.buffer.write(ledger.canonical(run(root, index, inputs, host)).encode())
    else:
        verify(index, inputs, host, sys.stdin.buffer.read())
        count = sum(map(len, targets(index).values()))
        print(f'{inputs["revision"]} matches {count} SDK tests and the C.1 and C.2 observations')


if __name__ == "__main__":
    try:
        main()
    except (OSError, ledger.LedgerError, subprocess.CalledProcessError, ValueError) as error:
        sys.exit(str(error))
