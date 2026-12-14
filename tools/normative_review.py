"""Replay the reviewed SDK cases and compare a local, canonical observation."""

import argparse
import json
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
from time import monotonic
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import conformance_ledger as ledger, normative_index as idx
from tools import normative_profiles as profiles, sdk_evidence as sdk
from tools import peer_evidence as peers

require = ledger.require
COMMANDS = ("c1", "c2")
CARGO_TIMEOUT_SECONDS = 600
REPLAY_TIMEOUT_SECONDS = 25 * 60


def snapshot(root):
    """Bind the SDK and all review inputs, including the cited application and guide files."""
    data = sdk.inputs(root)
    revision = data["revision"]
    sources = data["sources"]
    index = idx.checked(root)
    extra = {idx.BASELINE, idx.REVIEW, "conformance/clauses.json", "tools/normative_index.py",
             "tools/normative_review.py", "tools/normative_profiles.py", "tools/peer_evidence.py"}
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


RS_LABEL = "rs-authenticated"
RS_TEST = "rs_key_and_client_key_are_not_interchangeable_even_with_the_same_kid"
RS_PREFIX = "gnap-review-rs "


RS_HARNESS = "gnap-as/rs#identity"


def batches(index):
    """Expose stderr only for the test that emits the policy observation."""
    for (package, target), tests in targets(index).items():
        if (package, target) == ("gnap-as", "rs"):
            require(RS_TEST in tests, "Missing RS observation test")
            yield RS_HARNESS, package, target, [RS_TEST]
            tests = [test for test in tests if test != RS_TEST]
        if tests:
            yield f"{package}/{target}", package, target, tests


def rs_observation(index, observed):
    case = index["cases"].get(RS_LABEL, {})
    require((case.get("package"), case.get("target"), case.get("test")) == ("gnap-as", "rs", RS_TEST),
            "Missing or misattributed rs-authenticated case")
    ledger.fields(observed, {"resource_server_seen_by_policy", "active"}, "RS observation")
    require(observed["active"] is True and observed["resource_server_seen_by_policy"] == "files",
            "Wrong RS identity or inactive response")


def check_harness(key, tests, result):
    ledger.fields(result, {"exit", "stdout"}, "Rust test output")
    require(isinstance(result["stdout"], str), "Missing Rust test output")
    try:
        sdk.check_output(tests, result)
    except ledger.LedgerError as error:
        # Print only reviewed names from harness status lines, never panic text.
        lines = result["stdout"].strip().splitlines()[1:len(tests) + 1]
        failed = [test for test in tests if f"test {test} ... FAILED" in lines]
        reason = "FAILED " + ", ".join(failed) if failed else str(error)
        raise ledger.LedgerError(f"{key}: {reason}") from error


def tool_version(source):
    manifest = source / "crates/gnap-conformance/Cargo.toml"
    return tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]["version"]


def check_profile(index, command, version, result):
    ledger.fields(result, {"exit", "stdout"}, "Appendix C result")
    require(isinstance(result["stdout"], str) and result["stdout"], f"{command}: no report")
    # The CLI returns nonzero for failed and inconclusive findings. Identify the finding first.
    profile = profiles.validate(index, command, version, result["stdout"].encode())
    require(type(result["exit"]) is int and result["exit"] == 0, f"{command}: nonzero exit")
    return profile


def evidence(index, inputs, host, execution):
    """Validate the run outputs before attaching reviewed case and role annotations."""
    ledger.fields(execution, {"harnesses", "reports", "rs"}, "execution")
    rs_observation(index, execution["rs"])
    expected = {key: tests for key, _, _, tests in batches(index)}
    ledger.fields(execution["harnesses"], set(expected), "SDK observations")
    for key, names in expected.items():
        check_harness(key, names, execution["harnesses"][key])
    ledger.fields(execution["reports"], set(COMMANDS), "profile observations")
    version = tool_version(idx.ROOT)
    scenarios = {name: check_profile(index, name, version, execution["reports"][name]) for name in COMMANDS}
    cases = {key: {"test": "/".join(case[k] for k in ("package", "target", "test")),
                   "assertion_sha256": idx.fingerprint(case)} for key, case in index["cases"].items()}
    links = {key: {role: record["cases"] for role, record in row["roles"].items()}
             for key, row in index["occurrences"].items()}
    return {"schema": "gnap-review-observation/1", "scope": "local SDK tests and in-memory Appendix C",
            "revision": inputs["revision"], "sources_sha256": idx.fingerprint(inputs["sources"]),
            "environment": host, "index_sha256": idx.fingerprint(index), "links": links,
            "execution": execution, "execution_sha256": idx.fingerprint(execution),
            "cases": cases, "profiles": scenarios}


@contextmanager
def diagnostics(run):
    """Relay captured local test output on failure. Never echo verifier input."""
    try:
        yield
    except ValueError:
        for output in (run.stderr, run.stdout):
            if output:
                print(output.rstrip("\n"), file=sys.stderr)
        raise


def cargo(key, args, source, deadline, capture=False):
    remaining = deadline - monotonic()
    expired = f"{key}: replay exceeded {REPLAY_TIMEOUT_SECONDS} seconds"
    require(remaining > 0, expired)
    timeout = min(CARGO_TIMEOUT_SECONDS, remaining)
    try:
        return peers.run_process(args, cwd=source, timeout=timeout,
                                 stderr=subprocess.PIPE if capture else None, encoding="utf-8")
    except subprocess.TimeoutExpired as error:
        for output in (error.stderr, error.stdout):
            if output:
                print(output.decode("utf-8", errors="replace"), file=sys.stderr)
        if remaining <= CARGO_TIMEOUT_SECONDS:
            raise ledger.LedgerError(expired) from error
        raise ledger.LedgerError(f"{key}: Cargo exceeded {CARGO_TIMEOUT_SECONDS} seconds") from error


def execute(index, source, target):
    deadline = monotonic() + REPLAY_TIMEOUT_SECONDS
    harnesses = {}
    observed = None
    for key, package, name, tests in batches(index):
        print(f"Checking {key} ({len(tests)})", file=sys.stderr, flush=True)
        selection = ["--lib"] if name == "lib" else ["--test", name]
        capture = key == RS_HARNESS
        flags = ["--nocapture"] if capture else []
        run = cargo(key, ["cargo", "test", "--locked", "--target-dir", str(target),
                          "-p", package, *selection, "--", "--exact", "--format", "pretty",
                          *flags, "--test-threads=1", *tests], source, deadline, capture)
        result = {"exit": run.returncode, "stdout": run.stdout}
        with diagnostics(run):
            check_harness(key, tests, result)
            if capture:
                lines = [line[len(RS_PREFIX):] for line in run.stderr.splitlines() if line.startswith(RS_PREFIX)]
                require(len(lines) == 1, "Expected one RS observation")
                observed = json.loads(lines[0], object_pairs_hook=profiles.unique)
                rs_observation(index, observed)
        harnesses[key] = result

    reports = {}
    version = tool_version(source)
    for name in COMMANDS:
        run = cargo(name, ["cargo", "run", "--quiet", "--locked", "--target-dir", str(target),
                           "-p", "gnap-conformance", "--", name, "--json"], source, deadline)
        reports[name] = {"exit": run.returncode, "stdout": run.stdout}
        with diagnostics(run):
            check_profile(index, name, version, reports[name])
    return {"harnesses": harnesses, "reports": reports, "rs": observed}


@contextmanager
def workspace():
    directory = tempfile.TemporaryDirectory()
    try:
        yield directory.name
    except BaseException:
        # A second failure during cleanup must not hide the failed batch.
        try:
            directory.cleanup()
        except OSError as error:
            print(f"Could not remove review workspace: {error}", file=sys.stderr)
        raise
    else:
        directory.cleanup()


def run(root, index, inputs, host):
    with workspace() as work:
        source = Path(work) / "source"
        for path, digest in inputs["sources"].items():
            data = ledger.local_path(root, path).read_bytes()
            require(ledger.digest(data) == digest, f"Source changed while copying {path}")
            dest = ledger.local_path(source, path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        require(environment(source) == host, "Build toolchain differs in isolated copy")
        execution = execute(index, source, Path(work) / "target")
    require(snapshot(root) == (index, inputs), "Review inputs changed during execution")
    return evidence(index, inputs, host, execution)


def verify(index, inputs, host, raw):
    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=profiles.unique)
        require(isinstance(report, dict), "Expected an observation")
        expected = evidence(index, inputs, host, report.get("execution"))
        require(raw == ledger.canonical(expected).encode(), "Checkout, annotations or digest mismatch")
    except (ValueError, RecursionError) as error:
        raise ledger.LedgerError(f"Missing, stale or inconsistent local observation: {error}") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["run", "verify"])
    args = parser.parse_args()
    root = idx.ROOT
    index, inputs = snapshot(root)
    host = environment(root)
    if args.command == "run":
        peers.install_exit_handlers()
        sys.stdout.buffer.write(ledger.canonical(run(root, index, inputs, host)).encode())
    else:
        verify(index, inputs, host, sys.stdin.buffer.read())
        count = sum(map(len, targets(index).values()))
        print(f'{inputs["revision"]} matches {count} SDK tests and the C.1 and C.2 observations. '
              'Execution was not authenticated or replayed.')


if __name__ == "__main__":
    try:
        main()
    except (OSError, ledger.LedgerError, subprocess.CalledProcessError, ValueError) as error:
        sys.exit(str(error))
