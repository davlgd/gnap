"""Run the SDK assertions, check a local receipt or compare a shareable result."""

from __future__ import annotations

import argparse
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import conformance_ledger as ledger

ROOT = Path(__file__).resolve().parents[1]
INPUTS = ("Cargo.toml", "Cargo.lock", "crates", "registries", "vectors",
          "tools/sdk_evidence.py", "tools/conformance_ledger.py",
          "conformance/sources", "conformance/sources.lock.json")
require = ledger.require


# Reviewed sentence annotations are local to the SDK. Marker IDs and
# normative keywords come from the pinned RFC XML in the ledger.
LINKS = {
    "7.3.1-3.2.1:bcp14-1": ("7.3.1-R01", "REQUIRED", "signer"),
    "7.3.1-3.4.1:bcp14-1": ("7.3.1-R02", "REQUIRED", "signer"),
    "2.1.1-5:bcp14-1": ("2.1.1-MN06", "MUST NOT", "client"),
    "2.1.1-5:bcp14-2": ("2.1.1-M07", "MUST", "as"),
    "3.1-2.4.1:bcp14-1": ("3.1-M05", "MUST", "client"),
    "3.1-2.4.1:bcp14-3": ("3.1-M06", "MUST", "client"),
    "5-14:bcp14-1": ("5-MN07", "MUST NOT", "client"),
    "5-14:bcp14-2": ("5-MN08", "MUST NOT", "client"),
    "5-14:bcp14-3": ("5-MN08", "SHOULD", "client"),
    "5-14:bcp14-4": ("5-M09", "MUST", "as"),
}


def case(package, target, name, role, profile, condition, assertion, *markers):
    return {
        "case_id": f"{package}/{target}/{name}",
        "role": role, "profile": profile, "condition": condition, "assertion": assertion,
        "requirements": [
            {"sentence": f"GNAP-9635-§{LINKS[marker][0]}", "occurrence": f"rfc9635:section-{marker}",
             "keyword": LINKS[marker][1]} for marker in markers
        ],
    }


PARAMETERS = ("7.3.1-3.2.1:bcp14-1", "7.3.1-3.4.1:bcp14-1")
CASES = [
    case("gnap-types", "conformance", "repeated_flags_are_refused_when_serializing_a_constructed_request",
         "client", "core", "A caller constructs a single token request in Rust.",
         "One bearer flag serializes. A second flag with the same wire spelling fails serialization.",
         "2.1.1-5:bcp14-1"),
    case("gnap-as", "interop", "repeated_flags_are_distinct_from_malformed_requests",
         "as", "core", "The grant endpoint receives signed JSON token requests.",
         "A repeated flag within one token returns invalid_flag without issuance. Different tokens may share a flag.",
         "2.1.1-5:bcp14-2"),
    case("gnap-as", "key_types", "httpsig_parameters_are_checked_by_both_peers",
         "signer", "httpsig", "An Ed25519 key uses an object declaration.",
         "The session rejects incomplete declarations. The local AS profile also rejects the signed invalid declarations.",
         *PARAMETERS),
    case("gnap-as", "key_types", "explicit_httpsig_parameters_survive_key_rotation",
         "signer", "httpsig", "The session requests and rotates a token with explicit parameters.",
         "Matching Ed25519 and P-256 declarations succeed. A switch to the string form fails locally.",
         *PARAMETERS),
    case("gnap-client", "lib", "session::tests::receipt::slow_offer_blocks_every_method_until_five_seconds_after_receipt",
         "client", "continuation", "A monotonic receipt clock is installed. The AS offers five seconds or omits wait.",
         "No POST, PATCH or DELETE leaves early. A poll at the deadline succeeds.",
         "3.1-2.4.1:bcp14-1",
         "3.1-2.4.1:bcp14-3",
         "5-14:bcp14-1",
         "5-14:bcp14-2",
         "5-14:bcp14-3"),
    case("gnap-as", "ongoing", "too_fast_on_an_approved_grant_closes_only_continuation",
         "as", "continuation", "The AS receives a signed continuation before its wait expires.",
         "POST, PATCH and DELETE return too_fast on approved grants. Previously issued access remains usable.",
         "5-14:bcp14-4"),
]


def groups(root, cases):
    markers = {occ["id"]: occ["keyword"]
               for document in ledger.generate_inventory(root)["documents"]
               for clause in document["clauses"] for occ in clause["occurrences"]}
    tests = {}
    require(cases, "No SDK cases")
    for item in cases:
        package, target, name = item["case_id"].split("/")
        names = tests.setdefault((package, target), [])
        require(package and target and name and name not in names, "Empty or duplicate test")
        names.append(name)
        require(item["requirements"] and all(item[k].strip() for k in ("role", "profile", "condition", "assertion")),
                "Missing assertion context")
        for link in item["requirements"]:
            marker = link["occurrence"]
            require(markers.get(marker) == link["keyword"], f"Wrong or unknown marker: {marker}")
            binding = LINKS.get(marker.removeprefix("rfc9635:section-"))
            require(binding == (link["sentence"].removeprefix("GNAP-9635-§"), link["keyword"], item["role"])
                    and link["sentence"].startswith("GNAP-9635-§"), "Wrong sentence or role")
    return tests


def inputs(root):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=root)

    revision = git("rev-parse", "HEAD").decode().strip()
    require(not git("status", "--porcelain", "--untracked-files=all", "--", *INPUTS),
            "Commit SDK and evidence source changes before recording a run")
    # Git status can hide edits behind index flags or working-tree filters.
    # Take the file list and the raw bytes from the same immutable tree.
    paths = git("ls-tree", "-r", "-z", "--name-only", revision, "--", *INPUTS)
    hashes = {}
    for path in paths.decode().split("\0"):
        if not path:
            continue
        data = ledger.local_path(root, path).read_bytes()
        committed = git("cat-file", "blob", f"{revision}:{path}")
        require(data == committed, f"Source differs from commit: {path}")
        hashes[path] = ledger.digest(data)
    require("tools/sdk_evidence.py" in hashes and "Cargo.lock" in hashes, "Missing SDK inputs")
    return {"revision": revision, "sources": hashes, "cases": CASES}


def check_output(names, result):
    ledger.fields(result, {"exit", "stdout"}, "SDK result")
    require(type(result["exit"]) is int and result["exit"] == 0, "Cargo failed")
    lines = result["stdout"].strip().splitlines()
    count = len(names)
    header = f"running {count} test" + ("s" if count != 1 else "")
    require(count and len(lines) == count + 3 and lines[0] == header and not lines[-2],
            "Unexpected SDK test count or output format")
    require(sorted(lines[1:-2]) == sorted(f"test {name} ... ok" for name in names), "Wrong or missing SDK tests")
    summary = rf"test result: ok\. {count} passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s"
    require(re.fullmatch(summary, lines[-1]), "Incomplete SDK run")


def verify(root, receipt):
    ledger.fields(receipt, {"runner", "inputs", "environment", "started", "finished", "results"}, "SDK receipt")
    require(receipt["runner"] == "sdk-local-v1" and receipt["inputs"] == inputs(root),
            "Wrong runner, revision, mappings or source digests")
    ledger.fields(receipt["environment"], {"system", "machine", "cargo", "rustc"}, "SDK environment")
    require(all(v.strip() for v in receipt["environment"].values()), "Missing environment")
    require(type(receipt["started"]) is int and type(receipt["finished"]) is int
            and 0 < receipt["started"] <= receipt["finished"], "Invalid execution times")
    tests = groups(root, CASES)
    require(set(receipt["results"]) == {f"{p}/{t}" for p, t in tests}, "Wrong SDK test targets")
    failures = []
    for (package, target), names in tests.items():
        key = f"{package}/{target}"
        result = receipt["results"][key]
        try:
            check_output(names, result)
        except ledger.LedgerError as error:
            # Only name known tests from the status lines, never panic text.
            output = result.get("stdout") if isinstance(result, dict) else None
            lines = output.strip().splitlines()[1:len(names) + 1] if isinstance(output, str) else []
            failed = [name for name in names if f"test {name} ... FAILED" in lines]
            if failed:
                reason = "FAILED " + ", ".join(failed)
            elif output == "" and result.get("exit"):
                reason = "no test output, check the build and downloads"
            else:
                reason = "inspect the receipt, or rerun locally if CI discarded it"
            failures.append(f"{key}: {error} ({reason})")
    require(not failures, "\n".join(failures))


def run(root, *, export_inputs=None):
    tests = groups(root, CASES)
    environment = {"system": platform.system(), "machine": platform.machine()}
    exporting = export_inputs is not None
    snapshot = export_inputs if exporting else inputs(root)
    receipt = {"runner": "sdk-local-v1", "inputs": snapshot, "started": int(time.time()),
               "environment": environment, "results": {}}
    stderr = subprocess.DEVNULL if exporting else None
    directory = ledger.local_path(root, "conformance/runs")
    directory.mkdir(exist_ok=True)
    # Build exactly the recorded bytes, away from other runs and their targets.
    with tempfile.TemporaryDirectory(prefix="gnap-sdk-") as build:
        source = Path(build) / "source"
        for relative, expected in receipt["inputs"]["sources"].items():
            data = ledger.local_path(root, relative).read_bytes()
            require(ledger.digest(data) == expected, f"Source changed while copying {relative}")
            dest = ledger.local_path(source, relative)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        for tool in ("cargo", "rustc"):
            environment[tool] = subprocess.check_output([tool, "--version"], text=True, cwd=source, stderr=stderr).strip()
        for (package, target), names in tests.items():
            selection = ["--lib"] if target == "lib" else ["--test", target]
            command = ["cargo", "test", "--locked", "--target-dir", str(Path(build) / "target"), "-p", package, *selection,
                       "--", "--exact", "--format", "pretty", "--test-threads=1", *names]
            if exporting:
                print(f"Running {package}/{target}", file=sys.stderr, flush=True)
            result = subprocess.run(command, cwd=source, stdout=subprocess.PIPE, stderr=stderr, text=True, check=False)
            receipt["results"][f"{package}/{target}"] = {"exit": result.returncode, "stdout": result.stdout}
    receipt["finished"] = int(time.time())
    require(receipt["inputs"] == inputs(root), "SDK inputs changed during execution")
    with tempfile.NamedTemporaryFile("w", dir=directory, prefix="sdk-", suffix=".json",
                                     encoding="utf-8", delete=False) as output:
        output.write(ledger.canonical(receipt))
    print(Path(output.name).relative_to(root), file=sys.stderr if exporting else sys.stdout)
    return receipt


def origin(github_run):
    if github_run is None:
        return {"kind": "local"}
    require(re.fullmatch(r"[1-9][0-9]*/[1-9][0-9]*", github_run), "Expected a GitHub run ID and attempt")
    run_id, attempt = github_run.split("/")
    return {"kind": "github-actions", "run_id": run_id, "attempt": attempt}


def export_origin(revision):
    if "GITHUB_ACTIONS" not in os.environ:
        return origin(None)
    require(os.environ["GITHUB_ACTIONS"] == "true" and os.environ.get("GITHUB_SHA") == revision,
            "Expected the GitHub Actions checkout revision")
    return origin(f"{os.environ.get('GITHUB_RUN_ID', '')}/{os.environ.get('GITHUB_RUN_ATTEMPT', '')}")


def public_result(snapshot, provenance):
    # Rebuild from the reviewed mappings. Never copy a receipt, environment
    # description, file name or harness output into the public document.
    return ledger.canonical({
        "format": "sdk-observations-v1",
        "revision": snapshot["revision"],
        "sources_sha256": ledger.digest(ledger.canonical(snapshot["sources"]).encode("utf-8")),
        "origin": provenance,
        "cases": [{**item, "result": "passed"} for item in CASES],
    }).encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--verify", help="Check a local receipt without executing Rust tests")
    modes.add_argument("--export", action="store_true", help="Run the tests and print only the shareable JSON result")
    modes.add_argument("--verify-export", action="store_true", help="Check the exported JSON on stdin without running tests")
    parser.add_argument("--github-run", metavar="ID/ATTEMPT", help="Expect this GitHub run with --verify-export")
    args = parser.parse_args()
    try:
        require(args.github_run is None or args.verify_export, "--github-run requires --verify-export")
        if args.verify_export:
            groups(ROOT, CASES)
            expected = public_result(inputs(ROOT), origin(args.github_run))
            # Exact canonical comparison rejects duplicate keys, additions
            # and omissions without parsing or trusting any supplied field.
            require(sys.stdin.buffer.read(len(expected) + 1) == expected,
                    "SDK export differs from the expected result. Check the revision, --github-run and the final newline")
            print(f"Matched {len(CASES)} SDK cases. Execution was not authenticated or replayed.")
            return 0
        if args.verify is not None:
            path = ledger.local_path(ROOT, args.verify)
            require(path.is_relative_to(ROOT / "conformance/runs"), "Expected a local receipt")
            receipt = ledger.read_json(path)
        elif args.export:
            snapshot = inputs(ROOT)
            before = export_origin(snapshot["revision"])
            receipt = run(ROOT, export_inputs=snapshot)
        else:
            receipt = run(ROOT)
        verify(ROOT, receipt)
        if args.export:
            snapshot = receipt["inputs"]
            require(export_origin(snapshot["revision"]) == before, "SDK run origin changed during execution")
            sys.stdout.buffer.write(public_result(snapshot, before))
            return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as error:
        print(f"SDK evidence failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified {len(CASES)} local SDK cases. No interoperability or full clause claim.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
