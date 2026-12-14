"""Combine the local comparisons without inferring an unobserved direction."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import peer_evidence as peers


# The matrix is a checklist independent of the set of collected reports.
DIRECTIONS = {
    "C.1 Rust client to Node AS": ("c1-rust-client", "client-"),
    "C.1 Node client to Rust AS": ("identity-node-client", "c1-"),
    "C.2 Node receiver with Rust AS": ("identity-node-client", "c2-"),
    "RFC 9767 Node Files with Rust AS and Metadata": ("files-node-rs", ""),
    "JOSE Node signer to Rust verifier": ("jose", "node-to-rust"),
    "JOSE Rust signer to Node verifier": ("jose", "rust-to-node"),
    "Biscuit SDK client to SDK file service": ("biscuit", ""),
}
OPEN = (
    "C.2 Rust client with separate AS",
    "Rust Files with separate AS",
    "Biscuit with external verifier",
    "JOSE with external verifier",
    "Third-party peer",
)


def matrix(reports, revision, env):
    if not isinstance(reports, dict) or set(reports) - peers.SUITES.keys():
        raise peers.EvidenceError("unrecognized report")
    if set(peers.SUITES) != {name for name, _ in DIRECTIONS.values()}:
        raise peers.EvidenceError("comparison coverage changed")
    for name, report in reports.items():
        peers.verify(report, name, revision, env)
    for name, suite in peers.SUITES.items():
        markers = [marker for source, marker in DIRECTIONS.values() if source == name]
        if any(sum(marker in case for marker in markers) != 1 for case in suite.cases):
            raise peers.EvidenceError("unassigned or overlapping case")
    rows = {}
    for direction, (name, marker) in DIRECTIONS.items():
        report = reports.get(name)
        if report is None:
            rows[direction] = {"status": "missing", "checks": []}
            continue
        cases = [case for case in report["observed"] if marker in case]
        if report["outcome"] == "passed" and not cases:
            raise peers.EvidenceError("no observations for expected direction")
        rows[direction] = {"status": report["outcome"], "checks": cases}
    return {"schema": "gnap-matrix/1", "revision": revision, "reports": reports,
            "directions": rows, "unverified": list(OPEN)}


def verify(document, revision, env):
    if not isinstance(document, dict):
        raise peers.EvidenceError("expected a matrix")
    expected = matrix(document.get("reports"), revision, env)
    rows = document.get("directions")
    if isinstance(rows, dict):
        for direction in DIRECTIONS:
            if rows.get(direction) != expected["directions"][direction]:
                raise peers.EvidenceError(f"missing or inconsistent direction: {direction}")
    if document != expected:
        raise peers.EvidenceError("matrix differs from its reports, coverage, revision or schema")
    return all(row["status"] == "passed" for row in expected["directions"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="check the matrix on stdin")
    args = parser.parse_args()
    revision = peers.checkout()
    env = peers.environment()
    if args.verify:
        document = json.load(sys.stdin, object_pairs_hook=peers.unique_fields)
    else:
        reports = {}
        for name in peers.SUITES:
            print(f"Checking {name}", file=sys.stderr, flush=True)
            outcome = "unavailable" if not peers.available(name, env) else peers.replay(name)
            reports[name] = peers.record(name, revision, outcome, env)
            print(f"{name} {outcome}", file=sys.stderr)
        document = matrix(reports, revision, env)
    if peers.checkout() != revision:
        raise peers.EvidenceError("checkout changed during comparisons")
    if peers.environment() != env:
        raise peers.EvidenceError("environment changed during comparisons")
    passed = verify(document, revision, env)
    if args.verify:
        for direction, row in document["directions"].items():
            print(f"{direction} {row['status']}", file=sys.stderr)
        print("Matrix matches this checkout. Execution was not authenticated.", file=sys.stderr)
    else:
        print(json.dumps(document, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    peers.install_exit_handlers()
    try:
        sys.exit(main())
    except peers.EvidenceError as error:
        sys.exit(str(error))
    except (ValueError, RecursionError):
        sys.exit("Invalid JSON or encoding in peer evidence")
    except (OSError, subprocess.SubprocessError):
        sys.exit("Unable to read the checkout or start a required tool")
