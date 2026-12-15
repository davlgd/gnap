"""Check an installed GNAP CLI or verify the saved local C.1 example."""

import argparse
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import normative_index as idx, normative_profiles as profiles
from tools.conformance_ledger import LedgerError, fields, require

EXAMPLE_VERSION = "0.8.0"
MARKER = "synthetic-option-3b1"
TIMEOUT = 90
OUTCOMES = ("passed", "failed", "inconclusive", "skipped", "not_applicable")


def parse(raw):
    try:
        return json.loads(raw, object_pairs_hook=profiles.unique)
    except (ValueError, RecursionError):
        raise LedgerError("Invalid CLI JSON") from None


def local(index, command, version, capture):
    """Only accept complete, successful local profiles at the requested version."""
    fields(capture, {"exit", "stdout", "stderr"}, "CLI capture")
    require(isinstance(capture["stdout"], str) and capture["stderr"] == "", "Unexpected streams")
    profiles.validate(index, command, version, capture["stdout"].encode())
    require(type(capture["exit"]) is int and capture["exit"] == 0, "Unexpected process status")


def execute(binary, cwd, *args):
    run = subprocess.run([binary, *args], cwd=cwd, capture_output=True, timeout=TIMEOUT)
    require(all(MARKER.encode() not in stream for stream in (run.stdout, run.stderr)),
            "A synthetic argument appeared in the output")
    return {"exit": run.returncode, "stdout": run.stdout.decode(), "stderr": run.stderr.decode()}


def network(capture, version, command, target, status):
    require(capture["exit"] == status and capture["stderr"] == "", f"{command}: exit or stderr")
    report = parse(capture["stdout"])
    header = {"command": command, "schema": "gnap-conformance/1", "target": target,
              "version": version, "tool": "gnap-conformance"}
    require(isinstance(report, dict) and all(report.get(k) == v for k, v in header.items()),
            f"{command}: unexpected header")
    rows = report.get("findings")
    require(isinstance(rows, list) and rows, f"{command}: missing findings")
    outcomes = {}
    for row in rows:
        fields(row, {"id", "outcome", "detail", "reference"}, "finding")
        require(all(isinstance(v, str) and v.strip() for v in row.values())
                and row["id"] not in outcomes and row["outcome"] in OUTCOMES, "Unexpected finding")
        outcomes[row["id"]] = row["outcome"]
    counts = Counter(outcomes.values())
    summary = report.get("summary")
    fields(summary, set(OUTCOMES), "summary")
    require(all(type(n) is int and n == counts[key] for key, n in summary.items()),
            f"{command}: contradictory summary")
    expected = 1 if counts["failed"] else 2 if counts["inconclusive"] or not counts["passed"] else 0
    require(status == expected, f"{command}: inconsistent status")
    return outcomes, report.get("profile")


class SyntheticPeer(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.connection.settimeout(5)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.observed.append((self.path, body))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")


def exercise(binary, cwd, version):
    def run(*args):
        return execute(binary, cwd, *args)

    require(run("--version") == {"exit": 0, "stdout": f"gnap-conformance {version}\n", "stderr": ""},
            "Unexpected CLI version")
    bad = run("c1", "--" + MARKER, "--json")
    require(bad["exit"] == 2 and not bad["stdout"] and bad["stderr"].startswith("gnap-conformance:"),
            "Invalid arguments must produce a usage error")
    index = idx.build()
    first = run("c1", "--json")
    local(index, "c1", version, first)
    local(index, "c2", version, run("c2", "--json"))

    # Keep a TCP port reserved but not listening, so no peer can respond.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}/tx"
        args = [url, "--allow-loopback-http", "--json"]
        results, _ = network(run("discover", *args), version, "discover", url, 2)
        require(results == {"discovery-exchange": "inconclusive"}, "Expected unavailable discovery")
        attempt = run("lifecycle", *args, "--wait", "0", "--access", MARKER,
                      "--rotate-key", "--resource", url + "/" + MARKER)
        results, profile = network(attempt, version, "lifecycle", url, 2)
        require(results.get("grant-request") == "inconclusive"
                and results.get("token-issued") == "skipped", "Unexpected grant result")
        require(profile == {"proof": "httpsig", "alg": "ES256", "access": 1,
                            "resource": True, "rotate_key": True, "wait": 0}
                and type(profile["access"]) is int and type(profile["wait"]) is int
                and profile["resource"] is True and profile["rotate_key"] is True,
                "Unexpected lifecycle plan")

    with HTTPServer(("127.0.0.1", 0), SyntheticPeer) as peer:
        peer.observed = []
        url = f"http://127.0.0.1:{peer.server_port}/tx"
        thread = threading.Thread(target=peer.serve_forever)
        thread.start()
        try:
            result = run("probe", url, "--allow-loopback-http", "--json")
        finally:
            peer.shutdown()
            thread.join()
        require(peer.observed == [("/tx", b"{")], "Expected one fixed probe")
        outcomes, _ = network(result, version, "probe", url, 1)
        require(outcomes.get("malformed-request-gnap-error-only") == "failed", "Expected failed check")
    return first


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary", type=Path)
    source.add_argument("--verify", type=Path, help="check the published C.1 capture")
    args = parser.parse_args()
    if args.verify:
        local(idx.build(), "c1", EXAMPLE_VERSION, parse(args.verify.read_text(encoding="utf-8")))
        print("Verified the 0.8.0 C.1 example. Execution was not authenticated.")
    else:
        manifest = ROOT / "crates/gnap-conformance/Cargo.toml"
        version = tomllib.loads(manifest.read_text())["package"]["version"]
        with tempfile.TemporaryDirectory() as work:
            result = exercise(args.binary.resolve(strict=True), work, version)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, LedgerError, UnicodeError, subprocess.TimeoutExpired) as error:
        sys.exit(f"CLI check failed ({type(error).__name__})")
