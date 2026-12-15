"""Check an installed GNAP CLI or verify the saved local C.1 example."""

import argparse
from collections import Counter
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import normative_index as idx, normative_profiles as profiles
from tools.conformance_ledger import LedgerError, fields, require

# Exact stdout of the reviewed 0.8.0 run, including its timestamp and wording.
EXAMPLE_SHA256 = "e0129a53fa8fb2295e1b2ce617901206529d670c23c1982eaa22786dd127e264"
MARKER = "synthetic-option-3b1"
TIMEOUT = 90
OUTCOMES = ("passed", "failed", "inconclusive", "skipped", "not_applicable")


NETWORK_SCOPE = (
    "Selected checks only, each scoped by its detail. Passing them is not GNAP conformance "
    "or certification, and a failure is a deviation from the stated expectation, "
    "which its reference qualifies."
)
EXPECTED = {
    "discover": {"discovery-exchange": "inconclusive"},
    "probe": {
        "malformed-request-gnap-error-only": "failed",
        "malformed-request-http-4xx": "failed",
        "error-response-json": "failed",
        "known-error-code": "skipped",
        "error-response-no-store": "failed",
        "authenticated-flow": "skipped",
    },
    "lifecycle": {
        "key-rotation": "inconclusive",
        "grant-request": "inconclusive",
        "token-issued": "skipped",
        "resource-access": "skipped",
        "token-rotation": "skipped",
        "resource-access-before-revocation": "skipped",
        "token-revocation": "skipped",
        "revoked-token-refused": "skipped",
    },
}


def parse(raw):
    try:
        return json.loads(raw, object_pairs_hook=profiles.unique)
    except (ValueError, RecursionError):
        raise LedgerError("Invalid CLI JSON") from None


def successful_output(capture):
    fields(capture, {"exit", "stdout", "stderr"}, "CLI capture")
    require(isinstance(capture["stdout"], str) and capture["stderr"] == "", "Unexpected streams")
    require(type(capture["exit"]) is int and capture["exit"] == 0, "Unexpected process status")
    return capture["stdout"].encode()


def historical(capture):
    require(hashlib.sha256(successful_output(capture)).hexdigest() == EXAMPLE_SHA256,
            "C.1 output differs from the published 0.8.0 example")


def local(index, command, version, capture):
    """Only accept complete, successful local profiles at the requested version."""
    profiles.validate(index, command, version, successful_output(capture))


def execute(binary, cwd, *args):
    try:
        run = subprocess.run([binary, *args], cwd=cwd, capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise LedgerError(f"{args[0]}: no exit within {TIMEOUT} seconds") from None
    require(all(MARKER.encode() not in stream for stream in (run.stdout, run.stderr)),
            "A synthetic argument appeared in the output")
    return {"exit": run.returncode, "stdout": run.stdout.decode(), "stderr": run.stderr.decode()}


def live(binary, cwd, command, *args):
    """Compare the CLI's second-resolution timestamp to the invocation window."""
    before = int(time.time())
    capture = execute(binary, cwd, command, *args)
    after = int(time.time())
    try:
        report = parse(capture["stdout"])
    except LedgerError:
        raise LedgerError(f"{command}: invalid JSON report (exit {capture['exit']})") from None
    started = report.get("started") if isinstance(report, dict) else None
    require(type(started) is int and before <= started <= after,
            f"{command}: start time outside invocation")
    return capture


def network(capture, version, command, target, status):
    require(type(capture["exit"]) is int and capture["exit"] == status and capture["stderr"] == "", f"{command}: exit or stderr")
    report = parse(capture["stdout"])
    header = {"command": command, "schema": "gnap-conformance/1", "target": target,
              "version": version, "tool": "gnap-conformance", "scope": NETWORK_SCOPE}
    required = set(header) | {"started", "findings", "summary"}
    if command == "lifecycle":
        required.add("profile")
    fields(report, required, command)
    require(type(report["started"]) is int and 0 <= report["started"] < 2**64,
            f"{command}: invalid start time")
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
    require(outcomes == EXPECTED[command], f"{command}: inconsistent observations")
    if command == "lifecycle":
        profile = report["profile"]
        require(profile == {"proof": "httpsig", "alg": "ES256", "access": 1,
                            "resource": True, "rotate_key": True, "wait": 0}
                and type(profile["access"]) is int and type(profile["wait"]) is int
                and profile["resource"] is True and profile["rotate_key"] is True,
                "Unexpected lifecycle plan")


class SyntheticPeer(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def parse_request(self):
        parsed = super().parse_request()
        self.server.observed.append((self.command, getattr(self, "path", None), None))
        return parsed

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.server.observed[-1] = (self.command, self.path, body,
                                    self.headers.get_all("Content-Type"), self.headers.get_all("Accept"))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")


def usage(binary, cwd, version):
    require(execute(binary, cwd, "--version") == {"exit": 0, "stdout": f"gnap-conformance {version}\n", "stderr": ""},
            "Unexpected CLI version")
    bad = execute(binary, cwd, "c1", "--" + MARKER, "--json")
    require(bad["exit"] == 2 and not bad["stdout"] and bad["stderr"].startswith("gnap-conformance:"),
            "Invalid arguments must produce a usage error")


def exercise(binary, cwd, version):
    def run(*args):
        return live(binary, cwd, *args)

    usage(binary, cwd, version)
    index = idx.build()
    first = run("c1", "--json")
    local(index, "c1", version, first)
    local(index, "c2", version, run("c2", "--json"))

    # Keep a TCP port reserved but not listening, so no peer can respond.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{sock.getsockname()[1]}/tx"
        args = [url, "--allow-loopback-http", "--json"]
        network(run("discover", *args), version, "discover", url, 2)
        attempt = run("lifecycle", *args, "--wait", "0", "--access", MARKER,
                      "--rotate-key", "--resource", url + "/" + MARKER)
        network(attempt, version, "lifecycle", url, 2)

    probe(run, version)
    return first


def probe(run, version):
    with HTTPServer(("127.0.0.1", 0), SyntheticPeer) as peer:
        peer.observed = []
        url = f"http://127.0.0.1:{peer.server_port}/tx"
        thread = threading.Thread(target=peer.serve_forever, args=(0.05,))
        thread.start()
        try:
            result = run("probe", url, "--allow-loopback-http", "--json")
        finally:
            peer.shutdown()
            thread.join()
        expected = ("POST", "/tx", b"{", ["application/json"], ["application/json"])
        require(peer.observed == [expected], "Expected one fixed probe")
        network(result, version, "probe", url, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary", type=Path)
    source.add_argument("--verify", type=Path, help="check the published C.1 capture")
    args = parser.parse_args()
    if args.verify:
        historical(parse(args.verify.read_text(encoding="utf-8")))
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
    except LedgerError as error:
        sys.exit(f"CLI check failed: {error}")
    except (OSError, UnicodeError) as error:
        sys.exit(f"CLI check failed ({type(error).__name__})")
