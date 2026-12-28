"""Check an installed GNAP CLI or verify the saved local C.1 example."""

import argparse
from collections import Counter
import errno
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import select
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
PROMPT_TIMEOUT = 10
MAX_PROMPT_BYTES = 1024
MAX_IMPORT_BYTES = 65_536
MAX_FIXTURE_BODY = 64 * 1024
MAX_QUEUED_EOFS = 16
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


def reader_cases(report):
    """Change one aspect of a producer-checked Appendix C report at a time."""
    rows = report["findings"]
    summary = report["summary"]

    def finding(**changes):
        return dict(report, findings=[dict(rows[0], **changes), *rows[1:]])

    yield "extra report field", dict(report, extra=True), None
    yield "extra finding field", finding(extra=True), None
    yield "extra summary field", dict(report, summary=dict(summary, extra=True)), None
    yield "reordered findings", dict(report, findings=rows[::-1]), None

    yield "schema", dict(report, schema="gnap-conformance/2"), "unsupported schema"
    for field in ("tool", "version", "command", "target", "scope"):
        yield field, dict(report, **{field: "different"}), f"wrong {field}"
    yield "profile", dict(report, profile={}), "unexpected lifecycle profile"
    missing = report.copy()
    del missing["started"]
    yield "missing started", missing, "invalid start time"
    for value in (True, -1, 0.5, 2**64):
        yield f"started {value}", dict(report, started=value), "invalid start time"
    yield "findings type", dict(report, findings={}), "missing findings"
    yield "missing row", dict(report, findings=rows[1:]), "missing finding"
    yield "duplicate row", dict(report, findings=[rows[1], *rows[1:]]), "duplicate finding"
    yield "ID type", finding(id=False), "invalid finding ID"
    yield "renamed ID", finding(id="renamed"), "unknown finding ID"
    for outcome in (*OUTCOMES[1:], True):
        yield f"outcome {outcome}", finding(outcome=outcome), "expected passed"
    yield "reference", finding(reference="different"), "wrong finding reference"
    decision = next(row for row in rows if row["id"].endswith("-decision"))
    appendix = next(row["reference"] for row in rows if row["id"].endswith("-start"))
    wrong = [dict(row, reference=appendix) if row is decision else row for row in rows]
    yield "decision reference", dict(report, findings=wrong), "wrong finding reference"
    yield "detail type", finding(detail=1), "invalid finding detail"
    yield "different detail", finding(detail="different"), "changed finding meaning"

    # Swapping IDs can preserve both the full inventory and every reference.
    pairs = [row for row in rows if row["id"].endswith(("-client-start", "-client-finish"))]
    first, second = sorted(pairs, key=lambda row: row["id"])[:2]
    exchanged = {first["id"]: second["id"], second["id"]: first["id"]}
    swapped = [dict(row, id=exchanged.get(row["id"], row["id"])) for row in rows]
    yield "exchanged IDs", dict(report, findings=swapped), "changed finding meaning"

    for field in OUTCOMES:
        changed = dict(summary, **{field: summary[field] + 1})
        yield f"summary {field}", dict(report, summary=changed), "wrong summary"
    for value in (False, 0.0):
        yield f"failed {value}", dict(report, summary=dict(summary, failed=value)), "wrong summary"
    missing = summary.copy()
    del missing["passed"]
    yield "missing count", dict(report, summary=missing), "wrong summary"


def check_reader(binary, folder, version):
    """Run the actual migration consumer in isolated copies of both reports."""
    binary = Path(binary).resolve(strict=True)
    originals = {name: (folder / f"{name}.json").read_bytes() for name in ("c1", "c2")}

    def replay(label, reports, refusal=None):
        expected = {"exit": 0, "stdout": f"{version} read {version}\n", "stderr": ""}
        if refusal:
            expected = {"exit": 1, "stdout": "", "stderr": f"CLI report: {refusal}\n"}
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / version
            target.mkdir()
            for name, data in reports.items():
                (target / f"{name}.json").write_bytes(data)
            actual = execute(binary, work, version)
            require(type(actual["exit"]) is int and actual == expected,
                    f"{version} {label}: expected {refusal or 'successful replay'}")
            for name, data in reports.items():
                saved = target / f"{name}.json"
                require(saved.is_file() and saved.read_bytes() == data,
                        f"{version} {label}: reader changed a report")

    replay("original", originals)
    count = 1
    for name, data in originals.items():
        replay(f"{name} absent", {k: v for k, v in originals.items() if k != name}, "missing report")
        replay(f"{name} invalid", dict(originals, **{name: b"{"}), "invalid JSON")
        count += 2
        for label, changed, refusal in reader_cases(parse(data)):
            reports = dict(originals, **{name: json.dumps(changed).encode()})
            replay(f"{name} {label}", reports, refusal)
            count += 1
    replay("original again", originals)
    return count + 1


def execute(binary, cwd, *args):
    try:
        run = subprocess.run([binary, *args], cwd=cwd, capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        raise LedgerError(f"{args[0]}: no exit within {TIMEOUT} seconds") from None
    require(all(MARKER.encode() not in stream for stream in (run.stdout, run.stderr)),
            "A synthetic marker appeared in the output")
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


SUCCESS = {
    "grant-request": "passed", "token-issued": "passed", "resource-access": "passed",
    "token-rotation": "passed", "key-rotation": "skipped",
    "resource-access-before-revocation": "passed", "token-revocation": "passed",
    "revoked-token-refused": "passed", "grant-revocation": "not_applicable",
}
INVALID_CLIENT = {**EXPECTED["lifecycle"], "key-rotation": "skipped"}


def network(capture, version, command, target, status, *, case=None):
    fields(capture, {"exit", "stdout", "stderr"}, "CLI capture")
    require(isinstance(capture["stdout"], str), "Unexpected CLI stdout")
    require(case is None or command == "lifecycle" and case in ("success", "invalid_client"),
            "Unexpected CLI scenario")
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
    observations = {"success": SUCCESS, "invalid_client": INVALID_CLIENT}.get(case, EXPECTED[command])
    require(outcomes == observations, f"{command}: inconsistent observations")
    if command == "lifecycle":
        profile = report["profile"]
        requested = case != "invalid_client"
        require(profile == {"proof": "httpsig", "alg": "ES256", "access": 1 if requested else 5,
                            "resource": requested, "rotate_key": requested, "wait": 0}
                and type(profile["access"]) is int and type(profile["wait"]) is int
                and profile["resource"] is requested and profile["rotate_key"] is requested,
                "Unexpected lifecycle plan")


class FixtureServer(HTTPServer):
    failed = False

    def handle_error(self, request, client_address):
        # The default socketserver traceback can include request data. Keep
        # only a failure flag and report it on the caller's thread.
        self.failed = True


class FixturePeer(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def log_error(self, *args):
        # handle_one_request catches timeouts even before parse_request. Ordinary
        # HTTP errors such as an extra call still belong to the script check.
        if isinstance(sys.exception(), TimeoutError):
            self.server.failed = True

    @staticmethod
    def body_length(lengths):
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal():
            return None
        digits = lengths[0].lstrip("0") or "0"
        if len(digits) > len(str(MAX_FIXTURE_BODY)):
            return None
        length = int(digits)
        return length if length <= MAX_FIXTURE_BODY else None

    def request_body(self):
        length = self.body_length(self.headers.get_all("Content-Length", ["0"]))
        if length is None:
            return None
        body = self.rfile.read(length)
        return body if len(body) == length else None

    def handle_one_request(self):
        # A long request line gets a 414 before parse_request. Count each
        # nonempty read once, including refusals, but ignore EOF on its own.
        self.raw_requestline = b""
        self.observation = False
        try:
            super().handle_one_request()
        finally:
            if self.raw_requestline:
                self.server.observed.append(self.observation)


class SyntheticPeer(FixturePeer):
    def do_POST(self):
        body = self.request_body()
        if body is None:
            self.send_error(400)
            return
        self.observation = (self.command, self.path, body,
                            self.headers.get_all("Content-Type"), self.headers.get_all("Accept"))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")


class LifecyclePeer(FixturePeer):
    """Reply to a fixed local script and retain only one verdict per request."""

    platform = sys.platform

    def handle_call(self):
        # The default verdict is a mismatch. Reply to unexpected input
        # without treating it as an internal error of the fixture.
        index = len(self.server.observed)
        body = self.request_body() if index < len(self.server.script) else None
        if body is None:
            self.send_error(400)
            return
        access = None
        if self.command == "POST" and self.path == "/as":
            try:
                access = parse(body)["access_token"]["access"]
            except (LedgerError, KeyError, TypeError):
                self.send_error(400)
                return
        method, path, requested, token, (status, reply) = self.server.script[index]
        expected = [] if token is None else ["GNAP " + token]
        self.observation = (
            (self.command, self.path, access) == (method, path, requested)
            and self.headers.get_all("Authorization", []) == expected
        )
        data = b"" if reply is None else json.dumps(reply).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        try:
            self.end_headers()
            self.wfile.write(data)
        except OSError as error:
            # The client may close a file response after the status. On
            # Darwin a write to that closed socket can report EPROTOTYPE.
            closed = isinstance(error, (BrokenPipeError, ConnectionResetError)) or (
                self.platform == "darwin" and type(error) is OSError and error.errno == errno.EPROTOTYPE
            )
            if self.command != "GET" or self.path != "/file" or not closed:
                raise

    do_POST = do_OPTIONS = do_GET = do_DELETE = handle_call


def pending_request(peer):
    """Only a bounded number of clean disconnects may remain after the CLI exits."""
    try:
        peer.socket.setblocking(False)
        for _ in range(MAX_QUEUED_EOFS + 1):
            try:
                connection, _address = peer.socket.accept()
            except BlockingIOError:
                return False
            with connection:
                connection.setblocking(False)
                if connection.recv(1, socket.MSG_PEEK):
                    return True
    except OSError:
        # Even a connected socket with no readable data yet is inconclusive.
        # Do not wait, answer, or let an uncertain backlog pass.
        return True
    return True


def run_fixture(peer, run, command, *args):
    thread = threading.Thread(target=peer.serve_forever, args=(0.05,))
    thread.start()
    try:
        result = run(command, *args)
    finally:
        peer.shutdown()
        thread.join()
    require(not peer.failed, f"{command.capitalize()} fixture failed")
    # serve_forever may stop before accepting a final request if the CLI
    # did not wait for a response. Keep CLI exceptions ahead of this check.
    if pending_request(peer):
        peer.observed.append(False)
    return result


def lifecycle(run, version, case):
    with FixtureServer(("127.0.0.1", 0), LifecyclePeer) as peer:
        peer.observed = []
        origin = f"http://127.0.0.1:{peer.server_port}"
        url = origin + "/as"

        def issued(name):
            return 200, {"access_token": {"value": name, "access": ["read"], "manage": {
                "uri": origin + "/manage", "access_token": {"value": "manage-" + name}}}}

        args = [url, "--allow-loopback-http", "--json", "--wait", "0"]
        if case == "success":
            args.extend(["--access", "read", "--rotate-key", "--resource", origin + "/file"])
            large = {"file": "x" * 40960}
            discovery = {"grant_request_endpoint": url, "padding": "x" * 10240}
            first, rotated = MARKER + "-first", MARKER + "-next"
            peer.script = [
                ("OPTIONS", "/as", None, None, (200, discovery)),
                ("POST", "/as", ["read"], None, issued(first)),
                ("GET", "/file", None, first, (200, large)),
                ("POST", "/manage", None, "manage-" + first, issued(rotated)),
                ("GET", "/file", None, rotated, (200, large)),
                ("DELETE", "/manage", None, "manage-" + rotated, (204, None)),
                ("GET", "/file", None, rotated, (401, large)),
            ]
        else:
            require(case == "invalid_client", "Unknown lifecycle fixture")
            requested = ["--rotate-key", "--read-only", "-V", "--access=read", "-r"]
            args.extend("--access=" + item for item in requested)
            peer.script = [("POST", "/as", requested, None, (400, {"error": "invalid_client"}))]
        result = run_fixture(peer, run, "lifecycle", *args)
        require(peer.observed == [True] * len(peer.script), f"{case}: unexpected lifecycle requests")
        network(result, version, "lifecycle", url, 0 if case == "success" else 2, case=case)


def usage(binary, cwd, version):
    require(execute(binary, cwd, "--version") == {"exit": 0, "stdout": f"gnap-conformance {version}\n", "stderr": ""},
            "Unexpected CLI version")
    bad = execute(binary, cwd, "c1", "--" + MARKER, "--json")
    require(bad["exit"] == 2 and not bad["stdout"] and bad["stderr"].startswith("gnap-conformance:"),
            "Invalid arguments must produce a usage error")


def terminal_prompt(child):
    """Wait for the whole prompt, even if stderr arrives in several writes."""
    deadline = time.monotonic() + PROMPT_TIMEOUT
    prompt = bytearray()
    while b"\n" not in prompt:
        remaining = deadline - time.monotonic()
        require(len(prompt) < MAX_PROMPT_BYTES, "Terminal prompt too long")
        require(remaining > 0 and select.select([child.stderr], [], [], remaining)[0],
                "Missing prompt before terminal input")
        data = os.read(child.stderr.fileno(), MAX_PROMPT_BYTES - len(prompt))
        require(data, "Incomplete terminal prompt")
        prompt.extend(data)
    require(prompt.endswith(b"\n") and len(prompt.splitlines()) == 1 and b"Ctrl-D" in prompt,
            "Expected one end-of-file prompt on stderr")
    require(b"long lines" in prompt and b"file" in prompt,
            "Expected the terminal prompt to recommend a file for long lines")
    require(child.poll() is None, "Process exited before terminal input")


def terminal_report(out):
    def reject_constant(_):
        raise ValueError

    try:
        return json.loads(out.decode("utf-8"), object_pairs_hook=profiles.unique, parse_constant=reject_constant)
    except (ValueError, RecursionError, LedgerError):
        raise LedgerError("analyze: invalid JSON report after terminal EOF") from None


def terminal_write(master, child, data):
    """Use one deadline for all the input, including EOF, if the child stops reading."""
    deadline = time.monotonic() + TIMEOUT
    pending = memoryview(data + b"\x04")
    while pending:
        remaining = deadline - time.monotonic()
        require(child.poll() is None, "Process exited before terminal EOF")
        require(remaining > 0, "Timed out writing terminal input")
        # A child which exits or refuses the input early can leave the terminal full.
        early, writable, _ = select.select([child.stderr], [master], [], remaining)
        require(not early, "Unexpected diagnostic or exit before terminal EOF")
        require(writable, "Timed out writing terminal input")
        try:
            written = os.write(master, pending[:128])
        except BlockingIOError:
            continue
        require(written > 0, "Incomplete terminal write")
        pending = pending[written:]


def terminal_session(binary, cwd, data):
    """Send one submission and one EOF on a fresh Unix pseudo-terminal."""
    import termios

    master, slave = os.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        require(attrs[3] & termios.ICANON and attrs[6][termios.VEOF] == b"\x04",
                "Expected a canonical terminal with Ctrl-D for EOF")
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        os.set_blocking(master, False)
        with subprocess.Popen([binary, "analyze", "--json"], cwd=cwd, stdin=slave,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                terminal_prompt(child)
                terminal_write(master, child, data)
                try:
                    out, err = child.communicate(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    raise LedgerError(f"analyze: no exit within {TIMEOUT} seconds of terminal EOF") from None
            finally:
                if child.poll() is None:
                    child.kill()
            require(not select.select([slave], [], [], 0)[0], "Unread terminal input after exit")
            return child.returncode, out, err
    finally:
        os.close(slave)
        os.close(master)


def terminal_import(binary, cwd):
    code, out, err = terminal_session(binary, cwd, b'{"kind":"grant_response","body":"{}"}\n')
    require(not err, "Unexpected stderr after the terminal prompt")
    report = terminal_report(out) if code == 0 else None
    require(isinstance(report, dict) and report.get("kind") == "grant_response",
            "Expected the import report on stdout after terminal EOF")


def terminal_refusals(binary, cwd):
    line = b" " * 63 + b"\n"
    oversized = line * (2 * MAX_IMPORT_BYTES // len(line))
    for data, reason in [(oversized, f"import envelope exceeds {MAX_IMPORT_BYTES} bytes"),
                         (b"{\n", "invalid import envelope. Use a known kind and a body string.")]:
        code, out, err = terminal_session(binary, cwd, data)
        require(code == 2 and not out and err.partition(b"\n")[0] == f"gnap-conformance: {reason}".encode(),
                "Expected a terminal refusal after one EOF")


def exercise(binary, cwd, version):
    def run(*args):
        return live(binary, cwd, *args)

    usage(binary, cwd, version)
    if hasattr(os, "openpty"):
        terminal_import(binary, cwd)
        terminal_refusals(binary, cwd)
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
    lifecycle(run, version, "success")
    lifecycle(run, version, "invalid_client")
    return first


def probe(run, version):
    with FixtureServer(("127.0.0.1", 0), SyntheticPeer) as peer:
        peer.observed = []
        url = f"http://127.0.0.1:{peer.server_port}/tx"
        result = run_fixture(peer, run, "probe", url, "--allow-loopback-http", "--json")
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
