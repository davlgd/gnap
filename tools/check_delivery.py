"""Reconcile a signed continuation over loopback after interruption or SQLite failure."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import select
import sqlite3
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_durable as durable, check_restart as restart

ORIGIN = "https://as.example"
TIMEOUT = restart.TIMEOUT + 5
PENDING = ("outcome", (1, 0))
ISSUED = ("outcome", (2, 1))
GRANT = ("grant", 200)
REDIRECT = ("interaction", 303)
RECEIPT = ("continue", 200)
LOST = ("continue", None)
OUTAGE = ("continue", 503)
TRACES = {
    "normal": [GRANT, REDIRECT, PENDING, RECEIPT, ISSUED],
    "before": [GRANT, REDIRECT, PENDING, LOST, PENDING, RECEIPT, ISSUED],
    "after": [GRANT, REDIRECT, PENDING, LOST, ISSUED],
    "outage": [GRANT, REDIRECT, PENDING, OUTAGE, PENDING, RECEIPT, ISSUED],
}


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def storage(folder):
    return closing(sqlite3.connect((folder / "grant.db").as_uri() + "?mode=rw", uri=True))


def interrupt_index(folder):
    # Fail the access index insert after the grant update and management insert.
    # The entire transaction must roll back, including both earlier changes.
    with storage(folder) as db, db:
        db.execute("""CREATE TRIGGER outage AFTER INSERT ON names WHEN NEW.kind = 'access'
                      BEGIN SELECT RAISE(ABORT, 'fixture unavailable'); END""")


def route(binary, folder, request, stage):
    """The AS process receives only bytes forwarded from the single HTTP exchange."""
    path = folder / "request.json"
    with path.open("x", encoding="utf-8") as output:
        json.dump(request, output)
    try:
        if stage in ("before", "after"):
            restart.interrupt(binary, folder, stage)
            return None
        lines = restart.run(binary, folder, "route").splitlines()
    finally:
        path.unlink()
    if len(lines) == 2:
        require(re.fullmatch("commit_ns [0-9]+", lines[0]), "incorrect commit observation")
    require(len(lines) in (1, 2), "unexpected AS output")
    reply = json.loads(lines[-1])
    issued = request["url"] == ORIGIN + "/continue" and reply["status"] == 200
    require(issued == (len(lines) == 2), "receipt and commit disagree")
    return reply


class Forward(BaseHTTPRequestHandler):
    """One loopback request. The test fixes the external origin and never uses DNS."""
    timeout = TIMEOUT

    def log_message(self, *_):
        pass

    def do_GET(self):
        try:
            require(self.headers.get_all("Host") == ["as.example"], "unexpected host")
            size = int(self.headers["Content-Length"])
            body = self.rfile.read(size) if size else None
            headers = [[k, v] for k, v in self.headers.items() if k.lower() not in ("content-length", "host")]
            wire = {"method": self.command, "url": ORIGIN + self.path, "headers": headers,
                    "body": list(body) if body else None}
            require(wire == self.server.expected, "request changed in transport")
            reply = self.server.dispatch(wire)
            self.server.handled = True
            if reply is None:
                # The writer died without handing a status line to this gateway.
                return
            self.send_response_only(reply["status"])
            for name, value in reply["headers"]:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(reply["body"])))
            self.end_headers()
            self.wfile.write(bytes(reply["body"]))
        except Exception as error:
            self.server.failure = error

    do_POST = do_GET


def exchange(request, dispatch):
    require(request["url"].startswith(ORIGIN + "/"), "unexpected target")
    with HTTPServer(("127.0.0.1", 0), Forward) as gateway, ThreadPoolExecutor(max_workers=1) as pool:
        gateway.expected = request
        gateway.dispatch = dispatch
        gateway.timeout = TIMEOUT
        gateway.handled = False
        gateway.failure = None
        handling = pool.submit(gateway.handle_request)
        with closing(HTTPConnection(*gateway.server_address, timeout=TIMEOUT)) as connection:
            connection.putrequest(request["method"], request["url"][len(ORIGIN):],
                                  skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "as.example")
            for key, value in request["headers"]:
                connection.putheader(key, value)
            data = bytes(request["body"] or [])
            connection.putheader("Content-Length", str(len(data)))
            connection.endheaders(data)
            try:
                with connection.getresponse() as response:
                    headers = [[k, v] for k, v in response.getheaders() if k.lower() != "content-length"]
                    reply = {"status": response.status, "headers": headers, "body": list(response.read())}
            except RemoteDisconnected:
                reply = None
        handling.result(timeout=TIMEOUT)
        if gateway.failure is not None:
            raise gateway.failure
        require(gateway.handled, "no AS request")
        return reply


def observe(request, reply, folder):
    name = request["url"][len(ORIGIN) + 1:].split("/")[0]
    name = {"gnap": "grant", "interact": "interaction"}.get(name, name)
    if reply is None:
        return name, None
    status, body = reply["status"], bytes(reply["body"])
    directives = [v for k, v in reply["headers"] if k.lower() == "cache-control"]
    require(directives == ["no-store"], "missing cache directive")
    if name == "outcome":
        require(status == 200 and body in (b"[1,0]", b"[2,1]"), "inconclusive store observation")
        return name, tuple(json.loads(body))
    if name == "continue":
        if status == 503:
            require(not body, "partial outage result")
        elif status == 200:
            saved = json.loads(durable.snapshot(folder, 2)[0])["token"][1]
            require(json.loads(body)["access_token"] == saved, "receipt differs from stored token")
    return name, status


def check_trace(phase, seen, message, folder):
    require(seen == TRACES[phase], "missing, repeated or out-of-order operation")
    expected = "committed without receipt" if phase == "after" else "received once"
    first = {"normal": "initial", "before": "transport", "after": "transport", "outage": "protocol"}[phase]
    require(message == f"{expected} ({first})", "wrong client result")
    durable.snapshot(folder, 2)
    with storage(folder) as db:
        reservations = db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0]
        require(reservations == (3 if phase in ("before", "outage") else 2), "wrong proof count")
        require(not db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger'").fetchall(),
                "outage still active")


def scenario(binary, folder, phase):
    folder.mkdir()
    seen = []
    baseline = None
    with subprocess.Popen([binary, "client"], cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as client:
        try:
            while True:
                ready = select.select([client.stdout], [], [], TIMEOUT)[0]
                require(ready, "client timed out")
                line = client.stdout.readline().rstrip("\n")
                if not line.startswith("{"):
                    break
                request = json.loads(line)
                stage = phase if request["url"] == ORIGIN + "/continue" and seen == TRACES[phase][:3] else "route"
                if stage == "outage":
                    interrupt_index(folder)
                reply = exchange(request, lambda wire: route(binary, folder, wire, stage))
                event = observe(request, reply, folder)
                seen.append(event)
                require(seen == TRACES[phase][:len(seen)], "unexpected exchange order or outcome")
                if event == PENDING:
                    current = durable.snapshot(folder, 1)
                    if baseline is None:
                        baseline = current
                    else:
                        require(current == baseline, "partial grant or index update")
                        if phase == "outage":
                            with storage(folder) as db, db:
                                db.execute("DROP TRIGGER outage")
                client.stdin.write(json.dumps(reply) + "\n")
                client.stdin.flush()
            require(client.wait(timeout=TIMEOUT) == 0 and not client.stdout.read(), "client failed")
        finally:
            if client.poll() is None:
                client.kill()
                client.wait()
    check_trace(phase, seen, line, folder)
    print(phase, json.dumps(seen), line, flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="gnap-delivery-") as directory:
        work = Path(directory).resolve()
        _, binary = durable.build(work, include_original=False)
        for phase in TRACES:
            scenario(binary, work / phase, phase)
    require(not work.exists(), "temporary stores still present")
    print("Removed the consumer and all four temporary stores")


if __name__ == "__main__":
    main()
