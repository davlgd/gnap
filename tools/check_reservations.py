"""Exercise bounded nonce reservations in fresh processes against local SQLite.

Each directory has one verifier and one trusted set of signers. Synthetic
proofs never leave it. Operators still own key isolation, clock discipline,
replication, hardware recovery and sizing on the target deployment.
"""

from contextlib import closing, contextmanager
import hashlib
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_consumers import ROOT, dependency, project, resolved
from tools.temporary_consumer import compile_consumer, private_cargo

FIXTURE = ("main.rs", "store.rs", "proof.rs", "sqlite.rs")
DIRECT = ("gnap-as", "gnap-crypto")
PACKAGES = {*DIRECT, "gnap-core", "gnap-types", "gnap-registry"}
TIMEOUT = 30
FIRST = 1_000
SKEW = 300
LAST = FIRST + 2 * SKEW
AFTER = LAST + 1
CAPACITY = 4
NONCE_BYTES = 64
CONFIG = f"skew={SKEW} window={2 * SKEW} rows={CAPACITY} bytes={NONCE_BYTES}"


def dependencies(published):
    return "".join(f"{name} = {{ {dependency(name, published)} }}\n" for name in DIRECT) + """
rusqlite = { version = "0.44", default-features = false, features = ["bundled", "fallible_uint", "hooks"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
"""


def build(work):
    with private_cargo(work) as target:
        path = work / "consumer"
        project(path, dependencies(None), "")
        resolved(path, None, PACKAGES)
        print("Cargo.lock SHA-256", hashlib.sha256((path / "Cargo.lock").read_bytes()).hexdigest())
        for name in FIXTURE:
            shutil.copyfile(ROOT / "compatibility/reservations" / name, path / "src" / name)
        return compile_consumer(path, target)


def decision(context, expected, code, output):
    if code != 0 or output != expected + "\n":
        raise RuntimeError(f"{context}: expected exactly {expected} and exit 0")


def wait_for_worker(operation, *args, **kwargs):
    try:
        return operation(*args, timeout=TIMEOUT, **kwargs)
    except subprocess.TimeoutExpired:
        # The original exception includes the command and its nonce arguments.
        raise RuntimeError("Reservation worker timed out") from None


class Probe:
    def __init__(self, binary, folder):
        folder.mkdir()
        self.binary = binary
        self.folder = folder
        self.run(CONFIG, "init")
        self.rows({})

    def run(self, expected, *args):
        process = wait_for_worker(subprocess.run, [self.binary, *args], cwd=self.folder,
                                  text=True, capture_output=True)
        if process.stderr:
            raise RuntimeError(f"{self.folder.name}: unexpected worker diagnostics")
        decision(self.folder.name, expected, process.returncode, process.stdout)

    def call(self, expected, *action, now=FIRST):
        self.run(expected, "run", str(now), *action)

    def connect(self, mode):
        url = (self.folder / "reservations.db").resolve().as_uri()
        return closing(sqlite3.connect(f"{url}?mode={mode}", uri=True, isolation_level=None))

    def rows(self, expected):
        # Read committed names and first uses independently of the Rust callback.
        with self.connect("ro") as db:
            actual = db.execute("SELECT nonce, first_seen FROM reservations ORDER BY nonce").fetchall()
        if actual != sorted(expected.items()):
            raise RuntimeError(f"{self.folder.name}: unexpected persisted reservations")

    @contextmanager
    def paused(self, mode, marker, *action, now=FIRST):
        path = self.folder / marker
        if path.exists():
            raise RuntimeError(f"Stale {marker} marker")
        with subprocess.Popen([self.binary, mode, str(now), *action], cwd=self.folder,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as worker:
            try:
                deadline = time.monotonic() + TIMEOUT
                while not path.exists():
                    if worker.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"{self.folder.name}: did not reach {marker}")
                    time.sleep(0.01)
                yield worker
            finally:
                if worker.poll() is None:
                    worker.kill()
                    wait_for_worker(worker.communicate)


def retention(probe):
    initial = {"solo": FIRST, "old": FIRST, "new": FIRST}
    probe.call("Reserved", "initial", "single")
    probe.rows({"solo": FIRST})
    probe.call("Reserved", "initial", "linked")
    probe.rows(initial)
    # The same bytes must reach the store even at the last accepted instant.
    for now in (FIRST, FIRST + SKEW, LAST):
        for kind in ("single", "linked"):
            probe.call("Replay", "initial", kind, now=now)
            probe.rows(initial)
    probe.call("Reserved", "single", "later", now=LAST)
    for kind in ("single", "linked"):
        probe.call("Replay", "fresh", kind, now=LAST)
    probe.call("removed=0", "cleanup", now=LAST)
    probe.rows({**initial, "later": LAST})
    probe.call("Expired", "initial", "single", now=AFTER)
    probe.call("RejectedBeforeStore", "initial", "linked", now=AFTER)
    probe.rows({**initial, "later": LAST})
    probe.call("removed=3", "cleanup", now=AFTER)
    probe.rows({"later": LAST})
    for kind in ("single", "linked"):
        probe.call("Reserved", "fresh", kind, now=AFTER)
        probe.call("Replay", "fresh", kind, now=AFTER)
    probe.rows({"later": LAST, "solo": AFTER, "old": AFTER, "new": AFTER})


def limits(probe):
    maximum = "x" * NONCE_BYTES
    probe.call("Invalid", "single", "")
    probe.call("Invalid", "single", maximum + "x")
    probe.call("Invalid", "single", maximum[1:] + "é")
    probe.call("Invalid", "pair", "clean", maximum + "x")
    probe.rows({})
    probe.call("Reserved", "single", maximum)
    probe.call("Reserved", "pair", "a", "b")
    three = {maximum: FIRST, "a": FIRST, "b": FIRST}
    probe.call("Full", "initial", "linked")
    probe.rows(three)
    probe.call("Reserved", "initial", "single")
    probe.call("Full", "single", "c", now=LAST)
    probe.rows({**three, "solo": FIRST})
    # This time the successful insert itself must reclaim expired slots.
    probe.call("Reserved", "fresh", "linked", now=AFTER)
    probe.rows({"old": AFTER, "new": AFTER})


def atomic(probe):
    probe.call("Invalid", "pair", "same", "same")
    probe.call("Reserved", "pair", "-", "-")
    probe.rows({})
    probe.call("Reserved", "pair", "-", "old")
    probe.call("Replay", "initial", "linked")
    probe.rows({"old": FIRST})
    probe.call("Reserved", "pair", "new", "-")
    probe.call("Replay", "pair", "fresh", "new")
    probe.rows({"old": FIRST, "new": FIRST})
    for name in ("old", "new"):
        probe.call("Replay", "single", name)
    probe.call("Reserved", "single", "fresh")
    probe.rows({"old": FIRST, "new": FIRST, "fresh": FIRST})
    probe.call("Reserved", "pair", "-", "-", now=AFTER)
    probe.rows({"old": FIRST, "new": FIRST, "fresh": FIRST})


def resume(worker, context, expected):
    output, errors = wait_for_worker(worker.communicate, "resume\n")
    if errors:
        raise RuntimeError(f"{context}: unexpected worker diagnostics")
    decision(context, expected, worker.returncode, output)


def race(probe, first, second, winners, rejected, seed=()):
    for name in seed:
        probe.call("Reserved", "single", name)
    rows = dict.fromkeys((*seed, *winners), FIRST)
    # Signed actions reach the store after authentication. The second writer
    # must report real lock contention before the first can proceed.
    with probe.paused("hold", "locked", *first) as writer:
        probe.rows(dict.fromkeys(seed, FIRST))
        with probe.paused("wait", "blocked", *second) as contender:
            resume(writer, f"{probe.folder.name} first writer", "Reserved")
            probe.rows(rows)
            resume(contender, f"{probe.folder.name} second writer", rejected)
    probe.rows(rows)
    for name in winners:
        probe.call("Replay", "single", name)


def outage(probe):
    probe.call("busy_ms=0", "timeout")
    probe.call("Reserved", "single", "sentinel")
    prior = {"sentinel": FIRST}
    probe.run("AlreadyExists", "reinitialize")
    probe.rows(prior)
    live = probe.folder / "reservations.db"
    saved = live.rename(probe.folder / "saved.db")
    probe.call("CannotOpen", "initial", "single")
    if live.exists():
        raise RuntimeError("Missing state was silently recreated")
    live.touch(exist_ok=False)
    probe.call("CannotOpen", "initial", "single")
    if live.stat().st_size:
        raise RuntimeError("A blank file was silently initialized")
    live.unlink()
    saved.rename(live)
    probe.rows(prior)
    with probe.connect("rw") as db:
        db.execute("BEGIN IMMEDIATE")
        for kind in ("single", "linked"):
            probe.call("Unavailable", "initial", kind)
        db.rollback()
        probe.rows(prior)
        # A failed second write must roll back the first. Check both a
        # reported error and a successful statement that inserts no row.
        for fail in ("ABORT, 'fixture outage'", "IGNORE"):
            db.execute(f"""CREATE TRIGGER stop BEFORE INSERT ON reservations
                           WHEN NEW.nonce='new' AND EXISTS (
                               SELECT 1 FROM reservations WHERE nonce='old'
                           ) BEGIN SELECT RAISE({fail}); END""")
            probe.call("Unavailable", "initial", "linked")
            probe.rows(prior)
            db.execute("DROP TRIGGER stop")
        # A reader in rollback-journal mode lets a writer reserve the
        # database but prevents it from publishing the transaction.
        if db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
            raise RuntimeError("The reader test needs a rollback journal")
        db.execute("BEGIN")
        db.execute("SELECT COUNT(*) FROM reservations").fetchone()
        probe.call("Unavailable", "initial", "linked")
        db.rollback()
        probe.rows(prior)
    for kind in ("single", "linked"):
        probe.call("Reserved", "initial", kind)
    probe.rows({**prior, "solo": FIRST, "old": FIRST, "new": FIRST})


def interruption(probe):
    # Interrupt the process with both cleanup and the first insert uncommitted.
    probe.call("Reserved", "single", "prior")
    prior = {"prior": FIRST}
    with probe.paused("hold", "locked", "fresh", "linked", now=AFTER) as writer:
        probe.rows(prior)
        writer.kill()
        if wait_for_worker(writer.communicate) != ("", "") or writer.returncode != -signal.SIGKILL:
            raise RuntimeError("Expected an interrupted writer before commit")
    probe.rows(prior)
    probe.call("Reserved", "fresh", "linked", now=AFTER)
    probe.rows({"old": AFTER, "new": AFTER})
    probe.call("Replay", "fresh", "linked", now=AFTER)


def exercise(binary, work):
    for case in (retention, limits, atomic, outage, interruption):
        case(Probe(binary, work / case.__name__))
        print(f"{case.__name__} passed", flush=True)
    race(Probe(binary, work / "repeat"), ("initial", "single"), ("initial", "single"),
         ("solo",), "Replay")
    race(Probe(binary, work / "mixed"), ("initial", "linked"), ("single", "new"),
         ("old", "new"), "Replay")
    reverse = Probe(binary, work / "reverse")
    race(reverse, ("single", "new"), ("initial", "linked"), ("new",), "Replay")
    reverse.call("Reserved", "single", "old")
    reverse.rows({"new": FIRST, "old": FIRST})
    race(Probe(binary, work / "shared"), ("pair", "a", "common"), ("pair", "b", "common"),
         ("a", "common"), "Replay")
    race(Probe(binary, work / "last-slot"), ("single", "d"), ("single", "e"),
         ("d",), "Full", seed=("a", "b", "c"))
    print("Five pairs of competing processes passed", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="gnap-reservations-") as directory:
        work = Path(directory)
        exercise(build(work), work)
    print("Removed local synthetic stores. Deployment retention and recovery remain operator checks.")


if __name__ == "__main__":
    main()
