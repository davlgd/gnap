"""Reopen the SQLite fixture with the current workspace SDK in fresh processes."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_restart as restart
from tools.check_consumers import ROOT, dependency, project, resolved
from tools.temporary_consumer import compile_consumer, private_cargo

# The byte budget of compatibility/restart/store.rs. Test both sides on disk.
RECORD_BYTES = 64 * 1024
DEPENDENCIES = "".join(f"{name} = {{ {dependency(name, None)} }}\n"
                       for name in (*restart.DIRECT, "gnap-registry")) + """
serde = { version = "1", features = ["derive"] }
serde_json = "1"
rusqlite = { version = "=0.44.0", default-features = false, features = ["bundled", "fallible_uint"] }
"""


def prepare(path):
    """Build a disposable project that also exposes the unchanged adapter to other binaries."""
    project(path, DEPENDENCIES, "")
    src = path / "src"
    for name in ("main.rs", "store.rs"):
        shutil.copyfile(ROOT / "compatibility/restart" / name, src / name)
    for name in ("rfc9421-b12.pkcs1.pem", "README.md"):
        shutil.copyfile(ROOT / "crates/gnap-as/tests/fixtures" / name, src / name)
    (src / "lib.rs").write_text("pub mod store;\n", encoding="utf-8")
    (src / "bin/durable").mkdir(parents=True)
    for name in ("main.rs", "decisions.rs", "routes.rs"):
        shutil.copyfile(ROOT / "compatibility/durable" / name, src / "bin/durable" / name)
    resolved(path, None, restart.PACKAGES)


def build(work, *, include_original):
    with private_cargo(work) as target:
        path = work / "consumer"
        prepare(path)
        print("Cargo.lock SHA-256", hashlib.sha256((path / "Cargo.lock").read_bytes()).hexdigest(), flush=True)
        original = compile_consumer(path, target) if include_original else None
        return original, compile_consumer(path, target, "durable")


def observe(binary, folder, action):
    output = restart.run(binary, folder, action).splitlines()
    if action in ("approve", "rotate"):
        if not output or not re.fullmatch(r"commit_ns [0-9]+", output.pop(0)):
            raise RuntimeError(f"{action}: missing SQLite commit")
    if output != [f"verified {action}"]:
        raise RuntimeError(f"{action}: unexpected consumer output")


def snapshot(folder, revision):
    """Read the whole committed grant and its aliases without logging their values."""
    with closing(sqlite3.connect((folder / "grant.db").as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT id, revision, data FROM grants").fetchall()
        names = db.execute("SELECT owner, kind, value FROM names ORDER BY owner, kind, value").fetchall()
    if len(rows) != 1 or rows[0][:2] != (1, revision):
        raise RuntimeError("Unexpected grant identity or revision")
    data = rows[0][2]
    saved = json.loads(data)
    expected = []
    if saved["continuation"] is not None:
        expected.append((1, "continuation", saved["continuation"]))
    if saved["token"] is not None:
        handle, token, secret, _ = saved["token"]
        expected.extend([(1, "management", handle), (1, "access", token["value"]), (1, "secret", secret)])
    if names != sorted(expected):
        raise RuntimeError("SQLite credential indexes differ from the committed grant")
    return data, names


def malformed(data):
    """Change one aspect of an otherwise valid committed row."""
    saved = json.loads(data)
    return {
        "truncated": data[:-1],
        "unknown": json.dumps(saved | {"unexpected": True}).encode(),
        "checkpoint": json.dumps(saved | {"checkpoint": []}).encode(),
        "oversized": data.ljust(RECORD_BYTES + 1),
    }


def replace(folder, previous, replacement):
    # No Rust process has this copy open. Avoid opening a new file if the store is absent.
    with closing(sqlite3.connect((folder / "grant.db").as_uri() + "?mode=rw", uri=True)) as db, db:
        changed = db.execute("UPDATE grants SET data=? WHERE id=1 AND revision=2 AND data=?",
                             (replacement, previous))
        if changed.rowcount != 1:
            raise RuntimeError("Unexpected stored bytes before replacement")


def decisions(binary, work):
    seed = work / "seed"
    seed.mkdir()
    observe(binary, seed, "seed")
    snapshot(seed, 1)
    for action, outcome in (("deny", "denied"), ("approve", "approved")):
        folder = shutil.copytree(seed, work / action)
        observe(binary, folder, action)
        state = snapshot(folder, 2)
        observe(binary, folder, outcome)
        if snapshot(folder, 2) != state:
            raise RuntimeError(f"{action}: consumed continuation changed the grant")
        print(f"Verified {action} wins at revision 2 and its competitor conflicts")

    approved = work / "approve"
    state = snapshot(approved, 2)
    expired = shutil.copytree(approved, work / "expired")
    observe(binary, expired, "expired")
    if snapshot(expired, 2) != state:
        raise RuntimeError("Expired rotation changed the stored grant")
    rotated = shutil.copytree(approved, work / "rotate")
    observe(binary, rotated, "rotate")
    updated = snapshot(rotated, 3)
    observe(binary, rotated, "renewed")
    if snapshot(rotated, 3) != updated:
        raise RuntimeError("Reopening changed the rotated grant")
    print("Verified rotation on the last valid second and refusal at expiry")

    padded = state[0].ljust(RECORD_BYTES)
    limit = shutil.copytree(approved, work / "limit")
    replace(limit, state[0], padded)
    observe(binary, limit, "approved")
    if snapshot(limit, 2) != (padded, state[1]):
        raise RuntimeError("Record at the byte limit changed on reopening")

    for name, damaged in malformed(state[0]).items():
        folder = shutil.copytree(approved, work / name)
        replace(folder, state[0], damaged)
        observe(binary, folder, "unavailable")
        replace(folder, damaged, state[0])
        observe(binary, folder, "approved")
        if snapshot(folder, 2) != state:
            raise RuntimeError(f"{name}: credentials not restored")
        print(f"Verified {name} row is unavailable and the restored grant reopens")


def main():
    with tempfile.TemporaryDirectory(prefix="gnap-durable-") as directory:
        work = Path(directory).resolve()
        original, current = build(work, include_original=True)
        # Replay the original process boundaries against this checkout, without
        # changing either the published consumer or its version selection.
        baseline = restart.scenario(original, work / "normal", "normal")
        for stage in ("before", "after"):
            restart.scenario(original, work / stage, stage, baseline)
        decisions(current, work)
    print("Removed temporary SDK consumer and synthetic grant stores")


if __name__ == "__main__":
    main()
