"""Drive a disposable SQLite consumer of the published SDK across process boundaries."""

import hashlib
import json
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_consumers import CARGO, ROOT, dependency, project, resolved

VERSION = "0.10.0"
DIRECT = ("gnap-as", "gnap-client", "gnap-core", "gnap-crypto", "gnap-types")
DEPENDENCIES = "".join(f"{name} = {{ {dependency(name, VERSION)} }}\n" for name in DIRECT) + """
serde = { version = "1", features = ["derive"] }
serde_json = "1"
rusqlite = { version = "0.44", default-features = false, features = ["bundled", "fallible_uint"] }
"""
PACKAGES = {*DIRECT, "gnap-registry", "gnap-subject"}
TIMEOUT = 30


def build(path, target):
    subprocess.run([*CARGO, "build", "--quiet", "--locked", "--bin", "downstream",
                    "--target-dir", target], cwd=path, check=True)
    return target / "debug/downstream"


def interrupt(binary, folder, phase):
    """Stop only a writer parked at the requested transaction boundary."""
    marker = folder / "marker"
    deadline = time.monotonic() + TIMEOUT
    with subprocess.Popen([binary, phase], cwd=folder, stdout=subprocess.PIPE) as writer:
        try:
            while not marker.exists():
                if writer.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f"Writer failed to reach {phase}")
                time.sleep(0.01)
            stage, elapsed = marker.read_text(encoding="ascii").split()
            if stage != phase or not elapsed.isdecimal() or writer.poll() is not None:
                raise RuntimeError("Unexpected writer state")
        finally:
            writer.kill()
            output, _ = writer.communicate()
        if writer.returncode != -signal.SIGKILL or output:
            raise RuntimeError("Writer did not stop at the transaction boundary")
    return f"commit_ns {elapsed}\n" if phase == "after" else ""


def run(binary, folder, action):
    return subprocess.check_output([binary, action], cwd=folder, text=True, timeout=TIMEOUT)


def scenario(binary, folder, phase, baseline=None):
    folder.mkdir()
    if phase == "normal":
        output = run(binary, folder, phase)
    else:
        output = interrupt(binary, folder, phase)
    output += run(binary, folder, "resume" if phase == "before" else "inspect")
    output += run(binary, folder, "race")
    report = {}
    for line in output.splitlines():
        field, *values = line.split()
        if field in report or len(values) != (3 if field == "issued" else 1):
            raise RuntimeError("Unexpected observation")
        report[field] = list(map(int, values)) if field == "issued" else int(values[0])
    report["removed_grants"] = report.pop("removed_grant") + report.pop("removed_successor")
    fields = {"issued", "commit_ns", "reopen_ns", "retained_bytes", "retained_reservations",
              "removed_grants", "issued_at", "read_only"}
    if (set(report) != fields
            or report["removed_grants"] != 2
            or report["issued"] != [1, 2, 1]
            or report["retained_reservations"] != (6 if phase == "before" else 5)
            or min(report["commit_ns"], report["reopen_ns"], report["retained_bytes"]) <= 0):
        raise RuntimeError(f"Incomplete recovery in {phase}")
    observed = {field: report[field] for field in ("issued_at", "read_only")}
    if phase == "normal":
        if observed != {"issued_at": 1005, "read_only": 1}:
            raise RuntimeError("Unexpected uninterrupted issuance")
    else:
        for field, value in observed.items():
            if value != baseline[field]:
                raise RuntimeError(f"{phase}: {field} differs from uninterrupted issuance")
    print(phase, json.dumps(report, sort_keys=True), flush=True)
    return observed


def mutate(work, path, target, name, line, replacement):
    mutant = work / f"{name}-source"
    shutil.copytree(path, mutant)
    source = mutant / "src/store.rs"
    original = source.read_text(encoding="utf-8")
    if original.count(line) != 1:
        raise RuntimeError(f"Review {name} mutation")
    source.write_text(original.replace(line, replacement), encoding="utf-8")
    return build(mutant, target), work / name


def changed_issuance(work, path, target, baseline):
    """Alter only the stored metadata and require the cross-run comparison to notice."""
    for field, line, replacement in (
        ("issued_at", "t.issued_at,", "t.issued_at + 1,"),
        ("read_only", "t.token.clone(),",
         "{ let mut t = t.token.clone(); t.access = Some(Vec::new()); t },"),
    ):
        binary, folder = mutate(work, path, target, field, line, replacement)
        try:
            scenario(binary, folder, "after", baseline)
        except RuntimeError as error:
            if str(error) != f"after: {field} differs from uninterrupted issuance":
                raise
            print(f"Detected changed {field} in the after case")
        else:
            raise RuntimeError(f"Missed changed {field}")


def encoding_guards(work, path, target):
    """Omit one rejection at a time. Only acceptance of that input counts."""
    for name, condition in (
        ("user_code", "r.user_code.is_some()"),
        ("multiple tokens", "a.tokens.len() > 1"),
        ("derivation", "t.derivation.is_some()"),
        ("identifier", "t.identifier.is_some()"),
        ("different client", "t.client != r.request.client"),
    ):
        binary, folder = mutate(work, path, target, name.replace(" ", "-"), condition, "false")
        folder.mkdir()
        check = subprocess.run([binary, "normal"], cwd=folder, text=True, timeout=TIMEOUT,
                               capture_output=True)
        if check.returncode != 101 or f"encoder accepted {name}" not in check.stderr.splitlines():
            raise RuntimeError(f"Missing guard must expose acceptance of {name}")
        print(f"Detected missing encoder guard for {name}")


def split_commit(work, path, target):
    """Commit only the grant row. Leave the index changes in the original rollback case."""
    line = 'tx.execute("DELETE FROM names WHERE owner=?1", [id.0])'
    split = """
        let tx = if self.interrupt == Some("before") && !aggregate.tokens.is_empty() {
            tx.commit().map_err(unavailable)?;
            self.write()?
        } else {
            tx
        };
        """
    binary, folder = mutate(work, path, target, "split", line, split + line)
    folder.mkdir()
    interrupt(binary, folder, "before")
    check = subprocess.run([binary, "resume"], cwd=folder, text=True, timeout=TIMEOUT,
                           capture_output=True)
    if check.returncode != 101 or "rollback reopened revision 2 instead of 1" not in check.stderr:
        raise RuntimeError("Split commit must expose revision 2 on reopening")
    print("Detected a separately committed grant row at revision 2")


def missing_index(work, path, target):
    """Omit one alias and require the actual operation to fail."""
    binary, folder = mutate(work, path, target, "missing-index",
                            'add("management", handle)?;', "let _ = handle;")
    folder.mkdir()
    run(binary, folder, "normal")
    check = subprocess.run([binary, "inspect"], cwd=folder, text=True, timeout=TIMEOUT,
                           capture_output=True)
    if (check.returncode != 101 or "issued 1 2 1" not in check.stdout.splitlines()
            or "missing management index at DELETE after loading the issued grant" not in check.stderr):
        raise RuntimeError("Missing index must fail at the management request")
    print("Missing index detected by DELETE after restart")


def deferred_writer(work, path, target):
    """Both writers could read the old revision under deferred transactions."""
    binary, folder = mutate(work, path, target, "deferred",
                            "TransactionBehavior::Immediate", "TransactionBehavior::Deferred")
    folder.mkdir()
    run(binary, folder, "normal")
    run(binary, folder, "inspect")
    check = subprocess.run([binary, "race"], cwd=folder, text=True, timeout=TIMEOUT,
                           capture_output=True)
    if (check.returncode != 101
            or "second writer reached current before encountering the lock" not in check.stderr):
        raise RuntimeError("Deferred transaction must fail before the second revision check")
    print("Deferred transaction detected before the second revision check")


def main():
    with tempfile.TemporaryDirectory(prefix="gnap-restart-") as directory:
        work = Path(directory)
        path = work / "consumer"
        project(path, DEPENDENCIES, "")
        resolved(path, VERSION, PACKAGES)
        print("Cargo.lock SHA-256", hashlib.sha256((path / "Cargo.lock").read_bytes()).hexdigest())
        for name in ("main.rs", "store.rs"):
            shutil.copyfile(ROOT / "compatibility/restart" / name, path / "src" / name)
        for name in ("rfc9421-b12.pkcs1.pem", "README.md"):
            shutil.copyfile(ROOT / "crates/gnap-as/tests/fixtures" / name, path / "src" / name)
        target = work / "target"
        binary = build(path, target)
        baseline = scenario(binary, work / "normal", "normal")
        for stage in ("before", "after"):
            scenario(binary, work / stage, stage, baseline)
        changed_issuance(work, path, target, baseline)
        split_commit(work, path, target)
        missing_index(work, path, target)
        deferred_writer(work, path, target)
        encoding_guards(work, path, target)
    print("Removed thirteen synthetic stores and their temporary projects")


if __name__ == "__main__":
    main()
