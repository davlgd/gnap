"""Read, rotate and retire with published crates in a temporary HTTPS application."""

import argparse
from contextlib import suppress
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_consumers import PUBLISHED, ROOT
from tools.check_reservations_apps import select_compiler, worker_binary
from tools.check_starters import Builder, TESTS, exercises
from tools.reader_recipes import Recipe, package, starter

# Expected observations are independent of the Rust argument parser.
CASES = {
    "disabled":       "advertised=false rows=0 lost=false revision=0 restarted=false",
    "refused":        "advertised=true rows=2 lost=false revision=0 restarted=false",
    "allowed":        "advertised=true rows=2 lost=false revision=1 restarted=false",
    "reopen-before":  "advertised=true rows=2 lost=true revision=0 restarted=false",
    "reopen-after":   "advertised=true rows=2 lost=true revision=1 restarted=false",
    "restart-before": "advertised=true rows=2 lost=true revision=0 restarted=true",
    "restart-after":  "advertised=true rows=2 lost=true revision=1 restarted=true",
}
CONSUMER = "durable-tls"
CASE_SECONDS = 60


def recipe():
    base = starter("https")
    # Keep the original SDK facade, TLS and HTTP imports. The checkpoint
    # adapter also uses these three crates under their direct names.
    dependencies = base.manifest.split("[dependencies]\n", 1)[1]
    direct = "".join(f'{name} = "={PUBLISHED[-1]}"\n'
                     for name in ("gnap-as", "gnap-core", "gnap-types"))
    extra = """
rusqlite = { version = "0.44", default-features = false, features = ["bundled", "fallible_uint", "hooks"] }
serde = { version = "1", features = ["derive"] }
"""
    files = {f"{name}.rs": (ROOT / f"compatibility/rotation/{name}.rs").read_text()
             for name in ("lib", "main", "client", "process", "roles", "storage")}
    files.update({name: base.sources[name] for name in ("https.rs", "worker.rs", "transport.rs", "messages.rs")})
    files["checkpoint.rs"] = (ROOT / "compatibility/restart/store.rs").read_text()
    files["sqlite.rs"] = (ROOT / "compatibility/reservations/sqlite.rs").read_text()
    return Recipe(CONSUMER, package(CONSUMER, dependencies + "\n" + direct + extra), files)


def run_case(binary, directory, case):
    path = directory / case
    path.mkdir()
    with subprocess.Popen([binary, case], cwd=path, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            output, errors = process.communicate(timeout=CASE_SECONDS)
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise ValueError(f"{case}: exceeded local deadline") from None
    if process.returncode or errors or output != (CASES[case] + "\n").encode():
        raise ValueError(f"{case}: missing successful HTTPS exercise")
    print(f"{case} passed", flush=True)


def check(builder):
    item = recipe()
    path, count = builder.start(item)
    for name, original in item.sources.items():
        if (path / "src" / name).read_bytes() != original.encode():
            raise ValueError(f"Unexpected staged source {name}")
    print(f"Verified {count} published SDK packages", flush=True)
    print("Cargo.lock SHA-256", hashlib.sha256((path / "Cargo.lock").read_bytes()).hexdigest())
    builder.run(path, "fmt", "--check")
    # Only the original starter binary owns its top-level end-to-end test.
    tests = TESTS["https"] - {"signed_requests_revocation_and_lost_grant"}
    logs = builder.run(path, "test", "--lib", "--locked", "--", "--color", "never")
    passed = exercises("HTTPS modules", logs, expected=tests)
    print(f"Ran {passed} tests from the starter modules", flush=True)
    output = builder.run(path, "build", "--locked", "--bin", CONSUMER,
                         "--message-format=json-render-diagnostics")
    binary = worker_binary(path, output, builder.work / "target", CONSUMER)
    for case in CASES:
        run_case(binary, builder.work, case)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", choices=("1.95.0", "1.98.0"), default="1.95.0")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="gnap-rotation-") as work:
        builder = Builder(Path(work).resolve(), args.toolchain)
        select_compiler(builder, args.toolchain)
        check(builder)
    print("Removed the temporary application and its databases.")


if __name__ == "__main__":
    main()
