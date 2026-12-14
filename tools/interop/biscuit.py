"""Publish only named success markers from the two required HTTP tests."""

import re
import subprocess
import sys

TESTS = ("file_profile::direct_file_rights_and_retirement",
         "three_process_flow_and_authority_outage_fail_closed")


def complete(output):
    lines = output.strip().splitlines()
    return (
        len(lines) == 5
        and lines[0] == "running 2 tests"
        and lines[1:3] == [f"test {name} ... ok" for name in TESTS]
        and not lines[3]
        and re.fullmatch(
            r"test result: ok\. 2 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9]+(?:\.[0-9]+)?s",
            lines[4],
        ) is not None
    )


def explain_failure(output):
    # Assertion values may include HTTP bodies. Keep the failing test and source location.
    for line in output.splitlines():
        if line in {f"test {name} ... FAILED" for name in TESTS}:
            print(line, file=sys.stderr)
        match = re.fullmatch(
            r"thread '[^']+'(?: \([0-9]+\))? panicked at "
            r"((?:tests|src)/[a-zA-Z0-9_/]+\.rs:[0-9]+:[0-9]+):.*", line
        )
        if match:
            print(f"Biscuit assertion at {match[1]}", file=sys.stderr)
        if line == "local process did not become ready":
            print(line, file=sys.stderr)


if __name__ == "__main__":
    result = subprocess.run(
        ["cargo", "test", "--locked", "--manifest-path", "apps/biscuit-files/Cargo.toml",
         "--test", "processes", "--", "--exact", "--test-threads=1", "--color", "never", *TESTS],
        stdout=subprocess.PIPE, text=True, errors="replace", check=False,
    )
    if result.returncode:
        explain_failure(result.stdout)
        sys.exit(f"Biscuit process tests exited with status {result.returncode}")
    if not complete(result.stdout):
        sys.exit("Unexpected Biscuit test transcript after a successful exit")
    print("PASS file-rights-and-retirement")
    print("PASS live-authority-outage")
