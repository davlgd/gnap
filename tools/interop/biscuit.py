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


if __name__ == "__main__":
    result = subprocess.run(
        ["cargo", "test", "--locked", "--manifest-path", "apps/biscuit-files/Cargo.toml",
         "--test", "processes", "--", "--exact", "--test-threads=1", "--color", "never", *TESTS],
        stdout=subprocess.PIPE, text=True, errors="replace", check=False,
    )
    if result.returncode or not complete(result.stdout):
        sys.exit("Biscuit process comparison failed")
    print("PASS file-rights-and-retirement")
    print("PASS live-authority-outage")
