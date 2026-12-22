"""Check both local senders without the external receivers or a comparison report."""

import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import compare_upstream as driver, peer_evidence as peers
from tools.independent_peers import require

GRANT_BYTES = 4096


def check_grant_sender(env):
    fixture = driver.fixture(driver.GRANT)
    require(0 < len(fixture) < GRANT_BYTES, "expected a short grant fixture")
    for data in (fixture, fixture.ljust(GRANT_BYTES)):
        frame = driver.child(driver.SENDER, env, peers.ROOT, data)
        driver.check_frame(frame, fixture)
    other = json.loads(fixture)
    other["endpoint"] = "https://other.example/transaction"
    for data, reason in ((fixture.ljust(GRANT_BYTES + 1), b"oversized fixture"),
                         (json.dumps(other).encode(), b"unexpected synthetic endpoint")):
        result = peers.run_process(driver.SENDER, cwd=peers.ROOT, env=env, data=data,
                                   stderr=subprocess.PIPE, timeout=peers.COMPARISON_TIMEOUT_SECONDS)
        require(result.returncode == 1 and not result.stdout
                and result.stderr.strip().splitlines()[-1:] == [b'Error: "' + reason + b'"'],
                "missing grant input refusal")


def check():
    env = dict(os.environ, CARGO_NET_OFFLINE="true")
    with driver.process_stage("Grant sender"):
        check_grant_sender(env)
    print("Checked the grant fixture, byte limit and endpoint", flush=True)
    driver.check_policy_sender(driver.fixture(driver.BISCUIT), env)
    print("Matched the file policy recipe and all eight local decisions")


if __name__ == "__main__":
    peers.install_exit_handlers()
    try:
        check()
    except peers.EvidenceError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError) as error:
        sys.exit(f"Input check failed ({type(error).__name__})")
