"""Check project controls on local processes. Never credit them to a separate implementation."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import peer_evidence as peers
from tools.peer_profiles import PROFILES, fixture


# Keep the transcript contract separate from independent observation labels.
FILES = ("files discovery and registration", "files read 200 active", "files write 403 inactive",
         "files read 403 missing right", "files read 503 offline")
RECOVER = "files recover 200 active"
RETIRED = "files retired 401 inactive"
# The Rust sender also checks retirement locally. Go sees only seven cases.
BISCUIT_CASES = {
    "original-notes": "1700000000 original notes proof allow live",
    "original-photo": "1700000000 original photo proof allow live",
    "restricted-notes": "1700000000 restricted notes proof allow live",
    "restricted-photo": "1700000000 restricted photo proof deny no-live",
    "before-cutoff": "1700000119 before cutoff proof allow live",
    "at-cutoff": "1700000120 at cutoff expired before proof no-live",
    "no-shorter-deadline": "1700000120 no shorter deadline proof allow live",
    "retired-notes": "1700000120 retired notes proof allow retired",
}
EXPECTED = {
    "c2": tuple(f"{mode} push {result}" for mode in ("user_code", "user_code_uri")
                for result in ("identity", "user_denied")),
    "files": (*FILES, RECOVER, RETIRED),
    "derived": (*FILES, "files derive 201 metadata 200 active", RECOVER, RETIRED, "metadata retired 401 inactive"),
    "jose": tuple(f"{method} {alg} {case}" for method in ("jws", "jwsd")
                  for alg in ("RS256", "ES256", "EdDSA")
                  for case in ("ordinary", "linked rotation", "replacement alone refused")),
    "biscuit": tuple(BISCUIT_CASES.values()),
}
DEMO = ("cargo", "run", "--quiet", "--locked", "--manifest-path", "apps/delegation-demo/Cargo.toml", "--example")
COMMANDS = {
    "c2": (*DEMO, "identity_peer", "--", "client"),
    "files": (*DEMO, "resource_servers", "--", "compare"),
    "derived": (*DEMO, "resource_servers", "--", "compare-derived"),
    "jose": (*DEMO, "jose_peer", "--", "--fixtures"),
    "biscuit": ("cargo", "run", "--quiet", "--locked", "--manifest-path",
                "apps/biscuit-files/Cargo.toml", "--example", "policy_peer"),
}
NODE = ("node", "tools/interop/jose/peer.mjs", "--verify-fixtures")
# Forward only the verifier's fixed stage names. Never print raw Node diagnostics.
STAGE = (rb"(?:alg|algorithm and key type|ath|compact|created|encoding|fields|fixture comparison failed|"
         rb"htm|inner compact|kid|missing pair|pair|payload|placement|replacement payload|replay|"
         rb"reservation count|signature|typ|unexpected or repeated pair|uri)")
JOSE_ERROR = re.compile(rb"JOSE peer: (?:expected (?:refusal at |" + STAGE + rb", refused at ))?" + STAGE + rb"\n")


def rust_progress(transcript, diagnostic=None):
    """Identify the first unconfirmed case. A partial transcript alone doesn't explain why it stopped."""
    total = len(BISCUIT_CASES)
    for index, (case, line) in enumerate(BISCUIT_CASES.items()):
        expected = f"PASS {line}\n".encode()
        if transcript.startswith(expected):
            transcript = transcript[len(expected):]
            continue
        prefix = f"Rust decisions ({index}/{total} matched)"
        if not transcript and diagnostic:
            for result in ("allowed", "denied", "unavailable", "verification-error", "profile-error"):
                for live in ("live-allowed", "live-denied", "live-unavailable", "no-live"):
                    marker = f'Error: "policy mismatch {case.replace("-", " ")} {result} {live}"\n'
                    if diagnostic == marker.encode():
                        return f"{prefix}, {case} {result} {live}"
        return f"{prefix}, expected {case}"
    return f"Rust decisions ({total}/{total} matched)" + (", extra output" if transcript else "")


def process_outcome(error):
    if isinstance(error, subprocess.TimeoutExpired):
        return "process timeout"
    if isinstance(error, subprocess.CalledProcessError):
        return "signal" if error.returncode < 0 else "nonzero exit"
    return "process unavailable"


def biscuit_control(command, env):
    """The standalone control writes eight decisions without a recipe."""
    try:
        job = peers.run_process(command, cwd=peers.ROOT, env=env, stderr=subprocess.PIPE,
                                timeout=peers.COMPARISON_TIMEOUT_SECONDS)
        job.check_returncode()
        return job
    except (OSError, subprocess.SubprocessError) as error:
        output = getattr(error, "output", None) or b""
        diagnostic = error.stderr if isinstance(error, subprocess.CalledProcessError) else None
        progress = rust_progress(output, diagnostic)
        raise peers.EvidenceError(f"{progress}: {process_outcome(error)}") from None


def transcript(name, output):
    if output != b"".join(f"PASS {case}\n".encode() for case in EXPECTED[name]):
        raise peers.EvidenceError(f"incomplete or unexpected {name} control")
    return output.decode().splitlines()


def verify_jose(data, env):
    def verify(raw):
        return subprocess.run(NODE, cwd=peers.ROOT, env=env, input=raw,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=peers.COMPARISON_TIMEOUT_SECONDS)

    result = verify(data)
    if result.returncode and JOSE_ERROR.fullmatch(result.stderr):
        sys.stderr.write(result.stderr.decode("ascii"))
    result.check_returncode()
    # Test the first fixture of each placement. Keep the detached body intact.
    lines = data.splitlines(keepends=True)
    remaining = {"jws": "body", "jwsd": "detached"}
    for index, line in enumerate(lines):
        fixture = json.loads(line)
        method = fixture["method"]
        if method not in remaining:
            continue
        compact = remaining.pop(method)
        for single, stage in (
            ({**fixture["single"], compact: ""}, "compact"),
            (fixture["rotation"], "replacement payload"),
        ):
            changed = lines.copy()
            changed[index] = json.dumps({**fixture, "single": single}).encode() + b"\n"
            failure = verify(b"".join(changed))
            expected = f"JOSE peer: expected inner compact, refused at {stage}\n".encode()
            if failure.returncode != 1 or failure.stderr != expected:
                raise peers.EvidenceError(f"incorrect {method} replacement control at {stage}")
    if remaining:
        raise peers.EvidenceError("missing JOSE placement control")
    return result


def run():
    checkout, environment = peers.checkout(), peers.environment()
    controls = {}
    if COMMANDS.keys() != EXPECTED.keys():
        raise peers.EvidenceError("missing control")
    with tempfile.TemporaryDirectory(prefix="gnap-controls-") as target:
        env = dict(os.environ, CARGO_TARGET_DIR=target, CARGO_BUILD_BUILD_DIR=target,
                   TMPDIR=target, TEMP=target, TMP=target)
        for name, command in COMMANDS.items():
            print(f"Checking {name}", file=sys.stderr, flush=True)
            result = (biscuit_control(command, env) if name == "biscuit"
                      else peers.run_comparison(command, env=env))
            result.check_returncode()
            commands = [command]
            if name == "jose":
                # Only the local Node verifier receives the ephemeral fixtures.
                result = verify_jose(result.stdout, env)
                commands.append(NODE)
            controls[name] = {"commands": commands, "observed": transcript(name, result.stdout)}
    if peers.checkout() != checkout or peers.environment() != environment:
        raise peers.EvidenceError("checkout or environment changed during comparison")
    return {"schema": "gnap-project-controls/1", "revision": checkout, "environment": environment,
            "owner": "davlgd/gnap", "controls": controls,
            "unverified": {name: hashlib.sha256(fixture(name)).hexdigest() for name in PROFILES}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--fixture", choices=PROFILES)
    mode.add_argument("--expected", choices=PROFILES)
    args = parser.parse_args()
    if args.fixture:
        sys.stdout.buffer.write(fixture(args.fixture))
    elif args.expected:
        print(json.dumps(PROFILES[args.expected].expected, indent=2))
    else:
        print(json.dumps(run(), indent=2))


if __name__ == "__main__":
    peers.install_exit_handlers()
    try:
        main()
    except peers.EvidenceError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError):
        sys.exit("Local comparison failed or unavailable")
