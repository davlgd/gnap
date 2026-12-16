"""Repeat the locked Biscuit example and compare the optimized sample separately."""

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
from tools import measure

EXPECTED = (("first-request", "Ok(())", "allowed"), ("after-revocation", "Err(Denied)", "revoked"))
LINE = re.compile(
    rb"(first-request|after-revocation) (Ok\(\(\)\)|Err\((?:Denied|Profile|Crypto|Unavailable)\)) "
    rb"(allowed|revoked|duplicate|unreached) ([0-9]{1,20})"
)


def example(binary):
    try:
        job = subprocess.run([binary], cwd=measure.ROOT, capture_output=True, timeout=measure.TIMEOUT)
        output, status = job.stdout, job.returncode
    except subprocess.TimeoutExpired as error:
        output, status = error.stdout or b"", "timeout"
    except OSError:
        return {"error": "launch failure"}
    phases = []
    result = {"exit": status, "phases": phases}
    for line in output.splitlines():
        match = LINE.fullmatch(line)
        if not match or len(phases) == len(EXPECTED):
            return {**result, "error": "unexpected output"}
        phase, outcome, decision = (item.decode("ascii") for item in match.groups()[:3])
        phases.append({"phase": phase, "result": outcome, "live": decision, "ns": int(match[4])})
        if (phase, outcome, decision) != EXPECTED[len(phases) - 1]:
            return {**result, "error": "unexpected phase or result"}
    if len(phases) != len(EXPECTED):
        result["error"] = "incomplete example"
    elif status != 0:
        result["error"] = "example failed"
    return result


def build(directory, profile, sample):
    name, kind = ("file_profile", "test") if sample else ("file_access", "example")
    args = ["cargo", "test", "--no-run"] if sample else ["cargo", "build"]
    args.extend(["--locked", "-p", "gnap-biscuit", "--" + kind, name,
                 "--profile", profile, "--message-format=json-render-diagnostics"])
    env = {**os.environ, "CARGO_TARGET_DIR": directory, "CARGO_BUILD_BUILD_DIR": directory}
    source = measure.ROOT / "crates/gnap-biscuit" / (kind + "s") / (name + ".rs")
    matches = []
    for line in measure.command(*args, env=env).splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact" or not item.get("executable"):
            continue
        if item["target"]["name"] != name or item["target"]["kind"] != [kind]:
            continue
        binary = Path(item["executable"]).resolve()
        expected = "3" if profile == "release" else "0"
        if (item["profile"]["opt_level"] != expected or item["profile"]["test"] is not sample
                or Path(item["target"]["src_path"]) != source or not binary.is_relative_to(Path(directory).resolve())):
            raise ValueError("unexpected artifact")
        matches.append(binary)
    if len(matches) != 1:
        raise ValueError("expected one artifact")
    return matches[0]


def unchanged(commit):
    if measure.checkout() != commit:
        raise ValueError("sources changed during the Biscuit run")


def repeat(directory, count, commit):
    ok = True
    for profile, sample in [("dev", False), ("release", False), ("release", True)]:
        label = "sample_biscuit" if sample else "file_access"
        metadata = {"case": label, "profile": profile}
        unchanged(commit)
        try:
            binary = build(directory, profile, sample)
        except (OSError, ValueError, subprocess.CalledProcessError):
            print(json.dumps({**metadata, "error": "build failed"}), flush=True)
            ok = False
            continue
        unchanged(commit)
        for trial in range(1, count + 1):
            result = measure.observe("file_profile", binary) if sample else example(binary)
            print(json.dumps({**metadata, "trial": trial, **result}), flush=True)
            if "error" in result:
                ok = False
    return ok


def main(argv=None):
    measure.install_exit_handlers()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, required=True, help="processes per case and build profile")
    args = parser.parse_args(argv)
    if args.count < 1:
        parser.error("count must be positive")
    commit = measure.checkout()
    print(json.dumps({"commit": commit, **measure.host_metadata(),
                      "build_environment_names": measure.build_settings(),
                      "count": args.count, "rustc": measure.command("rustc", "--version"),
                      "cargo": measure.command("cargo", "--version"),
                      "timeout_seconds": measure.TIMEOUT,
                      "lock_sha256": hashlib.sha256((measure.ROOT / "Cargo.lock").read_bytes()).hexdigest()}),
          flush=True)
    with measure.exits.defer(True), tempfile.TemporaryDirectory(prefix="gnap-biscuit-") as work, \
            measure.exits.defer(False):
        ok = repeat(work, args.count, commit)
    unchanged(commit)
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Biscuit run failed: {error}")
