"""Measure checked local SDK fixtures. Emit only counts, sizes and timing metadata."""

from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# Each harness must report exactly the named observations after checking the result.
CASES = {
    "verify_request": ("sample_proof", ("proof",)),
    "interop": ("sample_callback", ("callback",)),
    "rs": ("sample_grant_and_introspection", ("grant", "introspection")),
    "derivation": ("sample_downstream", ("derivation", "downstream")),
    "authorize": ("sample_read", ("read",)),
    "file_profile": ("sample_biscuit", ("biscuit",)),
    "storage": ("sample_cleanup", ()),
}
WARMUP = 3
SAMPLES = 30
TIMEOUT = 15


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def revision():
    if command("git", "status", "--porcelain", "--untracked-files=no") or command(
        "git", "ls-files", "--others", "--exclude-standard", "--", "crates", "tools", ".cargo"
    ):
        raise ValueError("commit source changes before measurement")
    return command("git", "rev-parse", "HEAD")


def build():
    args = ["cargo", "test", "--release", "--locked", "--no-run", "--message-format=json"]
    for package in ("gnap-rs", "gnap-as", "gnap-biscuit", "gnap-crypto"):
        args.extend(["-p", package])
    for name in CASES:
        args.extend(["--test", name])
    binaries = {}
    for line in command(*args).splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact" or not item.get("executable"):
            continue
        name = item["target"]["name"]
        if item["target"]["kind"] == ["test"] and name in CASES:
            if name in binaries:
                raise ValueError(f"duplicate test binary for {name}")
            binaries[name] = item["executable"]
    if binaries.keys() != CASES.keys():
        raise ValueError("incomplete test build")
    return binaries


def parse(case, output):
    test, names = CASES[case]
    lines = output.splitlines()
    if lines.count(f"test {test} ... ok") != 1 or not re.search(
        r"^test result: ok\. 1 passed; 0 failed; 0 ignored;", output, re.MULTILINE
    ):
        raise ValueError("test was not executed exactly once")
    rows = [line.split() for line in lines if line.startswith("sample ")]
    if any(len(row) != 4 for row in rows) or tuple(row[1] for row in rows) != names:
        raise ValueError("missing, duplicate or unexpected sample")
    result = {}
    for _, name, size, elapsed in rows:
        if min(int(size), int(elapsed)) <= 0:
            raise ValueError("invalid input size or duration")
        result[name] = {"bytes": int(size), "ns": int(elapsed)}
    if case == "storage":
        if lines.count("cleanup 64 0 64 65 2") != 1:
            raise ValueError("missing cleanup observation")
        result["cleanup"] = {"grants": [64, 0], "nonces": [64, 65, 2]}
    if case == "file_profile":
        token = re.findall(r"^token 2 ([1-9][0-9]*)$", output, re.MULTILINE)
        if len(token) != 1:
            raise ValueError("missing token size")
        result["biscuit"].update(blocks=2, decoded_bytes=int(token[0]))
    return result


def observe(case, binary):
    try:
        job = subprocess.run(
            [binary, "--exact", CASES[case][0], "--show-output", "--test-threads=1"],
            cwd=ROOT, text=True, capture_output=True, timeout=TIMEOUT, check=True,
        )
        return parse(case, job.stdout)
    except subprocess.TimeoutExpired:
        return {"error": "process timeout"}
    except subprocess.CalledProcessError:
        return {"error": "test failure"}
    except ValueError:
        return {"error": "invalid output"}


def distribution(values, limit_ns=None):
    if not values or any(type(v) is not int or v <= 0 for v in values):
        raise ValueError("empty or invalid sample")
    ordered = sorted(values)
    result = {"count": len(ordered), "min": ordered[0], "max": ordered[-1]}
    for p in (50, 95, 99):
        result[f"p{p}"] = ordered[math.ceil(p * len(ordered) / 100) - 1]
    if limit_ns is not None and result["p95"] > limit_ns:
        raise ValueError("p95 exceeds limit")
    return result


def batch(case, binary, workers):
    def one(_):
        return observe(case, binary)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        warm = list(pool.map(one, range(WARMUP * workers)))
        samples = list(pool.map(one, range(SAMPLES * workers)))
    failures = [r["error"] for r in warm + samples if "error" in r]
    result = {"workers": workers, "warmup": warm, "samples": samples, "failures": failures}
    if not failures:
        result["latency_ns"] = {
            name: distribution([row[name]["ns"] for row in samples])
            for name in CASES[case][1]
        }
    return result


def main():
    sha = revision()
    binaries = build()
    cpu = platform.processor()
    if sys.platform == "darwin":
        cpu = command("sysctl", "-n", "machdep.cpu.brand_string")
    report = {
        "commit": sha, "rustc": command("rustc", "--version"),
        "cargo": command("cargo", "--version"), "profile": "release",
        "platform": [platform.system(), platform.release(), platform.machine()],
        "cpu": cpu, "logical_cpus": os.cpu_count(), "timeout_seconds": TIMEOUT,
    }
    runs = {case: batch(case, binary, 1) for case, binary in binaries.items()}
    for label, workers in [("repeat", 1), ("parallel", 2)]:
        runs[label] = batch("file_profile", binaries["file_profile"], workers)
    if revision() != sha:
        raise ValueError("sources changed during the run")
    report["runs"] = runs
    report["ok"] = not any(run["failures"] for run in runs.values())
    print(json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
