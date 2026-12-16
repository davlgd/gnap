"""Measure checked local SDK fixtures. Emit only counts, sizes and timing metadata."""

from concurrent.futures import ThreadPoolExecutor
import argparse
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.peer_evidence import EvidenceError, checkout as peer_checkout, exits, install_exit_handlers, run_process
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


def command(*args, env=None):
    job = run_process(args, cwd=ROOT, env=env, encoding="utf-8", timeout=None)
    job.check_returncode()
    return job.stdout.strip()


def build(directory):
    env = {**os.environ, "CARGO_TARGET_DIR": directory, "CARGO_BUILD_BUILD_DIR": directory}
    args = ["cargo", "test", "--release", "--locked", "--no-run", "--message-format=json-render-diagnostics"]
    for package in ("gnap-rs", "gnap-as", "gnap-biscuit", "gnap-crypto"):
        args.extend(["-p", package])
    for name in CASES:
        args.extend(["--test", name])
    binaries = {}
    for line in command(*args, env=env).splitlines():
        item = json.loads(line)
        if item["reason"] != "compiler-artifact" or not item.get("executable"):
            continue
        name = item["target"]["name"]
        if item["target"]["kind"] == ["test"] and name in CASES:
            package = {"authorize": "rs", "file_profile": "biscuit", "verify_request": "crypto"}.get(name, "as")
            expected = ROOT / "crates" / f"gnap-{package}" / "tests" / f"{name}.rs"
            if (Path(item["target"]["src_path"]) != expected
                    or not Path(item["executable"]).resolve().is_relative_to(Path(directory).resolve())
                    or item["profile"]["opt_level"] != "3" or not item["profile"]["test"]):
                raise ValueError(f"unexpected test artifact for {name}")
            if name in binaries:
                raise ValueError(f"duplicate test binary for {name}")
            binaries[name] = item["executable"]
    if binaries.keys() != CASES.keys():
        raise ValueError("incomplete test build")
    return binaries


def parse(case, output):
    test, names = CASES[case]
    lines = output.splitlines()
    tests = [line for line in lines if line.startswith("test ") and not line.startswith("test result:")]
    summaries = [line for line in lines if line.startswith("test result:")]
    if (tests != [f"test {test} ... ok"] or len(summaries) != 1
            or not summaries[0].startswith("test result: ok. 1 passed; 0 failed; 0 ignored;")):
        raise ValueError("test was not executed exactly once")
    rows = [line.split() for line in lines if line.startswith("sample ")]
    if any(len(row) != 4 for row in rows) or tuple(row[1] for row in rows) != names:
        raise ValueError("missing, duplicate or unexpected sample")
    result = {}
    for _, name, size, elapsed in rows:
        if not all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (size, elapsed)):
            raise ValueError("invalid input size or duration")
        result[name] = {"bytes": int(size), "ns": int(elapsed)}
    cleanup = [line for line in lines if line.startswith("cleanup ")]
    tokens = [line for line in lines if line.startswith("token ")]
    if cleanup != (["cleanup 8 64 0 64 65 2"] if case == "storage" else []):
        raise ValueError("unexpected cleanup observation")
    if cleanup:
        counts = list(map(int, cleanup[0].split()[1:]))
        result["cleanup"] = {"cycles": counts[0], "grants": counts[1:3], "nonces": counts[3:]}
    if len(tokens) != int(case == "file_profile"):
        raise ValueError("unexpected token count")
    if tokens:
        match = re.fullmatch(r"token 2 ([1-9][0-9]{0,19})", tokens[0])
        if not match:
            raise ValueError("invalid token size")
        result["biscuit"].update(blocks=2, decoded_bytes=int(match[1]))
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
    except subprocess.CalledProcessError as error:
        return {"error": "test failure", "exit": error.returncode}
    except OSError as error:
        return {"error": "launch failure", "errno": error.errno}
    except UnicodeError:
        return {"error": "invalid output", "reason": "invalid text"}
    except ValueError as error:
        return {"error": "invalid output", "reason": str(error)}


def distribution(values):
    if not values or any(type(v) is not int or v <= 0 for v in values):
        raise ValueError("empty or invalid sample")
    ordered = sorted(values)
    result = {"count": len(ordered), "min": ordered[0], "max": ordered[-1]}
    for p in (50, 95, 99):
        result[f"p{p}"] = ordered[math.ceil(p * len(ordered) / 100) - 1]
    return result


def batch(case, binary, workers, limit_ns=None):
    names = CASES[case][1]
    result = {"workers": workers, "warmup": [], "samples": [], "failures": []}
    sizes = {}
    with ThreadPoolExecutor(max_workers=workers) as pool, exits.defer(False):
        for phase, count in (("warmup", WARMUP), ("samples", SAMPLES)):
            for _ in range(count):
                # Launch at most one wave before deciding whether to continue.
                jobs = [pool.submit(observe, case, binary) for _ in range(workers)]
                for job in jobs:
                    row = job.result()
                    result[phase].append(row)
                    if "error" in row:
                        result["failures"].append(row["error"])
                        continue
                    for name in names:
                        size = (row[name]["bytes"], row[name].get("decoded_bytes"))
                        if sizes.setdefault(name, size) != size:
                            result["failures"].append(f"{name}: inconsistent input sizes")
                if result["failures"]:
                    return result
    try:
        result["latency_ns"] = {
            name: distribution([row[name]["ns"] for row in result["samples"]])
            for name in names
        }
        if limit_ns is not None and any(stats["p95"] > limit_ns for stats in result["latency_ns"].values()):
            result["failures"].append("p95 exceeds limit")
    except ValueError as error:
        result["failures"].append(str(error))
    return result


def compare_biscuit_sizes(runs):
    # Each complete batch already agrees with its own first observation.
    reference = None
    for label in ("file_profile", "repeat", "parallel"):
        run = runs[label]
        if "latency_ns" not in run:
            continue
        sample = run["samples"][0]["biscuit"]
        sizes = sample["bytes"], sample["decoded_bytes"]
        if reference is None:
            reference = sizes
        elif sizes != reference:
            run["failures"].append("biscuit: input sizes differ across batches")


def build_settings():
    overridden = {"CARGO_TARGET_DIR", "CARGO_BUILD_BUILD_DIR"}
    names = {"RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_INCREMENTAL", "RUSTC",
             "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"}
    return sorted(key for key in os.environ if key not in overridden and (
        key in names or key.startswith(("CARGO_BUILD_", "CARGO_PROFILE_", "CARGO_TARGET_"))
    ))


def checkout():
    try:
        return peer_checkout()
    except EvidenceError as error:
        raise ValueError("commit the sources and remove local build overrides before measuring") from error


def host_metadata():
    cpu = platform.processor()
    if sys.platform == "darwin":
        try:
            cpu = command("sysctl", "-n", "machdep.cpu.brand_string")
        except (OSError, subprocess.SubprocessError):
            cpu = platform.machine()
    return {
        "platform": [platform.system(), platform.release(), platform.machine()],
        "cpu": cpu or platform.machine() or "unknown",
        "logical_cpus": os.cpu_count(),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--biscuit-p95-us", type=int, help="optional local p95 limit in microseconds")
    args = parser.parse_args(argv)
    if args.biscuit_p95_us is not None and args.biscuit_p95_us <= 0:
        parser.error("the p95 limit must be positive")
    limit = args.biscuit_p95_us * 1000 if args.biscuit_p95_us else None
    sha = checkout()
    report = {
        **host_metadata(),
        "commit": sha, "rustc": command("rustc", "--version"),
        "cargo": command("cargo", "--version"), "profile": "release",
        "build_environment_names": build_settings(), "biscuit_p95_ns": limit,
        "timeout_seconds": TIMEOUT,
    }
    with exits.defer(True), tempfile.TemporaryDirectory(prefix="gnap-workload-") as directory:
        binaries = build(directory)
        runs = {case: batch(case, binaries[case], 1, limit if case == "file_profile" else None)
                for case in CASES}
        for label, workers in [("repeat", 1), ("parallel", 2)]:
            runs[label] = batch("file_profile", binaries["file_profile"], workers, limit)
    try:
        unchanged = peer_checkout() == sha
    except EvidenceError:
        unchanged = False
    if not unchanged:
        raise ValueError("sources changed during the run")
    compare_biscuit_sizes(runs)
    report["runs"] = runs
    report["ok"] = not any(run["failures"] for run in runs.values())
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["ok"] else 1


def cli():
    install_exit_handlers()
    try:
        return main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Measurement failed: {error}")


if __name__ == "__main__":
    sys.exit(cli())
