"""Pin a local direction, replay the reviewed comparison or check its report offline."""

import argparse
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import compare_upstream as original, independent_peers as independent, peer_evidence as peers
from tools import direction_profiles as scope
from tools.independent_peers import require


MODULES = {scope.CLIENT: "twigbush", scope.FILES: "twigbush",
           scope.INTERACTION: "sunet_interaction", scope.TOKEN: "biscuit_bytes"}
RUNTIME = ("os", "arch", "rust", "cargo")
OTHER = "other decision"
SKIPPED = "prerequisite not observed"
UNAVAILABLE = "comparison unavailable"


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def adapter(profile):
    module = import_module("tools." + MODULES[profile])
    require(module.PROFILES.keys() == {name for name in MODULES if MODULES[name] == MODULES[profile]},
            "incomplete adapter inventory")
    return module


def build(profile, revision, spec, versions, local):
    independent.fields(spec, ("sender", "implementation", "receiver", "external", "fixture", "expected",
                              "commands", "bindings", "pending"), "adapter")
    sender, receiver = spec["sender"], spec["receiver"]
    require(isinstance(spec["fixture"], dict) and spec["fixture"], "missing comparison recipe")
    data = encode(spec["fixture"])
    pending = spec["pending"]
    require(isinstance(pending, dict) and pending.keys() == scope.DIRECTIONS[profile].pending
            and (not pending or independent.strings(pending)), "unaccounted pending operations")
    bindings = spec["bindings"]
    require(independent.strings(bindings) and {"service", "upstream_license"} <= bindings.keys()
            and independent.strings(versions) and "receiver_runtime" in versions, "missing receiver bindings")
    environment = {key: local[key] for key in RUNTIME}
    require(independent.strings(environment), "unable to identify local tools")
    environment.update(adapter_revision=revision, adapter_repository=independent.PROJECT)
    environment.update({f"pending.{case}": reason for case, reason in pending.items()})
    for extra in (bindings, versions):
        require(not environment.keys() & extra.keys() and not any(k.startswith("pending.") for k in extra),
                "overlapping environment fields")
        environment.update(extra)
    project = original.participant(independent.PROJECT, spec["implementation"], revision)
    plan = {"schema": "gnap-peer-plan/1", "expected": spec["expected"],
            "run": {"direction": [sender, receiver], "roles": {sender: project, receiver: spec["external"]},
                    "profile": profile, "commands": spec["commands"], "environment": environment,
                    "fixture": {"kind": "synthetic", "origin": independent.PROJECT, "revision": revision,
                                "license": "Apache-2.0", "sha256": original.digest(data)}}}
    independent.check_plan(plan, data, revision)
    scope.check_direction(profile, plan)
    return encode(plan), data


def prepare(profile, revision, root, python):
    module = adapter(profile)
    versions = module.runtime(profile, root=root, python=python)
    return build(profile, revision, module.PROFILES[profile], versions, peers.environment())


def comparison(plan, pin, actual, *, unavailable=False):
    expected = plan["expected"]
    require(isinstance(actual, dict) and actual.keys() <= expected.keys(), "unexpected comparison case")
    require(not unavailable or not actual, "ambiguous comparison failure")
    run = plan["run"]
    pending = scope.DIRECTIONS[run["profile"]].pending
    rows = {}
    for case, label in expected.items():
        value = actual.get(case)
        observed = None
        if unavailable:
            status, reason = "unavailable", UNAVAILABLE
        elif case not in actual:
            status, reason = "missing", "no result"
        elif value == "not evaluated":
            status = "unsupported"
            reason = run["environment"][f"pending.{case}"] if case in pending else SKIPPED
        else:
            require(case not in pending and independent.text(value), "unexpected result for comparison")
            if value == label:
                status, observed, reason = "observed", label, None
            else:
                observed = value if scope.diagnostic(run["profile"], case, value) else OTHER
                status, reason = "mismatched", "different decision"
        row = {"status": status, "actual": observed, "difference": reason}
        independent.classify(row, label)
        rows[case] = row
    scope.check_dependencies(run["profile"], rows)
    return {"schema": "gnap-peer-comparison/1", "plan_sha256": pin, "run": run, "outcomes": rows}


def verify(profile, encoded, pin, data, report, matrix, revision, env):
    complete, counts = independent.verify(encoded, pin, data, report, matrix, revision, env)
    plan = independent.decode(encoded, "plan")
    scope.check_direction(profile, plan)
    outcomes = report["outcomes"]
    require(outcomes.keys() == plan["expected"].keys(), "operation omitted from comparison")
    scope.check_dependencies(profile, outcomes)
    actual = {k: ("not evaluated" if v["status"] == "unsupported" else v["actual"])
              for k, v in outcomes.items() if v["status"] not in ("missing", "unavailable")}
    if profile in MODULES:
        # Only the canonical redacted forms may leave an adapter.
        canonical = comparison(plan, pin, actual, unavailable=bool(counts["unavailable"]))
    else:
        require(not counts["unavailable"] or not actual, "ambiguous comparison failure")
        canonical = original.response(plan, pin, actual, UNAVAILABLE if counts["unavailable"] else None)
    require(report == canonical, "contradictory comparison outcomes")
    return complete, counts


def observe(profile, data, root, python):
    with tempfile.TemporaryDirectory(prefix="gnap-direction-") as target:
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=target,
                   CARGO_BUILD_BUILD_DIR=target, TMPDIR=target, TEMP=target, TMP=target)
        return adapter(profile).observe(profile, data, env, Path(target), root=root, python=python)


def saved(folder):
    return (folder / "plan.json").read_bytes(), (folder / "fixture.json").read_bytes()


def replay(profile, plan, pin, data, root, python):
    try:
        actual = observe(profile, data, root, python)
    except (OSError, subprocess.SubprocessError):
        return comparison(plan, pin, {}, unavailable=True)
    return comparison(plan, pin, actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "run", "verify"))
    parser.add_argument("profile", choices=MODULES)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--python", type=Path)
    parser.add_argument("--sha256", help="previously reviewed plan digest")
    parser.add_argument("--matrix", type=Path, help="local matrix for verification of the report on stdin")
    args = parser.parse_args()
    profile, folder = args.profile, args.directory.resolve()
    require(not folder.is_relative_to(peers.ROOT), "use a directory outside the checkout")
    require((args.action == "plan") == (args.sha256 is None), "pass a digest only for run and verify")
    require((args.action == "verify") == bool(args.matrix), "pass the local matrix only for verification")
    require(bool(args.source) == (profile != scope.TOKEN)
            and bool(args.python) == (profile == scope.INTERACTION), "wrong adapter inputs")
    root = args.source.resolve() if args.source else None
    python = args.python.absolute() if args.python else None
    revision = peers.checkout()
    if args.action != "plan":
        encoded, data = saved(folder)
        require(original.digest(encoded) == args.sha256, "plan differs from reviewed digest")
    prepared = prepare(profile, revision, root, python)
    require(revision == peers.checkout(), "checkout changed while checking the plan")
    if args.action == "plan":
        folder.mkdir()
        (folder / "plan.json").write_bytes(prepared[0])
        (folder / "fixture.json").write_bytes(prepared[1])
        print(original.digest(prepared[0]))
        return 0
    require((encoded, data) == prepared, "plan or recipe differs from checkout, source or tools")
    plan = independent.decode(encoded, "comparison plan")
    if args.action == "run":
        report = replay(profile, plan, args.sha256, data, root, python)
        passed = all(row["status"] == "observed" for row in report["outcomes"].values())
    else:
        env = peers.environment()
        matrix = independent.decode(args.matrix.read_bytes(), "local matrix")
        report = independent.decode(sys.stdin.buffer.read(), "comparison")
        complete, counts = verify(profile, encoded, args.sha256, data, report, matrix, revision, env)
        require(peers.environment() == env, "local tools changed during verification")
        passed = complete and counts.keys() == {"observed"}
    require(prepared == prepare(profile, revision, root, python) == saved(folder)
            and revision == peers.checkout(), "comparison inputs changed")
    if args.action == "run":
        sys.stdout.buffer.write(encode(report))
    else:
        print("Local matrix:", "complete" if complete else "incomplete")
        print("Comparison:", *(f"{key}={counts[key]}" for key in independent.STATUSES))
        print("The record cannot authenticate ownership or execution.")
    return 0 if passed else 1


if __name__ == "__main__":
    peers.install_exit_handlers()
    try:
        sys.exit(main())
    except peers.EvidenceError as error:
        print(error, file=sys.stderr)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError, KeyError, TypeError, IndexError):
        print("Comparison inputs or tools unavailable", file=sys.stderr)
    sys.exit(2)
