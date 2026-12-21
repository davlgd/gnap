"""Check an offline comparison against a reviewed plan and a separate local matrix."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import peer_evidence as peers, peer_matrix as local
from tools.peer_profiles import PROFILES, fixture as recipe

PROJECT = "github.com/davlgd/gnap"
PROJECT_ROLES = {pair for suite in peers.SUITES.values() for pair in suite.roles.items()}
PROJECT_ROLES.update((p.sender, p.implementation) for p in PROFILES.values())
PROJECT_NAMES = {PureWindowsPath(name).name.casefold() for _, name in PROJECT_ROLES}
PROJECT_NAMES.update({"identity_peer", "resource_servers", "jose_peer", "policy_peer",
                      "grant_peer", "proof_compare", "sunet.py", "discovery_peer",
                      "gnap-discovery-router", "bytes_peer", "bytes", "biscuit",
                      "interaction_peer", "interaction.py"})
HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
REPOSITORY = re.compile(rf"{HOST_LABEL}(?:\.{HOST_LABEL})*/[a-z0-9][a-z0-9_-]*/[a-z0-9][a-z0-9._-]*")
STATUSES = ("missing", "unavailable", "unsupported", "mismatched", "observed")


def require(ok, reason):
    if not ok:
        raise peers.EvidenceError(reason)


def text(value):
    return isinstance(value, str) and value.strip() != "" and value.isprintable()


def strings(value):
    return (isinstance(value, dict) and value
            and all(text(k) and text(v) for k, v in value.items()))


def fields(value, keys, label):
    require(isinstance(value, dict) and value.keys() == set(keys), f"unexpected fields in {label}")


def revision(value):
    return text(value) and value.strip("0") and re.fullmatch("[a-f0-9]{40}(?:[a-f0-9]{24})?", value)


def check_roles(roles, direction, checkout):
    require(isinstance(direction, list) and len(direction) == 2
            and all(text(role) and re.fullmatch("[a-z][a-z0-9-]*", role) for role in direction)
            and direction[0] != direction[1], "expected two distinct ordered roles")
    fields(roles, direction, "roles")
    local_count = 0
    for role, peer in roles.items():
        fields(peer, ("owner", "repository", "implementation", "revision"), "peer")
        require(strings(peer) and revision(peer["revision"]), "invalid peer or revision")
        source, name = peer["repository"], peer["implementation"]
        require(REPOSITORY.fullmatch(source)
                and peer["owner"] == source.split("/")[1], "repository and owner disagree")
        if source == PROJECT:
            require((role, name) in PROJECT_ROLES and peer["revision"] == checkout,
                    "unknown project role or revision")
            local_count += 1
        else:
            # Compare both path separators regardless of the verifier's platform.
            basename = PureWindowsPath(name.strip()).name.strip(" .").casefold()
            require(peer["owner"] != PROJECT.split("/")[1] and peer["revision"] != checkout,
                    "project peer cannot serve as independent evidence")
            require(basename, "empty implementation basename")
            require(basename not in PROJECT_NAMES,
                    "implementation basename collides with a project peer name")
    require(local_count == 1, "expected one project peer and one independent peer")


def check_plan(plan, fixture, checkout, required_profile=None):
    fields(plan, ("schema", "run", "expected"), "plan")
    require(plan["schema"] == "gnap-peer-plan/1" and strings(plan["expected"]),
            "expected a versioned plan with named cases")
    run = plan["run"]
    fields(run, ("direction", "roles", "profile", "fixture", "environment", "commands"), "run")
    check_roles(run["roles"], run["direction"], checkout)
    env = run["environment"]
    require(text(run["profile"]) and strings(env) and "os" in env, "missing profile or environment")
    require(revision(env.get("adapter_revision")), "missing or invalid adapter revision")
    require(REPOSITORY.fullmatch(env.get("adapter_repository", "")), "missing or invalid adapter repository")
    name = run["profile"]
    if required_profile is not None:
        require(required_profile in PROFILES and name == required_profile, "wrong required profile")
    if name in PROFILES:
        profile = PROFILES[name]
        require(run["direction"] == [profile.sender, profile.receiver], "wrong profile direction")
        sender = run["roles"][profile.sender]
        require(sender["repository"] == PROJECT and sender["implementation"] == profile.implementation,
                "wrong project sender")
        require(plan["expected"] == profile.expected, "profile cases or criteria changed")
        require(fixture == recipe(name), "different profile recipe")
    commands = run["commands"]
    require(isinstance(commands, list) and commands
            and all(isinstance(argv, list) and argv and all(map(text, argv)) for argv in commands),
            "expected command argument lists")
    inputs = run["fixture"]
    fields(inputs, ("kind", "origin", "revision", "license", "sha256"), "fixture")
    require(strings(inputs) and inputs["kind"] == "synthetic" and revision(inputs["revision"]),
            "invalid synthetic fixture provenance")
    require(fixture and inputs["sha256"] == hashlib.sha256(fixture).hexdigest(),
            "empty or different fixture")


def classify(row, expected):
    fields(row, ("status", "actual", "difference"), "outcome")
    status = row["status"]
    require(status in STATUSES, "unknown outcome")
    if status in ("observed", "mismatched"):
        require(text(row["actual"]) and (row["actual"] == expected) == (status == "observed"),
                "outcome disagrees with observation")
    else:
        require(row["actual"] is None, "unexpected observation")
    require(row["difference"] is None if status == "observed" else text(row["difference"]),
            "inconsistent difference")
    return status


def decode(raw, label):
    try:
        return json.loads(raw, object_pairs_hook=peers.unique_fields)
    except peers.EvidenceError as error:
        raise peers.EvidenceError(f"duplicate field in {label}") from error
    except (ValueError, RecursionError) as error:
        raise peers.EvidenceError(f"Invalid JSON or encoding in {label}") from error


def verify(plan_bytes, pin, fixture, report, matrix, checkout, env, required_profile=None):
    complete = local.verify(matrix, checkout, env)
    require(hashlib.sha256(plan_bytes).hexdigest() == pin, "plan differs from reviewed digest")
    plan = decode(plan_bytes, "plan")
    check_plan(plan, fixture, checkout, required_profile)
    fields(report, ("schema", "plan_sha256", "run", "outcomes"), "comparison")
    require(report["schema"] == "gnap-peer-comparison/1" and report["plan_sha256"] == pin,
            "wrong comparison schema or plan digest")
    require(report["run"] == plan["run"], "run differs from reviewed plan")
    outcomes = report["outcomes"]
    require(isinstance(outcomes, dict) and outcomes.keys() <= plan["expected"].keys(),
            "unexpected case")
    counts = Counter(classify(outcomes[key], expected) if key in outcomes else "missing"
                     for key, expected in plan["expected"].items())
    return complete, counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-profile", choices=PROFILES, help="require this exact direction and coverage")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--sha256", required=True, type=str.lower, help="reviewed plan digest from a trusted source")
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--matrix", type=Path, required=True)
    args = parser.parse_args()
    checkout, env = peers.checkout(), peers.environment()
    report = decode(sys.stdin.buffer.read(), "comparison")
    matrix = decode(args.matrix.read_bytes(), "matrix")
    complete, counts = verify(args.plan.read_bytes(), args.sha256, args.fixture.read_bytes(),
                              report, matrix, checkout, env, args.require_profile)
    require(peers.checkout() == checkout and peers.environment() == env,
            "checkout or environment changed during verification")
    print("Local matrix:", "complete" if complete else "incomplete", file=sys.stderr)
    print("Comparison:", *(f"{key}={counts[key]}" for key in STATUSES), file=sys.stderr)
    print("The record cannot authenticate ownership or execution.", file=sys.stderr)
    return 0 if complete and counts.keys() == {"observed"} else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except peers.EvidenceError as error:
        print(error, file=sys.stderr)
    except (ValueError, RecursionError):
        print("Invalid JSON or encoding in comparison inputs", file=sys.stderr)
    except (OSError, subprocess.SubprocessError):
        print("Unable to read comparison inputs or checkout", file=sys.stderr)
    sys.exit(2)
