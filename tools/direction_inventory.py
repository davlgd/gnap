"""Pin and exercise six local comparisons with independently maintained receivers."""

import argparse
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import compare_directions as driver, compare_upstream as original
from tools import direction_profiles as scope, independent_peers as independent
from tools import peer_evidence as peers, peer_matrix as local, sunet_interaction
from tools.independent_peers import require
from tools.upstream_source import checked_source

# Each case has a single attribution, including project controls within a comparison.
OPERATIONS = {
    original.GRANT: {
        "grant model": ("grant", "missing-client", "scalar-actions"),
        "grant proof": ("httpsig", "unsigned"),
    },
    original.BISCUIT: {"native file policy": tuple(scope.POLICY)},
    scope.CLIENT: {
        "AS discovery": ("options", "options-query"),
        "local discovery controls": ("extension-control", "endpoint-control"),
    },
    scope.FILES: {
        "resource authorizer discovery": ("discovery", "authorization"),
        "local authorization control": ("reference-discovery", "reference-introspection", "reference-authorization"),
        "introspection": ("introspection",),
        "registration": ("registration",),
        "derivation": ("derivation",),
    },
    scope.INTERACTION: {
        "C.1 request model": ("redirect-identity", "redirect-token"),
        "C.2 request model": ("user_code-identity", "user_code-token", "user_code_uri-identity", "user_code_uri-token"),
        "finish helper": ("rfc9635-default", "rfc9635-sha3-512", "synthetic-default", "synthetic-sha3-512"),
    },
    scope.TOKEN: {
        "Biscuit bytes": tuple(f"{name}-{stage}" for name in scope.POLICIES for stage in ("decode", "verify")),
        "policy on received bytes": tuple(scope.POLICY),
        "file proof": ("possession",),
        "live status": ("live-status",),
        "parent retirement": ("retirement",),
    },
}
OPEN = ("grant issuance", "C.1 redirect and continuation", "C.2 push and continuation",
        "JOSE linked rotation", "Biscuit HTTP request with live status")


def options(profile, args):
    if profile == original.GRANT:
        return args.sunet, args.grant_python
    if profile == scope.INTERACTION:
        return args.sunet, args.interaction_python
    if profile in (scope.CLIENT, scope.FILES):
        return args.router, None
    return None, None


def prepare(profile, revision, args):
    root, python = options(profile, args)
    if profile in driver.MODULES:
        return driver.prepare(profile, revision, root, python)
    versions = original.runtime(profile, python)
    if profile == original.GRANT:
        versions.update(sunet_interaction.environment(python, checked_source(root)))
    data = original.fixture(profile)
    return original.build(profile, revision, versions, data), data


def prepare_all(revision, args):
    require(OPERATIONS.keys() == scope.DIRECTIONS.keys() == {*driver.MODULES, original.GRANT, original.BISCUIT},
            "different comparison inventory")
    prepared = {}
    for profile, groups in OPERATIONS.items():
        raw, data = prepare(profile, revision, args)
        plan = independent.decode(raw, "plan")
        independent.check_plan(plan, data, revision)
        scope.check_direction(profile, plan)
        keys = [key for group in groups.values() for key in group]
        require(all(groups.values()) and len(keys) == len(set(keys)) and set(keys) == plan["expected"].keys(),
                "missing or overlapping operation")
        prepared[profile] = (raw, data)
    return prepared


def short(profile):
    return profile.split("/")[0]


def index(prepared):
    return driver.encode({name: original.digest(raw) for name, (raw, _) in prepared.items()})


def write_plans(folder, prepared):
    folder.mkdir()
    for profile, (raw, data) in prepared.items():
        work = folder / short(profile)
        work.mkdir()
        (work / "plan.json").write_bytes(raw)
        (work / "fixture.json").write_bytes(data)
    (folder / "plans.json").write_bytes(index(prepared))


def check_plans(folder, prepared, pin):
    stored = (folder / "plans.json").read_bytes()
    require(original.digest(stored) == pin and stored == index(prepared), "different inventory or plan digest")
    for profile, pair in prepared.items():
        require(driver.saved(folder / short(profile)) == pair, "plan or synthetic recipe changed")


def replay(profile, pair, revision, args):
    root, python = options(profile, args)
    raw, data = pair
    pin, plan = original.digest(raw), independent.decode(raw, "plan")
    if profile in driver.MODULES:
        return driver.replay(profile, plan, pin, data, root, python)
    try:
        actual = original.execute(profile, data, root, python, revision, original.runtime(profile, python))
    except (OSError, subprocess.SubprocessError):
        return original.response(plan, pin, {}, driver.UNAVAILABLE)
    return original.response(plan, pin, actual)


def inventory(prepared, reports, matrix, revision, env):
    require(prepared.keys() == reports.keys() == OPERATIONS.keys(), "missing or unexpected comparison")
    complete = local.verify(matrix, revision, env)
    rows = {}
    all_observed = complete
    for profile, (raw, data) in prepared.items():
        pin = original.digest(raw)
        report = reports[profile]
        _, counts = driver.verify(profile, raw, pin, data, report, matrix, revision, env)
        receiver = scope.DIRECTIONS[profile].receiver
        operations = {}
        for operation, keys in OPERATIONS[profile].items():
            operations[operation] = {key: report["outcomes"][key]["status"] for key in keys}
        rows[profile] = {"plan_sha256": pin, "receiver": report["run"]["roles"][receiver],
                         "operations": operations, "counts": dict(counts)}
        all_observed &= counts.keys() == {"observed"}
    result = {"schema": "gnap-direction-inventory/1", "revision": revision,
              "index_sha256": original.digest(index(prepared)), "local": matrix["directions"],
              "comparisons": rows, "without_exchange": list(OPEN)}
    return result, all_observed and not OPEN


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "run", "verify"))
    parser.add_argument("directory", type=Path)
    for name in ("sunet", "grant-python", "interaction-python", "router"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--sha256", help="previously reviewed digest of plans.json")
    parser.add_argument("--matrix", type=Path)
    parser.add_argument("--reports", type=Path, help="directory of observations outside the checkout")
    args = parser.parse_args()
    folder = args.directory.resolve()
    require(not folder.is_relative_to(peers.ROOT), "use a directory outside the checkout")
    args.sunet, args.router = args.sunet.resolve(), args.router.resolve()
    args.grant_python, args.interaction_python = args.grant_python.absolute(), args.interaction_python.absolute()
    revision = peers.checkout()
    env = peers.environment()
    prepared = prepare_all(revision, args)
    if args.action == "plan":
        require(not any((args.sha256, args.matrix, args.reports)), "unexpected inputs for plan")
        require(peers.checkout() == revision and env == peers.environment(), "inputs changed while preparing plans")
        write_plans(folder, prepared)
        pin = original.digest(index(prepared))
        check_plans(folder, prepared, pin)
        print(pin)
        return 0
    require(args.sha256 and args.matrix and args.reports, "pass the reviewed digest, local matrix and reports")
    check_plans(folder, prepared, args.sha256)
    raw_matrix = args.matrix.read_bytes()
    matrix = independent.decode(raw_matrix, "local matrix")
    local.verify(matrix, revision, env)
    output = args.reports.resolve()
    require(not output.is_relative_to(peers.ROOT), "write reports outside the checkout")
    paths = {profile: output / (short(profile) + ".json") for profile in prepared}
    if args.action == "run":
        output.mkdir()
        for profile, path in paths.items():
            print("Comparing", profile, file=sys.stderr, flush=True)
            require(revision == peers.checkout() and prepared[profile] == prepare(profile, revision, args),
                    "comparison inputs changed before execution")
            report = replay(profile, prepared[profile], revision, args)
            require(prepared[profile] == prepare(profile, revision, args) and revision == peers.checkout(),
                    "comparison inputs changed during execution")
            with path.open("xb") as stream:
                stream.write(driver.encode(report))
    require(set(output.iterdir()) == set(paths.values()), "different comparison report inventory")
    reports = {key: independent.decode(path.read_bytes(), "comparison") for key, path in paths.items()}
    result, passed = inventory(prepared, reports, matrix, revision, env)
    check_plans(folder, prepared, args.sha256)
    require(args.matrix.read_bytes() == raw_matrix and prepared == prepare_all(revision, args)
            and revision == peers.checkout() and env == peers.environment(), "comparison inputs changed")
    sys.stdout.buffer.write(driver.encode(result))
    print("Records cannot authenticate execution or ownership. Open operations remain unobserved.", file=sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    peers.install_exit_handlers()
    try:
        sys.exit(main())
    except peers.EvidenceError as error:
        print(error, file=sys.stderr)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError, KeyError, TypeError, IndexError):
        print("Unable to check comparison inputs or tools", file=sys.stderr)
    sys.exit(2)
