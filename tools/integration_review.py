"""Review GNAP integration procedures independently of SDK execution."""

import argparse
from collections import Counter
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_contracts, qualify

idx = qualify.idx
ledger = idx.ledger
require = ledger.require
DIRECTORY = "conformance/integration"
FIELDS = "occurrence role preconditions expected retain selected"


def identity(row):
    return row["occurrence"] + "@" + row["role"]


def contracts(qualified, records):
    decisions = {identity(r): r for r in qualified["decisions"]}
    expected = {key for key, r in decisions.items() if r["applicability"] == "contract"}
    require(Counter(decisions[k]["strength"] for k in expected) ==
            {"obligation": 47, "recommendation": 19, "option": 10}, "Unexpected integration scope")
    result = {}
    for item in records:
        require(all(v.strip() not in ("", "-") for v in item.values()), f"Incomplete contract {identity(item)}")
        key = identity(item)
        require(key in expected and key not in result, f"Unexpected or duplicate contract {key}")
        refs = item["selected"].split(",")
        require(len(set(refs)) == len(refs), f"Duplicate dependency for {key}")
        for ref in refs:
            require(ref in decisions and decisions[ref]["applicability"] == "selected",
                    f"Expected a selected assertion for {key}, got {ref}")
        links = {
            ref: {c: {k: decisions[ref][c][k] for k in ("execution", "extent", "procedure")}
                  for c in qualify.CRITERIA}
            for ref in refs
        }
        result[key] = {**decisions[key], **item, "selected": links}
    require(expected == result.keys(), f"Missing contracts {sorted(expected - result.keys())}")
    return result


def committed_contracts(root, qualified):
    paths = [DIRECTORY + "/contracts.tsv", "tools/integration_review.py"]
    revision = qualified["revision"]
    tree = subprocess.check_output(["git", "--no-replace-objects", "ls-tree", "-r", "-z", revision, "--", *paths],
                                   cwd=root)
    committed = {name: data for name, data, _ in qualify.peers.checked_files(root, tree, label="integration input")}
    require(committed.keys() == set(paths), "Uncommitted integration input")
    # Parse and fingerprint exactly the bytes checked against the Git blob.
    data = committed[paths[0]]
    records = idx.table_rows("contracts.tsv", FIELDS, data.decode("utf-8"))
    return contracts(qualified, records), idx.fingerprint([qualified["index_sha256"], ledger.digest(data)])


def examples():
    # Build these adapters in a separate project. The Cargo harness must
    # actually run each named test, including the control in its body.
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "downstream"
        check_contracts.prepare(path, None)
        for target, source, test in (
            ("client", DIRECTORY + "/client.rs", "the_client_allocates_a_nonce_per_request"),
            ("rs", "crates/gnap-as/tests/rs.rs", "every_request_parameter_is_accounted_for_before_reporting_active"),
            ("authorize", "crates/gnap-rs/tests/authorize.rs",
             "policy_refusal_preserves_the_nonce_and_a_later_replay_is_refused"),
        ):
            shutil.copyfile(idx.ROOT / source, path / "tests" / (target + ".rs"))
            check_contracts.run(path, target, (test,))


def observation(key, entry):
    # The digest identifies a private record. The reviewer must read it.
    ledger.fields(entry, {"outcome", "record_sha256"}, key)
    digest = entry["record_sha256"]
    require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest),
            f"Missing private record digest for {key}")
    outcome = entry["outcome"]
    require(outcome in ("observed", "inactive", "failed"), f"Unknown observation for {key}")
    return outcome


def assess(rows, revision, review, configuration, observations):
    ledger.fields(observations, {"schema", "revision", "review_sha256", "configuration_sha256", "records"},
                  "integration record")
    require(observations["schema"] == "gnap-integrator/1" and observations["revision"] == revision and
            observations["review_sha256"] == review, "Wrong integration review or revision")
    require(observations["configuration_sha256"] == configuration, "Wrong integration configuration")
    records = observations["records"]
    require(isinstance(records, dict) and records.keys() <= rows.keys(), "Unknown integration contract")
    results = {}
    holds = []
    for key, row in rows.items():
        state = observation(key, records[key]) if key in records else "unanswered"
        results[key] = {**row, "deployment": state, "record_sha256": records.get(key, {}).get("record_sha256")}
        if state == "failed" or (state == "unanswered" and row["strength"] == "obligation"):
            holds.append(key)
    return {"schema": "gnap-integration-review/1", "revision": revision, "review_sha256": review,
            "configuration_sha256": configuration, "contracts": results, "hold": sorted(holds),
            "scope": "Operator declarations only. Inspect private records before deciding. No deployment verified."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "examples", "template", "assess"))
    parser.add_argument("--sdk", type=Path, help="result of normative_review.py run")
    parser.add_argument("--configuration", type=Path, help="redacted deployment configuration snapshot")
    parser.add_argument("--records", type=Path, help="private integration record")
    args = parser.parse_args()
    if (args.command == "assess") != bool(args.records) or args.sdk and args.command != "assess":
        parser.error("assess requires --records and alone accepts --sdk")
    if (args.command in ("template", "assess")) != bool(args.configuration):
        parser.error("template and assess require --configuration")
    if args.command == "examples":
        examples()
        return
    root = idx.ROOT
    table = root / DIRECTORY / "contracts.tsv"
    if args.command == "check":
        rows = contracts(qualify.build(root, idx.checked()), idx.table(table, FIELDS))
        print(f"{len(rows)} integration procedures checked. No deployment observations.")
        return
    snapshot = args.configuration.read_bytes()
    require(snapshot.strip(), "Empty configuration")
    configuration = ledger.digest(snapshot)
    qualified = qualify.report(root, args.sdk)
    revision = qualified["revision"]
    rows, review = committed_contracts(root, qualified)
    if args.command == "template":
        print(ledger.canonical({"schema": "gnap-integrator/1", "revision": revision, "review_sha256": review,
                                "configuration_sha256": configuration, "records": {}}), end="")
        return
    result = assess(rows, revision, review, configuration, ledger.read_json(args.records))
    result["sdk_sha256"] = qualified["sdk_sha256"]
    print(ledger.canonical(result), end="")
    if result["hold"]:
        sys.exit("Hold deployment review pending integration evidence")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ledger.LedgerError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
