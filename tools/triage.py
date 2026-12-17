"""Follow each incomplete criterion from v0.11.0 through the current source review."""

import argparse
from collections import Counter
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import normative_index as idx, peer_evidence as peers, qualify
from tools.conformance_ledger import canonical, require

BASE = "5f395693d1d7677179e6225d1e51c1b61fa11a72"
# Frozen projections of qualify.py report at BASE. Never refresh from the current checkout.
INVENTORY = "7d1396fb22f99eaf7ead25e4f19c1bf0de84d1c90ac2895059ab34c687fd4984"
INCOMPLETE = "bf583f0764cd920b532942af453df07a1b53a04d02a223b00b8d1811ad1ca9b3"
TABLE = "conformance/triage/criteria.tsv"
COLUMNS = "key strength criterion baseline current owner disposition observation"
OWNERS = {"evidence": ("sdk", "application"), "comparison": ("reviewer",),
          "deployment": ("integrator",), "defect": ("sdk", "application")}


def followup(row):
    """The owner is responsible for the next observation, independently of the protocol role."""
    name = f"{row['key']} {row['criterion']}"
    disposition = row["disposition"]
    if row["current"] == "full":
        require((disposition, row["owner"], row["observation"]) == ("closed", "-", "-"),
                f"Expected closure for {name}")
        return {"disposition": disposition}
    require(row["owner"] in OWNERS.get(disposition, ()), f"Invalid disposition or owner for {name}")
    require(row["observation"].strip() not in ("", "-"), f"Missing observation for {name}")
    priority = {"obligation": "high", "recommendation": "normal", "option": "optional"}[row["strength"]]
    if row["strength"] == "obligation" and (row["current"] == "missing" or disposition == "defect"):
        priority = "hold"
    return {"priority": priority, "owner": row["owner"], "disposition": disposition,
            "observation": row["observation"]}


def build(review, records):
    decisions = review["decisions"]
    inventory = sorted([r[k] for k in ("occurrence", "role", "topic", "strength", "condition", "applicability")]
                       for r in decisions)
    require(idx.fingerprint([inventory, review["guidance"]]) == INVENTORY,
            "Role inventory or guidance differs from v0.11.0")
    tracked = {}
    for row in records:
        pair = tracked.setdefault(row["key"], {})
        criterion = row["criterion"]
        require(criterion not in pair, f"Repeated criterion for {row['key']} {criterion}")
        pair[criterion] = row
    initial = sorted([key, row["strength"], criterion, row["baseline"]]
                     for key, pair in tracked.items() for criterion, row in pair.items())
    require(idx.fingerprint(initial) == INCOMPLETE, "Incomplete criteria differ from v0.11.0")

    rows, holds = [], []
    for decision in decisions:
        if decision["applicability"] != "selected":
            continue
        key = f"{decision['occurrence']}@{decision['role']}"
        pair = tracked.get(key, {})
        item = {field: decision[field] for field in ("topic", "strength", "condition", "source", "limit")}
        item["key"] = key
        for criterion in qualify.CRITERIA:
            evidence = decision[criterion]
            action = pair.get(criterion)
            details = {"baseline": "full", "disposition": "closed"}
            if action:
                require(action["current"] == evidence["extent"], f"Stale extent for {key} {criterion}")
                details = {"baseline": action["baseline"], **followup(action)}
                if details.get("priority") == "hold":
                    holds.append(f"{key} {criterion}")
            else:
                require(evidence["extent"] == "full", f"Previously full criterion changed for {key} {criterion}")
            # Keep the procedure, observed assertion and limit together. Execution belongs to the replay.
            item[criterion] = {**{k: v for k, v in evidence.items() if k != "execution"}, **details}
        if pair:
            gap = any(row["baseline"] == "missing" for row in pair.values())
            item["group"] = "gap" if gap else "obligation" if item["strength"] == "obligation" else "other"
            extents = {item[c]["extent"] for c in qualify.CRITERIA}
            item["current"] = "missing" if "missing" in extents else "partial" if "partial" in extents else "full"
            rows.append(item)
    return {"schema": "gnap-triage/1", "baseline": BASE, "revision": review["revision"],
            "scope": "Source review only. No execution or conformance verdict.",
            "roles": dict(Counter(r["applicability"] for r in decisions)), "guidance": len(review["guidance"]),
            "groups": dict(Counter(r["group"] for r in rows)), "decisions": rows, "holds": holds}


def report(root):
    review = qualify.report(root, None)
    paths = {TABLE, "tools/triage.py"}
    tree = subprocess.check_output(["git", "--no-replace-objects", "ls-tree", "-r", "-z",
                                    review["revision"], "--", *sorted(paths)], cwd=root)
    files = {path: data for path, data, _ in peers.checked_files(root, tree, label="triage input")}
    require(paths == files.keys(), "Uncommitted triage input")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip() == review["revision"],
            "Revision changed during triage")
    return build(review, idx.table_rows(TABLE, COLUMNS, files[TABLE].decode()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "report", "verify"))
    args = parser.parse_args()
    result = report(idx.ROOT)
    if args.command == "report":
        sys.stdout.buffer.write(canonical(result).encode())
        return
    if args.command == "verify":
        require(sys.stdin.buffer.read() == canonical(result).encode(), "Triage differs from the reviewed inputs")
    print("Source review at", result["revision"])
    print("0.11.0 group | Pairs | Full now | Partial now | Missing now")
    for group in ("obligation", "gap", "other"):
        current = Counter(r["current"] for r in result["decisions"] if r["group"] == group)
        print(group, result["groups"][group], current["full"], current["partial"], current["missing"], sep=" | ")
    if result["holds"]:
        sys.exit("Hold for mandatory criteria\n" + "\n".join(result["holds"]))


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(str(error))
