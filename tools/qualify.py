"""Check the scope of each reviewed assertion separately from execution."""

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import normative_index as idx, normative_profiles as profiles, normative_review as review
from tools import peer_evidence as peers

ledger = idx.ledger
require = ledger.require
DIRECTORY = "conformance/qualification"
COLUMNS = "occurrence role criterion extent kind reference excerpt assertion reproduce limit"
CRITERIA = ("acceptance", "control")
KINDS = {
    "rust": (),
    "sdk": (".rs",),
    "browser": (".mjs", ".js", ".rs"),
    "application": (".rs", ".mjs", ".js", ".py"),
    "process": (".rs", ".mjs", ".py"),
    "cli": (".rs", ".py", ".mjs"),
    "contract": (".md", ".rs"),
    "independent": (".md", ".json"),
}


def case_source(root, index, decision, row):
    label = row["reference"].removeprefix("case:")
    require(row["kind"] == "rust", f"Rust case {label} requires the rust kind")
    require(label in decision["cases"], f"Rust case {label} is not linked to this role")
    case = index["cases"][label]
    row["test"] = case["test"]
    row["path"] = case["path"]
    row["source_sha256"] = case["test_sha256"]
    if row["reproduce"] == "@case":
        target = "--lib" if case["target"] == "lib" else "--test " + case["target"]
        row["reproduce"] = f'cargo test --locked -p {case["package"]} {target} -- --exact {case["test"]}'
    if row["excerpt"] == "@case":
        row["excerpt"] = case["literal"]
        row["lines"] = case["lines"]
    else:
        # Keep the excerpt inside the named test even if another function contains it.
        row["lines"] = idx.locate(root, dict(case, literal=row["excerpt"]))["lines"]
        require(len(row["lines"]) == 1, f"Ambiguous excerpt in case {label}")


def profile_source(index, row):
    match = re.fullmatch(r"profile:(c[12]):(AS|client)", row["reference"])
    require(match and row["kind"] == "cli" and row["criterion"] == "acceptance",
            "Expected an Appendix C acceptance check")
    command, role = match.groups()
    profile = profiles.observations(index, command)
    require(profile["occurrence"] == row["occurrence"] and role == row["role"],
            "Wrong Appendix C occurrence or role")
    ids = []
    for start in profile["roles"][role].values():
        for decision in start.values():
            ids.extend(decision["features"].values())
            ids.append(decision["decision"]["id"])
    require(row["excerpt"] in ids, "Expected an exact finding ID for this role")
    row["findings"] = ids
    row["source_sha256"] = profile["details_sha256"]


def exact_source(row, name, code, number):
    """Check the scope of exact test selectors without running a command."""
    args = row["reproduce"].split()
    if row["kind"] not in ("sdk", "browser") or (row["kind"] == "sdk" and "--exact" not in args):
        return
    selector = args[args.index("--") + 1:] if "--" in args else []
    require(len(selector) == 2 and selector.count("--exact") == 1, "Expected one exact test name")
    test = selector[1] if selector[0] == "--exact" else selector[0]
    require(re.fullmatch(r"\w+(?:::\w+)*", test), "Invalid exact test name")
    if row["kind"] == "sdk":
        start, end = idx.function_bounds(code, test, row["reference"])
        require(start < number - 1 < end, f"Excerpt outside exact Rust test {test}")
    else:
        # These Playwright scripts are driven by Rust tests, not JS test blocks.
        require(args[:-2] == "cd apps/delegation-demo && cargo test --locked --features browser-tests --".split(),
                "Expected the delegation demo browser test command")
        journeys = {
            "identity::tests::browser::identity_redirect": "identity.mjs",
            "identity::tests::browser::secondary_device_push": "secondary-device.mjs",
        }
        require(test in journeys and name == "apps/delegation-demo/tests/browser/" + journeys[test],
                f"Wrong browser script for exact test {test}")


def file_source(root, row):
    name, _, number = row["reference"].partition("#")
    require("#" not in row["reference"] or re.fullmatch("[1-9][0-9]*", number), "Invalid line number")
    path = ledger.local_path(root, name)
    require(path.relative_to(root.resolve()).as_posix() == name and path.is_file()
            and name.startswith(("apps/", "crates/", "tools/", "docs/", "compatibility/"))
            and path.suffix in KINDS[row["kind"]], f"Unexpected {row['kind']} source {name}")
    contents = path.read_bytes()
    code = contents.decode().splitlines()
    lines = [i for i, line in enumerate(code, 1)
             if row["excerpt"] in line and (not number or str(i) == number)]
    require(len(lines) == 1, f"Missing or ambiguous excerpt in {row['reference']}")
    exact_source(row, name, code, lines[0])
    row.update(path=name, lines=lines, source_sha256=ledger.digest(contents))


def annotate(root, index, decision, record):
    row = record.copy()
    require(row["limit"] != "-", "Missing qualification limit")
    if row["extent"] == "missing":
        require(row["kind"] == "none" and all(row[k] == "-" for k in
                ("reference", "excerpt", "assertion", "reproduce")), "A missing result cannot cite evidence")
        return row
    require(row["extent"] in ("partial", "full") and row["kind"] in KINDS, "Invalid extent or evidence type")
    require("-" not in row.values(), "Incomplete evidence")
    if row["reference"].startswith("case:"):
        case_source(root, index, decision, row)
    else:
        require(row["kind"] != "rust", "A Rust check must cite a linked case")
        require("@case" not in row.values(), "Only a linked Rust case may use @case")
        if row["reference"].startswith("profile:"):
            profile_source(index, row)
        else:
            if row["kind"] == "sdk":
                require(row["reference"].startswith("crates/"), "Expected an SDK source under crates/")
            file_source(root, row)
    return row


def read_slice(root, index, topic, records):
    result = {}
    for record in records:
        key, role, criterion = (record[k] for k in ("occurrence", "role", "criterion"))
        occurrence = index["occurrences"].get(key)
        context = f"{topic} {key} {role} {criterion}"
        require(occurrence and occurrence["issue"] == topic and role in occurrence["roles"],
                f"Wrong topic or role for {context}")
        pair = result.setdefault((key, role), {})
        require(criterion in CRITERIA and criterion not in pair, f"Unknown or repeated criterion for {context}")
        try:
            pair[criterion] = annotate(root, index, occurrence["roles"][role], record)
        except ledger.LedgerError as error:
            raise ledger.LedgerError(f"{context}: {error}") from error
    for (key, role), pair in result.items():
        require(set(pair) == set(CRITERIA), f"Missing acceptance or control for {key} {role}")
    return result


def qualification(root, index, topic, check=True):
    directory = root / DIRECTORY
    path = directory / f"{topic}.tsv"
    # A header alone means that this topic awaits review.
    records = [] if path.read_bytes() == COLUMNS.replace(" ", "\t").encode() + b"\n" else idx.table(path, COLUMNS)
    rows = read_slice(root, index, topic, records)
    seal = idx.fingerprint([{"decision": index["occurrences"][key]["roles"][role], **pair}
                            for (key, role), pair in sorted(rows.items())])
    if check:
        require((directory / f"{topic}.sha256").read_bytes() == (seal + "\n").encode(),
                f"Review qualifications and sources for {topic}")
    return rows, seal


def history(root, index, verify):
    inventory = ledger.read_json(root / "conformance/clauses.json")
    states = ledger.decision_states(root, inventory)
    require(states.keys() == index["blocks"].keys(), "Historical ledger block mismatch")
    claims = ledger.read_json(root / "conformance/evidence.json")["claims"]
    blocks = {claim["clause_id"] for claim in claims}
    require(blocks == {key for key, state in states.items() if state["applicability"] == "applicable"},
            "Historical discovery claims differ from applicable blocks")
    if verify:
        ledger.apply_evidence(root, states)
    return {"blocks": len(states), "claimed_blocks": sorted(blocks), "claims": len(claims),
            "receipt_states": dict(Counter(row["evidence"] for row in states.values())) if verify else None}


def build(root, index, revision=None, sdk=None):
    directory = root / DIRECTORY
    for suffix in ("tsv", "sha256"):
        require({p.name for p in directory.glob(f"*.{suffix}")} == {f"{n}.{suffix}" for n in idx.SLICES},
                f"Wrong set of qualification {suffix} files")
    qualified = {}
    for topic in idx.SLICES:
        qualified.update(qualification(root, index, topic)[0])
    rows = []
    for key, occurrence in index["occurrences"].items():
        for role, decision in occurrence["roles"].items():
            pair = qualified.get((key, role), {})
            # A seal covers the rows that remain. Require explicit entries
            # for both criteria even when the reviewer found no evidence.
            if decision["disposition"] == "selected":
                require(set(pair) == set(CRITERIA),
                        f"Missing selected qualification for {occurrence['issue']} {key} {role}")
            item = {"occurrence": key, "role": role, "topic": occurrence["issue"],
                    "strength": occurrence["strength"], "condition": occurrence["condition"],
                    "applicability": decision["disposition"], "source": decision["source"],
                    "limit": decision["limit"], "cases": decision["cases"]}
            for criterion in CRITERIA:
                evidence = pair.get(criterion, {"extent": "missing", "kind": "none",
                                                "limit": "No criterion review recorded."})
                replayed = sdk is not None and evidence.get("reference", "").startswith(("case:", "profile:"))
                item[criterion] = {**evidence, "procedure": decision[criterion],
                                   "execution": "SDK test passed" if replayed else "unobserved"}
            rows.append(item)
    counts = Counter(r["applicability"] for r in rows)
    require(counts == {"selected": 468, "contract": 76, "excluded": 51, "design": 16, "divergence": 9}
            and len(index["guidance"]) == 7, "Unexpected decision or guidance totals")
    return {"schema": "gnap-qualification/1", "revision": revision,
            "scope": "Source review. Execution requires separate evidence. No conformance verdict.",
            "index_sha256": idx.fingerprint(index), "sdk_sha256": sdk, "decisions": rows,
            "case_sources": {name: case["path"] for name, case in index["cases"].items()},
            "guidance": index["guidance"], "historical_ledger": history(root, index, revision is not None),
            "totals": {field: dict(Counter(row[field]["extent"] for row in rows)) for field in CRITERIA}}


def committed(root, report):
    # Check raw bytes, including files with Git index flags that hide changes from status.
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=root)

    revision = report["revision"]
    paths = {idx.BASELINE, "conformance/clauses.json", "conformance/decisions.json",
             "conformance/evidence.json", "conformance/sources.lock.json", "tools/qualify.py",
             "tools/normative_index.py", "tools/normative_profiles.py", "tools/normative_review.py",
             "tools/conformance_ledger.py", "tools/peer_evidence.py", "tools/sdk_evidence.py"}
    paths.update(report["case_sources"].values())
    paths.update(source["path"] for source in ledger.sources(root))
    for directory in (idx.REVIEW, DIRECTORY):
        paths.update(str(p.relative_to(root)) for p in (root / directory).iterdir() if p.is_file()
                     and p.suffix in (".json", ".tsv", ".sha256"))
    for row in report["decisions"]:
        paths.add(row["source"])
        paths.update(row[c]["path"] for c in CRITERIA if "path" in row[c])
    claims = ledger.read_json(root / "conformance/evidence.json")["claims"]
    for name in {claim["run"] for claim in claims}:
        receipt = ledger.read_json(root / name)
        paths.add(name)
        paths.update(receipt["source_files"])
        if "observation" in receipt:
            paths.add(receipt["observation"]["capture_path"])
    tree = git("ls-tree", "-r", "-z", revision, "--", *sorted(paths))
    found = {name for name, _, _ in peers.checked_files(root, tree, label="qualification input")}
    require(paths == found, f"Missing committed qualification inputs: {sorted(paths - found)}")
    require(git("rev-parse", "HEAD").decode().strip() == revision, "Revision changed during qualification")


def report(root, path):
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    sdk = None
    if path:
        index, inputs = review.snapshot(root)
        require(inputs["revision"] == revision, "Wrong SDK revision")
        raw = path.read_bytes()
        review.verify(index, inputs, review.environment(root), raw)
        sdk = ledger.digest(raw)
    else:
        index = idx.checked(root)
    result = build(root, index, revision, sdk)
    committed(root, result)
    return result


def verify(result, raw):
    require(ledger.canonical(result).encode() == raw, "Qualification differs from this revision or evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "seal", "report", "verify"))
    parser.add_argument("topic", type=int, nargs="?", choices=idx.SLICES)
    parser.add_argument("--sdk", type=Path, help="result of normative_review.py run")
    args = parser.parse_args()
    if (args.command == "seal") != (args.topic is not None):
        parser.error("only seal takes a topic number and requires it")
    if args.command in ("check", "seal") and args.sdk:
        parser.error("--sdk requires report or verify")
    root = idx.ROOT
    if args.command == "seal":
        print(qualification(root, idx.checked(root), args.topic, check=False)[1])
    elif args.command == "check":
        result = build(root, idx.checked(root))
        print(f'{len(result["decisions"])} role decisions, {len(result["guidance"])} guidance entries, '
              f'{result["historical_ledger"]["blocks"]} historical blocks. Source review only.')
        for name, counts in result["totals"].items():
            print(name, counts)
    elif args.command == "report":
        sys.stdout.buffer.write(ledger.canonical(report(root, args.sdk)).encode())
    else:
        result = report(root, args.sdk)
        verify(result, sys.stdin.buffer.read())
        print(f'Qualifications match {result["revision"]}. Execution was not authenticated.')


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ledger.LedgerError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
