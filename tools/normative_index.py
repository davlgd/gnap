"""Reconcile GNAP markers, role decisions and exact Rust test locations."""

import argparse
import csv
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import conformance_ledger as ledger

require = ledger.require
ROOT = Path(__file__).resolve().parents[1]
BASELINE = "docs/gnap-audit/matrix.csv"
REVIEW = "conformance/review"
SLICES = {
    142: ("GRANT", "FLAG", "CLIENT", "RIGHTS"),
    143: ("WEB", "NATIVE"),
    144: ("DEVICE", "PUSH", "IDENTITY"),
    145: ("WAIT", "LIFE"),
    146: ("TOKEN", "ROTATE"),
    147: ("KEY", "PROOF", "PARAM", "JOSE"),
    148: ("DISC", "METADATA", "FIRST", "REGISTER", "RS", "DERIVE"),
    149: ("REG",),
}
DECISIONS = ("selected", "contract", "excluded", "design", "divergence")
COLUMNS = "occurrence role disposition source acceptance control limit cases"
CASE_COLUMNS = "id path test literal assertion control limit"


def fingerprint(item):
    return ledger.digest(ledger.canonical(item).encode())


def inventory(root):
    """The audit owns the initial interpretation. The XML owns the words and lists."""
    audit = ledger.local_path(root, BASELINE).read_bytes()
    require(ledger.digest(audit) == "33f9a8af3fbb1d143a2cc7870531a11f83b5865d39534fb073697b2f236ac621",
            "Historical audit changed, reconcile the source revision")
    source = ledger.generate_inventory(root)
    require(source == ledger.read_json(root / "conformance/clauses.json"), "Stale clause inventory")
    groups = {group: issue for issue, names in SLICES.items() for group in names}
    require(len(groups) == sum(map(len, SLICES.values())) == 24, "Duplicate or missing work group")
    markers = {}
    blocks = {}
    for document in source["documents"]:
        for block in document["clauses"]:
            blocks[block["id"]] = block
            for marker in block["occurrences"]:
                key = marker["id"]
                require(key not in markers, f"Duplicate marker {key}")
                markers[key] = (block, marker)
    primary = {}
    for row in csv.DictReader(audit.decode().splitlines(), strict=True):
        key = row["occurrence"]
        require(key in markers and key not in primary, f"Unexpected audit occurrence {key}")
        block, marker = markers[key]
        # The historical audit links Appendix C at the section level.
        link = re.sub(r"#section-appendix\.c(\.[12])?-\d+$", r"#appendix-C\1", block["source_url"])
        require(marker["keyword"] == row["keyword"] and link == row["rfc_url"],
                f"Wrong keyword or block for {key}")
        group = row["work"]
        require(group in groups and row["condition"].strip(), f"Missing owner or condition for {key}")
        primary[key] = {
            "issue": groups[group], "group": group, "block": block["id"], "sentence": row["requirement"],
            "keyword": marker["keyword"], "strength": marker["strength"], "polarity": marker["polarity"],
            "condition": row["condition"], "historical_criterion": row["criterion"],
            "historical_assessment": row["assessment"], "actors": row["role"].split("+"), "roles": {},
        }
    require(len(blocks) == 339 and len(markers) == 611 and markers.keys() == primary.keys(),
            "Incomplete occurrence inventory")
    require(Counter(row["strength"] for row in primary.values()) ==
            {"obligation": 417, "recommendation": 57, "option": 137}, "Unexpected strength totals")
    return primary, blocks


def table(path, columns):
    yield from table_rows(path.name, columns, path.read_text(encoding="utf-8"))


def table_rows(name, columns, text):
    # Rust literals contain unescaped quotes. Each cell occupies one physical line.
    header, *rows = text.splitlines() or [""]
    keys = columns.split()
    require(header.split("\t") == keys and rows, f"Missing records or wrong header in {name}")
    for number, line in enumerate(rows, 2):
        fields = line.split("\t")
        require(len(fields) == len(keys), f"Wrong column count in {name} line {number}")
        record = dict(zip(keys, fields))
        require(all(value.strip() for value in record.values()),
                f"Missing value in {name} line {number}")
        yield record


def locate(root, case):
    """Anchor a review excerpt in a named test. Rust's harness confirms the exact test ID."""
    path, name = case["path"], case["test"]
    match = re.fullmatch(r"crates/(gnap[-a-z]*)/(?:tests/(\w+)\.rs|src/[\w/]+\.rs)", path)
    require(match and re.fullmatch(r"\w+(?:::\w+)*", name), f"Bad test target for {case['id']}")
    code = ledger.local_path(root, path).read_text(encoding="utf-8").splitlines()
    start, end = function_bounds(code, name, case["id"])
    lines = [i + 1 for i in range(start + 1, end) if case["literal"] in code[i]]
    require(lines, f"Stale assertion for {case['id']}")
    return {"package": match[1], "target": match[2] or "lib", "lines": lines,
            "test_sha256": fingerprint(code[start:end + 1])}


def function_bounds(code, name, label):
    """Return the zero-based header and closing brace of the named Rust function."""
    leaf = name.split("::")[-1]
    starts = [i for i, line in enumerate(code) if line.lstrip().startswith(f"fn {leaf}(")]
    require(len(starts) == 1, f"Expected one test function for {label}")
    start = starts[0]
    indent = code[start].split("fn ", 1)[0]
    end = next((i for i in range(start + 1, len(code)) if code[i] == indent + "}"), None)
    require(end is not None, f"Missing end of test for {label}")
    # This is an indentation convention, not a Rust parser. Reject a lone
    # brace inside a multi-line fixture followed by a string terminator.
    following = next((line for line in code[end + 1:] if line.strip()), "")
    item = r"(?:#\[|//|(?:pub(?:\([^)]*\))?\s+)?(?:fn|struct|mod|enum|impl|use|const|type|trait)\b)"
    require(not following or re.match(indent + item, following) or
            (following.strip() == "}" and len(following) < len(indent) + 1),
            f"Ambiguous end of test for {label}")
    return start, end


def attach(root, primary, cases, issue, records, witnesses):
    local = set()
    for case in witnesses:
        label = case["id"]
        require(re.fullmatch(r"[a-z][a-z0-9-]*", label) and label not in cases,
                f"Invalid or duplicate case {label}")
        cases[label] = {**case, **locate(root, case)}
        local.add(label)
    used = set()
    for record in records:
        key, role = record["occurrence"], record["role"]
        require(key in primary and primary[key]["issue"] == issue, f"Wrong review slice for {key}")
        row = primary[key]
        require(role in row["actors"] and role not in row["roles"], f"Wrong or duplicate role for {key}")
        require(record["disposition"] in DECISIONS, f"Undecided applicability for {key}")
        require(ledger.local_path(root, record["source"]).is_file(), f"Missing review source for {key}")
        labels = record["cases"].split(",") if record["cases"] != "-" else []
        require(len(set(labels)) == len(labels) and set(labels) <= local, f"Wrong case links for {key}")
        used.update(labels)
        row["roles"][role] = {**record, "cases": labels}
    require(used == local, f"Unassigned cases in {issue}")
    for key, row in primary.items():
        if row["issue"] == issue:
            require(set(row["actors"]) == row["roles"].keys(), f"Missing role for {key}")


def guidance(root, directory):
    documents = {item["rfc"]: ET.parse(ledger.local_path(root, item["path"]))
                 for item in ledger.sources(root)}
    results = {}
    for entry in table(directory / "guidance.tsv", "anchor role acceptance control limit"):
        key = entry["anchor"]
        match = re.fullmatch(r"rfc(9635|9767):(section-[a-z0-9.-]+)", key)
        require(match and key not in results, f"Bad guidance anchor {key}")
        number, pn = match.groups()
        nodes = documents[number].findall(f".//t[@pn='{pn}']")
        require(len(nodes) == 1 and nodes[0].find(".//bcp14") is None, f"Expected unmarked text at {key}")
        results[key] = {**entry, "text": ledger.text(nodes[0])}
    return results


def summary(primary):
    totals = {}
    for row in primary.values():
        group = totals.setdefault(row["group"], {"markers": 0, "roles": {}})
        group["markers"] += 1
        for role, record in row["roles"].items():
            counts = group["roles"].setdefault(role, dict.fromkeys(DECISIONS, 0))
            counts[record["disposition"]] += 1
    return totals


def build(root=ROOT):
    primary, blocks = inventory(root)
    cases = {}
    directory = root / REVIEW
    expected = {f"{n}{suffix}.tsv" for n in SLICES for suffix in ("", "-cases")}
    expected.add("guidance.tsv")
    require({p.name for p in directory.glob("*.tsv")} == expected, "Unexpected set of review tables")
    for issue in SLICES:
        attach(root, primary, cases, issue, table(directory / f"{issue}.tsv", COLUMNS),
               table(directory / f"{issue}-cases.tsv", CASE_COLUMNS))
    return {"schema": "gnap-review/1", "occurrences": primary, "blocks": blocks, "cases": cases,
            "guidance": guidance(root, directory), "groups": summary(primary)}


def seals(index):
    """Pin each reviewed assignment and the assertion bodies independently of line numbers."""
    result = {"guidance": fingerprint(index["guidance"])}
    for issue in SLICES:
        records = {key: row for key, row in index["occurrences"].items() if row["issue"] == issue}
        ids = {case for row in records.values() for decision in row["roles"].values() for case in decision["cases"]}
        cases = {key: {k: v for k, v in index["cases"][key].items() if k != "lines"} for key in ids}
        blocks = {r["block"]: index["blocks"][r["block"]] for r in records.values()}
        result[str(issue)] = fingerprint([records, cases, blocks])
    return result


def checked(root=ROOT):
    index = build(root)
    reviewed = ledger.read_json(root / REVIEW / "reviewed.json")
    actual = seals(index)
    require(reviewed.keys() == actual.keys(), "Review list differs from the eight slices and guidance")
    for issue in actual:
        require(reviewed[issue] == actual[issue], f"Review {issue} changed, inspect decisions and tests")
    return index


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "index", "fingerprints"])
    args = parser.parse_args()
    if args.command == "fingerprints":
        print(ledger.canonical(seals(build())), end="")
        return
    index = checked()
    if args.command == "index":
        print(ledger.canonical(index), end="")
        return
    roles = [record for row in index["occurrences"].values() for record in row["roles"].values()]
    print(f'{len(index["occurrences"])} occurrences in {len(index["blocks"])} blocks, '
          f'{len(index["groups"])} groups, {len(roles)} role decisions, '
          f'{len(index["cases"])} case labels and {len(index["guidance"])} guidance entries')
    for key, count in sorted(Counter(record["disposition"] for record in roles).items()):
        print(f"{key} {count}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ledger.LedgerError, csv.Error, ET.ParseError) as error:
        sys.exit(str(error))
