#!/usr/bin/env python3
"""Compare the vendored IANA CSV records with the two pinned RFC XML documents.

Run python3 -B tools/check_registry.py offline. Compare every column before
the Rust generator projects each registry onto its distinct first-column
values. A later registration needs an explicit source and a review here.
"""

from collections import Counter
import csv
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import conformance_ledger as ledger, fetch_registries, generate_registry

# Values selected by the protocol. All other registries name object members.
ENUMS = {
    "gnap-access-token-flags", "gnap-assertion-formats", "gnap-error-codes",
    "gnap-interaction-finish-methods", "gnap-interaction-start-modes",
    "gnap-key-formats", "gnap-key-proofing-methods", "gnap-rs-facing-error-codes",
    "gnap-token-formats",
}


def one(node, path, source):
    matches = node.findall(path)
    if len(matches) != 1:
        raise ValueError(f"{source}: expected one {path}, found {len(matches)}")
    return matches[0]


def text(element):
    return "".join(element.itertext()).strip()


def filename(section, source):
    title = text(one(section, "name", source))
    return title.lower().replace(" ", "-") + ".csv"


def record(cells, header, sections, references, number, source):
    """Render the final XML cross-references in IANA citation format."""
    if len(cells) != len(header) or header[-1] != "Reference":
        raise ValueError(f"{source}: invalid row for {header!r}")
    targets = [xref.get("target") for xref in cells[-1].findall("xref")]
    if not targets or not all(targets):
        raise ValueError(f"{source}: missing reference target")
    if len(targets) == 1 and targets[0] in references:
        # RFC 9767 Table 1 cites other documents (e.g. RFC7519, shown as JWT).
        citation = targets[0]
    else:
        if any(target not in sections for target in targets):
            raise ValueError(f"{source}: unresolved section in {targets!r}")
        label = "Section" if len(targets) == 1 else "Sections"
        citation = f"RFC{number}, {label} " + " and ".join(sections[t] for t in targets)
    return tuple(text(cell) for cell in cells[:-1]) + (f"[{citation}]",)


def registries(root):
    """Map each complete, distinct record to its XML source, including §5.2."""
    expected = {}
    # RFC 9767 §5 says five. Its §§5.3–5.9 establish seven registries.
    for item in ledger.sources(root):
        number = item["rfc"]
        chapter, count = {"9635": (10, 16), "9767": (5, 7)}[number]
        data = ledger.local_path(root, item["path"]).read_bytes()
        ledger.require(ledger.digest(data) == item["sha256"], f"Source hash mismatch: {item['path']}")
        doc = ET.fromstring(data)
        ledger.require(doc.tag == "rfc" and doc.get("number") == number, f"Expected RFC {number}")
        references = {ref.get("anchor") for ref in doc.findall(".//reference[@anchor]")}
        sections = {s.get("anchor"): ledger.section_label(s)
                    for s in doc.findall(".//section[@anchor][@pn]")}
        for index in range(1, count + 1):
            section = f"{chapter}.{index + 2}"
            source = f"RFC {number} §{section}.2 Table {index}"
            parent = one(doc, f".//section[@pn='section-{section}']", source)
            name = filename(parent, source)
            table = one(parent, f"section[@pn='section-{section}.2']/table", source)
            if table.get("pn") != f"table-{index}" or name in expected:
                raise ValueError(f"{source}: unexpected table or duplicate registry {name}")
            header = tuple(text(cell) for cell in one(table, "thead/tr", source))
            rows = {}
            for row in one(table, "tbody", source).findall("tr"):
                entry = record(row, header, sections, references, number, source)
                if entry in rows:
                    raise ValueError(f"{source}: duplicate record {entry!r}")
                rows[entry] = source
            if not rows:
                raise ValueError(f"{source}: empty registry {name}")
            expected[name] = header, rows

        if number == "9767":
            # One registration in an existing registry, expressed as a definition list.
            source = "RFC 9767 §5.2"
            addition = one(doc, ".//section[@pn='section-5.2']", source)
            name = filename(addition, source)
            if name != "gnap-grant-request-parameters.csv" or name not in expected:
                raise ValueError(f"{source}: expected the RFC 9635 grant request registry")
            header, rows = expected[name]
            fields = one(addition, "dl", source)
            if tuple(text(term) for term in fields.findall("dt")) != tuple(h + ":" for h in header):
                raise ValueError(f"{source}: expected fields {header!r}")
            entry = record(fields.findall("dd"), header, sections, references, number, source)
            if entry in rows:
                raise ValueError(f"{source}: duplicate record {entry!r}")
            rows[entry] = source
    return expected


def reference(value):
    """Recognize only the two published IANA renderings of each citation."""
    if value == "[RFC 9635, Section 2.1.1, 3.2.1]":
        return "[RFC9635, Sections 2.1.1 and 3.2.1]"
    if value.startswith("[RFC ") and "Sections" not in value:
        return "[RFC" + value[5:]
    return value


def inventory(source, actual, expected):
    counts = Counter(list(actual))
    duplicates = sorted(name for name, count in counts.items() if count > 1)
    if counts.keys() != expected or duplicates:
        raise ValueError(f"{source}: missing {sorted(expected - counts.keys())}, "
                         f"unexpected {sorted(counts.keys() - expected)}, duplicates {duplicates}")


def projection(expected):
    stems = {name.removesuffix(".csv") for name in expected}
    values = generate_registry.VALUE_REGISTRIES
    fields = generate_registry.FIELD_REGISTRIES
    inventory("fetch_registries.REGISTRIES", fetch_registries.REGISTRIES, stems)
    inventory("generate_registry enums", values, stems & ENUMS)
    inventory("generate_registry field names", fields, stems - ENUMS)
    symbols = {}
    for stem, (symbol, _) in (values | fields).items():
        if symbol in symbols:
            raise ValueError(f"Rust identifier {symbol} shared by {stem} and {symbols[symbol]}")
        symbols[symbol] = stem


def variants(stem, names):
    seen = {"Unregistered": "fallback", "REGISTERED": "constant"}
    for name in names:
        variant = generate_registry.variant(name)
        # The generator capitalizes the first letter. Self is still reserved.
        if not variant.isidentifier() or variant == "Self":
            raise ValueError(f"{stem}: {name!r} maps to invalid variant {variant!r}")
        if variant in seen:
            raise ValueError(f"{stem}: {name!r} maps to {variant}, already used by {seen[variant]!r}")
        seen[variant] = name


def check_records(path, header, rows):
    name = path.name
    # Order varies (unknown_user and unknown_interaction). Consume each
    # row once so duplicate names with distinct types remain significant.
    missing = rows.copy()
    names = {}
    differences = []
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        observed = tuple(next(reader, []))
        if observed != header:
            raise ValueError(f"1: expected header {header!r}, found {observed!r}")
        for row in reader:
            if row:
                names[row[0]] = None
            entry = (*row[:-1], reference(row[-1])) if row else ()
            if missing.pop(entry, None) is None:
                differences.append(f"{reader.line_num}: unexpected {tuple(row)!r}")
    for entry, source in missing.items():
        differences.append(f"missing {entry!r} from {source}")
    if differences:
        raise ValueError("\n".join(differences))
    stem = name.removesuffix(".csv")
    if generate_registry.entries(stem) != list(names):
        raise ValueError("generator must preserve distinct names in CSV order")
    if stem in ENUMS:
        variants(stem, names)


def check():
    expected = registries(ROOT)
    projection(expected)
    directory = ROOT / "registries"
    inventory(directory, {path.name for path in directory.glob("*.csv")}, expected.keys())

    differences = []
    total = 0
    for name, (header, rows) in expected.items():
        try:
            check_records(directory / name, header, rows)
        except (OSError, ValueError, csv.Error) as error:
            differences.extend(f"{name}:{message}" for message in str(error).splitlines())
        total += len(rows)
    if differences:
        raise ValueError("\n".join(differences))
    return len(expected), total


def main():
    try:
        count, total = check()
    except (OSError, ValueError, ET.ParseError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"Checked {count} IANA registries ({total} rows) against RFC 9635 and RFC 9767 XML")
    return 0


if __name__ == "__main__":
    sys.exit(main())
