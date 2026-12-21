"""Read the fixed review layout. No private record contributes a file name."""

import os
import stat

from tools.conformance_ledger import digest
from tools.operator_records import MAX_RECORD_BYTES, decode, encode
from tools.operator_scope import CASES


class Invalid(ValueError):
    """Fixed diagnostic. Never add a user-provided field, path or exception."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def private(path, root):
    require(not path.is_symlink() and not path.resolve().is_relative_to(root), "use a private path outside the checkout")


def read(path):
    require(stat.S_ISREG(path.lstat().st_mode), "expected a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_RECORD_BYTES + 1)
    require(len(data) <= MAX_RECORD_BYTES, "input too large")
    require(data.strip(), "empty input")
    return data


def write(path, data):
    with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        stream.write(data)


def create(directory, scope, examples):
    require(not directory.exists(), "use a new review directory")
    directory.mkdir(mode=0o700)
    write(directory / "scope.json", encode(scope))
    for group, cases in CASES.items():
        require(examples[group].keys() == set(cases), "incomplete forms")
        folder = directory / group
        folder.mkdir(mode=0o700)
        for case in cases:
            write(folder / (case + ".json"), examples[group][case])


def members(folder, expected):
    require(stat.S_ISDIR(folder.lstat().st_mode), "expected a directory")
    present = set()
    for entry in folder.iterdir():
        require(entry.name in expected, "unexpected file or group")
        present.add(entry.name)
    return present


def collect(directory, scope, sealed):
    """Retain the exact bytes for both the digest and the provider, even if a file changes later."""
    layout = {*CASES, "scope.json"}
    if sealed:
        layout.add("manifest.json")
    require(members(directory, layout) == layout, "missing file or group")
    require(read(directory / "scope.json") == encode(scope), "scope, revision, source or configuration changed")
    raw, seen = {}, set()
    for group, cases in CASES.items():
        folder = directory / group
        files = members(folder, {case + ".json" for case in cases})
        raw[group] = {}
        for case in cases:
            name = case + ".json"
            if name in files:
                data = read(folder / name)
                fingerprint = digest(data)
                require(fingerprint not in seen, "repeated record")
                seen.add(fingerprint)
                raw[group][case] = data
    return raw


def manifest(scope, raw):
    records = {group: {case: digest(raw[group][case]) if case in raw[group] else None for case in cases}
               for group, cases in CASES.items()}
    return {"schema": "gnap-operator-manifest/1", **scope["context"], "scope_sha256": digest(encode(scope)),
            "records": records}


def seal(directory, scope, raw):
    data = encode(manifest(scope, raw))
    write(directory / "manifest.json", data)
    return digest(data)


def check(directory, scope, pin, raw):
    data = read(directory / "manifest.json")
    require(digest(data) == pin, "manifest digest changed")
    try:
        actual = decode(data)
    except ValueError:
        raise Invalid("invalid manifest") from None
    expected = manifest(scope, raw)
    require(actual.keys() == expected.keys() and actual.get("records") is not None, "invalid manifest fields")
    for field in expected.keys() - {"records"}:
        require(actual[field] == expected[field], "manifest context or scope changed")
    declared = actual["records"]
    require(isinstance(declared, dict) and declared.keys() == CASES.keys(), "invalid manifest groups")
    for group, records in expected["records"].items():
        entries = declared[group]
        require(isinstance(entries, dict) and entries.keys() == records.keys(), "invalid manifest cases")
        for case, fingerprint in records.items():
            require(fingerprint is not None or entries[case] is None, f"missing record in {group}/{case}")
            require(entries[case] == fingerprint, f"record changed in {group}/{case}")
