"""Check the crate decisions against the SDK imports and declaration owners."""

from collections import Counter
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.check_consumers import ROLES, SHARED, crate
from tools.public_api import CRATES

BASELINE = "c27cb6e6939373f09ba005ffc5bc4a9ee3cd4ab48c8d2a0d35096647f3088b40"
HEADER = "| Crate | Keep in a patch | Outside the contract | Caller | Check |"
# Keep the reviewed consumer paths independent of the guide. Internal modules
# such as core::fmt and std::net can occur alongside the same public symbol.
CALLERS = {
    "gnap": "compatibility/wire.rs",
    "gnap-registry": "compatibility/registry.rs",
    "gnap-types": "compatibility/wire.rs",
    "gnap-core": "compatibility/recovery.rs",
    "gnap-crypto": "apps/delegation-demo/src/lab.rs",
    "gnap-client": "compatibility/calls.rs",
    "gnap-as": "starters/read/src/main.rs",
    "gnap-rs": "compatibility/calls.rs",
    "gnap-subject": "crates/gnap-client/src/session.rs",
    "gnap-biscuit": "apps/biscuit-files/src/resource.rs",
    "gnap-net": "apps/conformance-web/src/probe.rs",
    "gnap-conformance": "crates/gnap-conformance/src/main.rs",
}


def rows(text):
    lines = text.splitlines()
    if lines.count(HEADER) != 1:
        raise ValueError("Expected one crate decision table")
    start = lines.index(HEADER) + 1
    if lines[start:start + 1] != ["| --- | --- | --- | --- | --- |"]:
        raise ValueError("Missing crate decision table separator")
    for line in lines[start + 1:]:
        if not line.strip():
            break
        cells = [part.strip() for part in line.split("|")]
        if len(cells) != 7 or cells[0] or cells[-1] or not all(cells[1:-1]):
            raise ValueError(f"Incomplete decision: {line}")
        owner = re.fullmatch(r"\[`(gnap(?:-[a-z]+)?)`\]\(\.\./crates/\1\)", cells[1])
        if not owner:
            raise ValueError(f"Crate name and directory must agree: {cells[1]}")
        yield owner[1], cells[2], cells[4], cells[5]


def source(root, cell):
    link = re.fullmatch(r"\[[^\]]+\]\(\.\./((?:[\w-]+/)+[\w-]+\.(?:rs|py))\)", cell)
    if not link or not (root / link[1]).is_file():
        raise ValueError(f"Missing source link: {cell}")
    return Path(link[1])


def check(root=ROOT):
    # Normalize checkout line endings, as public_api.delta does.
    baseline = (root / "compatibility/0.3.0.txt").read_text(encoding="utf-8")
    if hashlib.sha256(baseline.encode("utf-8")).hexdigest() != BASELINE:
        raise ValueError("Keep the 0.3.0 declaration baseline fixed")
    imports = {crate(module): (module, symbol) for module, symbol in (SHARED | ROLES).items()}
    imports["gnap"] = ("gnap", "full")
    expected = {name.replace("_", "-") for name in CRATES}
    if set(imports) != expected or set(CALLERS) != expected:
        raise ValueError("Import matrix and declaration owners differ")
    decisions = list(rows((root / "docs/contract-decisions.md").read_text(encoding="utf-8")))
    actual = Counter(name for name, *_ in decisions)
    if actual != Counter(expected):
        raise ValueError(f"Missing crates: {sorted(expected - actual.keys())}, "
                         f"extra rows: {sorted((actual - Counter(expected)).elements())}")
    for name, decision, caller, test in decisions:
        module, symbol = imports[name]
        if f"`{symbol}`" not in decision:
            raise ValueError(f"{name}: decision must cover {symbol}")
        # A reference connects the prose to a sample. Only the consumer build
        # and its tests establish whether the call compiles and runs.
        sample = source(root, caller)
        if sample != Path(CALLERS[name]):
            raise ValueError(f"{name}: misassigned caller {sample}")
        code = (root / sample).read_text(encoding="utf-8")
        direct = name.replace("-", "_")
        reference = re.search(rf"(?<![\w:])(?:{direct}|gnap::{module})::", code)
        if name == "gnap-as" and not reference:
            # The first reader groups its module imports under the facade.
            reference = re.search(r"^use gnap::\{[^;]*?^    server::", code, re.M)
        if not reference:
            raise ValueError(f"{name}: caller must reference this crate")
        if name != "gnap" and not re.search(rf"\b{symbol}\b", code):
            raise ValueError(f"{name}: caller must reference {symbol}")
        path = source(root, test)
        if name == "gnap":
            valid = path == Path("tools/check_consumers.py")
        else:
            valid = (path.is_relative_to(Path("crates", name)) and path.suffix == ".rs"
                     and "#[test]" in (root / path).read_text(encoding="utf-8"))
        if not valid:
            raise ValueError(f"{name}: misassigned check {path}")
    return len(decisions)


if __name__ == "__main__":
    try:
        print(f"Checked {check()} crate decisions and the 0.3.0 declaration baseline.")
    except ValueError as error:
        sys.exit(str(error))
