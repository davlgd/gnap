"""Compare the profile guide with the existing occurrence and role review."""

from collections import Counter
from pathlib import Path
import posixpath
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import scope_review as scope

require = scope.require
GUIDE = scope.idx.ROOT / "docs/profile-decisions.md"
SECTIONS = {
    "HTTP exceptions in development": "obligation",
    "Departures from recommendations": "recommendation",
}
ENTRY = re.compile(r"\[(\w+) · (.+?)\]\(([^)]+)\) · `(rfc[^`]+)`")


def check(text, decisions):
    """Check the guide's citations. The scope review owns the assignments."""
    rows = {k: v for k, v in decisions.items() if v["applicability"] == "divergence"}
    counts = Counter(row["strength"] for row in rows.values())
    require(counts == {"obligation": 4, "recommendation": 5}, "Revisit the profile decision scope")
    directory = scope.idx.ROOT / scope.idx.REVIEW
    cases = {
        case["id"]: case["path"]
        for topic in {row["topic"] for row in rows.values()}
        for case in scope.idx.table(directory / f"{topic}-cases.tsv", scope.idx.CASE_COLUMNS)
    }
    seen = set()
    for section in re.split(r"^## ", text, flags=re.MULTILINE)[1:]:
        title, _, body = section.partition("\n")
        if title not in SECTIONS and not ENTRY.search(body):
            continue
        for entry in re.split(r"^### ", body, flags=re.MULTILINE)[1:]:
            heading, _, content = entry.partition("\n")
            citation, _, prose = content.strip().partition("\n")
            match = ENTRY.fullmatch(citation)
            require(match, f"Missing profile citation under {heading}")
            role, configuration, review, occurrence = match.groups()
            key = f"{occurrence}@{role}"
            require(key in rows and key not in seen, f"Unexpected or duplicate profile decision {key}")
            row = rows[key]
            require(SECTIONS.get(title) == row["strength"], f"Wrong profile classification for {key}")
            require(configuration == row["configuration"], f"Wrong profile configuration for {key}")
            require(review == f'../{scope.idx.REVIEW}/{row["topic"]}.tsv', f"Wrong role review for {key}")
            links = {url.partition("#")[0] for url in re.findall(r"\]\(([^)]+)\)", prose)}
            for path in [row["source"], *(cases[label] for label in row["cases"])]:
                require(posixpath.relpath(path, "docs") in links, f"Missing reference to {path} for {key}")
            seen.add(key)
    require(rows.keys() == seen, f"Missing profile decisions {sorted(rows.keys() - seen)}")
    require(len(ENTRY.findall(text)) == len(seen), "Unexpected profile citation outside a decision")
    return counts


def main():
    report = scope.build()
    counts = check(GUIDE.read_text(encoding="utf-8"), report["decisions"])
    print(f'{counts.total()} profile decisions match the scope review '
          f'({counts["obligation"]} HTTP exceptions, {counts["recommendation"]} recommendations)')


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, scope.ledger.LedgerError, ET.ParseError) as error:
        sys.exit(str(error))
