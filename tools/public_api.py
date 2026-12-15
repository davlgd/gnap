"""Print the all-feature SDK declaration index from Rust 1.95.0 rustdoc HTML."""

import argparse
import difflib
import html
import sys
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
CRATES = {"gnap", "gnap_as", "gnap_biscuit", "gnap_client", "gnap_conformance",
          "gnap_core", "gnap_crypto", "gnap_net", "gnap_registry", "gnap_rs",
          "gnap_subject", "gnap_types"}


def plain(markup):
    markup = markup.replace("</div>", " ").replace("<div", " <div")
    text = html.unescape(re.sub(r"<[^>]*>", "", markup))
    return " ".join(text.split())


def declarations(page, root):
    source = page.read_text(encoding="utf-8")
    if '<meta http-equiv="refresh"' in source:
        return  # rustdoc redirect from a private module to the public path
    module = "::".join(page.parent.relative_to(root).parts)
    if page.name == "index.html":
        yield f"{module} mod"
        for export in re.findall(r'<dt id="reexport\.[^"]+"><code>(.*?)</code>', source, re.S):
            yield f"{module} {plain(export)}"
        return
    match = re.search(r'<pre class="rust item-decl">(.*?)</pre>', source, re.S)
    if not match:
        raise ValueError(f"No declaration in {page}")
    path = module + "::" + page.name.split(".")[1]
    yield f"{path} {plain(match[1])}"
    # Include inherent methods and explicit trait impl bounds. Skip rustdoc's
    # synthetic and blanket sections, including inherited method listings.
    body = re.split(r'<h2 id="(?:synthetic|blanket)-implementations"', source)[0]
    for header in re.findall(r'<h[34] class="code-header">(.*?)</h[34]>', body, re.S):
        decl = plain(header)
        if decl.startswith(("impl ", "impl<", "pub ")):
            yield f"{path} {decl}"


def inventory(root):
    owners = {p.name for p in root.glob("gnap*") if p.is_dir()}
    if owners != CRATES:
        raise ValueError(f"Unexpected or missing crate directories: {sorted(owners ^ CRATES)}")
    lines = []
    for crate in sorted(root.glob("gnap*")):
        if not (crate / "all.html").is_file():
            raise ValueError(f"Missing item index for {crate.name}")
        for page in crate.rglob("*.html"):
            if page.name != "all.html":
                lines.extend(declarations(page, root))
    return sorted(set(lines))


def delta(lines):
    baseline = (ROOT / "compatibility/0.3.0.txt").read_text(encoding="utf-8").splitlines()
    return "".join(line + "\n" for line in difflib.unified_diff(
        baseline, lines, fromfile="0.3.0", tofile="workspace", lineterm=""
    ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path, nargs="?", default=ROOT)
    parser.add_argument("--print", choices=["index", "delta"], dest="output")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as target:
        subprocess.run(["cargo", "+1.95.0", "doc", "--workspace", "--lib", "--locked",
                        "--all-features", "--no-deps", "--target-dir", target],
                       cwd=args.workspace, check=True)
        lines = inventory(Path(target) / "doc")
    if args.output and not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    if args.output == "index":
        print(*lines, sep="\n")
    elif args.output == "delta":
        print(delta(lines), end="")
    elif (found := delta(lines)) != (ROOT / "compatibility/changes.txt").read_text(encoding="utf-8"):
        sys.stderr.buffer.write(found.encode("utf-8"))
        sys.stderr.buffer.flush()
        sys.exit("Public declarations changed. Compare this delta with compatibility/changes.txt.")
    else:
        print(f"Matched {len(lines)} declaration records across {len(CRATES)} crates.")


if __name__ == "__main__":
    main()
