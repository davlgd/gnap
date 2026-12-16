"""Compile a downstream match before and after a synthetic registry promotion."""

import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_consumers import CARGO, ROOT, project
from tools.generate_registry import VALUE_REGISTRIES

# The same stored JSON is read with both versions of the generated enum.
READER = r'''
use gnap_registry::AccessTokenFlag;

fn main() {
    let saved = r#""example-future""#;
    let flag: AccessTokenFlag = serde_json::from_str(saved).unwrap();
    let known = match &flag {
        AccessTokenFlag::Unregistered(value) => {
            assert_eq!(value, "example-future");
            false
        }
        _ => true,
    };
    assert_eq!(flag.is_registered(), known);
    assert_eq!(serde_json::to_string(&flag).unwrap(), saved);
    println!("registered={known}");
}
'''


def build(path, *args):
    return subprocess.run([*CARGO, *args, "--locked"], cwd=path, text=True, stdout=subprocess.PIPE)


def expect(path, output):
    result = build(path, "run", "--quiet")
    result.check_returncode()
    if result.stdout.strip() != output:
        raise ValueError(f"Expected {output!r}, got {result.stdout.strip()!r}")


def promotion_error(path):
    result = build(path, "check", "--message-format=json")
    errors = []
    for line in result.stdout.splitlines():
        record = json.loads(line)
        if record.get("reason") == "compiler-message" and record["message"]["level"] == "error":
            errors.append(record)
    diagnostics = "\n".join(record["message"].get("rendered") or record["message"]["message"]
                            for record in errors)
    details = f"cargo exited with {result.returncode}\n{diagnostics or 'No compiler errors'}"
    if result.returncode != 101 or len(errors) != 1:
        raise ValueError(f"Expected one failed exhaustive match, {details}")
    error = errors[0]["message"]
    if (errors[0]["target"]["name"] != "downstream"
            or (error.get("code") or {}).get("code") != "E0004"
            or not re.search(r"\bAccessTokenFlag::ExampleFuture\b", error["message"])
            or not any(span["is_primary"] and span["file_name"] == "src/main.rs"
                       for span in error["spans"])):
        raise ValueError(f"Expected the consumer to miss the promoted flag, {details}")
    print("downstream: expected E0004 for AccessTokenFlag::ExampleFuture in src/main.rs")


def run(root):
    # Use the actual SDK first. The synthetic version needs only the public
    # library source, its generated module and the normal Serde dependency.
    original = ROOT / "crates/gnap-registry"
    consumer = root / "consumer"
    project(consumer, f'gnap-registry = {{ path = {json.dumps(str(original))} }}\nserde_json = "1"\n', "")
    exhaustive = ROOT / "compatibility/registry.rs"
    shutil.copyfile(exhaustive, consumer / "src/main.rs")
    expect(consumer, "\n".join(name for name, _ in VALUE_REGISTRIES.values()))
    (consumer / "src/main.rs").write_text(READER, encoding="utf-8")
    expect(consumer, "registered=false")

    crate = root / "crates/gnap-registry"
    (crate / "src").mkdir(parents=True)
    shutil.copyfile(original / "src/lib.rs", crate / "src/lib.rs")
    (crate / "Cargo.toml").write_text(
        '[package]\nname = "gnap-registry"\nversion = "0.0.0"\nedition = "2024"\n'
        '[dependencies]\nserde = "1"\n', encoding="utf-8")
    shutil.copytree(ROOT / "registries", root / "registries")
    (root / "tools").mkdir()
    generator = root / "tools/generate_registry.py"
    shutil.copyfile(ROOT / "tools/generate_registry.py", generator)
    with (root / "registries/gnap-access-token-flags.csv").open("a", encoding="utf-8") as csv:
        csv.write("\nexample-future,Response,Synthetic fixture\n")
    subprocess.run([sys.executable, "-B", str(generator)], check=True)
    promoted = root / "promoted"
    project(promoted, 'gnap-registry = { path = "../crates/gnap-registry" }\nserde_json = "1"\n', "")
    shutil.copyfile(exhaustive, promoted / "src/main.rs")
    promotion_error(promoted)
    (promoted / "src/main.rs").write_text(READER, encoding="utf-8")
    expect(promoted, "registered=true")
    print(f"{len(VALUE_REGISTRIES)} exhaustive matches checked. Promotion breaks the flag match and preserves the JSON value.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        run(Path(work))
