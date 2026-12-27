"""Read the public examples as a downstream Rust developer would see them."""

from dataclasses import dataclass
import re
import tomllib

from tools.check_consumers import PUBLISHED, ROOT, SDK
from tools.check_published import ROLES, installations

# The first example is a library function. The others run their own assertions.
HELPER = "gnap-rs"
INTRO = {
    HELPER: "gnap-rs gnap-client gnap-crypto gnap-types",
    "gnap-as": "gnap-as gnap-crypto gnap-types gnap-registry",
    "gnap-client": "gnap-client gnap-crypto gnap-types serde_json",
    "gnap": "gnap serde_json",
    "gnap-core": "gnap-core",
    "gnap-registry": "gnap-registry",
    "gnap-types": "gnap-types serde_json",
}
READMES = {"gnap-core", "gnap-registry", "gnap-types"}
STARTERS = {
    "read": ("main", "tests"),
    "next": ("main", "consent", "continuation", "labels"),
    "https": ("main", "roles", "https", "messages", "transport", "worker"),
}
NEW = {
    "read": "first-read",
    "next": "gnap-starter-next",
    "https": "--vcs none gnap-starter-https",
}


@dataclass(frozen=True)
class Recipe:
    name: str
    manifest: str
    sources: dict[str, str]
    output: str = ""

    @property
    def library(self):
        return "lib.rs" in self.sources


def one(matches, label):
    if len(matches) != 1:
        raise ValueError(f"{label}: expected exactly one, found {len(matches)}")
    return matches[0]


def rust_block(text, label):
    """Use the one visible block as written, without adding or removing lines."""
    one(re.findall(r"^```rust\b", text, re.M), label + " Rust block")
    source = one(re.findall(r"^```rust\n(.*?)^```$", text, re.S | re.M), label + " Rust block")
    if re.search(r"^\s*# ", source, re.M):
        raise ValueError(f"{label}: hidden line")
    return source


def approval_exercise(root=ROOT):
    """Copy the policy and the tests in the order shown to the reader."""
    text = (root / "docs/multiple-access-tokens.md").read_text(encoding="utf-8")
    source = rust_block(text, "approval")
    before, _, after = text.partition("```rust\n" + source + "```")
    tests = "compatibility/read_approval.rs"
    steps = re.compile(r"`(?:src/[^`\n]+\.rs|cargo [^`\n]+)`|\]\(\.\./compatibility/[^)\n]+\.rs\)")
    destination = "`src/tests.rs`"
    link = f"](../{tests})"
    command = "`cargo test --locked guide_approval`"
    if steps.findall(before) != [destination]:
        raise ValueError("approval: copy the policy once to src/tests.rs")
    actions = steps.findall(after)
    if [s for s in actions if s.startswith("](")] != [link]:
        raise ValueError(f"approval: link once to {tests}")
    if [s for s in actions if s.startswith("`src/")] != [destination]:
        raise ValueError("approval: copy the tests once to src/tests.rs")
    if [s for s in actions if s.startswith("`cargo ")] != [command]:
        raise ValueError("approval: run cargo test --locked guide_approval once")
    if actions != [link, destination, command]:
        raise ValueError("approval: give the test link, destination and command in that order")
    return source + "\n" + (root / tests).read_text(encoding="utf-8")


def example(crate, text, label):
    """Use the visible block as written. In particular, never inject a missing main."""
    command = one(re.findall(r"`cargo add ([^`\n]+)`", text), label + " installation")
    if command != INTRO[crate]:
        raise ValueError(f"{label}: expected cargo add {INTRO[crate]}")
    intro = text.partition("```rust")[0]
    project = "library" if crate == HELPER else "binary"
    target, action = ("lib", "check") if crate == HELPER else ("main", "run")
    steps = re.findall(r"`(cargo (?:add [^`\n]+|run|check)|src/[^`\n]+\.rs)`", intro)
    if (re.findall(r"\b(binary|library) project\b", intro) != [project]
            or steps != [f"cargo add {command}", f"src/{target}.rs", f"cargo {action}"]):
        raise ValueError(f"{label}: check project, destination and command")
    source = rust_block(text, label)
    if crate == HELPER:
        if "pub fn authorize_read<" not in source:
            raise ValueError(f"{label}: missing resource helper")
    elif "fn main()" not in source or not re.search(r"^\s*assert(?:_eq|_ne)?!\(", source, re.M):
        raise ValueError(f"{label}: expected an executable assertion")
    return source


def facade(source):
    """Perform the prefix substitutions in the guide, including qualified paths."""
    for module in ("as", "client", "crypto", "registry", "rs", "types"):
        target = "server" if module == "as" else module
        source = source.replace(f"gnap_{module}::", f"gnap::{target}::")
    return source


def package(name, dependencies):
    return (f'[workspace]\n[package]\nname = "{name}"\nversion = "0.1.0"\n'
            'edition = "2024"\nrust-version = "1.95"\npublish = false\n'
            f'[dependencies]\n{dependencies}\n')


def guide_dependencies(guide, role, crate, declarations):
    """Follow the source link and substitutions in this role's section only."""
    title = ROLES[role][0]
    section = one(re.findall(rf"^### {re.escape(title)}\n(.*?)(?=^#|\Z)", guide, re.S | re.M), title)
    if re.findall(r"\]\(([^)]*/src/intro\.rs)\)", section) != [f"../crates/{crate}/src/intro.rs"]:
        raise ValueError(f"{title}: wrong source link")
    file, command = ("lib", "check") if role == "rs" else ("main", "run")
    if f"`src/{file}.rs`" not in section or f"`cargo {command}`" not in section:
        raise ValueError(f"{title}: check destination and command")
    direct, imports = declarations
    # The client page pairs the old and new prefixes in order. The other
    # guides give just the new names, except for the AS crate rename.
    prefixes = {
        "client": ["gnap_client", "gnap_crypto", "gnap_types", "gnap::client", "gnap::crypto", "gnap::types"],
        "server": ["gnap_as", "gnap::server", "gnap::crypto", "gnap::types", "gnap::registry"],
        "rs": ["gnap::rs", "gnap::client", "gnap::crypto", "gnap::types"],
    }
    instructions = section.partition(f"`{imports}`")[2].partition("\n\n")[0]
    if re.findall(r"`(gnap(?:::|_)\w+)`", instructions) != prefixes[role]:
        raise ValueError(f"{title}: missing or misordered facade prefix")
    if role == "client":
        if "Keep `serde_json`." not in instructions:
            raise ValueError(f"{title}: missing facade instructions for serde_json")
        line = one(re.findall(r"^serde_json = .+$", direct, re.M), "serde_json")
        imports += "\n" + line
    return direct, imports


def intros(root=ROOT):
    version = PUBLISHED[-1]
    guide = (root / "docs/getting-started.md").read_text(encoding="utf-8")
    roles = installations(guide, version)
    for crate in sorted(SDK):
        folder = root / "crates" / crate
        readme = (folder / "README.md").read_text(encoding="utf-8")
        lib = (folder / "src/lib.rs").read_text(encoding="utf-8")
        fragment = folder / "src/intro.rs"
        if fragment.exists():
            anchor = '#![doc = include_str!("intro.rs")]'
            if lib.count(anchor) != 1 or guide.count(f"](../crates/{crate}/src/intro.rs)") != 1:
                raise ValueError(f"{crate}: guide and rustdoc must use the same source")
            lines = fragment.read_text(encoding="utf-8").splitlines()
            lib = lib.replace(anchor, "\n".join("//! " + line for line in lines))
        doc = "\n".join(line[3:].removeprefix(" ") for line in lib.splitlines() if line.startswith("//!"))
        for kind, text, expected in (("readme", readme, READMES), ("rustdoc", doc, INTRO)):
            label = f"{kind}-{crate}"
            if crate not in expected:
                if re.search(r"^```rust\b", text, re.M):
                    raise ValueError(f"{label}: unlisted Rust example")
                continue
            code = example(crate, text, label)
            # Turn the checked names from cargo add into requirements for this exact release.
            deps = "\n".join(f'{name} = "={version}"' if name in SDK else f'{name} = "1"'
                             for name in INTRO[crate].split())
            file = "lib.rs" if crate == HELPER else "main.rs"
            yield Recipe(label, package(label, deps), {file: code})
            if kind != "rustdoc":
                continue
            for role in ROLES:
                if crate != ("gnap-as" if role == "server" else f"gnap-{role}"):
                    continue
                if code != fragment.read_text(encoding="utf-8"):
                    raise ValueError(f"{crate}: visible code differs from the linked file")
                direct, imports = guide_dependencies(guide, role, crate, roles[role])
                for mode, manifest, content in (("direct", direct, code), ("facade", imports, facade(code))):
                    name = f"guide-{role}-{mode}"
                    yield Recipe(name, package(name, manifest), {file: content})


def copy_steps(name, text, files):
    """Keep instructions in execution order and match each filename to its link."""
    commands = list(re.finditer(r"^```bash\n(.*?)^```$", text, re.S | re.M))
    expected = [f"cargo new --bin {NEW[name]}\ncd {NEW[name].split()[-1]}\n", "cargo run --quiet\n"]
    if name == "read":
        expected.append("cargo fmt --check\ncargo test --locked\n")
    elif name == "https":
        expected.append("cargo test --locked\n")
    if [block[1] for block in commands] != expected:
        raise ValueError(f"{name}: check the ordered setup, run and test commands")
    setup = text[commands[0].end():commands[1].start()]
    for link in ["Cargo.toml", *("src/" + f for f in sorted(files))]:
        labels = re.findall(rf"\[([^\]\n]+)\]\({re.escape(link)}\)", setup)
        if len(labels) != 1 or labels[0].strip("`") not in (link, link.split("/")[-1]):
            raise ValueError(f"{name}: missing instructions for {link}")


def starter(name, root=ROOT):
    path = root / "starters" / name
    manifest = (path / "Cargo.toml").read_text(encoding="utf-8")
    data = tomllib.loads(manifest)
    features = ["client", "server"] + ([] if name == "next" else ["rs"])
    if (set(data) != {"workspace", "package", "dependencies"} or data["workspace"]
            or data["package"] != {"name": f"gnap-starter-{name}", "version": "0.1.0",
                                   "publish": False, "edition": "2024", "rust-version": "1.95"}
            or set(data["dependencies"]) & SDK != {"gnap"}
            or data["dependencies"].get("gnap") != {"version": "=" + PUBLISHED[-1], "features": features}):
        raise ValueError(f"{name}: expected the published facade and exact role features")
    for dep, value in data["dependencies"].items():
        if isinstance(value, dict) and (not value.get("version")
                                       or set(value) - {"version", "features", "default-features"}):
            raise ValueError(f"{name}: expected a registry dependency for {dep}")
    text = (path / "README.md").read_text(encoding="utf-8")
    if name in ("next", "read") and re.findall(r"\b0\.\d+\.\d+\b", text) != [PUBLISHED[-1]]:
        raise ValueError(f"{name}: expected the published version in the guide")
    output = one(re.findall(r"^```text\n(.+?)^```$", text, re.S | re.M), name + " transcript")
    files = {f"{module}.rs" for module in STARTERS[name]}
    if {p.name for p in (path / "src").iterdir()} != files:
        raise ValueError(f"{name}: check source inventory")
    copy_steps(name, text, files)
    sources = {f: (path / "src" / f).read_text(encoding="utf-8") for f in sorted(files)}
    return Recipe(name, manifest, sources, output)


def inventory(root=ROOT):
    if {p.name for p in (root / "starters").iterdir() if p.is_dir()} != set(STARTERS):
        raise ValueError("Check the starter inventory")
    examples = list(intros(root))
    expected = ({f"rustdoc-{name}" for name in INTRO} | {f"readme-{name}" for name in READMES}
                | {f"guide-{role}-{style}" for role in ROLES for style in ("direct", "facade")})
    if not expected or len(examples) != len(expected) or {r.name for r in examples} != expected:
        raise ValueError("Check the introductory recipe inventory")
    return examples + [starter(name, root) for name in STARTERS]
