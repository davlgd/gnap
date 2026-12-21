"""Rehearse the client installations and check the latest release on crates.io and docs.rs."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import tomllib
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.check_consumers import PUBLISHED, REGISTRY, ROOT, SDK, check, project, resolved, validate


# Guide heading, direct SDK package names and equivalent facade features.
ROLES = {
    "client": ("Build a client", {"gnap-client", "gnap-crypto", "gnap-types"}, ["client"]),
    "server": ("Build an authorization server", {"gnap-as", "gnap-crypto", "gnap-types", "gnap-registry"}, ["server"]),
    "rs": ("Build a resource server", {"gnap-rs", "gnap-client", "gnap-crypto", "gnap-types"}, ["client", "rs"]),
}


def installations(guide, version):
    """Match manifests by task, independently of their order on the page."""
    minor = version.rsplit(".", 1)[0]
    direct = re.compile(r"^```toml\n\[dependencies\]\n(.*?)^```$", re.S | re.M)
    facade = re.compile(r"`(gnap = [^`\n]+)`")
    result = {}
    for task, (title, crates, features) in ROLES.items():
        sections = re.findall(rf"^### {re.escape(title)}\n(.*?)(?=^#|\Z)", guide, re.S | re.M)
        if len(sections) != 1 or len(direct.findall(sections[0])) != 1 or len(facade.findall(sections[0])) != 1:
            raise ValueError(f"{title}: expected one direct and one facade installation example")
        manifest = direct.search(sections[0])[1]
        feature = facade.search(sections[0])[1]
        expected = dict.fromkeys(crates, minor)
        if task == "client":
            expected["serde_json"] = "1"
        if tomllib.loads(manifest) != expected:
            raise ValueError(f"{title}: expected direct crates.io dependencies for {minor}")
        if tomllib.loads(feature) != {"gnap": {"version": minor, "features": features}}:
            raise ValueError(f"{title}: expected the crates.io facade for {minor}")
        result[task] = manifest, feature
    if len(direct.findall(guide)) != len(ROLES) or len(facade.findall(guide)) != len(ROLES):
        raise ValueError("Unexpected installation example outside the three role sections")
    return result


def snippets(guide, version):
    """Keep the original two published client checks in addition to the role inventory."""
    return installations(guide, version)["client"]


def verify_package(package, checksum, revision, *, staged=None):
    """Compare Cargo's unpacked package with its archive and source commit."""
    name = package["name"]
    base = f"{name}-{package['version']}"
    source = Path(package["manifest_path"]).parent
    archive = (source.parents[2] / "cache" / source.parent.name / (base + ".crate")
               if staged is None else staged / (base + ".crate"))
    marker = Path(".cargo-ok" if staged is None else ".cargo-checksum.json")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
        raise ValueError(f"{base}: archive checksum mismatch")
    if staged is not None and (source.resolve() != source or archive.resolve() != archive):
        raise ValueError(f"{base}: expected a direct path to staged files")
    files = {}
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle:
            path = Path(member.name).relative_to(base)
            if not member.isfile() or ".." in path.parts or path in files:
                raise ValueError(f"{base}: unexpected archive member")
            data = bundle.extractfile(member).read()
            files[path] = hashlib.sha256(data).hexdigest()
            if (source / path).read_bytes() != data:
                raise ValueError(f"{base}: unpacked {path} differs from archive")
        vcs = json.load(bundle.extractfile(f"{base}/.cargo_vcs_info.json"))
    unpacked = {path.relative_to(source) for path in source.rglob("*") if path.is_file() or path.is_symlink()}
    if unpacked - files.keys() - {marker} or any((source / p).is_symlink() for p in unpacked):
        raise ValueError(f"{base}: unexpected unpacked files")
    if staged is not None:
        expected = {"package": checksum, "files": {p.as_posix(): digest for p, digest in files.items()}}
        if marker not in unpacked or json.loads((source / marker).read_bytes()) != expected:
            raise ValueError(f"{base}: incorrect directory checksum file")
    if vcs != {"git": {"sha1": revision}, "path_in_vcs": f"crates/{name}"}:
        raise ValueError(f"{base}: unexpected source revision or path")


def check_docs(name, version):
    module = name.replace("-", "_")
    url = f"https://docs.rs/{name}/{version}/{module}/"
    with urlopen(url, timeout=30) as response:
        html = response.read().decode()
        if (response.status != 200 or response.url != url or f"<title>{module} - Rust</title>" not in html
                or f">{name}-{version}</span>" not in html):
            raise ValueError(f"{name}: expected the versioned rustdoc page at {url}")


def run(directory, version, revision):
    if version != PUBLISHED[-1] or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("Pass the latest supported publication and its full release commit")
    guide = (ROOT / "docs/getting-started.md").read_text(encoding="utf-8")
    direct, facade = snippets(guide, version)
    path = directory / "release"
    project(path, f'gnap = {{ version = "={version}", features = ["full"] }}', "")
    packages = resolved(path, version, SDK)
    validate(packages)
    lock = tomllib.loads((path / "Cargo.lock").read_text(encoding="utf-8"))
    checksums = {(p["name"], p["version"]): p["checksum"] for p in lock["package"]
                 if p.get("source") == REGISTRY and p["name"] in SDK}
    for package in packages:
        name = package["name"]
        checksum = checksums[name, version]
        verify_package(package, checksum, revision)
        check_docs(name, version)
        print(f"{name} {version} {revision} SHA-256 {checksum} docs.rs OK", flush=True)

    direct_sdk = {"gnap-client", "gnap-crypto", "gnap-types", "gnap-registry", "gnap-core", "gnap-subject"}
    path = directory / "direct-guide"
    project(path, direct, "")
    resolved(path, version, direct_sdk)
    check(path, ["gnap_client::Session", "gnap_crypto::Ps256Signer", "gnap_types::GrantRequest", "serde_json::Value"])
    path = directory / "facade-guide"
    project(path, facade, "")
    resolved(path, version, direct_sdk | {"gnap"})
    check(path, ["gnap::client::Session", "gnap::crypto::Ps256Signer", "gnap::types::GrantRequest"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("revision")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        run(Path(work), args.version, args.revision)
