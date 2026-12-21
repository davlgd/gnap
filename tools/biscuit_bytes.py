"""Compare the original Rust-issued file tokens with Eclipse Biscuit Go over private pipes."""

import base64
import json
import os
from pathlib import Path
import re
import tomllib

from tools import compare_upstream as upstream, independent_peers as independent
from tools import peer_controls as controls, peer_evidence as peers
from tools.direction_profiles import BYTE_DECISIONS
from tools.independent_peers import require
from tools.peer_profiles import BISCUIT, POLICY

PROFILE = "gnap-biscuit-bytes/1"
FIXTURE = {"profile": PROFILE, "recipe": BISCUIT}
MAX_FRAME = 72 * 1024
MAX_TOKEN = 16 * 1024
MAX_REPORT = 4096
ROOT_BYTES = 32
CASES = {
    "parent": ("original-notes", "original-photo"),
    "restricted": ("restricted-notes", "restricted-photo", "before-cutoff", "at-cutoff"),
    "notes-only": ("no-shorter-deadline",),
}
PENDING = {"possession": "no HTTP proof is sent to Go",
           "retirement": "no retirement operation is sent to Go",
           "live-status": "no online status check runs in Go"}
STAGES = {f"{kind}-{action}": f"{kind} {label}" for kind in CASES
          for action, label in (("decode", "decoded"), ("verify", "verified"))}
SENDER = [*controls.COMMANDS["biscuit"][:-1], "bytes_peer"]
GO = ["go", "run", "-mod=readonly", "./cmd/bytes"]
VERSION = ["go", "version"]
VERIFY = ["go", "mod", "verify"]
GRAPH = ["go", "list", "-mod=readonly", "-deps", "-f",
         "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Sum}}"
         "{{if .Replace}} replaced{{end}}{{end}}{{end}}"]
GRAPHS = [[*GRAPH, package] for package in (".", "./cmd/bytes")]
MODULES = (
    "github.com/alecthomas/participle/v2 v2.1.4 h1:W/H79S8Sat/krZ3el6sQMvMaahJ+XcM9WSI2naI7w2U=",
    f"{upstream.GO_MODULE} {upstream.GO_VERSION} {upstream.GO_SUM}",
    "google.golang.org/protobuf v1.36.12 h1:pJOKDDOyeXErUroCihFAd5LQuwXBSpVnKGrj5o/fwxc=",
)
LICENSE = "43070e2d4e532684de521b885f385d0841030efa2b1a20bafb76133a5e1379c1"
AUTH_CHECKSUM = "b98389a2e862dbf5439960e340fe708aee319e6eacaa360b4426afb1cc859f6e"

PROFILES = {
    PROFILE: {
        "sender": "client", "implementation": "gnap-client", "receiver": "files",
        "external": upstream.participant("github.com/eclipse-biscuit/biscuit-go", "biscuit-go",
                                         upstream.GO_REVISION),
        "fixture": FIXTURE,
        "expected": {**POLICY, **STAGES, "possession": "file proof verified",
                     "retirement": "retired parent refused", "live-status": "live status consulted"},
        "commands": [VERSION, upstream.GO_SOURCE, *GRAPHS, VERIFY,
                     upstream.POLICY_SENDER, upstream.GO_SOURCE, VERIFY, upstream.GO, SENDER, GO],
        "bindings": {"upstream_license": "Apache-2.0", "license_sha256": LICENSE,
                     "service": "in-memory Biscuit decoding, verification and file policy",
                     "go_directory": f"{upstream.DIRECTORY}/biscuit", "go_modules": " | ".join(MODULES),
                     "issuer_library": "biscuit-auth 7.0.0", "issuer_checksum": AUTH_CHECKSUM,
                     "token_source": "gnap-biscuit Issuer::mint and VerifiedToken::attenuate",
                     "local_control": "gnap-client signs local reads",
                     "transport": "private Unix pipes"},
        "pending": PENDING,
    }
}


def runtime(profile, *, root, python):
    """Check the Rust lockfile and both Go programs against their pinned sources."""
    require(profile == PROFILE and root is None and python is None, "unexpected Biscuit adapter inputs")
    lock = tomllib.loads((peers.ROOT / "apps/biscuit-files/Cargo.lock").read_text(encoding="utf-8"))
    issuer = [(p["version"], p.get("checksum")) for p in lock["package"] if p["name"] == "biscuit-auth"]
    require(issuer == [("7.0.0", AUTH_CHECKSUM)], "different Biscuit issuer")
    env, folder = upstream.go_context(os.environ)

    def probe(argv):
        return upstream.child(argv, env, folder, timeout=upstream.PROBE_TIMEOUT_SECONDS)

    version = probe(VERSION).decode().strip()
    require(re.fullmatch(r"go version go[0-9.]+ [a-z0-9]+/[a-z0-9]+", version), "unknown Go toolchain")
    module = independent.decode(probe(upstream.GO_SOURCE), "Go module")
    require(isinstance(module, dict) and module.get("Path") == upstream.GO_MODULE
            and module.get("Version") == upstream.GO_VERSION and module.get("Sum") == upstream.GO_SUM
            and "Replace" not in module, "unexpected Biscuit Go module")
    require(upstream.digest((Path(module["Dir"]) / "LICENSE").read_bytes()) == LICENSE,
            "different Biscuit Go license")
    info = independent.decode(Path(module["GoMod"]).with_suffix(".info").read_bytes(), "Go release")
    require(isinstance(info, dict) and info.get("Version") == upstream.GO_VERSION
            and isinstance(info.get("Origin"), dict) and info["Origin"].get("Hash") == upstream.GO_REVISION,
            "different Biscuit Go revision")
    for graph in GRAPHS:
        require(set(probe(graph).decode().splitlines()) == set(MODULES), "different Go dependencies")
    require(probe(VERIFY).strip() == b"all modules verified", "missing Go module verification")
    return {"receiver_runtime": version}


def decoded_size(text):
    require(isinstance(text, str) and text, "missing Biscuit input")
    require(re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text), "invalid Biscuit input encoding")
    try:
        raw = base64.b64decode(text, altchars=b"-_", validate=True)
    except ValueError:
        raise peers.EvidenceError("invalid Biscuit input encoding") from None
    require(base64.urlsafe_b64encode(raw).decode() == text, "noncanonical Biscuit input")
    return len(raw)


def forward(raw):
    """Pass only the recipe, public verification key and the original three values."""
    require(len(raw) <= MAX_FRAME, "oversized Rust frame")
    message = independent.decode(raw, "Biscuit frame")
    independent.fields(message, ("root", "tokens", "local"), "Biscuit frame")
    tokens = message["tokens"]
    independent.fields(tokens, CASES, "file tokens")
    require(decoded_size(message["root"]) == ROOT_BYTES, "invalid root size")
    require(all(decoded_size(value) <= MAX_TOKEN for value in tokens.values()), "oversized file token")
    require(len(set(tokens.values())) == len(CASES), "repeated file token")
    require(upstream.policy_decisions(json.dumps(message["local"]).encode()) == POLICY,
            "different Rust policy decisions")
    output = json.dumps({**FIXTURE, "root": message["root"], "tokens": tokens},
                        separators=(",", ":"), sort_keys=True).encode()
    require(len(output) <= MAX_FRAME, "oversized Go frame")
    return output


def observations(raw):
    require(len(raw) <= MAX_REPORT, "oversized Biscuit report")
    result = upstream.decisions(raw, {**POLICY, **STAGES}, "Biscuit observations")
    visible = {}
    for kind, cases in CASES.items():
        decode, verify = f"{kind}-decode", f"{kind}-verify"
        for key, success, later in ((decode, "decoded", (verify, *cases)), (verify, "verified", cases)):
            if key in result:
                value = result[key]
                require(value in (success, "refused"), "unknown Biscuit stage result")
                visible[key] = f"{kind} {value}"
                if value == success:
                    continue
                visible.update(dict.fromkeys(later, "not evaluated"))
            require(result.keys().isdisjoint(later), "unexpected result after a missing or refused stage")
            break
    policy = {k: v for k, v in result.items() if k in POLICY}
    require(all(verdict in BYTE_DECISIONS for verdict in policy.values()), "unknown byte policy decision")
    visible.update({key: upstream.policy_label(key, verdict) for key, verdict in policy.items()})
    visible.update(dict.fromkeys(PENDING, "not evaluated"))
    return visible


def observe(profile, data, env, work, *, root, python):
    require(profile == PROFILE and root is None and python is None, "unexpected Biscuit adapter inputs")
    require(data == (json.dumps(FIXTURE, indent=2, sort_keys=True) + "\n").encode(), "different file recipe")
    # Keep the separate-issuance control outside the byte comparison.
    require(upstream.policy(upstream.fixture(upstream.BISCUIT), env) == POLICY,
            "different native file decisions")
    frame = forward(upstream.child(SENDER, env, peers.ROOT, data))
    return observations(upstream.child(GO, *upstream.go_context(env), frame))
