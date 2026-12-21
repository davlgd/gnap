"""Compare SDK discovery with the unmodified TwigBush Go router over private pipes."""

import io
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile

from tools import compare_upstream as upstream, peer_controls, peer_evidence as peers
from tools.independent_peers import decode, fields, require

REVISION = "ddbf6323ed1663527bbc413406b7d6ba495a9108"
ARCHIVE = "f12b9298b31a8f4c469d321597295d5db221a9e3127c09b848c071e73827a206"
MOD = "082c538bfd61003d0e7cd30761a7baa3399140be76a85b6aa90a36293e2813db"
SUM = "c7dec1c5043393eacffdbdadd50c5a398a5079c95775e52f715b0a3179bd9ad5"
LICENSE = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"
MODULE = "github.com/TwigBush/gnap-go"
ADAPTER = MODULE + "/comparison"
PACKAGE = MODULE + "/internal/server"
MAX_ARCHIVE = 128 * 1024
MAX_FRAME = 16 * 1024
VERSION = ["go", "version"]
VERIFY = ["go", "mod", "verify"]
GRAPH = ["go", "list", "-mod=readonly", "-deps", "-f",
         '{{if eq .ImportPath "' + PACKAGE + '"}}{{.ImportPath}}{{else}}'
         '{{with .Module}}{{.Path}} {{.Version}} {{.Sum}} {{with .Replace}}{{.Path}}{{end}}{{end}}{{end}}', "."]
BINARY = "gnap-discovery-router"
EXECUTABLE = "<work>/" + BINARY
BUILD = ["go", "build", "-mod=readonly", "-p", "2", "-o", "../" + BINARY, "."]
SENDER = [*peer_controls.DEMO, "discovery_peer", "--"]
CLIENT = "gnap-client-discovery/1"
RS = "gnap-rs-discovery/1"
DISCOVERY = "https://as.example/.well-known/gnap-as-rs"
INTROSPECT = "https://as.example/introspect"
GRANT = "https://as.example/grants"
QUERY = GRANT + "?test=1"
ROUTER = upstream.participant("github.com/twigbush/twigbush", "BuildASRouter", REVISION)
BINDINGS = {
    "upstream_license": "Apache-2.0", "archive_sha256": ARCHIVE,
    "service": "Go httptest recorder without network or grant stores",
    "go_module": MODULE, "go_mod_sha256": MOD, "go_sum_sha256": SUM,
}
COMMANDS = [VERSION, VERIFY, GRAPH, BUILD, [*SENDER, EXECUTABLE]]
PROFILES = {
    CLIENT: {
        "sender": "client", "implementation": "gnap-client", "receiver": "as", "external": ROUTER,
        "fixture": {"grant": GRANT, "query": QUERY},
        "commands": [*COMMANDS, [EXECUTABLE], [EXECUTABLE], VERIFY, GRAPH],
        "bindings": BINDINGS,
        "expected": {
            "options": "OPTIONS /grants returned 200 application/json with seven matching SDK fields",
            "options-query": "OPTIONS /grants?test=1 returned 200 application/json with seven matching SDK fields",
            "extension-control": "synthetic extension preserved",
            "endpoint-control": "synthetic endpoint mismatch refused",
        },
        "pending": {},
    },
    RS: {
        "sender": "files", "implementation": "gnap-rs", "receiver": "as", "external": ROUTER,
        "fixture": {"grant": GRANT, "introspect": INTROSPECT, "resource": "https://files.example/notes",
                    "right": "files:read", "now": 1_700_000_000},
        "commands": [*COMMANDS, [EXECUTABLE], VERIFY, GRAPH],
        "bindings": BINDINGS,
        "expected": {
            "discovery": "GET /.well-known/gnap-as-rs returned 404",
            "authorization": "Unavailable after one GET and zero POSTs",
            "reference-discovery": "reference GET returned 200",
            "reference-introspection": "reference POST returned 200 active",
            "reference-authorization": "same signed read authorized",
            "introspection": "active introspection",
            "registration": "resource registered",
            "derivation": "child token derived",
        },
        "pending": {
            "introspection": "the SDK stops at resource discovery before it sends the POST",
            "registration": "the application owns registration outside this authorizer",
            "derivation": "the application owns derivation outside this authorizer",
        },
    },
}


def read_limited(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "oversized discovery input")
    return raw


def extract(root, work):
    require(root is not None and root.is_file(), "pass the TwigBush archive")
    raw = read_limited(root, MAX_ARCHIVE)
    require(upstream.digest(raw) == ARCHIVE, "unexpected TwigBush archive")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        archive.extractall(work, filter="data")
    source = (work / ("TwigBush-" + REVISION)).rename(work / "source")
    manifest = (source / "go.mod").read_bytes()
    checksums = (source / "go.sum").read_bytes()
    require(manifest.startswith(f"module {MODULE}\n".encode()) and upstream.digest(manifest) == MOD
            and upstream.digest(checksums) == SUM, "wrong upstream Go module or pins")
    require(upstream.digest((source / "LICENSE").read_bytes()) == LICENSE, "wrong TwigBush license")

    # The internal Go package requires a child import path. Put that module
    # beside the receiver and leave all upstream files, including go.mod, alone.
    folder = work / "comparison"
    folder.mkdir()
    module = manifest.decode().replace("module " + MODULE, "module " + ADAPTER, 1)
    module += f"\nrequire {MODULE} v0.0.0\nreplace {MODULE} => ../source\n"
    (folder / "go.mod").write_text(module, encoding="utf-8")
    (folder / "go.sum").write_bytes(checksums)
    adapter = peers.ROOT / upstream.DIRECTORY / "twigbush/main.go"
    (folder / "main.go").write_bytes(adapter.read_bytes())
    return folder


def check_graph(raw, manifest, sums):
    rows = {tuple(line.split()) for line in raw.splitlines() if line.strip()}
    local = {(ADAPTER,), (PACKAGE,), (MODULE, "v0.0.0", "../source")}
    require(local <= rows, "missing Go router or adapter")
    versions = {tuple(line.split()[:2]) for line in manifest.splitlines() if line.startswith("\t")}
    pins = set(sums.splitlines())
    used = sorted(rows - local)
    require(used and all(len(row) == 3 and row[:2] in versions and " ".join(row) in pins for row in used),
            "different Go dependency, version or checksum")
    return upstream.digest(json.dumps(used).encode())


def verify(folder, env):
    require(upstream.child(VERIFY, env, folder).strip() == b"all modules verified",
            "Go module verification failed")
    graph = upstream.child(GRAPH, env, folder).decode()
    source = folder.parent / "source"
    return check_graph(graph, (source / "go.mod").read_text(), (source / "go.sum").read_text())


def runtime(profile, *, root, python):
    require(profile in PROFILES and python is None, "invalid TwigBush options")
    env, _ = upstream.go_context(os.environ)
    with tempfile.TemporaryDirectory(prefix="gnap-go-router-") as directory:
        folder = extract(root, Path(directory))
        version = upstream.child(VERSION, env, folder, timeout=upstream.PROBE_TIMEOUT_SECONDS).decode().strip()
        require(re.fullmatch(r"go version go[0-9.]+ [a-z0-9]+/[a-z0-9]+", version), "unknown Go toolchain")
        return {"receiver_runtime": version, "go_dependencies_sha256": verify(folder, env)}


def checked_trace(raw, trace, requests):
    receipts = [decode(line, "Go receipt") for line in raw.splitlines()]
    require(len(receipts) == len(requests) and json.dumps(receipts, sort_keys=True) == json.dumps(trace, sort_keys=True),
            "router and caller observations differ")
    for record, (method, url) in zip(receipts, requests):
        fields(record, ("method", "url", "status", "media", "digest"), "router observation")
        require((record["method"], record["url"]) == (method, url), "wrong discovery request or order")
        require(type(record["status"]) is int and 100 <= record["status"] <= 599
                and isinstance(record["media"], list) and isinstance(record["digest"], str)
                and re.fullmatch(r"sha-256=:[A-Za-z0-9+/]{43}=:", record["digest"]),
                "invalid router response receipt")
    return receipts


def advertised(url):
    return {
        "grant_request_endpoint": url,
        "interaction_start_modes_supported": ["redirect", "user_code"],
        "interaction_finish_methods_supported": ["redirect"],
        "key_proofs_supported": ["httpsig", "jws"],
        "sub_id_formats_supported": ["public", "pairwise"],
        "assertion_formats_supported": ["jwt"],
        "key_rotation_supported": True,
    }


def response_detail(route, wire, decision):
    """Keep the routed status and shape, without copying headers or the response body."""
    media = route["media"]
    if not media:
        category = "missing-media"
    elif len(media) > 1:
        category = "multiple-media"
    else:
        category = "application/json" if media == ["application/json"] else "other-media"
    shape = "object" if isinstance(wire, dict) else "non-object"
    path = route["url"].removeprefix("https://as.example")
    return f"OPTIONS {path} returned {route['status']} {category} ({shape}) with SDK {decision}"


def document(route, result):
    fields(result, ("wire", "sdk"), "client discovery")
    wire, sdk = result["wire"], result["sdk"]
    if isinstance(sdk, str):
        require(sdk in ("endpoint mismatch", "parse", "protocol", "transport", "other refusal"),
                "unknown client result")
        return "SDK transport" if sdk == "transport" else response_detail(route, wire, sdk)
    fields(sdk, ("accepted", "extensions"), "SDK metadata")
    if route["media"] != ["application/json"] or not isinstance(wire, dict):
        return response_detail(route, wire, "accepted")
    if not isinstance(sdk["accepted"], dict):
        return "invalid discovery document"
    expected = advertised(route["url"])
    for name, value in expected.items():
        if name not in wire:
            return "missing advertised " + name
        if json.dumps(wire[name]) != json.dumps(value):
            return "different advertised " + name
        if name not in sdk["accepted"]:
            return "SDK ignored " + name
        if json.dumps(sdk["accepted"][name]) != json.dumps(value):
            return "SDK changed " + name
    if wire != expected or sdk["accepted"] != expected or sdk["extensions"] != {}:
        return "unexpected discovery extensions"
    path = route["url"].removeprefix("https://as.example")
    return f"OPTIONS {path} returned {route['status']} application/json with seven matching SDK fields"


def client(receipts, result):
    fields(result, ("plain", "query", "extension", "different"), "client results")
    observed = {"options": document(receipts[0], result["plain"]),
                "options-query": document(receipts[1], result["query"])}
    wire = result["query"]["wire"]
    if not isinstance(wire, dict):
        require(result["extension"] is None and result["different"] is None, "control without query object")
        return {**observed, "extension-control": "not evaluated", "endpoint-control": "not evaluated"}
    require(result["extension"] is not None and result["different"] is not None, "missing client control")
    extra = {"fixture_extension": 17}
    control = {"accepted": {**advertised(QUERY), **extra}, "extensions": extra}
    preserved = json.dumps(result["extension"], sort_keys=True) == json.dumps(control, sort_keys=True)
    if "fixture_extension" in wire:
        observed["extension-control"] = "query already contains fixture_extension"
    else:
        observed["extension-control"] = ("synthetic extension preserved" if preserved
                                         else "extension changed or refused")
    if wire.get("grant_request_endpoint") != QUERY:
        observed["endpoint-control"] = "query endpoint missing or different"
    else:
        refused = result["different"] == "endpoint mismatch"
        observed["endpoint-control"] = ("synthetic endpoint mismatch refused" if refused
                                        else "different endpoint result")
    return observed


def resource(receipts, result):
    fields(result, ("authorization", "reference", "calls"), "resource verification")
    for key in ("authorization", "reference"):
        require(result[key] in ("Authorized", "Denied", "Unavailable"), "unknown authorization decision")
    calls = result["calls"]
    require(isinstance(calls, list) and len(calls) == 2, "incomplete reference AS sequence")
    for call, (method, url) in zip(calls, [("GET", DISCOVERY), ("POST", INTROSPECT)]):
        fields(call, ("method", "url", "status", "active"), "local AS observation")
        require((call["method"], call["url"]) == (method, url) and type(call["status"]) is int,
                "unexpected reference AS request or order")
    discovery, introspection = calls
    require(discovery["active"] is None and type(introspection["active"]) is bool,
            "missing active flag on the reference introspection")
    active = "active" if introspection["active"] else "inactive"
    routed, = receipts
    return {
        "discovery": f"GET /.well-known/gnap-as-rs returned {routed['status']}",
        "authorization": f"{result['authorization']} after one GET and zero POSTs",
        "reference-discovery": f"reference GET returned {discovery['status']}",
        "reference-introspection": f"reference POST returned {introspection['status']} {active}",
        "reference-authorization": f"same signed read {result['reference'].lower()}",
        "introspection": "not evaluated",
        "registration": "not evaluated",
        "derivation": "not evaluated",
    }


def observe(profile, data, env, work, *, root, python):
    require(profile in PROFILES and python is None, "invalid TwigBush options")
    require(data == (json.dumps(PROFILES[profile]["fixture"], indent=2, sort_keys=True) + "\n").encode(),
            "unexpected discovery recipe")
    log = work / "routes.jsonl"
    require(not log.exists(), "stale router receipts")
    local, _ = upstream.go_context(env)
    folder = extract(root, work)
    before = verify(folder, local)
    upstream.child(BUILD, local, folder)
    raw = upstream.child([*SENDER, str(work / BINARY)], env, peers.ROOT, data)
    require(len(raw) <= MAX_FRAME, "oversized SDK observation")
    require(verify(folder, local) == before, "Go dependencies changed")
    frame = decode(raw, "SDK observation")
    fields(frame, ("trace", "result"), "SDK observation")
    require(log.is_file(), "missing router receipts")
    routes = read_limited(log, MAX_FRAME)
    if profile == RS:
        return resource(checked_trace(routes, frame["trace"], [("GET", DISCOVERY)]), frame["result"])
    requests = [("OPTIONS", GRANT), ("OPTIONS", QUERY)]
    return client(checked_trace(routes, frame["trace"], requests), frame["result"])
