"""Compare SDK interaction bodies and finish values with pinned SUNET components."""

import json
import re

from tools import compare_upstream as upstream, independent_peers as independent
from tools import peer_controls, peer_evidence as peers, upstream_source as source
from tools.independent_peers import require

PROFILE = "gnap-interaction-model/1"
MAX_FRAME_BYTES = 16_384
FINISH_LENGTHS = {"default": 43, "sha3-512": 86}
MANIFEST_SHA256 = "5dc44d9c8186e2dc28a4877d635a77f4b5d911b736bedbb930f5dcc748a3f0fc"
ADAPTER = "tools/interop/upstream/interaction.py"
SENDER = [*peer_controls.DEMO, "interaction_peer"]
FIXTURE = {
    "client": "reader",
    "subject": {"sub_id_formats": ["opaque"], "assertion_formats": ["id_token"]},
    "access_token": {"access": [{"type": "documents", "actions": ["read"],
                                 "locations": ["https://files.example/notes"]}]},
    "starts": {
        "redirect": {"method": "redirect", "uri": "https://client.example/finish"},
        "user_code": {"method": "push", "uri": "https://client.example/push"},
        "user_code_uri": {"method": "push", "uri": "https://client.example/push", "hash_method": "sha3-512"},
    },
    "synthetic": {"client_nonce": "sample-client", "as_nonce": "sample-server",
                  "interact_ref": "sample-reference",
                  "grant_endpoint": "https://as.example/transaction?audience=files"},
    "rfc9635": {"source": "crates/gnap-crypto/tests/fixtures/interaction-hash.json",
                "sha256": "da06a3a1cec512f33aad5c863e9eeb40bea49636c7fc74d6cc9f753943550625",
                "vectors": {"default": "hash-001", "sha3-512": "hash-002"}},
}
EXPECTED = {
    **{f"{mode}-identity": f"{mode} identity-only refused for missing access_token" for mode in FIXTURE["starts"]},
    **{f"{mode}-token": f"{mode} with access_token preserved" for mode in FIXTURE["starts"]},
    **{f"{sample}-{method}": f"{sample} {method} finish matched"
       for sample in ("synthetic", "rfc9635") for method in ("default", "sha3-512")},
}
PROFILES = {PROFILE: {
    "sender": "client", "implementation": "gnap-client", "receiver": "as",
    "external": upstream.participant("github.com/sunet/sunet-auth-server", "auth_server", source.SUNET_REVISION),
    "fixture": FIXTURE, "expected": EXPECTED,
    "commands": [["python", "-IB", ADAPTER, "--runtime"], SENDER,
                 ["python", "-IB", ADAPTER, "sunet-auth-server/src"]],
    "bindings": {"upstream_license": "BSD-2-Clause", "service": "GrantRequest model and get_interaction_hash only",
                 "requirements_sha256": MANIFEST_SHA256},
    "pending": {},
}}


def frame(raw, label):
    require(len(raw) <= MAX_FRAME_BYTES, "oversized interaction frame")
    return independent.decode(raw, label)


def runtime(profile, *, root, python):
    require(profile == PROFILE and root and python, "expected SUNET checkout and Python")
    manifest = source.checked_source(root, interaction=True)
    require(upstream.digest(manifest.encode()) == MANIFEST_SHA256, "different SUNET interaction requirements")
    return environment(python, manifest)


def environment(python, manifest):
    """Bind the selected grant or interaction environment to its installed wheel contents."""
    pinned = [line.split()[0] for line in manifest.splitlines()]
    packages = {name.partition("[")[0]: version for name, version in (item.split("==") for item in pinned)}
    raw = upstream.child([python, "-IB", peers.ROOT / ADAPTER, "--runtime"], {}, peers.ROOT,
                         timeout=upstream.PROBE_TIMEOUT_SECONDS)
    probe = frame(raw, "SUNET environment")
    independent.fields(probe, ("runtime", "packages", "files_sha256"), "SUNET environment")
    require(probe["packages"] == packages, "different SUNET dependencies")
    require(isinstance(probe["runtime"], str) and re.fullmatch(r"CPython 3\.13\.[0-9]+", probe["runtime"]),
            "expected CPython 3.13")
    require(isinstance(probe["files_sha256"], str) and re.fullmatch("[0-9a-f]{64}", probe["files_sha256"]),
            "invalid SUNET package digest")
    return {"receiver_runtime": probe["runtime"], "wheel_files_sha256": probe["files_sha256"],
            "requirements": " ".join(pinned)}


def samples():
    """Keep the published answers out of both adapters' inputs."""
    published = FIXTURE["rfc9635"]
    raw = (peers.ROOT / published["source"]).read_bytes()
    require(upstream.digest(raw) == published["sha256"], "different interaction vectors")
    vectors = {row["id"]: row for row in independent.decode(raw, "interaction vectors")["vectors"]}
    finishes, answers = {}, {}
    for method, name in published["vectors"].items():
        row = vectors[name]
        require(row["hash_method"] == ("sha-256" if method == "default" else method),
                "different published finish method")
        answers[f"rfc9635-{method}"] = row["expected"]
        for sample, values in (("rfc9635", row), ("synthetic", FIXTURE["synthetic"])):
            inputs = {field: values[field]
                      for field in ("client_nonce", "as_nonce", "interact_ref", "grant_endpoint")}
            if method != "default":
                inputs["hash_method"] = method
            finishes[f"{sample}-{method}"] = inputs
    return finishes, answers


def check_sender(raw, finishes):
    sender = frame(raw, "SDK interactions")
    independent.fields(sender, ("requests", "finishes"), "SDK interactions")
    independent.fields(sender["finishes"], finishes, "SDK finish values")
    requests = {}
    for mode, finish in FIXTURE["starts"].items():
        interaction = {"start": [mode], "finish": {**finish, "nonce": FIXTURE["synthetic"]["client_nonce"]}}
        identity = {"client": FIXTURE["client"], "subject": FIXTURE["subject"], "interact": interaction}
        requests[f"{mode}-identity"] = identity
        requests[f"{mode}-token"] = {**identity, "access_token": FIXTURE["access_token"]}
    independent.fields(sender["requests"], requests, "SDK requests")
    for case, body in sender["requests"].items():
        require(isinstance(body, str) and independent.decode(body, "SDK request") == requests[case],
                "SDK request differs from the interaction recipe")
    return sender


def decisions(raw, sender, answers):
    result = frame(raw, "SUNET results")
    independent.fields(result, ("requests", "finishes"), "SUNET results")
    for group, values in result.items():
        require(isinstance(values, dict) and values.keys() <= sender[group].keys(), "unexpected SUNET case")
    actual = {}
    for case, row in result["requests"].items():
        independent.fields(row, ("body_sha256", "result"), "SUNET model result")
        require(row["body_sha256"] == upstream.digest(sender["requests"][case].encode()),
                "SUNET result for a different request")
        verdict = row["result"]
        require(verdict in ("preserved", "changed interaction", "changed token request", "changed another field",
                            "refused for missing access_token", "refused for another reason"),
                "unknown SUNET result")
        mode, variant = case.split("-", 1)
        shape = "identity-only" if variant == "identity" else "with access_token"
        actual[case] = f"{mode} {shape} {verdict}"
    for case, received in result["finishes"].items():
        sample, method = case.split("-", 1)
        value = sender["finishes"][case]
        require(all(isinstance(v, str) and len(v) == FINISH_LENGTHS[method] and re.fullmatch("[a-zA-Z0-9_-]+", v)
                    for v in (received, value)),
                "invalid finish value")
        verdict = "matched" if received == value else "differed"
        if case in answers and value == received != answers[case]:
            verdict = "differed from published value"
        actual[case] = f"{sample} {method} finish {verdict}"
    return actual


def observe(profile, data, env, work, *, root, python):
    require(profile == PROFILE and data == (json.dumps(FIXTURE, indent=2, sort_keys=True) + "\n").encode(),
            "different interaction fixture")
    finishes, answers = samples()
    recipe = {key: FIXTURE[key] for key in ("client", "subject", "access_token", "starts")}
    recipe["finishes"] = finishes
    sender = check_sender(upstream.child(SENDER, env, peers.ROOT, json.dumps(recipe).encode()), finishes)
    receiver = {"requests": sender["requests"], "finishes": finishes}
    command = [python, "-IB", peers.ROOT / ADAPTER, root / "src"]
    raw = upstream.child(command, {}, work, json.dumps(receiver).encode())
    return decisions(raw, sender, answers)
