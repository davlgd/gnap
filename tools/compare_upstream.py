"""Plan a pinned local comparison, then run that exact plan in separate processes."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import independent_peers as independent, peer_controls as controls, peer_evidence as peers
from tools.independent_peers import require
from tools.peer_profiles import POLICY, fixture as recipe
from tools.upstream_source import SUNET_REVISION, checked_source

DIRECTORY = "tools/interop/upstream"
PROBE_TIMEOUT_SECONDS = 30
BISCUIT = "gnap-biscuit-policy/1"
GRANT = "gnap-grant-model/1"
GO_REVISION = "8c959b915620ec55e672fdf90bd769c874e70257"
GO_MODULE = "github.com/eclipse-biscuit/biscuit-go/v2"
GO_VERSION = "v2.2.2"
GO_SUM = "h1:s2dGIIxFo8tl1CoUg51fXlvTmijQV1ApzFyOzEzlmxQ="
SENDER = [*controls.DEMO, "grant_peer"]
RECEIVER = ["python", "-IB", f"{DIRECTORY}/sunet.py", "sunet-auth-server/src"]
POLICY_SENDER = [*controls.COMMANDS["biscuit"], "--", "--recipe"]
GO_SOURCE = ["go", "list", "-mod=readonly", "-m", "-json", GO_MODULE]
GO = ["go", "run", "-mod=readonly", "."]
GRANT_CASES = {"grant": "accepted", "missing-client": "refused",
               "scalar-actions": "refused", "httpsig": "verified", "unsigned": "refused"}
# A deadline refusal in the Rust application precedes proof verification.
# This comparison records only its portable policy decision.
FILES = {
    "original-notes": ("original notes", ""),
    "original-photo": ("original photo", ""),
    "restricted-notes": ("restricted notes", ""),
    "restricted-photo": ("restricted photo", ""),
    "before-cutoff": ("restricted notes", " at 1700000119"),
    "at-cutoff": ("restricted notes", " at 1700000120"),
    "no-shorter-deadline": ("notes only", " at 1700000120"),
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fixture(profile):
    if profile == GRANT:
        return (peers.ROOT / DIRECTORY / "grant.json").read_bytes()
    require(profile == BISCUIT, "unknown comparison")
    return recipe(profile)


def participant(repository, implementation, revision):
    return {"owner": repository.split("/")[1], "repository": repository,
            "implementation": implementation, "revision": revision}


def build(profile, revision, environment, data):
    local = participant(independent.PROJECT, "gnap-client", revision)
    if profile == GRANT:
        role = "as"
        external = participant("github.com/sunet/sunet-auth-server", "auth_server", SUNET_REVISION)
        expected = GRANT_CASES
        commands = [SENDER, RECEIVER]
        if "wheel_files_sha256" in environment:
            commands.insert(0, ["python", "-IB", f"{DIRECTORY}/interaction.py", "--runtime"])
        bindings = {"upstream_license": "BSD-2-Clause", "service": "in-memory settings and ASGI request"}
    else:
        require(profile == BISCUIT, "unknown comparison")
        role = "files"
        external = participant("github.com/eclipse-biscuit/biscuit-go", "biscuit-go", GO_REVISION)
        expected = POLICY
        commands = [POLICY_SENDER, GO_SOURCE, ["go", "mod", "verify"], GO]
        bindings = {"upstream_license": "Apache-2.0", "go_module": GO_MODULE,
                    "version": GO_VERSION, "module_sum": GO_SUM, "go_directory": f"{DIRECTORY}/biscuit"}
    plan = {"schema": "gnap-peer-plan/1", "expected": expected,
            "run": {"direction": ["client", role], "roles": {"client": local, role: external},
                    "profile": profile, "commands": commands,
                    "fixture": {"kind": "synthetic", "origin": independent.PROJECT, "revision": revision,
                                "license": "Apache-2.0", "sha256": digest(data)},
                    "environment": {**environment, **bindings, "adapter_repository": independent.PROJECT,
                                    "adapter_revision": revision}}}
    independent.check_plan(plan, data, revision, BISCUIT if profile == BISCUIT else None)
    return (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode()


def child(command, env, cwd, data=None, timeout=peers.COMPARISON_TIMEOUT_SECONDS):
    job = peers.run_process(command, cwd=cwd, env=env, timeout=timeout, data=data,
                            stderr=subprocess.PIPE if command == POLICY_SENDER else subprocess.DEVNULL)
    job.check_returncode()
    return job.stdout


@contextmanager
def process_stage(name, *, policy_recipe=None):
    """Keep process failures in the existing report category. Describe the stage on stderr."""
    try:
        yield
    except (OSError, subprocess.SubprocessError) as error:
        outcome = controls.process_outcome(error)
        if policy_recipe is not None and getattr(error, "output", None):
            try:
                transcript = rust_recipe(policy_recipe, error.output)
            except peers.EvidenceError:
                name = "Rust policy recipe"
            else:
                diagnostic = error.stderr if isinstance(error, subprocess.CalledProcessError) else None
                name = controls.rust_progress(transcript, diagnostic)
        print(f"{name}: {outcome}", file=sys.stderr)
        raise


def go_context(env):
    local = {k: env[k] for k in ("HOME", "PATH", "GOPATH", "GOCACHE", "GOMODCACHE", "TMPDIR") if k in env}
    local.update(GOPROXY="off", GOENV="off", GOWORK="off", GOTOOLCHAIN="local")
    return local, peers.ROOT / DIRECTORY / "biscuit"


def runtime(profile, python):
    def version(command, env, cwd=peers.ROOT):
        with process_stage("Tool version check"):
            return child(command, env, cwd, timeout=PROBE_TIMEOUT_SECONDS).decode().strip()

    sender = dict(os.environ, CARGO_NET_OFFLINE="true")
    versions = {"os": platform.system(), "arch": platform.machine(),
                "rust": version(["rustc", "--version"], sender),
                "cargo": version(["cargo", "--version"], sender)}
    if profile == GRANT:
        versions["receiver_runtime"] = version([python, "-IB", "--version"], {})
    else:
        versions["receiver_runtime"] = version(["go", "version"], *go_context(os.environ))
    if not all(versions.values()):
        raise FileNotFoundError("unavailable comparison tool")
    return versions


def check_frame(raw, data):
    frame = independent.decode(raw, "grant frame")
    independent.fields(frame, ("method", "url", "body", "headers", "unsigned", "controls"), "grant frame")
    request = independent.decode(frame["body"], "grant request")
    independent.fields(request, ("client", "access_token"), "grant request")
    source = independent.decode(data, "grant fixture")
    require(frame["method"] == "POST" and frame["url"] == source["endpoint"], "wrong request target")
    require(request["access_token"] == {"access": source["access"]}, "unexpected access")
    independent.fields(request["client"], ("key",), "client")
    key = request["client"]["key"]
    independent.fields(key, ("proof", "jwk"), "public key")
    independent.fields(key["jwk"], ("kty", "crv", "x", "alg", "kid"), "public JWK")
    require(key["jwk"]["kid"] == "reader" and key["jwk"]["alg"] == "EdDSA", "wrong key declaration")
    headers = frame["headers"]
    names = [name.lower() for name, value in headers if value]
    require(sorted(names) == ["content-digest", "content-type", "signature", "signature-input"]
            and len(headers) == len(names), "unexpected grant headers")
    require(all(v == "application/json" for k, v in headers if k.lower() == "content-type"),
            "unexpected grant media type")
    bare = [h for h in headers if h[0].lower() not in ("signature", "signature-input")]
    require(frame["unsigned"] == bare, "different unsigned control")
    require(key["proof"] == "httpsig" and key["jwk"]["kty"] == "OKP"
            and key["jwk"]["crv"] == "Ed25519", "wrong key proof")
    missing = {"access_token": request["access_token"]}
    scalar = independent.decode(frame["body"], "grant request")
    scalar["access_token"]["access"][0]["actions"] = "read"
    require(frame["controls"] == [{"request": case, "accepted": False} for case in (missing, scalar)]
            and all(c["accepted"] is False for c in frame["controls"]),
            "unexpected Rust control")


def decisions(raw, cases, label):
    result = independent.decode(raw, label)
    require(isinstance(result, dict) and result.keys() <= cases.keys(), f"unexpected fields in {label}")
    return result


def grant(data, env, root, python, work):
    manifest = checked_source(root)
    wheels = dict(line.split()[0].split("==") for line in manifest.splitlines())
    raw = child(SENDER, env, peers.ROOT, data)
    check_frame(raw, data)
    command = [python, "-IB", peers.ROOT / DIRECTORY / "sunet.py", root / "src"]
    # Give the adapter a clean environment with no service settings.
    output = child(command, {}, work, json.dumps(wheels).encode() + b"\n" + raw)
    checked_source(root)
    return grant_decisions(decisions(output, GRANT_CASES, "SUNET decisions"))


def grant_decisions(actual):
    skipped = actual.get("grant") == "refused"
    if "grant" not in actual:
        # Proofs are either both evaluated or both skipped, even in a partial report.
        skipped = "not evaluated" in (actual.get("httpsig"), actual.get("unsigned"))
    for case, decision in actual.items():
        if case in ("httpsig", "unsigned") and skipped:
            valid = ("not evaluated",)
        elif case == "httpsig":
            valid = ("verified", "refused")
        elif case == "grant":
            valid = ("accepted", "refused", "changed")
        else:
            valid = ("refused", "accepted")
        require(decision in valid, "unknown SUNET decision")
    return actual


POLICY_DECISIONS = ("allow", "resource", "time", "before-issue", "expired", "denied", "no-match")


def policy_label(case, verdict):
    label, instant = FILES[case]
    require(verdict in POLICY_DECISIONS, "unknown Go decision")
    value = "allow" if verdict == "allow" else "deny"
    if verdict != "allow" and (case, verdict) not in {("restricted-photo", "resource"), ("at-cutoff", "time")}:
        value += " by " + verdict
    return f"{label} policy {value}{instant}"


def policy_decisions(raw):
    result = decisions(raw, FILES, "Go policy decisions")
    return {case: policy_label(case, verdict) for case, verdict in result.items()}


def rust_recipe(data, output):
    raw, separator, transcript = output.partition(b"\n")
    supplied = independent.decode(raw, "Rust policy recipe")
    require(separator and (json.dumps(supplied, sort_keys=True) + "\n").encode() == data,
            "different Rust policy recipe")
    return transcript


def check_policy_sender(data, env):
    with process_stage("Biscuit sender", policy_recipe=data):
        output = child(POLICY_SENDER, env, peers.ROOT)
    transcript = rust_recipe(data, output)
    try:
        controls.transcript("biscuit", transcript)
    except peers.EvidenceError as error:
        raise peers.EvidenceError(f"{controls.rust_progress(transcript)}: incomplete or unexpected control") from error


def policy(data, env):
    check_policy_sender(data, env)
    local, folder = go_context(env)
    with process_stage("Go module lookup"):
        module = independent.decode(child(GO_SOURCE, local, folder), "Go module")
    require(module["Path"] == GO_MODULE and module["Version"] == GO_VERSION and module["Sum"] == GO_SUM
            and "Replace" not in module, "unexpected Biscuit Go module")
    with process_stage("Go module verification"):
        require(child(["go", "mod", "verify"], local, folder).strip() == b"all modules verified",
                "missing Go module verification")
    with process_stage("Go receiver"):
        return policy_decisions(child(GO, local, folder, data))


def response(plan, pin, actual, failure=None):
    require(actual.keys() <= plan["expected"].keys(), "unexpected comparison case")
    if plan["run"]["profile"] == GRANT:
        grant_decisions(actual)
    else:
        for case, value in actual.items():
            require(value in {policy_label(case, verdict) for verdict in POLICY_DECISIONS},
                    "unknown policy observation")
    records = {}
    for case, expected in plan["expected"].items():
        value = actual.get(case)
        if failure:
            status, reason = "unavailable", failure
        elif value is None:
            status, reason = "missing", "no result"
        elif value == "not evaluated":
            status, value = "unsupported", None
            reason = ("receiver declined the grant model" if actual.get("grant") == "refused"
                      else "receiver skipped proof checks")
        elif expected == value:
            status, reason = "observed", None
        else:
            status, reason = "mismatched", "different decision"
        records[case] = {"status": status, "actual": value, "difference": reason}
        independent.classify(records[case], expected)
    return {"schema": "gnap-peer-comparison/1", "plan_sha256": pin,
            "run": plan["run"], "outcomes": records}


def execute(profile, data, root, python, revision, versions):
    with tempfile.TemporaryDirectory(prefix="gnap-comparison-") as target:
        env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=target,
                   CARGO_BUILD_BUILD_DIR=target, TMPDIR=target, TEMP=target, TMP=target)
        if profile == GRANT:
            require(root is not None, "pass the SUNET checkout")
            actual = grant(data, env, root, python, Path(target))
        else:
            actual = policy(data, env)
        require(revision == peers.checkout() and runtime(profile, python) == versions,
                "inputs changed during comparison")
        return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "run"))
    parser.add_argument("profile", choices=(GRANT, BISCUIT))
    parser.add_argument("directory", type=Path, help="plan and fixture directory outside the checkout")
    parser.add_argument("--python", type=Path, help="isolated Python for SUNET")
    parser.add_argument("--sunet", type=Path, help="clean checkout of SUNET Auth Server")
    parser.add_argument("--sha256", help="previously reviewed plan digest")
    args = parser.parse_args()
    folder = args.directory.resolve()
    require(not folder.is_relative_to(peers.ROOT), "use a directory outside the checkout")
    if args.profile == GRANT and not (args.python and args.sunet):
        parser.error("pass --python and --sunet for the GNAP grant")
    python = args.python.absolute() if args.python else None
    root = args.sunet.resolve() if args.sunet else None
    revision = peers.checkout()
    data = fixture(args.profile)
    if args.action == "plan":
        if args.profile == GRANT:
            checked_source(root)
        encoded = build(args.profile, revision, runtime(args.profile, python), data)
        folder.mkdir()
        (folder / "fixture.json").write_bytes(data)
        (folder / "plan.json").write_bytes(encoded)
        print(digest(encoded))
        return 0
    encoded = (folder / "plan.json").read_bytes()
    require(digest(encoded) == args.sha256 and (folder / "fixture.json").read_bytes() == data,
            "plan or fixture changed")
    plan = independent.decode(encoded, "comparison plan")
    independent.check_plan(plan, data, revision)
    require(plan["run"]["profile"] == args.profile, "different profile")
    try:
        versions = runtime(args.profile, python)
        require(encoded == build(args.profile, revision, versions, data), "plan differs from checkout or tools")
        actual = execute(args.profile, data, root, python, revision, versions)
        report = response(plan, args.sha256, actual)
    except (OSError, subprocess.SubprocessError) as error:
        report = response(plan, args.sha256, {}, type(error).__name__)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all(row["status"] == "observed" for row in report["outcomes"].values()) else 1


if __name__ == "__main__":
    peers.install_exit_handlers()
    try:
        sys.exit(main())
    except peers.EvidenceError as error:
        sys.exit(str(error))
    except (KeyError, TypeError, IndexError, ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Comparison unavailable ({type(error).__name__})")
