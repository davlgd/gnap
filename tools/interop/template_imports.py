"""Read two pinned sets of GNAP templates with an offline gnap-conformance binary."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

# tests/conformance/gnap in ciresnave/auth-framework, MIT OR Apache-2.0.
TRANSACTIONS = {
    "32a8d099460bdd218820f09dea867663d626c819":
        "56a213daef9f20cdaa0797a649a1f7605a6c4777b64f9bde5edd7806d9f8463e",
    "2bb29a3d4954a7535f64eaf7299c9c0f8790400c":
        "c4769454019d22256b8a38024502159d08fe06b503832e4a30c1ba6d8f66ea36",
}
DISCOVERY = "6ec2d2a6318e3fba52e7beb064f42b994308e291cc8d61f52002fee1cf9a4722"
GRANTS = ("tx-access-direct", "tx-continue-offered", "tx-subject-only")
MAX_FILE_BYTES = 100_000
TIMEOUT_SECONDS = 10


class ComparisonRefused(ValueError):
    """A fixed diagnostic that the command can show without local paths."""


def vectors(path, digest):
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_FILE_BYTES + 1)
    except OSError:
        raise ComparisonRefused(f"could not read {path.name}") from None
    if len(raw) > MAX_FILE_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ComparisonRefused(f"{path.name} differs from the pinned input")
    return {entry["id"]: entry for entry in json.loads(raw)["vectors"]}


def inputs(grants, resource):
    for name in GRANTS:
        template = grants[name]["request"]
        if "client" in template or grants[name]["client_key"] != "dpop":
            raise ComparisonRefused(f"unexpected template for {name}")
        # A reference isolates the required field. The upstream driver adds a key.
        for case, body in (("template", template), ("reference", dict(template, client="reader"))):
            yield f"{name}.{case}", {"kind": "grant_request", "body": json.dumps(body)}

    assertions = resource["rs-discovery-document"]["expect"]["assert"]
    document = {a["path"].removeprefix("/"): a["value"] for a in assertions if a["op"] == "equals"}
    if document["token_formats_supported"] != ["opaque"]:
        raise ComparisonRefused("unexpected discovery assertions")
    for name in ("opaque", "biscuit"):
        body = dict(document, token_formats_supported=[name])
        yield f"format.{name}", {
            "kind": "rs_discovery", "body": json.dumps(body),
            "rs_context": {
                "grant_request_endpoint": "https://as.example.test/tx",
                "discovery_url": "https://as.example.test/.well-known/gnap-as-rs",
            },
        }


PROFILES = {
    "grant_request": "gnap-import-diagnostics-v1",
    "rs_discovery": "gnap-rs-discovery-import-v1",
}


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate report field")
    return fields


def reject_constant(_):
    raise ValueError("non-JSON number")


def observe(reader, envelope):
    result = subprocess.run(
        [reader, "analyze", "--json"], input=json.dumps(envelope).encode(),
        capture_output=True, timeout=TIMEOUT_SECONDS,
    )
    if result.returncode not in (0, 1, 2) or result.stderr:
        raise OSError("the reader did not produce an import report")
    report = json.loads(result.stdout.decode("utf-8"), object_pairs_hook=unique_fields,
                        parse_constant=reject_constant)
    if (type(report["schema_version"]) is not int or report["schema_version"] != 1
            or report["observation"]["source"] != "import"
            or report["profile"] != PROFILES[envelope["kind"]]
            or report["kind"] != envelope["kind"] or report["certification"] is not False):
        raise ValueError("unexpected import report")
    if not isinstance(report["checks"], list):
        raise ValueError("expected an array of checks")
    checks = {}
    for check in report["checks"]:
        name, status = check["id"], check["status"]
        if not isinstance(name, str) or not name or status not in ("pass", "fail", "not_tested"):
            raise ValueError("unexpected check identifier or status")
        if name in checks:
            raise ValueError("duplicate check identifier")
        checks[name] = status
    return result.returncode, checks


def expected(case):
    unobserved = {"content-digest": "not_tested"}
    if case in ("format.opaque", "format.biscuit"):
        known = case == "format.biscuit"
        return (0 if known else 2), {
            **unobserved,
            "rs-message-json-object": "pass",
            "rs-json-unambiguous": "pass",
            "rs-discovery-grant-endpoint": "pass",
            "rs-discovery-grant-identity": "pass",
            "rs-discovery-declared-location": "pass",
            "rs-discovery-introspection-endpoint": "pass",
            "rs-discovery-registration-endpoint": "pass",
            "rs-discovery-token-formats": "pass" if known else "not_tested",
            "rs-discovery-key-proofs": "not_tested",
            "rs-extension-semantics": "not_tested",
            "rs-authentication-and-state": "not_tested",
            "rs-http-and-discovery-publication": "not_tested",
        }
    grant, how = case.split(".")
    if grant not in GRANTS or how not in ("template", "reference"):
        raise ComparisonRefused("unexpected transaction case")
    unobserved.update(dict.fromkeys(
        ("request-proof", "grant-lifecycle", "resource-server", "transport-and-interop"), "not_tested"
    ))
    if how == "template":
        return 1, {"message-shape": "fail", **unobserved}
    return 0, {
        "message-shape": "pass",
        "key-presentation": "not_tested",
        "display-uris": "not_tested",
        "interaction-finish": "not_tested",
        "user-identifiers": "not_tested",
        **unobserved,
    }


def outcome(reader, envelope, wanted):
    try:
        code, checks = observe(reader, envelope)
    except subprocess.TimeoutExpired:
        return {"status": "unavailable", "reason": "reader timeout"}
    except OSError as error:
        # A missing interpreter or loader can also raise FileNotFoundError.
        if isinstance(error, FileNotFoundError) and not Path(reader).exists():
            return {"status": "missing", "reason": "reader absent"}
        return {"status": "unavailable", "reason": "could not run reader"}
    except (ValueError, KeyError, TypeError, RecursionError):
        return {"status": "mismatched", "reason": "unexpected import report"}
    result = {"exit": code, "checks": checks}
    if wanted == (code, checks):
        return dict(result, status="observed")
    return dict(result, status="mismatched", expected={"exit": wanted[0], "checks": wanted[1]})


def compare(reader, directory, revision):
    grants = vectors(directory / "vectors.json", TRANSACTIONS[revision])
    resource = vectors(directory / "rs-vectors.json", DISCOVERY)
    results = {}
    for case, envelope in inputs(grants, resource):
        if case in results:
            raise ComparisonRefused("duplicate import case")
        results[case] = outcome(reader, envelope, expected(case))
    if len(results) != 8:
        raise ComparisonRefused("missing import case")
    return {"source": revision, "imports": results}


def fingerprint(path, label):
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        raise ComparisonRefused(f"could not read the {label} for hashing") from None


def fingerprints(reader):
    adapter = fingerprint(Path(__file__), "comparison script")
    binary = fingerprint(reader, "reader executable") if reader.is_file() else None
    return adapter, binary


def run(reader, directory, revision, sdk):
    if not re.fullmatch("[0-9a-f]{40}", sdk) or not sdk.strip("0"):
        raise ComparisonRefused("supply the full SDK commit")
    adapter, binary = fingerprints(reader)
    report = compare(reader, directory, revision)
    if (adapter, binary) != fingerprints(reader):
        raise ComparisonRefused("the reader or the adapter changed during comparison")
    return dict(report, recorded_sdk_revision=sdk, reader_sha256=binary, adapter_sha256=adapter,
                grants_sha256=TRANSACTIONS[revision], discovery_sha256=DISCOVERY)


def reader_path(path):
    try:
        return path.resolve(strict=True)
    except FileNotFoundError:
        # A missing reader gets a report with one status per import.
        return path.absolute()
    except (OSError, RuntimeError):
        # Python 3.11 and 3.12 raise RuntimeError for a symlink loop.
        raise ComparisonRefused("could not resolve the reader path") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", choices=TRANSACTIONS)
    parser.add_argument("directory", type=Path, help="directory with the two upstream JSON files")
    parser.add_argument("--reader", type=Path, required=True, help="path to gnap-conformance")
    parser.add_argument("--sdk", required=True, help="full SDK commit recorded when building the reader")
    args = parser.parse_args()
    try:
        report = run(reader_path(args.reader), args.directory, args.revision, args.sdk)
    except ComparisonRefused as error:
        print(f"Could not compare the imports: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print(f"Could not compare the imports ({type(error).__name__})", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    results = report["imports"]
    return int(any(r["status"] != "observed" for r in results.values()))


if __name__ == "__main__":
    sys.exit(main())
