"""Reconcile GNAP profile choices and compare optional lab discovery captures."""

import argparse
from collections import Counter
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools import check_registry, generate_registry, integration_review as integration

idx = integration.idx
ledger = idx.ledger
require = ledger.require
TABLES = {
    "excluded": ("exclusions", "occurrence role trigger registry model runtime discovery"),
    "divergence": ("divergences", "occurrence role configuration behavior rationale"),
    "design": ("design", "occurrence role trigger decision"),
    "guidance": ("guidance", "anchor role decision"),
}

# A view describes the adjacent capability, not the availability of the
# excluded behavior. For example, a redirect can run on a single device.
VIEWS = {
    "neither": ("No discovery switch", "No discovery switch"),
    "starts": ("app absent", "No start list"),
    "redirect": ("redirect advertised", "No start list"),
    "known-code": ("user_code advertised", "No start list"),
    "offered-code": ("user_code_uri advertised", "No start list"),
    "finish": ("No finish list", "No finish list"),
    "subjects": ("No subject list", "No subject list"),
    "assertions": ("No assertion list", "No assertion list"),
    "proofs": ("httpsig, jws, jwsd", "httpsig"),
    "rs-proofs": ("No RS provisioning switch", "httpsig only, no credential switch"),
    "formats": ("No format list", "No format list"),
}


# Keep each assertion tied to the AS decision that governs the metadata.
# A client that receives an app link does not publish this list.
LISTS = {
    "rfc9635:section-3.3-2.4.1:bcp14-1@AS": ("starts", "interaction_start_modes_supported"),
    "rfc9635:section-9-3.6.1:bcp14-1@AS": ("finish", "interaction_finish_methods_supported"),
    "rfc9635:section-9-3.10.1:bcp14-1@AS": ("subjects", "sub_id_formats_supported"),
    "rfc9635:section-9-3.12.1:bcp14-1@AS": ("assertions", "assertion_formats_supported"),
    "rfc9767:section-3.1-3.6.1:bcp14-1@AS": ("formats", "token_formats_supported"),
}


# Pin the adjacent discovery capability by occurrence and role, including
# roles without a discovery switch. LISTS also identifies the AS field to
# inspect in captured responses for the five metadata decisions.
EXCLUSION_VIEWS = {
    **{key: view for key, (view, _) in LISTS.items()},
    "rfc9635:section-2.3.1-1:bcp14-1@AS": "neither",
    "rfc9635:section-3-2.10.1:bcp14-1@AS": "neither",
    "rfc9635:section-3.5-3:bcp14-1@AS": "neither",
    "rfc9635:section-3.5-3:bcp14-2@client": "neither",
    "rfc9635:section-3.5-4:bcp14-2@AS": "neither",
    "rfc9635:section-3.5-4:bcp14-3@AS": "neither",
    "rfc9635:section-3.5-4:bcp14-4@AS": "neither",
    "rfc9635:section-3.5-5.2.1:bcp14-1@AS": "neither",
    "rfc9635:section-3.3-2.12.1:bcp14-3@AS": "neither",
    "rfc9635:section-3.3.2-1:bcp14-1@AS": "starts",
    "rfc9635:section-3.3.2-1:bcp14-2@AS": "starts",
    "rfc9635:section-3.3.2-4:bcp14-1@client": "starts",
    "rfc9635:section-3.3.2-4:bcp14-2@client": "starts",
    "rfc9635:section-4-16:bcp14-1@AS": "neither",
    "rfc9635:section-4.1.1-3:bcp14-4@client": "redirect",
    "rfc9635:section-2.4-7:bcp14-1@AS": "neither",
    "rfc9635:section-3.4-3.6.1:bcp14-1@client": "neither",
    "rfc9635:section-3.4-8:bcp14-3@client": "subjects",
    "rfc9635:section-3.4-10:bcp14-1@AS": "subjects",
    "rfc9635:section-4.1.2-1:bcp14-1@client": "known-code",
    "rfc9635:section-4.1.3-1:bcp14-1@client": "offered-code",
    "rfc9635:section-3.1-2.2.1:bcp14-1@AS": "neither",
    "rfc9635:section-5-18:bcp14-1@AS": "neither",
    "rfc9635:section-5.2-4:bcp14-2@AS": "neither",
    "rfc9635:section-3.2.1-6.2.1:bcp14-1@AS": "neither",
    "rfc9635:section-7.2-6:bcp14-1@client": "neither",
    "rfc9635:section-7.1-5.2.1:bcp14-3@client": "proofs",
    "rfc9635:section-7.1-5.4.1:bcp14-1@client": "proofs",
    "rfc9635:section-7.1-5.6.1:bcp14-1@client": "proofs",
    "rfc9635:section-7.1.1-3:bcp14-1@client": "proofs",
    "rfc9635:section-7.1.2-1:bcp14-1@AS": "proofs",
    "rfc9635:section-7.1.2-1:bcp14-1@client": "proofs",
    "rfc9635:section-7.1.2-1:bcp14-2@AS": "proofs",
    "rfc9635:section-7.1.2-1:bcp14-2@client": "proofs",
    "rfc9767:section-2.1.14-4:bcp14-3@AS": "neither",
    "rfc9767:section-2.2-6:bcp14-1@AS": "formats",
    "rfc9767:section-2.2-6:bcp14-1@RS": "formats",
    "rfc9767:section-3.2-7:bcp14-1@AS": "rs-proofs",
    "rfc9767:section-3.2-7:bcp14-2@RS": "rs-proofs",
    "rfc9767:section-3.3-16.4.1:bcp14-1@AS": "neither",
    "rfc9767:section-3.3-16.12.1:bcp14-1@AS": "neither",
    "rfc9767:section-3.3-16.16.1:bcp14-1@AS": "neither",
    "rfc9767:section-3.3-16.20.1:bcp14-1@AS": "neither",
    "rfc9767:section-3.3-18:bcp14-1@AS": "neither",
    "rfc9767:section-3.4-2.6.1:bcp14-1@RS": "formats",
    "rfc9767:section-3.4-7.4.1:bcp14-1@AS": "neither",
}


def lab_origin(base, development):
    """Match the canonical HTTPS origin or an explicit loopback development run."""
    try:
        url = urlsplit(base)
        host = url.hostname or ""
        if ":" in host:
            host = f"[{IPv6Address(host).compressed}]"
        elif host.rsplit(".", 1)[-1].isdigit():
            host = str(IPv4Address(host))
        else:
            require(all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part)
                        for part in host.split(".")), "Invalid lab origin")
        number = url.port
        port = "" if number in (None, 443 if url.scheme == "https" else 80) else f":{number}"
    except ValueError as error:
        raise ledger.LedgerError("Invalid lab origin") from error
    require(number != 0 and base == f"{url.scheme}://{host}{port}" and "%" not in host, "Invalid lab origin")
    if url.scheme == "https":
        require(not development, "--development requires loopback HTTP")
    else:
        require(url.scheme == "http" and host in ("127.0.0.1", "localhost", "[::1]"), "Invalid lab origin")
        require(development, "Loopback HTTP is for development only")


def discovery(rows, captures, development=False):
    """Compare lab capabilities only. The HTTP smoke suite also checks the routes."""
    ledger.fields(captures, {"client", "resource"}, "lab discovery pair")
    client, resource = captures["client"], captures["resource"]
    require(isinstance(client, dict) and isinstance(resource, dict), "Expected two discovery objects")
    for key, (view, field) in LISTS.items():
        require(key in rows and rows[key]["discovery"] == view, f"Missing discovery review for {key}")
        if view == "starts":
            require(client.get(field) == ["redirect", "user_code", "user_code_uri"] and
                    field not in resource, f"Unexpected interaction start profile for {key}")
        else:
            require(field not in client and field not in resource, f"Unexpected {field} for {key}")
    require(client.get("key_proofs_supported") == ["httpsig", "jws", "jwsd"] and
            resource.get("key_proofs_supported") == ["httpsig"], "Unexpected lab proof profile")
    require(client.get("key_rotation_supported") is False, "Unexpected lab client rotation setting")
    ledger.fields(client, {"grant_request_endpoint", "interaction_start_modes_supported",
                           "key_proofs_supported", "key_rotation_supported"}, "lab client discovery")
    ledger.fields(resource, {"grant_request_endpoint", "introspection_endpoint",
                             "key_proofs_supported", "resource_registration_endpoint"}, "lab RS discovery")
    grant = client["grant_request_endpoint"]
    require(isinstance(grant, str) and grant.endswith("/gnap") and grant == resource["grant_request_endpoint"],
            "Mismatched lab grant endpoints")
    base = grant.removesuffix("/gnap")
    lab_origin(base, development)
    require(resource["introspection_endpoint"] == base + "/introspect" and
            resource["resource_registration_endpoint"] == base + "/register-resources",
            "Mismatched lab RS endpoints")


def table(kind):
    name, columns = TABLES[kind]
    path = idx.ROOT / integration.DIRECTORY / (name + ".tsv")
    header, *rows = path.read_text(encoding="utf-8").splitlines() or [""]
    keys = columns.split()
    require(header.split("\t") == keys and rows, f"Missing records or wrong header in {path.name}")
    for line in rows:
        cells = line.split("\t")
        require(len(cells) == len(keys), f"Wrong column count for {'@'.join(cells[:2])} in {path.name}")
        yield dict(zip(keys, cells))


def reconcile(kind, expected, records):
    if kind == "excluded":
        require(EXCLUSION_VIEWS.keys() == expected.keys(), "Reconcile discovery views with exclusions")
    result = {}
    for item in records:
        key = item["anchor"] + "@" + item["role"] if kind == "guidance" else integration.identity(item)
        require(key in expected and key not in result, f"Unexpected or duplicate {kind} assignment {key}")
        fields = TABLES[kind][1].split()
        for field in fields:
            value = item.get(field, "").strip()
            require(value and (value != "-" or field == "registry"), f"Missing {field} for {key}")
        if kind == "excluded":
            view = item["discovery"]
            require(view in VIEWS and EXCLUSION_VIEWS[key] == view,
                    f"Missing discovery review for {key}")
            client, resource = VIEWS[view]
            item = {**item, "client_view": client, "resource_view": resource}
            if item["registry"] != "-":
                registry, _, spelling = item["registry"].partition("/")
                stem = "gnap-" + registry
                require(stem in generate_registry.VALUE_REGISTRIES or stem in generate_registry.FIELD_REGISTRIES,
                        f"Unknown registry for {key}")
                require(spelling in generate_registry.entries(stem), f"Unknown registry spelling for {key}")
        if kind == "divergence":
            dev = item["configuration"] == "Development only"
            require(dev == (expected[key]["strength"] == "obligation"), f"Wrong development scope for {key}")
        result[key] = {**expected[key], **item}
    require(expected.keys() == result.keys(), f"Missing {kind} assignments {sorted(expected.keys() - result.keys())}")
    return result


def build(captures=None, development=False):
    index = idx.checked()
    qualified = integration.qualify.build(idx.ROOT, index)
    require(check_registry.check() == (23, 110), "Reconcile GNAP registries")
    records = {integration.identity(r): r for r in qualified["decisions"]}
    require(len(records) == 620, "Reconcile role assignments")
    contracts = idx.table(idx.ROOT / integration.DIRECTORY / "contracts.tsv", integration.FIELDS)
    records.update(integration.contracts(qualified, contracts))
    for kind in ("excluded", "design", "divergence"):
        rows = {k: v for k, v in records.items() if v["applicability"] == kind}
        extra = reconcile(kind, rows, table(kind))
        if kind == "excluded" and captures is not None:
            discovery(extra, captures, development)
        records.update(extra)
    guidance = {k + "@" + v["role"]: v for k, v in index["guidance"].items()}
    separate = reconcile("guidance", guidance, table("guidance"))
    reasons = {"selected": "limit", "contract": "expected", "excluded": "runtime",
               "design": "decision", "divergence": "rationale"}
    recommendations = {k: v[reasons[v["applicability"]]] for k, v in records.items()
                       if v["strength"] == "recommendation"}
    require(len(recommendations) == 57 and all(r.strip() and r != "-" for r in recommendations.values()),
            "Reconcile recommendations")
    return {"schema": "gnap-scope-review/1", "index_sha256": qualified["index_sha256"],
            "scope": "Offline review only. No observation of a deployment or claim of conformance.",
            "allow_development_http": development,
            "discovery_pair_sha256": idx.fingerprint(captures) if captures is not None else None,
            "decisions": records, "recommendations": recommendations, "guidance": separate}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "report"))
    parser.add_argument("--discovery", type=Path, help="lab client and resource discovery JSON pair")
    parser.add_argument("--development", action="store_true", help="require a loopback HTTP lab pair")
    args = parser.parse_args()
    if args.development and not args.discovery:
        parser.error("--development requires --discovery")
    captures = ledger.read_json(args.discovery) if args.discovery else None
    if args.discovery:
        require(isinstance(captures, dict), "Expected lab discovery pair")
    result = build(captures, args.development)
    if args.command == "report":
        print(ledger.canonical(result), end="")
        return
    print(dict(Counter(row["applicability"] for row in result["decisions"].values())))
    print(f'{len(result["recommendations"])} recommendations and {len(result["guidance"])} separate guidance entries')
    print("Lab capability fields match" if args.discovery else "No discovery capture supplied")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ledger.LedgerError, ET.ParseError) as error:
        sys.exit(str(error))
