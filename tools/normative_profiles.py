"""Join the two in-memory Appendix C reports to their reviewed XML lists."""

import json

from tools import normative_index as idx

require = idx.require
RFC = "https://www.rfc-editor.org/rfc/rfc9635.html#"
TARGET = "local-sdk-in-memory"
SCOPE = (
    "Selected local SDK checks with simulated consent and a single public JWK. "
    "A failure concerns a scenario requirement, which can be stricter than GNAP. "
    "No browser, network, independent peer or certification."
)
STARTS = {"c1": ("redirect",), "c2": ("user_code", "user_code_uri")}
DECISIONS = {"allow": RFC + "section-3.2.1", "deny": RFC + "section-3.6"}
COUNTS = {"c1": 36, "c2": 72}
# idx.fingerprint of the reviewed {finding ID: detail} mapping for each command.
# A wording change requires inspecting the observations in cli/c1.rs and interaction.rs.
DETAILS = {
    "c1": "6641ce5f59295a00f7047547bd8eb23f6dd62247e9a729823aaf1f3d5d9bb578",
    "c2": "db0c8f998937d6ea495a7a84b9e6963b0c6f76a33826e7d73d7abf3c45f40fde",
}


def criteria(index, command):
    """Keep the original plural jwks spelling visible next to the SDK's jwk check."""
    number = command[1]
    prefix = f"section-appendix.c.{number}"
    block_id = f"rfc9635:{prefix}-1"
    key = block_id + ":bcp14-1"
    row = index["occurrences"].get(key, {})
    block = index["blocks"].get(block_id, {})
    require(row.get("block") == block_id and row.get("condition") == f"C.{number}"
            and row.get("keyword") == "MUST" and row.get("actors") == ["AS", "client"]
            and set(row.get("roles", {})) == {"AS", "client"}
            and all(decision.get("role") == role and decision.get("occurrence") == key
                    and decision.get("disposition") == "selected" for role, decision in row["roles"].items()),
            f"{command}: expected both reviewed roles for {key}")
    require(block.get("id") == block_id and block.get("anchor") == prefix + "-1"
            and block.get("source_url") == RFC + prefix + "-1"
            and block.get("section") == f"C.{number}"
            and [o.get("id") for o in block.get("occurrences", [])] == [key],
            f"{command}: unexpected XML context for {key}")

    finish = "redirect" if command == "c1" else "push"
    labels = {
        "start": "Interaction Start Methods: " + " and ".join(STARTS[command]),
        "finish": "Interaction Finish Methods: " + finish,
        "sha256": "Interaction Hash Algorithms: sha-256",
        "httpsig": "Key Proofing Methods: httpsig with no additional parameters",
        "jwk": "Key Formats: jwks with signature algorithm included in the key's alg parameter",
        "ps256": "JOSE Signature Algorithm: PS256",
        "opaque": "Subject Identifier Formats: opaque",
        "id-token": "Assertion Formats: id_token",
    }
    items = {name: {"anchor": f"{prefix}-2.{i}", "text": label}
             for i, (name, label) in enumerate(labels.items(), 1)}
    require(block.get("list_context") == [
        {"anchor": prefix + "-2", "kind": "ul", "items": list(items.values())}
    ], f"{command}: expected eight reviewed XML capabilities for {key}")
    return key, items


def observations(index, command):
    """Describe the expected ID bindings. Only validate() checks an actual run."""
    require(isinstance(command, str) and command in STARTS, "Unknown Appendix C command")
    key, items = criteria(index, command)
    roles = {"AS": {}, "client": {}}
    for role, starts in roles.items():
        for start in STARTS[command]:
            starts[start] = {}
            case = "c1" if command == "c1" else f"c2-{start}"
            for decision, reference in DECISIONS.items():
                prefix = f"{case}-{decision}-{role.lower()}-"
                features = {name: prefix + name for name in items}
                entry = {
                    "features": features,
                    "decision": {"id": prefix + "decision", "reference": reference},
                }
                if command == "c2" and role == "client":
                    # The receiver is a joint observation, never an extra finding.
                    entry["receiver"] = {
                        "method": "push",
                        "ids": [features["finish"], features["sha256"]],
                        "limit": "The SDK accepts the AS body in memory. Polling cannot establish "
                                 "receipt. HTTP delivery requires a separate check.",
                    }
                starts[start][decision] = entry
    return {
        "command": command, "occurrence": key, "reference": RFC + f"appendix-C.{command[1]}",
        "target": TARGET, "scope": SCOPE, "criteria": items, "roles": roles,
        "details_sha256": DETAILS[command],
        "limit": "The selected client exercises the full list. Appendix C allows a working "
                 "client subset. The AS minimum still applies. The SDK uses a single jwk with "
                 "alg under §7.1. Each decision check is separate from the eight capabilities.",
    }


def references(profile):
    expected = {}
    for starts in profile["roles"].values():
        for decisions in starts.values():
            for case in decisions.values():
                for label in case["features"].values():
                    expected[label] = profile["reference"]
                result = case["decision"]
                expected[result["id"]] = result["reference"]
    require(len(expected) == COUNTS[profile["command"]], "Incomplete Appendix C ID mapping")
    return expected


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field in Appendix C report")
        result[key] = value
    return result


def validate(index, command, version, raw):
    """Check all ID, reference and detail bindings before returning the stable projection."""
    profile = observations(index, command)
    expected = references(profile)
    require(isinstance(raw, bytes) and isinstance(version, str) and version.strip(),
            f"{command}: expected report bytes and a tool version")
    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (RecursionError, ValueError) as error:
        raise idx.ledger.LedgerError(f"{command}: invalid JSON report: {error}") from error

    header = {"schema": "gnap-conformance/1", "tool": "gnap-conformance", "command": command,
              "version": version, "target": TARGET, "scope": SCOPE}
    idx.ledger.fields(report, set(header) | {"started", "summary", "findings"}, command)
    for field, value in header.items():
        require(report[field] == value, f"{command}: wrong {field}")
    started = report["started"]
    require(type(started) is int and 0 <= started < 2**64, f"{command}: invalid started")
    require(isinstance(report["findings"], list), f"{command}: expected findings array")
    details = {}
    for item in report["findings"]:
        idx.ledger.fields(item, {"id", "reference", "outcome", "detail"}, f"{command} finding")
        label = item["id"]
        require(isinstance(label, str) and label in expected, f"{command}: unexpected finding ID")
        require(label not in details, f"{command}: duplicate finding {label}")
        require(item["outcome"] == "passed", f"{label}: expected passed")
        require(item["reference"] == expected[label], f"{label}: wrong reference")
        require(isinstance(item["detail"], str) and item["detail"].isascii(), f"{label}: invalid detail")
        details[label] = item["detail"]
    require(expected.keys() == details.keys(), f"{command}: missing findings {sorted(expected.keys() - details.keys())}")
    summary = {"passed": len(expected), "failed": 0, "inconclusive": 0, "skipped": 0, "not_applicable": 0}
    require(report["summary"] == summary and all(type(n) is int for n in report["summary"].values()),
            f"{command}: expected {len(expected)} passes and no other results")
    require(idx.fingerprint(details) == profile["details_sha256"], f"{command}: finding details changed")
    return profile
