"""Review one verifier's redacted reservation observations without contacting it."""

from tools.operator_records import decode, encode

SCHEMA = "gnap-operator-reservations/1"
CASES = ("snapshot", "reserve", "contention", "reopen", "retention", "expired",
         "cleanup", "linked-contention", "linked-interruption")
LINKED = ("linked-contention", "linked-interruption")
ALGORITHMS = {"ps256", "es256", "ed25519"}
PAIRS = {f"{a}+{b}" for a in ALGORITHMS for b in ALGORITHMS}
MAX_SECONDS = (1 << 64) - 1
REASONS = frozenset({
    "observations-match", "linked-disabled", "missing-record", "unanswered", "invalid-record",
    "wrong-attribution", "unknown-case", "invalid-snapshot", "snapshot-required",
    "invalid-profiles", "missing-profile", "missing-worker", "invalid-workers",
    "reserve-required", "retention-required", "unexpected-disablement",
    *(f"invalid-{case}" for case in CASES[1:]),
})


def _record(ctx, case, observation):
    return encode({"schema": SCHEMA, **ctx, "case": case, "observation": observation})


def template(ctx):
    """Keep the supplied attribution and leave all observations unanswered."""
    return {case: _record(ctx, case, None) for case in CASES}


def synthetic(ctx):
    """Rehearse two workers and two proof combinations on a shared local store."""
    if ctx["source"] != "synthetic":
        raise ValueError("synthetic source required")
    single, linked = "ed25519", "ed25519+ed25519"
    examples = {
        "snapshot": {"store": "local", "hosts": 1, "workers": 2, "skew_seconds": 300,
                     "window_seconds": 600, "single": [single], "linked": [linked]},
        "contention": {single: {"overlap": True, "writers": [[1, "reserved", 1], [2, "replay", 0]],
                                 "committed": 1}},
        "linked-contention": {linked: {"overlap": True, "writers": [[1, "reserved", 2], [2, "replay", 0]],
                                        "committed": 2, "shared": "replacement", "partial_visible": False}},
        "linked-interruption": {linked: {"interrupted": "after-first-write", "visible": 0, "reopened": 0,
                                         "retry": "reserved", "reopened_after_commit": 2, "repeat": "replay"}},
    }
    for profile, count in ((single, 1), (linked, 2)):
        observations = {
            "reserve": {"at": 0, "created": 300, "decision": "reserved", "stored": count},
            "reopen": {"new_process": True, "same_store": True, "same_proof": True,
                       "decision": "replay", "stored": count},
            "retention": {"same_proof": [[0, "replay"], [300, "replay"], [600, "replay"]],
                          "fresh_same_nonce": [600, "replay"], "first_seen": 0, "stored": count},
            "expired": {"at": 601, "same_proof": True, "store_calls": 0, "stored": count,
                        "decision": "expired" if count == 1 else "rejected"},
            "cleanup": {"removed": [[600, 0], [601, count]], "kept_newer": 1,
                        "fresh_same_nonce": [601, "reserved", count], "repeat": [601, "replay", count]},
        }
        for case, observation in observations.items():
            examples.setdefault(case, {})[profile] = observation
    return {case: _record(ctx, case, examples[case]) for case in CASES}


def _same(actual, expected):
    # JSON booleans and floating-point values cannot stand in for counts.
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(_same(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(_same(a, b) for a, b in zip(actual, expected))
    return actual == expected


def _profiles(names, choices):
    return (isinstance(names, list) and 0 < len(names) <= len(choices)
            and all(isinstance(n, str) and n in choices for n in names)
            and len(set(names)) == len(names))


def _snapshot(data):
    if not isinstance(data, dict) or data.keys() != {
            "hosts", "workers", "store", "single", "linked", "skew_seconds", "window_seconds"}:
        return False
    if not all(type(data[k]) is int for k in ("hosts", "workers", "skew_seconds", "window_seconds")):
        return False
    # A proof dated one skew ahead remains current for another skew.
    return (data["workers"] >= 2 and 1 <= data["hosts"] <= data["workers"]
            and data["store"] in ("local", "shared", "replicated")
            and (data["store"] != "local" or data["hosts"] == 1)
            and 0 < data["window_seconds"] < MAX_SECONDS
            and 0 <= 2 * data["skew_seconds"] <= data["window_seconds"]
            and _profiles(data["single"], ALGORITHMS)
            and (data["linked"] == "disabled" or _profiles(data["linked"], PAIRS)))


def _contention(data, workers, width):
    if not isinstance(data, dict) or not isinstance(data.get("writers"), list):
        return "failed", "invalid-workers"
    seen = set()
    winners = 0
    for row in data["writers"]:
        if not isinstance(row, list) or len(row) != 3:
            return "failed", "invalid-workers"
        worker, decision, added = row
        if (type(worker) is not int or not 1 <= worker <= workers or worker in seen
                or type(added) is not int or (decision, added) not in (("reserved", width), ("replay", 0))):
            return "failed", "invalid-workers"
        seen.add(worker)
        winners += decision == "reserved"
    summary = {k: v for k, v in data.items() if k != "writers"}
    expected = {"overlap": True, "committed": width}
    if width == 2:
        expected.update(shared="replacement", partial_visible=False)
    if not _same(summary, expected) or winners > 1 or len(seen) == workers and winners == 0:
        return "failed", "invalid-linked-contention" if width == 2 else "invalid-contention"
    if len(seen) < workers:
        return "incomplete", "missing-worker"
    return "consistent", "observations-match"


def _observation(case, data, snapshot, width):
    if case in ("contention", "linked-contention"):
        return _contention(data, snapshot["workers"], width)
    skew, last = snapshot["skew_seconds"], snapshot["window_seconds"]
    # Keep proof validity and storage retention separate, even when their ends coincide.
    if case == "reserve":
        expected = {"at": 0, "created": skew, "decision": "reserved", "stored": width}
    elif case == "reopen":
        expected = {"new_process": True, "same_store": True, "same_proof": True,
                    "decision": "replay", "stored": width}
    elif case == "retention":
        expected = {"same_proof": [[at, "replay"] for at in sorted({0, skew, 2 * skew})],
                    "fresh_same_nonce": [last, "replay"], "first_seen": 0, "stored": width}
    elif case == "expired":
        expected = {"at": 2 * skew + 1, "same_proof": True, "store_calls": 0, "stored": width,
                    "decision": "expired" if width == 1 else "rejected"}
    elif case == "cleanup":
        expected = {"removed": [[last, 0], [last + 1, width]], "kept_newer": 1,
                    "fresh_same_nonce": [last + 1, "reserved", width], "repeat": [last + 1, "replay", width]}
    elif case == "linked-interruption":
        expected = {"interrupted": "after-first-write", "visible": 0, "reopened": 0,
                    "retry": "reserved", "reopened_after_commit": 2, "repeat": "replay"}
    else:
        raise ValueError("unknown reservation observation")
    if not _same(data, expected):
        return "failed", f"invalid-{case}"
    return "consistent", "observations-match"


def _review(case, data, snapshot):
    linked = snapshot["linked"]
    if case in LINKED and linked == "disabled":
        if data == "disabled":
            return "inactive", "linked-disabled"
        return "failed", "unexpected-disablement"
    if data == "disabled":
        return "failed", "unexpected-disablement"
    required = set() if case in LINKED else set(snapshot["single"])
    if case != "contention" and linked != "disabled":
        required.update(linked)
    if not isinstance(data, dict) or not data.keys() <= required:
        return "failed", "invalid-profiles"
    result = ("consistent", "observations-match")
    for profile in sorted(data):
        verdict = _observation(case, data[profile], snapshot, 2 if profile in PAIRS else 1)
        if verdict[0] == "failed":
            return verdict
        if verdict[0] == "incomplete":
            result = verdict
    if data.keys() != required:
        return "incomplete", "missing-profile"
    return result


def assess(ctx, raw):
    """Return one fixed status and reason for every case, including absent records."""
    result = {}
    snapshot = None
    for case in CASES:
        if case == "snapshot" and raw.keys() - set(CASES):
            result[case] = ("failed", "unknown-case")
            continue
        if case not in raw:
            result[case] = ("incomplete", "missing-record")
            continue
        try:
            document = decode(raw[case])
        except ValueError:
            result[case] = ("failed", "invalid-record")
            continue
        if "observation" not in document:
            result[case] = ("failed", "invalid-record")
            continue
        data = document.pop("observation")
        if not _same(document, {"schema": SCHEMA, **ctx, "case": case}):
            result[case] = ("failed", "wrong-attribution")
        elif data is None:
            result[case] = ("incomplete", "unanswered")
        elif case == "snapshot":
            if _snapshot(data):
                snapshot = data
                result[case] = ("consistent", "observations-match")
            else:
                result[case] = ("failed", "invalid-snapshot")
        elif snapshot is None:
            result[case] = ("incomplete", "snapshot-required")
        else:
            result[case] = _review(case, data, snapshot)
            if result[case][0] != "consistent":
                continue
            if case in ("reopen", "retention", "expired", "cleanup") and result["reserve"][0] != "consistent":
                result[case] = ("incomplete", "reserve-required")
            elif case in ("expired", "cleanup") and result["retention"][0] != "consistent":
                result[case] = ("incomplete", "retention-required")
    return result
