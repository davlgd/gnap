"""Compare redacted Secondary Device records with a gnap-device/1 review, offline."""

from datetime import date
import hashlib
import re

from tools import device_review as device
from tools.operator_records import decode, encode


CASES = ("traces", *("-".join(key) for key in sorted(device.CASES)))
SCHEMA = "gnap-device-record/1"
SOURCE = {"synthetic": "synthetic", "operator": "physical-device"}
FIELDS = (device.RUN_FIELDS - {"record_sha256"}) | {"schema", "case", "date", "method", "checks", "interval"}
REASONS = frozenset("""
    missing unanswered invalid-json invalid-fields wrong-source wrong-revision wrong-configuration
    wrong-case repeated-case missing-case invalid-digest repeated-digest invalid-timeline
    invalid-date invalid-method wrong-checks wrong-interval parsing-time record-changed
    trace-required wait-mismatch events-mismatch trace-consistent record-matched
""".split())


def _answers(decision, delivery):
    """Fixed observations for each scenario. Times depend on the receiver's clock."""
    genuine = delivery in ("early", "late")
    released = genuine and decision == "approve"
    checks = {"code_matches": True, "address_matches": True}
    if delivery != "withheld":
        checks.update(json_parsed_ms=None, pending_grant_hash="verified" if genuine else "rejected")
    if genuine:
        checks.update(accepted_reference_returned=True, signature_verified=True)
    interval = {"start_ms": 0, "end_ms": None, "pushes": int(delivery != "withheld"),
                "receipts": int(genuine), "continuation_posts": int(genuine),
                "opaque_ids": int(released), "id_tokens": int(released)}
    return checks, interval


def _example(mode, decision, delivery, checks):
    events = [[device.DISPLAY[mode], 10]]
    if delivery in ("early", "late"):
        push = 3000 if delivery == "early" else 6000
        checks["json_parsed_ms"] = push + 1
        post = max(5000, push + 4)
        events += [["push", push], ["hash_verified", push + 2], ["received", push + 3],
                   ["signed_post", post]]
        if decision == "approve":
            events += [["approved", post + 100], ["opaque", post + 101], ["id_token_verified", post + 102]]
        else:
            events += [["user_denied", post + 100], ["no_identity", post + 101]]
    else:
        events.append(["approval_confirmed" if decision == "approve" else "denial_confirmed", 2000])
        if delivery == "altered":
            checks["json_parsed_ms"] = 6001
            events += [["push", 6000], ["hash_rejected", 6002]]
        events.append(["no_receipt_post_or_identity", 7000])
    return events


def _forms(ctx, rehearsal):
    records, runs = {}, []
    for mode, decision, delivery in sorted(device.CASES):
        case = "-".join((mode, decision, delivery))
        checks, interval = _answers(decision, delivery)
        run = dict(ctx, source=SOURCE[ctx["source"]], mode=mode, decision=decision, delivery=delivery,
                   wait_seconds=None, events=[])
        if rehearsal:
            run.update(wait_seconds=5, events=_example(mode, decision, delivery, checks))
            interval["end_ms"] = run["events"][-1][1]
        else:
            checks, interval = dict.fromkeys(checks), dict.fromkeys(interval)
        records[case] = encode(dict(run, schema=SCHEMA, case=case, date="2000-01-01" if rehearsal else None,
                                    method="fixture" if rehearsal else None, checks=checks, interval=interval))
        runs.append(dict(run, record_sha256=hashlib.sha256(records[case]).hexdigest() if rehearsal else None))
    return {"traces": encode({"schema": "gnap-device/1", "runs": runs}), **records}


def template(ctx):
    """Prepare unanswered records and the existing device review form."""
    return _forms(ctx, False)


def synthetic(ctx):
    """Only a rehearsal can receive generated observations."""
    if ctx["source"] != "synthetic":
        raise ValueError("device rehearsal requires synthetic source")
    return _forms(ctx, True)


class _Issue(Exception):
    def __init__(self, reason, status="failed"):
        self.outcome = status, reason


def _read(raw, case):
    if case not in raw:
        raise _Issue("missing", "incomplete")
    try:
        return decode(raw[case])
    except ValueError:
        raise _Issue("invalid-json") from None


def _case(ctx, run):
    if run["source"] != SOURCE[ctx["source"]]:
        raise _Issue("wrong-source")
    if run["revision"] != ctx["revision"]:
        raise _Issue("wrong-revision")
    if run["configuration_sha256"] != ctx["configuration_sha256"]:
        raise _Issue("wrong-configuration")
    key = run["mode"], run["decision"], run["delivery"]
    if not all(isinstance(part, str) for part in key) or key not in device.CASES:
        raise _Issue("wrong-case")
    return "-".join(key)


def _timeline(run):
    wait, events = run["wait_seconds"], run["events"]
    if wait is not None and (type(wait) is not int or not 0 < wait <= device.MAX_WAIT_SECONDS):
        raise _Issue("invalid-timeline")
    if not isinstance(events, list):
        raise _Issue("invalid-timeline")
    if not events:
        return False
    try:
        if wait is None:
            device.check_events(run, None)
            # The earliest possible whole second must fit the observed
            # events. With an early receipt it must fall after that receipt.
            earliest = dict(events)["received"] // 1000 + 1 if run["delivery"] == "early" else 1
            run = dict(run, wait_seconds=earliest)
        device.timeline(run)
    except device.Invalid:
        raise _Issue("invalid-timeline") from None
    return wait is not None


def _traces(ctx, raw):
    document = _read(raw, "traces")
    if (document.keys() != {"schema", "runs"} or document["schema"] != "gnap-device/1"
            or not isinstance(document["runs"], list)):
        raise _Issue("invalid-fields")
    runs, digests = {}, set()
    complete = True
    for run in document["runs"]:
        if not isinstance(run, dict) or run.keys() != device.RUN_FIELDS:
            raise _Issue("invalid-fields")
        case = _case(ctx, run)
        if case in runs:
            raise _Issue("repeated-case")
        runs[case] = run
        digest = run["record_sha256"]
        if digest is not None:
            if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
                raise _Issue("invalid-digest")
            if digest in digests:
                raise _Issue("repeated-digest")
            digests.add(digest)
        if not _timeline(run) or digest is None:
            complete = False
    if len(runs) != len(device.CASES):
        return runs, ("incomplete", "missing-case")
    if not complete:
        return runs, ("incomplete", "unanswered")
    # Keep the independent reviewer's complete-document rules authoritative.
    try:
        device.review(document, SOURCE[ctx["source"]], ctx["revision"], ctx["configuration_sha256"])
    except device.Invalid:
        raise _Issue("invalid-timeline") from None
    return runs, ("consistent", "trace-consistent")


def _observed(values, expected, reason):
    if not isinstance(values, dict) or values.keys() != expected.keys():
        raise _Issue("invalid-fields")
    for field, target in expected.items():
        value = values[field]
        if value is None:
            continue
        if target is None:
            if type(value) is not int or value < 0:
                raise _Issue(reason)
        elif type(value) is not type(target) or value != target:
            raise _Issue(reason)
    return None not in values.values()


def _window(delivery, wait, end, parsed):
    """Without any events, test whether the reported times could coexist."""
    deadline = (wait or 1) * 1000
    # An early POST may land at the deadline. A control ends strictly
    # later. Late delivery requires both a later push and then a later POST.
    offset = {"early": 0, "late": 2, "withheld": 1, "altered": 1}[delivery]
    if end is not None and end < deadline + offset:
        raise _Issue("wrong-interval")
    if parsed is None:
        return
    if end is not None and parsed >= end:
        raise _Issue("parsing-time")
    if delivery == "late" and parsed <= deadline:
        raise _Issue("parsing-time")
    if delivery == "early":
        earliest = parsed // 1000 + 1
        if earliest > (wait or device.MAX_WAIT_SECONDS) or (end is not None and earliest * 1000 > end):
            raise _Issue("parsing-time")


def _compare_times(record, run):
    """Use both accounts to find contradictions, never to fill in answers."""
    wait, events = record["wait_seconds"], record["events"]
    if run is not None:
        wait = wait or run["wait_seconds"]
        events = events or run["events"]
    delivery = record["delivery"]
    end = record["interval"]["end_ms"]
    parsed = record["checks"].get("json_parsed_ms")
    if not events:
        _window(delivery, wait, end, parsed)
        return
    if wait is not None:
        # A wait supplied on one side also constrains events on the other.
        _timeline(dict(record, wait_seconds=wait, events=events))
    if end is not None and end != events[-1][1]:
        raise _Issue("wrong-interval")
    if parsed is not None:
        times = dict(events)
        checked = "hash_rejected" if delivery == "altered" else "hash_verified"
        if not times["push"] <= parsed <= times[checked]:
            raise _Issue("parsing-time")


def _record(ctx, raw, case, run):
    record = _read(raw, case)
    if record.keys() != FIELDS or record["schema"] != SCHEMA:
        raise _Issue("invalid-fields")
    if _case(ctx, record) != case or record["case"] != case:
        raise _Issue("wrong-case")
    day, method = record["date"], record["method"]
    if day is not None:
        try:
            if date.fromisoformat(day).isoformat() != day:
                raise _Issue("invalid-date")
        except (ValueError, TypeError):
            raise _Issue("invalid-date") from None
    methods = ("fixture",) if ctx["source"] == "synthetic" else ("client-log", "observation", "both")
    if method is not None and method not in methods:
        raise _Issue("invalid-method")
    checks, interval = record["checks"], record["interval"]
    expected, counts = _answers(record["decision"], record["delivery"])
    observed = _observed(checks, expected, "wrong-checks")
    monitored = _observed(interval, counts, "wrong-interval")
    timed = _timeline(record)
    if run is not None:
        # A blank answer cannot explain a discrepancy with an available trace.
        if run["record_sha256"] is not None and hashlib.sha256(raw[case]).hexdigest() != run["record_sha256"]:
            raise _Issue("record-changed")
        if None not in (record["wait_seconds"], run["wait_seconds"]) and record["wait_seconds"] != run["wait_seconds"]:
            raise _Issue("wait-mismatch")
        if record["events"] and run["events"] and record["events"] != run["events"]:
            raise _Issue("events-mismatch")
    _compare_times(record, run)
    if not timed or not observed or not monitored or day is None or method is None:
        raise _Issue("unanswered", "incomplete")


def assess(ctx, raw):
    """Report only fixed outcomes. A record needs a complete, matching trace."""
    results = {}
    try:
        runs, results["traces"] = _traces(ctx, raw)
    except _Issue as issue:
        runs = {}
        results["traces"] = issue.outcome
    for case in CASES[1:]:
        try:
            _record(ctx, raw, case, runs.get(case))
            if results["traces"][0] != "consistent":
                raise _Issue("trace-required", "incomplete")
            results[case] = ("consistent", "record-matched")
        except _Issue as issue:
            results[case] = issue.outcome
    return results
