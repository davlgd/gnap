"""Check redacted client timelines for a Secondary Device push review."""

import argparse
import hashlib
import itertools
import json
from pathlib import Path
import re
import subprocess
import sys

MAX_INPUT_BYTES = 262_144
MAX_WAIT_SECONDS = (1 << 64) - 1  # Continue::wait is a u64.
DISPLAY = {"user_code": "display_known", "user_code_uri": "display_offered"}
CASES = frozenset(itertools.product(DISPLAY, ("approve", "deny"), ("early", "late", "withheld", "altered")))
RUN_FIELDS = {"source", "revision", "configuration_sha256", "record_sha256",
              "mode", "decision", "delivery", "wait_seconds", "events"}


class Invalid(ValueError):
    """Use fixed diagnostics. Private paths, field names and values stay local."""


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid device review arguments. See --help.\n")


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def read(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    require(len(data) <= MAX_INPUT_BYTES, "input too large")
    require(data.strip(), "empty input")
    return data


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON member")
    return obj


def revision():
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", *args],
                                       cwd=script.parents[1], stderr=subprocess.DEVNULL)

    script = Path(__file__).resolve()
    head = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    require(script.read_bytes() == git("show", head + ":tools/device_review.py"),
            "reviewer differs from the committed revision")
    return head


def timeline(run):
    wait = run["wait_seconds"]
    require(type(wait) is int and 0 < wait <= MAX_WAIT_SECONDS, "expected a positive continuation wait")
    check_events(run, wait * 1000)


def check_events(run, deadline):
    """Check all supplied events. Only an incomplete operator form may lack the deadline."""
    events = run["events"]
    require(isinstance(events, list), "expected an event list")
    times = {}
    previous = 0
    for event in events:
        require(isinstance(event, list) and len(event) == 2, "expected event and time")
        name, elapsed = event
        require(isinstance(name, str) and name not in times, "invalid or repeated event")
        require(type(elapsed) is int and elapsed >= previous, "invalid or decreasing client time")
        times[name] = previous = elapsed

    steps = [DISPLAY[run["mode"]]]
    delivery = run["delivery"]
    if delivery in ("withheld", "altered"):
        # A quiet client alone says nothing about whether the owner decided.
        steps.append("approval_confirmed" if run["decision"] == "approve" else "denial_confirmed")
        if delivery == "altered":
            steps.extend(("push", "hash_rejected"))
        steps.append("no_receipt_post_or_identity")
        require(list(times) == steps, "expected no receipt, POST or identity")
        require(deadline is None or previous > deadline, "missing observation past the wait")
        require(previous > times[steps[-2]], "missing observation after the control")
        return

    steps.extend(("push", "hash_verified", "received", "signed_post"))
    if run["decision"] == "approve":
        steps.append("approved")
        require(list(times) in (steps + ["opaque", "id_token_verified"], steps + ["id_token_verified", "opaque"]),
                "expected approval and both identity forms after signed continuation")
    else:
        require(list(times) == steps + ["user_denied", "no_identity"],
                "expected denial without identity after signed continuation")
    if delivery == "early":
        require(deadline is None or times["received"] < deadline, "expected receipt before the wait ends")
    else:
        require(deadline is None or times["push"] > deadline, "expected delivery after the wait ends")
    require(times["signed_post"] > times["received"], "receipt must precede the signed POST")
    require(deadline is None or times["signed_post"] >= deadline, "signed POST before the wait ends")


def review(document, source, head, configuration):
    require(isinstance(document, dict) and document.keys() == {"schema", "runs"} and
            document["schema"] == "gnap-device/1", "invalid device document")
    runs = document["runs"]
    require(isinstance(runs, list), "expected a list of runs")
    remaining = set(CASES)
    records = set()
    for number, run in enumerate(runs, 1):
        try:
            require(isinstance(run, dict) and run.keys() == RUN_FIELDS, "missing or unexpected fields")
            require(run["source"] == source, "wrong observation source")
            require(run["revision"] == head, "wrong revision")
            require(run["configuration_sha256"] == configuration, "wrong configuration")
            case = run["mode"], run["decision"], run["delivery"]
            require(all(isinstance(v, str) for v in case) and case in remaining, "unknown or repeated case")
            remaining.remove(case)
            record = run["record_sha256"]
            require(isinstance(record, str) and re.fullmatch("[0-9a-f]{64}", record), "invalid private record digest")
            require(record not in records, "repeated private record")
            records.add(record)
            timeline(run)
        except Invalid as error:
            raise Invalid(f"run {number}: {error}") from None
    require(not remaining, "missing device cases")
    return len(runs)


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("--source", required=True, choices=("synthetic", "physical-device"))
    parser.add_argument("--configuration", required=True, type=Path, help="redacted configuration snapshot")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--template", action="store_true", help="print an unanswered form")
    group.add_argument("--traces", type=Path, help="private device document")
    args = parser.parse_args()
    head = revision()
    configuration = hashlib.sha256(read(args.configuration)).hexdigest()
    if args.template:
        runs = [{"source": args.source, "revision": head, "configuration_sha256": configuration,
                 "mode": mode, "decision": decision, "delivery": delivery,
                 "record_sha256": None, "wait_seconds": None, "events": []}
                for mode, decision, delivery in sorted(CASES)]
        print(json.dumps({"schema": "gnap-device/1", "runs": runs}, indent=2))
        return
    data = read(args.traces)
    document = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
    count = review(document, args.source, head, configuration)
    print(json.dumps({"schema": "gnap-device-review/1", "revision": head, "source": args.source,
                      "configuration_sha256": configuration, "traces_sha256": hashlib.sha256(data).hexdigest(),
                      "runs": count, "scope": "Trace consistency only. No device or deployment verified."},
                     sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Invalid as error:
        sys.exit(str(error))
    except (OSError, ValueError, RecursionError, subprocess.CalledProcessError):
        sys.exit("Cannot read committed reviewer or device inputs")
