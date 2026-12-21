"""Reconcile one client's signed continuation with independent store observations."""

from tools.operator_records import decode, encode


SCHEMA = "gnap-operator-delivery/1"
CASES = ("normal", "before", "after", "outage", "recovered")
RETRY_CASES = ("before", "outage", "recovered")
REASONS = frozenset("""
    missing-record unanswered invalid-record unknown-case wrong-attribution wrong-case
    missing-client missing-store missing-outcome unknown-outcome invalid-client invalid-store
    invalid-time invalid-order invalid-interruption invalid-commit invalid-outcome duplicate-issuance
    wrong-request wrong-response wrong-receipt retry-count silent-repeat retry-without-outcome
    retry-after-commit wrong-decision writes-unavailable missing-receipt delivery-reconciled
""".split())


def _form(ctx, case, client=None, store=None, end_ms=None):
    return encode({"schema": SCHEMA, **ctx, "case": case, "client": client, "store": store, "end_ms": end_ms})


def template(ctx):
    """Leave both observers' records and the end of observation unanswered."""
    return {case: _form(ctx, case) for case in CASES}


def synthetic(ctx):
    """Rehearse five timelines. No elapsed time or outcome comes from a deployment."""
    if ctx["source"] != "synthetic":
        raise ValueError("delivery rehearsal requires synthetic source")
    records = {}
    for case in CASES:
        reply = {"normal": "http-200", "outage": "empty-503"}.get(case, "lost")
        client = {"posts": [[10, 30, "signed-continuation", reply]], "decisions": [],
                  "retries": 0, "received": 0, "receipt": "none"}
        store = {"posts": [15], "interruption": None, "commit_ms": 20,
                 "outcomes": [[0, "pending", 1, 0]]}
        if case == "outage":
            store["interruption"] = ["outage", 25, 45]
        elif case != "normal":
            store["interruption"] = ["restart", 25, 35]
        at = 40
        if case == "recovered":
            store["outcomes"].append([at, "unknown", None, None])
            client["decisions"].append([at + 10, "hold"])
            at += 20
        if case in RETRY_CASES:
            store["outcomes"].append([at, "pending", 1, 0])
            client["decisions"].append([at + 10, "retry"])
            client["retries"] = 1
            client["posts"].append([at + 20, at + 40, "fresh-proof-same-continuation", "http-200"])
            store["posts"].append(at + 25)
            store["commit_ms"] = at + 30
            at += 50
        store["outcomes"].append([at, "issued", 2, 1])
        client["decisions"].append([at + 10, "stop" if case == "after" else "accept"])
        if case != "after":
            client.update(received=1, receipt="matched")
        records[case] = _form(ctx, case, client, store, at + 100)
    return records


class _Issue(Exception):
    def __init__(self, reason):
        self.result = "failed", reason


def _require(condition, reason):
    if not condition:
        raise _Issue(reason)


def _rows(rows, width):
    return isinstance(rows, list) and all(isinstance(row, list) and len(row) == width for row in rows)


def _number(value):
    return type(value) is int and value >= 0


def _ordered(*times):
    _require(all(_number(t) for t in times), "invalid-time")
    _require(all(a < b for a, b in zip(times, times[1:])), "invalid-order")


def _retry_path(case, waited):
    # A restart with an inconclusive first check belongs to recovered.
    # An outage allows either an immediate retry or intervening holds.
    _require(case == "outage" or waited == (case == "recovered"), "wrong-decision")


def _client(case, client, end_ms):
    _require(isinstance(client, dict) and client.keys() == {
        "posts", "retries", "received", "receipt", "decisions"}, "invalid-client")
    posts, retries = client["posts"], client["retries"]
    _require(_rows(posts, 4) and posts and _rows(client["decisions"], 2), "invalid-client")
    _require(_number(retries) and retries == len(posts) - 1 and retries <= 1, "retry-count")
    for i, (sent, reply, request, response) in enumerate(posts):
        _ordered(sent, reply)
        _require(request == ("fresh-proof-same-continuation" if i else "signed-continuation"), "wrong-request")
        if i:
            _require(case in RETRY_CASES, "retry-after-commit")
            _require(response in ("http-200", "lost", "empty-503"), "wrong-response")
        else:
            expected = {"normal": "http-200", "outage": "empty-503"}.get(case, "lost")
            _require(response == expected, "wrong-response")
    count = sum(post[3] == "http-200" for post in posts)
    _require(_number(client["received"]) and client["received"] == count, "wrong-receipt")
    decisions = client["decisions"]
    actions = [action for _, action in decisions]
    _require(actions.count("retry") == retries, "silent-repeat")
    _require(actions, "wrong-decision")
    held = actions[-1] == "hold"
    expected = ["retry"] * retries
    if not held:
        _require(retries or case not in RETRY_CASES, "wrong-decision")
        if retries and actions[-1] == "accept":
            _require(count, "wrong-response")
        expected.append("accept" if count else "stop")
    _require([action for action in actions if action != "hold"] == expected, "wrong-decision")
    if retries:
        _retry_path(case, actions[0] == "hold")
    receipt = "unchecked" if held else "matched"
    _require(client["receipt"] == (receipt if count else "none"), "wrong-receipt")

    last = posts[0][1]
    for decided, action in decisions:
        _ordered(last, decided)
        last = decided
        if action == "retry":
            _ordered(decided, posts[1][0])
            last = posts[1][1]
    _ordered(last, end_ms)


def _state(row):
    _, state, revision, issued = row
    if state == "unknown":
        _require(revision is None and issued is None, "invalid-outcome")
        return state
    _require(_number(revision) and _number(issued), "invalid-outcome")
    _require(issued <= 1, "duplicate-issuance")
    _require((state, revision, issued) in (("pending", 1, 0), ("issued", 2, 1)), "invalid-outcome")
    return state


def _outcomes(case, arrivals, reads):
    """Partition ordered reads at the second arrival even if the client record is absent."""
    states = [_state(row) for row in reads]
    if reads:
        _require(states[0] == "pending", "invalid-outcome")
        _ordered(reads[0][0], arrivals[0])
    if len(reads) > 1:
        _ordered(arrivals[0], reads[1][0])
    if len(arrivals) == 2:
        _require(len(reads) > 1, "retry-without-outcome")
        _ordered(reads[1][0], arrivals[1])
        split = next((i for i, row in enumerate(reads) if row[0] >= arrivals[1]), len(reads))
        if split < len(reads):
            _ordered(arrivals[1], reads[split][0])
        _require("issued" not in states[1:split], "retry-after-commit")
        _require(states[split - 1] == "pending", "retry-without-outcome")
    elif case in RETRY_CASES:
        _require("issued" not in states, "silent-repeat")
        split = len(reads)
    else:
        split = 1

    before, after = states[1:split], states[split:]
    if before and before[-1] == "pending":
        _retry_path(case, len(before) > 1)
    if case != "outage":
        _require("pending" not in before[:-1], "wrong-decision")
    _require("pending" not in after and "issued" not in after[:-1], "wrong-decision")
    return reads[1:split], reads[split:]


def _store(case, store, end_ms, posts):
    _require(isinstance(store, dict) and store.keys() == {
        "posts", "interruption", "commit_ms", "outcomes"}, "invalid-store")
    arrivals, reads = store["posts"], store["outcomes"]
    _require(isinstance(arrivals, list) and _rows(reads, 4), "invalid-store")
    _require(1 <= len(arrivals) <= (2 if case in RETRY_CASES else 1), "silent-repeat")
    if posts is not None:
        _require(len(arrivals) == len(posts), "silent-repeat")
        for post, arrival in zip(posts, arrivals):
            _ordered(post[0], arrival, post[1])
    _ordered(*arrivals, end_ms)
    _ordered(*(row[0] for row in reads), end_ms)
    before, after = _outcomes(case, arrivals, reads)
    repeated = len(arrivals) == 2

    event = store["interruption"]
    if case == "normal":
        _require(event is None, "invalid-interruption")
    elif event is None:
        _require(len(reads) > 1 and all(row[1] == "unknown" for row in reads[1:]) and not repeated,
                 "invalid-interruption")
    else:
        kind = "outage" if case == "outage" else "restart"
        _require(isinstance(event, list) and len(event) == 3 and event[0] == kind, "invalid-interruption")
        _, stopped, reopened = event
        _ordered(arrivals[0], stopped, end_ms)
        if len(reads) > 1:
            _ordered(stopped, reads[1][0])
        if case == "outage" and reopened is None:
            _require(not repeated, "invalid-interruption")
        else:
            _ordered(stopped, reopened, end_ms)
            if repeated:
                _ordered(reopened, arrivals[1])
            if case != "outage" and len(reads) > 1:
                _ordered(reopened, reads[1][0])
            if case == "outage":
                for read in before[:-1]:
                    if read[1] == "pending":
                        _require(read[0] < reopened, "wrong-decision")

    commit = store["commit_ms"]
    if commit is None:
        _require(all(row[1] != "issued" for row in reads), "invalid-commit")
    else:
        _require(repeated or case in ("normal", "after"), "invalid-commit")
        cutoff = event[1] if case == "after" and event else end_ms
        _require(_number(commit) and arrivals[-1] < commit < cutoff, "invalid-commit")
        if after:
            _require(commit < after[0][0], "invalid-commit")


def _reconcile(client, store):
    posts, decisions = client["posts"], client["decisions"]
    reads = store["outcomes"]
    event = store["interruption"]
    if event:
        _, stopped, reopened = event
        _ordered(stopped, posts[0][1])
        if reopened is not None:
            _ordered(posts[0][1], reopened)
            if event[0] == "restart":
                _ordered(reopened, decisions[0][0])
            for decided, action in decisions:
                if action == "retry":
                    _ordered(reopened, decided)
    if store["commit_ms"] is not None:
        _require(store["commit_ms"] < posts[-1][1], "invalid-commit")

    if reads:
        _ordered(reads[0][0], posts[0][0])
    _require(len(reads) <= len(decisions) + 1, "wrong-decision")
    last = posts[0][1]
    for i, (decided, action) in enumerate(decisions, 1):
        if i >= len(reads):
            _require(action != "retry", "retry-without-outcome")
            continue
        read = reads[i]
        _ordered(last, read[0], decided)
        if action == "hold" and read[1] == "pending":
            _require(event and event[0] == "outage" and (event[2] is None or decided < event[2]),
                     "wrong-decision")
        elif action == "retry":
            _require(read[1] == "pending", "retry-without-outcome")
        else:
            _require(read[1] == ("unknown" if action == "hold" else "issued"), "wrong-decision")
        last = posts[1][1] if action == "retry" else decided
    if len(reads) < len(decisions) + 1:
        return "incomplete", "missing-outcome"
    if decisions[-1][1] == "hold":
        if reads[-1][1] == "pending":
            return "incomplete", "writes-unavailable"
        return "incomplete", "unknown-outcome"
    if client["retries"] and decisions[-1][1] == "stop":
        return "incomplete", "missing-receipt"
    return "consistent", "delivery-reconciled"


def _review(ctx, case, record):
    _require(record.keys() == {"schema", "case", *ctx, "client", "store", "end_ms"}, "invalid-record")
    _require(record["schema"] == SCHEMA and all(record[k] == v for k, v in ctx.items()), "wrong-attribution")
    _require(record["case"] == case, "wrong-case")
    client, store = record["client"], record["store"]
    if client is None and store is None:
        _require(record["end_ms"] is None or _number(record["end_ms"]), "invalid-time")
        return "incomplete", "unanswered"
    # Missing evidence must never hide an independently observed failure.
    if client is not None:
        _client(case, client, record["end_ms"])
    if store is not None:
        _store(case, store, record["end_ms"], client["posts"] if client is not None else None)
    if client is None:
        return "incomplete", "missing-client"
    if store is None:
        _require(not client["retries"], "retry-without-outcome")
        return "incomplete", "missing-store"
    return _reconcile(client, store)


def assess(ctx, raw):
    """Return one fixed status and reason per case, without raw observation data."""
    result = {}
    for case in CASES:
        if case not in raw:
            result[case] = ("incomplete", "missing-record")
            continue
        try:
            record = decode(raw[case])
        except ValueError:
            result[case] = ("failed", "invalid-record")
            continue
        try:
            result[case] = _review(ctx, case, record)
        except _Issue as issue:
            result[case] = issue.result
    if raw.keys() - set(CASES):
        result["normal"] = ("failed", "unknown-case")
    return result
