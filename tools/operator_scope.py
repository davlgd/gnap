"""Map the eight partial criteria to operator observations without changing the ledger."""

from itertools import product

from tools import triage
from tools.operator_records import encode
from tools.conformance_ledger import digest


PUSH = "rfc9635:section-2.5.2.2-4:bcp14-1@client"
RECEIPT = "rfc9635:section-4.2.2-6:bcp14-1@client"
DEVICE = "rfc9635:section-appendix.c.2-1:bcp14-1@client"
REPLY = "rfc9635:section-5.1-3:bcp14-1@client"
STORE = "rfc9635:section-7.3.1-15:bcp14-6@verifier"
GENUINE = ("early", "late")
CONTROLS = ("withheld", "altered")
RESERVATIONS = ("snapshot", "reserve", "contention", "reopen", "retention", "expired",
                "cleanup", "linked-contention", "linked-interruption")
DELIVERY = ("normal", "before", "after", "outage", "recovered")


def devices(deliveries):
    modes = ("user_code", "user_code_uri")
    return ("traces", *("-".join(key) for key in sorted(product(modes, ("approve", "deny"), deliveries))))


CASES = {"devices": devices(GENUINE + CONTROLS), "delivery": DELIVERY, "reservations": RESERVATIONS}
REQUESTS = {
    (PUSH, "acceptance"): ("devices", devices(CONTROLS),
                           "Confirm the owner's decision and observe silence past the wait.",
                           "Hold a receipt, continuation or identity after a withheld or altered push."),
    (PUSH, "control"): ("devices", devices(GENUINE),
                        "Check both genuine deliveries and receipts before the signed POST.",
                        "Hold a POST without its corresponding receipt."),
    (RECEIPT, "acceptance"): ("devices", devices(GENUINE),
                              "Check parsing, the pending grant and the accepted continuation reference.",
                              "Hold a POST before the wait or a reference from another decision."),
    (RECEIPT, "control"): ("devices", devices(GENUINE + CONTROLS),
                           "Compare receipt before the deadline with delivery after it.",
                           "Hold any continuation after an absent or altered callback."),
    (DEVICE, "acceptance"): ("devices", devices(GENUINE),
                             "Inspect both displays and both identity forms after approval.",
                             "Hold identity on denial or a mismatch between the display and the offer."),
    (DEVICE, "control"): ("devices", devices(CONTROLS),
                          "Check the absence interval for both code modes after either decision.",
                          "Hold an interval ending at or before the deadline or final control event."),
    (REPLY, "control"): ("delivery", DELIVERY,
                         "Reconcile a lost reply with the store before deciding to retry.",
                         "Hold an unresolved outcome, a silent retry or more than one issuance."),
    (STORE, "acceptance"): ("reservations", RESERVATIONS,
                            "Check a single winner, retention across restart and atomic linked reservations.",
                            "Hold an early reuse, conflicting decisions or a partly retained pair."),
}


def inventory(report):
    """Use the tracked key and criterion together, never a row number or a count alone."""
    roles = report["roles"]
    if roles["selected"] != 468 or roles["divergence"] != 9 or roles["contract"] != 76:
        raise ValueError("unexpected review scope")
    selected = {}
    seen = set()
    for row in report["decisions"]:
        for name in ("acceptance", "control"):
            pair = row["key"], name
            criterion = row[name]
            if pair in seen or criterion["criterion"] != name:
                raise ValueError("repeated or misassigned criterion")
            seen.add(pair)
            if criterion["extent"] == "full":
                continue
            if (pair not in REQUESTS or criterion["extent"] != "partial"
                    or criterion["owner"] != "integrator" or criterion["disposition"] != "deployment"):
                raise ValueError("unexpected criterion or owner")
            selected[pair] = criterion
    if selected.keys() != REQUESTS.keys():
        raise ValueError("incomplete review scope")
    rows = []
    for (key, name), (bucket, cases, positive, negative) in REQUESTS.items():
        criterion = selected[key, name]
        rows.append({"key": key, "criterion": name, "owner": criterion["owner"],
                     "extent": criterion["extent"], "observation": criterion["observation"],
                     "source": "physical-device" if bucket == "devices" else "operator",
                     "group": bucket, "cases": list(cases), "inspect": positive, "hold": negative})
    return {"schema": "gnap-operator-scope/1", "revision": report["revision"], "criteria": rows,
            "integration_contracts": roles["contract"], "divergences": roles["divergence"]}


def current(root):
    result = inventory(triage.report(root))
    return result, digest(encode(result))
