"""Rehearse or inspect eight deployment criteria offline. No deployment is verified."""

import argparse
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import operator_bundle as bundle, operator_delivery, operator_devices, operator_reservations
from tools import operator_scope as scope, peer_evidence
from tools.conformance_ledger import digest
from tools.operator_bundle import Invalid, require
from tools.operator_records import encode

PROVIDERS = {"devices": operator_devices, "delivery": operator_delivery, "reservations": operator_reservations}
SOURCES = {"tools/" + name + ".py" for name in (
    "device_review", "operator_bundle", "operator_delivery", "operator_devices", "operator_records",
    "operator_reservations", "operator_review", "operator_scope")}
STATES = ("failed", "incomplete", "consistent", "inactive")


def current():
    inventory, fingerprint = scope.current(ROOT)
    revision = inventory["revision"]
    tree = subprocess.check_output(["git", "--no-replace-objects", "ls-tree", "-r", "-z",
                                    revision, "--", *sorted(SOURCES)], cwd=ROOT)
    files = {path for path, _, _ in peer_evidence.checked_files(ROOT, tree, label="operator input")}
    require(files == SOURCES, "missing operator input")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT).decode().strip() == revision,
            "checkout changed during review")
    require(PROVIDERS.keys() == scope.CASES.keys(), "unexpected review groups")
    for group, provider in PROVIDERS.items():
        references = {case for row in inventory["criteria"] if row["group"] == group for case in row["cases"]}
        require(references == set(scope.CASES[group]) and sorted(provider.CASES) == sorted(references),
                "review cases differ from scope")
    return inventory, fingerprint


def overall(values):
    states = set(values)
    return next(state for state in STATES if state in states)


def assess(ctx, inventory, raw):
    cases = {}
    for group, provider in PROVIDERS.items():
        results = provider.assess(ctx, raw[group])
        require(results.keys() == set(scope.CASES[group]), "incomplete review result")
        cases[group] = {}
        for case in scope.CASES[group]:
            state, reason = results[case]
            require(state in STATES and reason in provider.REASONS, "unexpected review result")
            if case not in raw[group]:
                require(state == "incomplete", "missing record misclassified")
            if state == "inactive":
                require(group == "reservations" and case in ("linked-interruption", "linked-contention")
                        and reason == "linked-disabled", "unexpected inactive case")
            cases[group][case] = {"status": state, "reason": reason}
    criteria = []
    for row in inventory["criteria"]:
        group = row["group"]
        status = overall(cases[group][case]["status"] for case in row["cases"])
        criteria.append({"key": row["key"], "criterion": row["criterion"], "group": group,
                         "cases": row["cases"], "status": status, "owner": row["owner"], "extent": row["extent"]})
    return {"status": overall(row["status"] for row in criteria), "criteria": criteria, "results": cases}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid operator review arguments. See --help.\n")


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("repeated argument")
        setattr(namespace, self.dest, values)


def arguments():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("inventory", "template", "rehearse", "seal", "assess"))
    parser.add_argument("--directory", type=Path, action=Once, help="private review directory outside the checkout")
    parser.add_argument("--configuration", type=Path, action=Once, help="redacted snapshot outside the checkout")
    parser.add_argument("--source", choices=("synthetic", "operator"), action=Once)
    parser.add_argument("--sha256", action=Once, help="previously retained manifest digest for assess")
    args = parser.parse_args()
    inputs = (args.directory, args.configuration, args.source)
    if any((value is None) != (args.command == "inventory") for value in inputs):
        parser.error("missing or unexpected review input")
    if args.command == "rehearse" and args.source != "synthetic":
        parser.error("synthetic examples only")
    if (args.command == "assess") != (args.sha256 is not None):
        parser.error("assess requires the manifest digest")
    if args.sha256 is not None and not re.fullmatch("[0-9a-f]{64}", args.sha256):
        parser.error("invalid digest")
    return args


def run(args):
    inventory, fingerprint = current()
    if args.command == "inventory":
        return inventory, 0
    directory = args.directory
    bundle.private(directory, ROOT)
    bundle.private(args.configuration, ROOT)
    ctx = {"source": args.source, "revision": inventory["revision"],
           "configuration_sha256": digest(bundle.read(args.configuration))}
    request = {"schema": "gnap-operator-request/1", "context": ctx, "inventory": inventory}
    summary = {"schema": "gnap-operator-review/1", **ctx, "inventory_sha256": fingerprint,
               "operation": args.command,
               "review": ("Synthetic exercise only. No deployment evidence." if ctx["source"] == "synthetic"
                          else "Operator declaration only. Inspect the records, configuration and source manually."),
               "decision": "No deployment verified. Review the separate integration contracts."}
    if args.command in ("template", "rehearse"):
        generator = "template" if args.command == "template" else "synthetic"
        forms = {group: getattr(provider, generator)(ctx) for group, provider in PROVIDERS.items()}
        bundle.create(directory, request, forms)
        if args.command == "template":
            return {**summary, "status": "incomplete"}, 0
    sealed = args.command == "assess"
    raw = bundle.collect(directory, request, sealed)
    if not sealed:
        return {**summary, "manifest_sha256": bundle.seal(directory, request, raw)}, 0
    bundle.check(directory, request, args.sha256, raw)
    result = assess(ctx, inventory, raw)
    status = 0 if result["status"] == "consistent" else 1
    return {**summary, "manifest_sha256": args.sha256, **result}, status


if __name__ == "__main__":
    try:
        report, code = run(arguments())
    except Invalid as error:
        sys.exit(f"Review stopped. {error}.")
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Review stopped. Check the committed inputs and private files.")
    sys.stdout.buffer.write(encode(report))
    sys.exit(code)
