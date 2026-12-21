"""Rehearse the operator commands and the unanswered integration review offline."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    ("rfc9635:" + key + "@client", criterion): "devices"
    for key in ("section-2.5.2.2-4:bcp14-1", "section-4.2.2-6:bcp14-1", "section-appendix.c.2-1:bcp14-1")
    for criterion in ("acceptance", "control")
}
EXPECTED["rfc9635:section-5.1-3:bcp14-1@client", "control"] = "delivery"
EXPECTED["rfc9635:section-7.3.1-15:bcp14-6@verifier", "acceptance"] = "reservations"


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def command(tool, *arguments, code=0, diagnostic=b""):
    proc = subprocess.run([sys.executable, "-B", ROOT / "tools" / (tool + ".py"), *arguments],
                          capture_output=True, cwd=ROOT, check=False)
    require(proc.returncode == code, f"Unexpected exit status from {tool} {arguments[0]}")
    require(diagnostic in proc.stderr if diagnostic else not proc.stderr,
            f"Unexpected stderr from {tool} {arguments[0]}")
    if proc.stdout:
        return json.loads(proc.stdout)


def operator(folder, source="synthetic"):
    return ["--directory", folder, "--configuration", folder.parent / "configuration", "--source", source]


def changed(work, name, pin, mutate, reason):
    folder = work / name
    shutil.copytree(work / "example", folder)
    path = folder / "scope.json"
    data = json.loads(path.read_bytes())
    require(len(data["inventory"]["criteria"]) == 8, "Unexpected input to scope control")
    mutate(data["inventory"]["criteria"])
    require(len({(r["key"], r["criterion"]) for r in data["inventory"]["criteria"]}) == 8,
            "Scope control lost a distinct criterion")
    path.write_text(json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    require(command("operator_review", "assess", *operator(folder), "--sha256", pin, code=1,
                    diagnostic=reason) is None, "Unexpected report on a changed scope")


def rehearse(work):
    config = work / "configuration"
    config.write_bytes(b'{"sample":"offline"}\n')
    digest = hashlib.sha256(config.read_bytes()).hexdigest()
    before = command("operator_review", "inventory")
    rows = before["criteria"]
    assignments = {(r["key"], r["criterion"]): r["group"] for r in rows}
    require(len(rows) == 8 and assignments == EXPECTED and all(r["owner"] == "integrator" for r in rows),
            "Expected eight specific questions for the integrator")
    folder = work / "example"
    result = command("operator_review", "rehearse", *operator(folder))
    require(json.loads((folder / "scope.json").read_bytes())["inventory"] == before,
            "The review directory uses a different inventory")
    pin = result["manifest_sha256"]
    require(pin == hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest(), "Wrong manifest digest")
    answer = command("operator_review", "assess", *operator(folder), "--sha256", pin)
    require(answer["status"] == "consistent" and answer["source"] == "synthetic" and
            answer["manifest_sha256"] == pin and "No deployment verified" in answer["decision"],
            "Unexpected synthetic result")
    require({group: len(cases) for group, cases in answer["results"].items()} ==
            {"devices": 17, "delivery": 5, "reservations": 9}, "Missing records")
    for row, check in zip(rows, answer["criteria"], strict=True):
        expected = {key: row[key] for key in ("key", "criterion", "cases", "group", "owner", "extent")}
        require(check == dict(expected, status="consistent") and row["extent"] == "partial",
                "Changed criterion or result")
    device = command("device_review", "--configuration", config, "--traces", folder / "devices/traces.json",
                     "--source", "synthetic")
    require(device["revision"] == before["revision"] and device["configuration_sha256"] == digest
            and device["runs"] == 16 and device["source"] == "synthetic" and
            device["traces_sha256"] == hashlib.sha256((folder / "devices/traces.json").read_bytes()).hexdigest(),
            "Device review disagrees")
    error = b"scope, revision, source or configuration changed"
    closed = "rfc9635:section-2.1-1:bcp14-1@client"
    changed(work, "substitute", pin, lambda data: data[2].update(key=closed), error)
    changed(work, "remove", pin, lambda data: data[-1]["cases"].pop(), error)

    def swap(data):
        data[0]["criterion"], data[1]["criterion"] = data[1]["criterion"], data[0]["criterion"]

    changed(work, "swap", pin, swap, error)
    empty = operator(work / "forms", "operator")
    require(command("operator_review", "template", *empty)["status"] == "incomplete", "Answered template")
    seal = command("operator_review", "seal", *empty)
    held = command("operator_review", "assess", *empty, "--sha256", seal["manifest_sha256"], code=1)
    require(held["status"] == "incomplete" and held["source"] == "operator"
            and len(held["criteria"]) == 8 and all(row["status"] == "incomplete" for row in held["criteria"]),
            "Unexpected empty review")
    form = command("integration_review", "template", "--configuration", config)
    require(form["records"] == {}, "Unexpected integration answers")
    path = work / "integration.json"
    path.write_text(json.dumps(form), encoding="utf-8")
    integration = command("integration_review", "assess", "--configuration", config, "--records", path,
                          code=1, diagnostic=b"Hold deployment review pending integration evidence")
    for record in (result, answer, held, form, integration):
        require((record["revision"], record["configuration_sha256"]) == (before["revision"], digest),
                "Different revision or configuration")
    contracts = integration["contracts"]
    obligations = {key for key, row in contracts.items() if row["strength"] == "obligation"}
    require(len(contracts) == 76 and len(obligations) == 47 and integration["hold"] == sorted(obligations)
            and all(row["deployment"] == "unanswered" for row in contracts.values()), "Integration review changed")
    require(before == command("operator_review", "inventory"), "Rehearsal changed the reviewed inventory")
    print(before["revision"], digest)
    print("8 partial criteria, 31 synthetic records, 3 scope controls, 8 unanswered questions")
    print("76 separate contracts, 47 obligations on hold. No deployment verified.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as private:
        rehearse(Path(private))
