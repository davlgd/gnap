"""Plan, observe and check local comparisons without installing external packages."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import compare_upstream as driver, independent_peers as independent
from tools import peer_evidence as peers, peer_matrix as local, upstream_source as sunet

REVISION = "a" * 40
TOOLS = {"rust": "rustc", "cargo": "cargo", "node": "node", "python": "python",
         "openssl": "OpenSSL 3.1", "os": "Unix", "arch": "arch"}
WHEELS = {name: name + "==1.0 --hash=sha256:" + "a" * 64 for name in sorted(sunet.WHEELS)}


def fixtures():
    request = {"client": {"key": {"proof": "httpsig", "jwk": {
        "kty": "OKP", "crv": "Ed25519", "x": "synthetic", "kid": "reader", "alg": "EdDSA"}}},
        "access_token": {"access": json.loads(driver.fixture(driver.GRANT))["access"]}}
    scalar = deepcopy(request)
    scalar["access_token"]["access"][0]["actions"] = "read"
    headers = [["Content-Type", "application/json"], ["Content-Digest", "fixture"]]
    return {"body": json.dumps(request), "url": "https://as.example/transaction", "method": "POST",
            "unsigned": headers,
            "headers": [*headers, ["Signature", "fixture"], ["Signature-Input", "fixture"]],
            "controls": [{"request": case, "accepted": False}
                         for case in ({"access_token": request["access_token"]}, scalar)]}


def prepared(profile):
    fixture = driver.fixture(profile)
    raw = driver.build(profile, REVISION, TOOLS, fixture)
    return fixture, raw, json.loads(raw), driver.digest(raw)


class Plans(unittest.TestCase):
    def setUp(self):
        suite = {k: peers.record(k, REVISION, "passed", TOOLS) for k in peers.SUITES}
        self.matrix = local.matrix(suite, REVISION, TOOLS)

    def test_expired_sender_probes_report_an_unavailable_comparison(self):
        fixture, raw, _, pin = prepared(driver.BISCUIT)
        with tempfile.TemporaryDirectory() as work, patch.object(peers, "checkout", return_value=REVISION):
            folder = Path(work)
            (folder / "plan.json").write_bytes(raw)
            (folder / "fixture.json").write_bytes(fixture)
            command = ["compare", "run", driver.BISCUIT, work, "--sha256", pin]
            for blocked in ("rustc", "cargo"):
                output = io.StringIO()

                def probe(tool, env, cwd, timeout):
                    self.assertEqual(timeout, 30)
                    if tool == [blocked, "--version"]:
                        raise subprocess.TimeoutExpired(tool, timeout)
                    return b"version"

                with self.subTest(blocked), patch.object(sys, "argv", command), redirect_stdout(output), \
                        patch.object(peers, "environment", return_value=TOOLS), \
                        patch.object(driver, "build", return_value=raw), \
                        patch.object(driver, "execute", return_value=driver.POLICY) as execute, \
                        patch.object(driver, "child", side_effect=probe):
                    self.assertEqual(driver.main(), 1)
                    execute.assert_not_called()
                    report = json.loads(output.getvalue())
                    self.assertEqual(independent.verify(raw, pin, fixture, report, self.matrix, REVISION, TOOLS),
                                     (True, {"unavailable": 7}))
                    self.assertEqual({row["difference"] for row in report["outcomes"].values()}, {"TimeoutExpired"})

    def test_plans_pin_two_different_receivers(self):
        for profile, role, owner, revision, count in (
                (driver.GRANT, "as", "sunet", sunet.SUNET_REVISION, 5),
                (driver.BISCUIT, "files", "eclipse-biscuit", driver.GO_REVISION, 7)):
            fixture, raw, plan, pin = prepared(profile)
            run = plan["run"]
            self.assertEqual(run["direction"], ["client", role])
            self.assertEqual(run["roles"][role]["owner"], owner)
            self.assertEqual(run["roles"][role]["revision"], revision)
            self.assertEqual(run["environment"]["adapter_revision"], REVISION)
            self.assertEqual(run["environment"]["adapter_repository"], independent.PROJECT)
            report = driver.response(plan, pin, plan["expected"])
            self.assertEqual(independent.verify(raw, pin, fixture, report, self.matrix, REVISION, TOOLS),
                             (True, {"observed": count}))
            self.assertEqual(len(self.matrix["directions"]), 7)
            self.assertEqual(len(local.OPEN), 5)
            for field in ("direction", "roles", "commands", "fixture", "profile", "environment"):
                changed = deepcopy(report)
                changed["run"][field] = {}
                with self.assertRaisesRegex(peers.EvidenceError, "run differs"):
                    independent.verify(raw, pin, fixture, changed, self.matrix, REVISION, TOOLS)
            report["outcomes"]["substitution"] = report["outcomes"].pop(next(iter(plan["expected"])))
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected case"):
                independent.verify(raw, pin, fixture, report, self.matrix, REVISION, TOOLS)

    def test_no_credit_for_absent_unevaluated_or_disagreeing_cases(self):
        fixture, raw, plan, pin = prepared(driver.GRANT)
        actual = {"grant": "refused", "httpsig": "not evaluated",
                  "unsigned": "not evaluated", "scalar-actions": "refused"}
        report = driver.response(plan, pin, actual)
        self.assertEqual(report["outcomes"]["grant"]["actual"], "refused")
        self.assertEqual(report["outcomes"]["unsigned"]["difference"], "receiver declined the grant model")
        self.assertEqual(independent.verify(raw, pin, fixture, report, self.matrix, REVISION, TOOLS),
                         (True, {"missing": 1, "unsupported": 2, "mismatched": 1, "observed": 1}))
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected comparison case"):
            driver.response(plan, pin, {**actual, "swapped": "refused"})
        del actual["grant"]
        report = driver.response(plan, pin, actual)
        self.assertEqual(report["outcomes"]["httpsig"]["difference"], "receiver skipped proof checks")
        self.assertEqual(report["outcomes"]["grant"]["status"], "missing")

    def test_driver_preserves_disagreements_beside_missing_results(self):
        grant = {**driver.GRANT_CASES, "httpsig": "refused"}
        del grant["missing-client"]
        policy = {key: "allow" for key in driver.FILES if key != "at-cutoff"}
        policy.update({"restricted-photo": "resource", "original-notes": "no-match"})
        module = {"Version": driver.GO_VERSION, "Path": driver.GO_MODULE, "Sum": driver.GO_SUM}
        for profile, decisions, changed, absent, observed in (
                (driver.GRANT, grant, "httpsig", "missing-client", 3),
                (driver.BISCUIT, policy, "original-notes", "at-cutoff", 5)):
            fixture, raw, _, pin = prepared(profile)
            with self.subTest(profile), tempfile.TemporaryDirectory() as work:
                folder = Path(work)
                (folder / "plan.json").write_bytes(raw)
                (folder / "fixture.json").write_bytes(fixture)
                command = ["compare", "run", profile, work, "--sha256", pin]
                if profile == driver.GRANT:
                    command.extend(["--python", sys.executable, "--sunet", work])
                    steps = [json.dumps(fixtures()).encode()]
                else:
                    transcript = "".join(f"PASS {case}\n" for case in driver.controls.EXPECTED["biscuit"]).encode()
                    steps = [fixture + transcript, json.dumps(module), b"all modules verified"]
                output = io.StringIO()
                with patch.object(sys, "argv", command), redirect_stdout(output), \
                        patch.object(peers, "checkout", return_value=REVISION), \
                        patch.object(driver, "runtime", return_value=TOOLS), \
                        patch.object(driver, "checked_source", return_value="\n".join(WHEELS.values())), \
                        patch.object(driver, "child", side_effect=[*steps, json.dumps(decisions)]):
                    self.assertEqual(driver.main(), 1)
                report = json.loads(output.getvalue())
                self.assertEqual(independent.verify(raw, pin, fixture, report, self.matrix, REVISION, TOOLS),
                                 (True, {"observed": observed, "missing": 1, "mismatched": 1}))
                self.assertEqual(report["outcomes"][absent]["status"], "missing")
                self.assertIn(decisions[changed], report["outcomes"][changed]["actual"])

    def test_plan_and_fixture_are_checked_before_execution(self):
        fixture, raw, plan, pin = prepared(driver.BISCUIT)
        with tempfile.TemporaryDirectory() as work, patch.object(peers, "checkout", return_value=REVISION), \
                patch.object(driver, "execute") as execute, patch.object(driver, "runtime", return_value=TOOLS):
            folder = Path(work)
            command = ["compare", "run", driver.BISCUIT, work, "--sha256", pin]
            for data, inputs in [(raw + b" ", fixture), (raw, fixture + b" ")]:
                (folder / "plan.json").write_bytes(data)
                (folder / "fixture.json").write_bytes(inputs)
                with patch.object(sys, "argv", command), self.assertRaisesRegex(peers.EvidenceError,
                                                                                "plan or fixture changed"):
                    driver.main()
            plan["run"]["roles"]["files"]["revision"] = "c" * 40
            altered = json.dumps(plan, sort_keys=True, indent=2).encode() + b"\n"
            (folder / "plan.json").write_bytes(altered)
            (folder / "fixture.json").write_bytes(fixture)
            with patch.object(sys, "argv", [*command[:-1], driver.digest(altered)]), \
                    self.assertRaisesRegex(peers.EvidenceError, "plan differs from checkout or tools"):
                driver.main()
            execute.assert_not_called()

    def test_missing_tool_and_expired_process_are_unavailable(self):
        fixture, raw, _, pin = prepared(driver.GRANT)
        with tempfile.TemporaryDirectory() as work, patch.object(peers, "checkout", return_value=REVISION):
            folder = Path(work)
            (folder / "plan.json").write_bytes(raw)
            (folder / "fixture.json").write_bytes(fixture)
            command = ["compare", "run", driver.GRANT, work, "--python", str(folder / "absent"),
                       "--sunet", work, "--sha256", pin]
            for kind in ("FileNotFoundError", "TimeoutExpired"):
                output = io.StringIO()
                with patch.object(sys, "argv", command), redirect_stdout(output):
                    if kind == "TimeoutExpired":
                        def slow(*args, **kwargs):
                            return driver.child([sys.executable, "-IB", "-c", "import time; time.sleep(10)"],
                                                {}, folder, timeout=0.1)
                        with patch.object(driver, "runtime", return_value=TOOLS), patch.object(driver, "grant", slow):
                            self.assertEqual(driver.main(), 1)
                    else:
                        self.assertEqual(driver.main(), 1)
                result = json.loads(output.getvalue())
                self.assertEqual(independent.verify(raw, pin, fixture, result, self.matrix, REVISION, TOOLS),
                                 (True, {"unavailable": 5}))
                self.assertEqual({row["difference"] for row in result["outcomes"].values()}, {kind})
                self.assertNotIn(work, output.getvalue())


class Receivers(unittest.TestCase):
    def test_partial_decisions_still_require_known_cases_and_consistent_proof_checks(self):
        def grant(actual):
            with patch.object(driver, "checked_source", return_value="\n".join(WHEELS.values())), \
                    patch.object(driver, "child", side_effect=[json.dumps(fixtures()).encode(), json.dumps(actual)]):
                return driver.grant(driver.fixture(driver.GRANT), {}, Path.cwd(), sys.executable, Path.cwd())

        for actual in ({}, {"httpsig": "refused"}, {"grant": "changed", "unsigned": "accepted"},
                       {"grant": "refused", "unsigned": "not evaluated"}, {"httpsig": "not evaluated"}):
            self.assertEqual(grant(actual), actual)
        for actual in ({"grant": "refused", "httpsig": "verified"}, {"grant": "changed", "unsigned": "not evaluated"},
                       {"httpsig": "not evaluated", "unsigned": "refused"}, {"httpsig": None}):
            with self.subTest(actual), self.assertRaisesRegex(peers.EvidenceError, "unknown SUNET decision"):
                grant(actual)
        for invalid in ([], {"other": "refused"}):
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields in SUNET decisions"):
                grant(invalid)
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields in Go policy decisions"):
                driver.policy_decisions(json.dumps(invalid))
        with self.assertRaisesRegex(peers.EvidenceError, "unknown Go decision"):
            driver.policy_decisions('{"original-notes":[]}')
        self.assertEqual(driver.policy_decisions("{}"), {})

    def test_runtime_probes_only_the_tools_used_by_the_comparison(self):
        with patch.object(peers, "environment", return_value=TOOLS), \
                patch.object(driver, "child", return_value=b"version\n") as child:
            versions = driver.runtime(driver.GRANT, sys.executable)
        self.assertEqual([call.args[0] for call in child.call_args_list],
                         [["rustc", "--version"], ["cargo", "--version"], [sys.executable, "-IB", "--version"]])
        self.assertEqual([call.kwargs["timeout"] for call in child.call_args_list], [30, 30, 30])
        self.assertEqual(child.call_args_list[-1].args[1], {})
        self.assertEqual({versions[k] for k in ("cargo", "rust", "receiver_runtime")}, {"version"})

    def test_go_probes_and_receiver_share_the_local_toolchain(self):
        data = driver.fixture(driver.BISCUIT)
        module = {"Version": driver.GO_VERSION, "Path": driver.GO_MODULE, "Sum": driver.GO_SUM}
        inherited = {"GOTOOLCHAIN": "go1.99.0+path", "GOWORK": "other", "GOFLAGS": "other",
                     "GOPROXY": "other", "GOENV": "other", "PATH": "tools", "GOMODCACHE": "modules"}
        commands = []

        def tool(command, env, cwd, *args, **kwargs):
            if command[0] != "go":
                return b"sender"
            commands.append(command)
            self.assertEqual(cwd, peers.ROOT / driver.DIRECTORY / "biscuit")
            self.assertEqual({k: v for k, v in env.items() if k != "TMPDIR"},
                             {"GOTOOLCHAIN": "local", "GOENV": "off", "GOPROXY": "off", "GOWORK": "off",
                              "PATH": "tools", "GOMODCACHE": "modules"})
            if command == ["go", "version"]:
                self.assertEqual(kwargs["timeout"], 30)
                return b"go version local"
            return {"list": json.dumps(module), "mod": b"all modules verified", "run": b"{}"}[command[1]]

        with patch.dict(os.environ, inherited, clear=True), patch.object(peers, "environment", return_value=TOOLS), \
                patch.object(driver, "child", side_effect=tool), patch.object(driver, "check_policy_sender"), \
                patch.object(driver, "policy_decisions", return_value=driver.POLICY), \
                patch.object(peers, "checkout", return_value=REVISION):
            versions = driver.runtime(driver.BISCUIT, None)
            self.assertEqual(versions["receiver_runtime"], "go version local")
            self.assertEqual(driver.execute(driver.BISCUIT, data, None, None, REVISION, versions), driver.POLICY)
        self.assertEqual(commands, [["go", "version"], driver.GO_SOURCE, ["go", "mod", "verify"],
                                    driver.GO, ["go", "version"]])

    def test_hash_selection_is_exact(self):
        manifest = "\n".join(WHEELS.values())
        self.assertEqual(sunet.select("--index-url https://example.invalid\n" + manifest), manifest + "\n")
        for changed in (manifest + "\n" + WHEELS["idna"], manifest.replace(WHEELS["idna"], ""),
                        manifest.replace(WHEELS["idna"], "idna==1.0 --hash=sha256:abcd")):
            with self.assertRaisesRegex(peers.EvidenceError, "upstream wheel"):
                sunet.select(changed)

    def test_grant_controls_change_one_thing(self):
        data = driver.fixture(driver.GRANT)
        original = fixtures()
        driver.check_frame(json.dumps(original), data)
        for field in ("url", "method", "headers", "unsigned", "controls"):
            case = {**original, field: []}
            with self.subTest(field), self.assertRaises(peers.EvidenceError):
                driver.check_frame(json.dumps(case), data)
        for key in ("proof", "kid", "kty", "alg", "crv", "extra"):
            frame = fixtures()
            request = json.loads(frame["body"])
            offered = request["client"]["key"]
            owner = offered if key == "proof" else offered["jwk"]
            owner[key] = "different"
            frame["body"] = json.dumps(request)
            with self.subTest(key), self.assertRaisesRegex(peers.EvidenceError, "key|JWK"):
                driver.check_frame(json.dumps(frame), data)
        for value in (0, True):
            frame = fixtures()
            frame["controls"][0]["accepted"] = value
            with self.assertRaisesRegex(peers.EvidenceError, "Rust control"):
                driver.check_frame(json.dumps(frame), data)

    def test_both_grants_require_the_same_json_media_type(self):
        for value in ("text/plain", "application/xml"):
            frame = fixtures()
            frame["headers"][0][1] = value
            frame["unsigned"][0][1] = value
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected grant media type"):
                driver.check_frame(json.dumps(frame), driver.fixture(driver.GRANT))

    def test_a_named_policy_denial_preserves_the_other_six_decisions(self):
        original = {key: "allow" for key in driver.FILES}
        original.update({"restricted-photo": "resource", "at-cutoff": "time"})
        _, _, plan, pin = prepared(driver.BISCUIT)
        for refusal in ("no-match", "denied", "before-issue", "expired"):
            with self.subTest(reason=refusal):
                actual = driver.policy_decisions(json.dumps({**original, "at-cutoff": refusal}))
                report = driver.response(plan, pin, actual)["outcomes"]
                self.assertEqual(report["at-cutoff"]["status"], "mismatched")
                self.assertIn(refusal, report["at-cutoff"]["actual"])
                self.assertEqual(sum(r["status"] == "observed" for r in report.values()), 6)

    def test_only_the_expected_receiver_diagnostics_count(self):
        original = {key: "allow" for key in driver.FILES}
        original.update({"restricted-photo": "resource", "at-cutoff": "time"})
        self.assertEqual(driver.policy_decisions(json.dumps(original)), driver.POLICY)
        for key, changed in (("original-photo", "resource"), ("restricted-photo", "time"),
                             ("at-cutoff", "resource"), ("at-cutoff", "allow")):
            observed = driver.policy_decisions(json.dumps({**original, key: changed}))
            self.assertNotEqual(observed[key], driver.POLICY[key])
        with self.assertRaisesRegex(peers.EvidenceError, "unknown Go decision"):
            driver.policy_decisions(json.dumps({**original, "at-cutoff": "timeout"}))
        del original["at-cutoff"]
        with self.assertRaisesRegex(peers.EvidenceError, "unexpected fields"):
            driver.policy_decisions(json.dumps({**original, "changed": "time"}))

    def test_upstream_bytes_match_the_reviewed_git_revision(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)

            def git(*args):
                return subprocess.check_output(
                    ("git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", *args), cwd=folder)

            git("init", "--quiet")
            model = folder / "src/auth_server/models/gnap.py"
            proof = folder / "src/auth_server/proof/httpsig.py"
            for path in (model, proof, folder / "LICENSE"):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"synthetic\n")
            manifest = "\n".join(WHEELS.values()) + "\n"
            (folder / "requirements.txt").write_text(manifest)
            git("add", "src", "LICENSE", "requirements.txt")
            git("commit", "--quiet", "-m", "fixture")
            with self.assertRaisesRegex(peers.EvidenceError, "unexpected SUNET revision"):
                sunet.checked_source(folder)
            with patch.object(sunet, "SUNET_REVISION", git("rev-parse", "HEAD").decode().strip()):
                self.assertEqual(sunet.checked_source(folder), manifest)
                model.write_bytes(b"changed\n")
                with self.assertRaisesRegex(peers.EvidenceError, "SUNET input differs"):
                    sunet.checked_source(folder)
                model.write_bytes(b"synthetic\n")
                proof.unlink()
                with self.assertRaisesRegex(peers.EvidenceError, "regular source"):
                    sunet.checked_source(folder)
                proof.write_bytes(b"synthetic\n")
                self.assertEqual(sunet.checked_source(folder), manifest)
                (proof.parent / "extra.py").write_bytes(b"")
                with self.assertRaisesRegex(peers.EvidenceError, "untracked SUNET inputs"):
                    sunet.checked_source(folder)

    def test_receiver_decisions_follow_model_validation_and_bind_both_source_checks(self):
        data = driver.fixture(driver.GRANT)
        frame = json.dumps(fixtures()).encode()
        manifest = "\n".join(WHEELS.values())
        work = Path.cwd()
        with patch.object(driver, "checked_source", return_value=manifest) as check, \
                patch.object(driver, "child", side_effect=[frame, json.dumps(driver.GRANT_CASES)]) as child:
            self.assertEqual(driver.grant(data, {}, work, sys.executable, work), driver.GRANT_CASES)
            self.assertEqual([call.args for call in check.call_args_list], [(work,), (work,)])
            receiver = child.call_args_list[1].args
            self.assertEqual(receiver[1:3], ({}, work))
            self.assertEqual(receiver[3].partition(b"\n")[2], frame)
            self.assertEqual(json.loads(receiver[3].partition(b"\n")[0]), dict.fromkeys(WHEELS, "1.0"))
        for changed in ({"grant": "refused"}, {"grant": "bad"}, {"unsigned": "error"},
                        {"httpsig": "not evaluated"}, {"missing-client": "not evaluated"}):
            with self.subTest(changed=changed), patch.object(driver, "checked_source", return_value=manifest), \
                    patch.object(driver, "child", side_effect=[frame, json.dumps({**driver.GRANT_CASES, **changed})]), \
                    self.assertRaisesRegex(peers.EvidenceError, "unknown SUNET decision"):
                driver.grant(data, {}, work, sys.executable, work)

    def test_no_receipt_if_the_checkout_or_runtime_changed(self):
        for revision, runtime in (("b" * 40, TOOLS), (REVISION, {**TOOLS, "os": "other"})):
            with patch.object(driver, "policy", return_value=driver.POLICY), \
                    patch.object(peers, "checkout", return_value=revision), \
                    patch.object(driver, "runtime", return_value=runtime), \
                    self.assertRaisesRegex(peers.EvidenceError, "inputs changed during comparison"):
                driver.execute(driver.BISCUIT, b"fixture", None, None, REVISION, TOOLS)

    def test_the_rust_policy_must_match_the_recipe_before_running_go(self):
        data = driver.fixture(driver.BISCUIT)
        transcript = "".join(f"PASS {case}\n" for case in driver.controls.EXPECTED["biscuit"]).encode()
        for change in (data.replace(b"1700000120", b"1700000121"), data.replace(b"read", b"edit"),
                       data.replace(b"notes", b"photo"), data.replace(b'"clock_skew": 0', b'"clock_skew": false')):
            self.assertNotEqual(data, change)
            with patch.object(driver, "child", return_value=change + transcript) as command, \
                    self.assertRaisesRegex(peers.EvidenceError, "different Rust policy recipe"):
                driver.policy(data, {})
            command.assert_called_once()

    def test_only_the_pinned_module_can_supply_the_go_results(self):
        data = driver.fixture(driver.BISCUIT)
        transcript = data + "".join(f"PASS {c}\n" for c in driver.controls.EXPECTED["biscuit"]).encode()
        module = {"Version": driver.GO_VERSION, "Path": driver.GO_MODULE, "Sum": driver.GO_SUM}
        for change in ({"Replace": {}}, {"Version": "local"}, {"Path": "other"}, {"Sum": "other"}):
            with patch.object(driver, "child", side_effect=[transcript, json.dumps({**module, **change})]), \
                    self.assertRaisesRegex(peers.EvidenceError, "unexpected Biscuit Go module"):
                driver.policy(data, {})
        with patch.object(driver, "child", side_effect=[transcript, json.dumps(module), b""]), \
                self.assertRaisesRegex(peers.EvidenceError, "missing Go module verification"):
            driver.policy(data, {})
