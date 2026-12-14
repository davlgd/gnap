"""Offline HTTP-helper regressions, not GNAP conformance observations."""

from email.message import Message
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

SPEC = importlib.util.spec_from_file_location(
    "smoke_ecosystem", Path(__file__).resolve().parents[1] / "smoke_ecosystem.py"
)
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)


class Response(io.BytesIO):
    status = 200

    def __init__(self, body):
        super().__init__(body)
        self.headers = Message()


class DiscoveryProfileTests(unittest.TestCase):
    base = "https://demo.example"
    client = {
        "grant_request_endpoint": base + "/gnap",
        "interaction_start_modes_supported": ["redirect", "user_code", "user_code_uri"],
        "key_proofs_supported": ["httpsig", "jws", "jwsd"],
        "key_rotation_supported": False,
    }
    resource = {
        "grant_request_endpoint": base + "/gnap",
        "introspection_endpoint": base + "/introspect",
        "resource_registration_endpoint": base + "/register-resources",
        "key_proofs_supported": ["httpsig"],
    }

    @staticmethod
    def response(raw):
        response = Response(raw)
        response.headers["Content-Type"] = "application/json"
        response.headers["Cache-Control"] = "no-store"
        return response

    def observe(self, check, raw):
        opener = Mock()
        opener.open.return_value = self.response(raw)
        outcomes = []
        check(opener, self.base, outcomes)
        request = opener.open.call_args.args[0]
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(outcomes[0]["status"], "pass")
        return request.get_method(), request.full_url, outcomes[0]["check"]

    def test_exact_profiles_are_checked_on_distinct_routes(self):
        self.assertEqual(self.observe(smoke.as_discovery, json.dumps(self.client).encode()),
                         ("OPTIONS", self.base + "/gnap", "as-options-discovery"))
        self.assertEqual(self.observe(smoke.rs_discovery, json.dumps(self.resource).encode()),
                         ("GET", self.base + "/.well-known/gnap-as-rs", "rs-facing-discovery"))

    def test_client_discovery_rejects_one_unconfigured_option(self):
        for name, value, reason in [
            ("key_proofs_supported", [*self.client["key_proofs_supported"], "mtls"], "unexpected proof capabilities"),
            ("interaction_start_modes_supported", [*self.client["interaction_start_modes_supported"], "app"],
             "unexpected interaction starts"),
            ("key_rotation_supported", True, "unsupported key rotation"),
            ("key_rotation_supported", 0, "unsupported key rotation"),
            ("assertion_formats_supported", ["saml2"], "unexpected discovery fields"),
            ("synthetic-private-field", "synthetic-private-value", "unexpected discovery fields"),
        ]:
            with self.subTest(field=name), self.assertRaisesRegex(AssertionError, "^Demo advertised " + reason + "$"):
                self.observe(smoke.as_discovery, json.dumps({**self.client, name: value}).encode())

    def test_client_discovery_keeps_the_configured_order(self):
        for name, reason in [
            ("key_proofs_supported", "unexpected proof capabilities"),
            ("interaction_start_modes_supported", "unexpected interaction starts"),
        ]:
            reordered = {**self.client, name: self.client[name][::-1]}
            with self.subTest(field=name), self.assertRaisesRegex(AssertionError, "^Demo advertised " + reason + "$"):
                self.observe(smoke.as_discovery, json.dumps(reordered).encode())

    def test_rs_discovery_rejects_one_unconfigured_option(self):
        for name, value, reason in [
            ("key_proofs_supported", ["httpsig", "mtls"], "unsupported proofs"),
            ("key_proofs_supported", ["httpsig", "jws"], "unsupported proofs"),
            ("token_formats_supported", ["jwt-signed"], "a named token format"),
            ("token_formats_supported", ["jwt-encrypted"], "a named token format"),
            ("token_formats_supported", ["biscuit"], "a named token format"),
            ("interaction_start_modes_supported", ["redirect"], "unexpected fields"),
        ]:
            with self.subTest(field=name, option=value), self.assertRaisesRegex(
                AssertionError, "^RS-facing discovery advertised " + reason + "$"
            ):
                self.observe(smoke.rs_discovery, json.dumps({**self.resource, name: value}).encode())

    def test_duplicate_field_cannot_hide_a_claim(self):
        for body, earlier in [(self.client, []), (self.resource, ["as-options-discovery"])]:
            raw = b'{"key_proofs_supported":["mtls"],' + json.dumps(body).encode()[1:]
            replies = [self.response(b"{}")]
            if earlier:
                replies.append(self.response(json.dumps(self.client).encode()))
            replies.append(self.response(raw))
            browser = Mock()
            browser.open.side_effect = [*replies, AssertionError("Smoke continued after ambiguous metadata")]
            outcomes = []
            with self.subTest(earlier=earlier), patch.object(smoke, "client", return_value=browser):
                with self.assertRaisesRegex(AssertionError, "^Discovery repeated a JSON field$"):
                    smoke.demo(self.base, outcomes)
                self.assertEqual([entry["check"] for entry in outcomes], earlier)
                self.assertEqual(browser.open.call_count, len(replies))


class PushSmokeTests(unittest.TestCase):
    def run_scenario(self, *, receipt=True, exposed=False):
        choice = None

        def response(_browser, _base, path, *_args):
            nonlocal choice
            action = path.rsplit("/", 1)[-1]
            if action == "start-push":
                body = {"state": "pending"}
            elif action in ("approve", "deny"):
                choice = action
                body = {"state": "awaiting_push"}
                if exposed:
                    body["redirect"] = "private-callback"
            elif action == "status":
                body = {"state": "ready", "push_finish": {
                    "received": receipt, "expired": False, "delivery": "delivered"}}
            elif action == "continue":
                body = {"state": "approved" if choice == "approve" else "denied",
                        "token_present": choice == "approve", "continuation_open": False}
            elif action in ("read", "check-retired"):
                body = {"last_resource_status": 200 if action == "read" else 401}
            elif action == "revoke":
                body = {"token_present": False}
            else:
                self.fail("Unexpected smoke action")
            return 200, Message(), body, 0

        outcomes = []
        with patch.object(smoke, "request", side_effect=response), \
                patch.object(smoke, "wait_for_continuation"), \
                patch.object(smoke.time, "monotonic", side_effect=range(0, 1000, 20)):
            smoke.push_demo("https://demo.example", outcomes)
        return outcomes

    def test_both_decisions_and_token_lifecycle_are_checked(self):
        self.assertEqual(self.run_scenario(), [
            {"check": "push-approve", "status": "pass"},
            {"check": "push-deny", "status": "pass"},
        ])

    def test_sender_acknowledgement_does_not_substitute_for_client_receipt(self):
        with self.assertRaisesRegex(AssertionError, "not received and acknowledged"):
            self.run_scenario(receipt=False)

    def test_callback_leaks_fail_with_a_fixed_redacted_error(self):
        with self.assertRaisesRegex(AssertionError, "^Push action exposed a callback destination$"):
            self.run_scenario(exposed=True)


class SmokeHttpTests(unittest.TestCase):
    def test_html_request_negotiates_html_and_decodes_text(self):
        opener = Mock()
        opener.open.return_value = Response(b"<body>synthetic</body>")
        status, _, body, _ = smoke.request(opener, "https://example.test", "/code", html=True)
        self.assertEqual(opener.open.call_args.args[0].get_header("Accept"), "text/html")
        self.assertEqual((status, body), (200, "<body>synthetic</body>"))

    def test_default_request_still_negotiates_and_decodes_json(self):
        opener = Mock()
        opener.open.return_value = Response(b'{"status":"ok"}')
        status, _, body, _ = smoke.request(opener, "https://example.test", "/health")
        self.assertEqual(opener.open.call_args.args[0].get_header("Accept"), "application/json")
        self.assertEqual((status, body), (200, {"status": "ok"}))

    def test_owner_cookie_is_found_in_either_header_without_splitting_expires(self):
        owner = "gnap_owner=synthetic; Path=/code; HttpOnly; Secure; SameSite=Strict"
        other = "other=synthetic; Expires=Wed, 09 Jun 2027 10:18:14 GMT; Path=/"
        for values in ((owner, other), (other, owner)):
            with self.subTest(owner_first=values[0] == owner):
                headers = Message()
                for value in values:
                    headers.add_header("Set-Cookie", value)
                cookie = smoke.owner_cookie(headers)
                self.assertIsNotNone(cookie)
                self.assertEqual(cookie.value, "synthetic")
                self.assertEqual(cookie["path"], "/code")
                self.assertEqual(cookie["samesite"], "Strict")
                self.assertTrue(cookie["httponly"] and cookie["secure"])

    def test_missing_owner_cookie_is_refused(self):
        with self.assertRaisesRegex(AssertionError, "exactly one owner cookie"):
            smoke.owner_cookie(Message())

    def test_two_owner_set_cookie_headers_are_ambiguous(self):
        headers = Message()
        headers.add_header("Set-Cookie", "gnap_owner=first; Path=/code; Secure")
        headers.add_header("Set-Cookie", "gnap_owner=second; Path=/code")
        with self.assertRaisesRegex(AssertionError, "exactly one owner cookie"):
            smoke.owner_cookie(headers)


if __name__ == "__main__":
    unittest.main()
