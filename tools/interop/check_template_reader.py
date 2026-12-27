"""Compare synthetic imports with the installed CLI, without upstream files."""

import json
import os
import unittest

from tools.interop import template_imports as reader


class InstalledReader(unittest.TestCase):
    def check_import(self, case, envelope):
        wanted = reader.expected(case)
        result = reader.outcome(os.environ["GNAP_CONFORMANCE_BIN"], envelope, wanted)
        self.assertEqual(result["status"], "observed", result)

    def test_request_before_and_after_a_client_reference(self):
        request = {"access_token": {"access": [{"type": "album"}]}}
        for variant, body in (("template", request), ("reference", dict(request, client="reader"))):
            with self.subTest(variant=variant):
                self.check_import(f"tx-access-direct.{variant}",
                                  {"kind": "grant_request", "body": json.dumps(body)})

    def test_unknown_and_registered_token_formats(self):
        context = {"grant_request_endpoint": "https://as.example.test/grant",
                   "discovery_url": "https://as.example.test/.well-known/gnap-as-rs"}
        for name in ("opaque", "biscuit"):
            document = {
                "grant_request_endpoint": context["grant_request_endpoint"],
                "introspection_endpoint": "https://as.example.test/check",
                "resource_registration_endpoint": "https://as.example.test/enroll",
                "token_formats_supported": [name],
            }
            with self.subTest(name=name):
                self.check_import(f"format.{name}", {
                    "kind": "rs_discovery", "body": json.dumps(document), "rs_context": context,
                })
