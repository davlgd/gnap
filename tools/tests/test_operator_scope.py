"""Check the exact remaining deployment questions independently of their row order."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import operator_records as records, operator_scope as scope


class Records(unittest.TestCase):
    def test_exact_byte_bound_and_round_trip(self):
        raw = b'{"value":"\\u00e9"}'
        data = raw.ljust(262_144)
        self.assertEqual(records.decode(data), {"value": "é"})
        self.assertEqual(records.decode(records.encode({"n": 0.5})), {"n": 0.5})
        for outside in (b"", data + b" "):
            with self.assertRaisesRegex(ValueError, "record size"):
                records.decode(outside)

    def test_invalid_inputs_never_reach_the_review(self):
        for raw in (b'{"pin":"private","pin":0}', b'{"n":{"a":1,"a":2}}', b'{"n":1e450}',
                    b'{"n":NaN}', b'{"n":Infinity}', b'{"n":-Infinity}', b'{"n":"\\udc01"}',
                    b'{"n":"\xff"}', b'{}{}', b'{"n":' + b'[' * 5000 + b']' * 5000 + b'}'):
            with self.subTest(length=len(raw)), self.assertRaisesRegex(ValueError, "^invalid JSON record$"):
                records.decode(raw)
        with self.assertRaisesRegex(ValueError, "expected an object"):
            records.decode(b'["private"]')

    def test_count_the_outer_object_and_every_nested_container(self):
        def value(depth):
            return b'{"a":' + b'[' * depth + b'0' + b']' * depth + b'}'

        self.assertIn("a", records.decode(value(31)))
        with self.assertRaisesRegex(ValueError, "^invalid JSON record$"):
            records.decode(value(32))


class Scope(unittest.TestCase):
    def setUp(self):
        self.report = {"roles": {"selected": 468, "contract": 76, "divergence": 9}, "revision": "a" * 40,
                       "decisions": []}
        for key in ("section-2.5.2.2-4:bcp14-1@client", "section-4.2.2-6:bcp14-1@client",
                    "section-appendix.c.2-1:bcp14-1@client", "section-5.1-3:bcp14-1@client",
                    "section-7.3.1-15:bcp14-6@verifier"):
            row = {"key": "rfc9635:" + key}
            for name in ("acceptance", "control"):
                full = (key.startswith("section-5.") and name == "acceptance"
                        or key.endswith("@verifier") and name == "control")
                row[name] = {"extent": "full" if full else "partial", "criterion": name,
                             "owner": "integrator", "disposition": "deployment", "observation": "check"}
            self.report["decisions"].append(row)

    def test_both_columns_of_the_three_device_keys_are_independent(self):
        data = scope.inventory(self.report)
        self.report["decisions"].reverse()
        self.assertEqual(scope.inventory(self.report), data)
        self.assertEqual(len(data["criteria"]), 8)
        client = [r for r in data["criteria"] if r["group"] == "devices"]
        self.assertEqual([r["criterion"] for r in client], ["acceptance", "control"] * 3)
        deliveries = (("withheld", "altered"), ("early", "late"))
        for row, variants in zip(client, (deliveries[0], deliveries[1], deliveries[1],
                                         sum(deliveries, ()), deliveries[1], deliveries[0]), strict=True):
            expected = {"-".join(k) for k in product(("user_code", "user_code_uri"), ("approve", "deny"), variants)}
            self.assertCountEqual(row["cases"], ["traces", *expected])
            self.assertEqual(row["source"], "physical-device")
        self.assertEqual([(r["group"], r["criterion"]) for r in data["criteria"][6:]],
                         [("delivery", "control"), ("reservations", "acceptance")])

    def test_loss_of_a_partial_both_transfers_and_owner_mismatch(self):
        for edit, reason in (("loss", "incomplete"), ("swap", "misassigned"), ("substitute", "unexpected"),
                             ("owner", "owner"), ("column", "unexpected"), ("repeat", "repeated")):
            data = deepcopy(self.report)
            rows = data["decisions"]
            if edit == "loss":
                rows.pop()
            elif edit == "swap":
                rows[0]["control"], rows[0]["acceptance"] = rows[0]["acceptance"], rows[0]["control"]
            elif edit == "substitute":
                rows[1]["key"] = "rfc9635:section-4.2.2-6:bcp14-1@as"
            elif edit == "owner":
                rows[1]["control"]["owner"] = "sdk"
            elif edit == "column":
                rows[3]["control"]["extent"], rows[3]["acceptance"]["extent"] = "full", "partial"
            else:
                rows[1] = rows[0]
            with self.subTest(edit=edit), self.assertRaisesRegex(ValueError, reason):
                scope.inventory(data)
