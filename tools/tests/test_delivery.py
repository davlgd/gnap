"""Check which local observations justify a retry and what a receipt proves."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_delivery as delivery

RECEIVED = "received once (initial)"
LOST = "committed without receipt (transport)"
ROUTE = {"url": "https://as.example/continue"}
HEADERS = [["Cache-Control", "no-store"]]


def reply(status, body=b""):
    return {"status": status, "body": list(body), "headers": HEADERS}


class Reconciliation(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.db = self.enterContext(closing(sqlite3.connect(self.folder / "grant.db")))
        self.db.executescript("""
            CREATE TABLE grants(id,revision,data);
            CREATE TABLE names(owner,kind,value);
            CREATE TABLE reservations(nonce);
            INSERT INTO reservations VALUES(1),(2);
        """)
        self.receipt = {"value": "synthetic", "access": ["read"]}
        data = {"token": ["index", self.receipt, "secret", 1005], "continuation": None}
        with self.db:
            self.db.execute("INSERT INTO grants VALUES(1,2,?)", [json.dumps(data).encode()])
            self.db.executemany("INSERT INTO names VALUES(1,?,?)",
                                [("access", "synthetic"), ("management", "index"), ("secret", "secret")])

    def test_only_rollback_with_observation_permits_a_retry(self):
        common = [("grant", 200), ("interaction", 303), ("outcome", (1, 0))]
        final = [("continue", 200), ("outcome", (2, 1))]
        for phase, status in (("normal", 200), ("after", None), ("before", None), ("outage", 503)):
            message = {"normal": RECEIVED, "after": LOST, "before": "received once (transport)",
                       "outage": "received once (protocol)"}[phase]
            seen = common + [("continue", status), ("outcome", (2, 1))]
            if phase in ("before", "outage"):
                with self.db:
                    self.db.execute("INSERT INTO reservations VALUES(3)")
                seen[-1] = ("outcome", (1, 0))
                seen.extend(final)
            delivery.check_trace(phase, seen, message, self.folder)
            with self.assertRaisesRegex(RuntimeError, "client result"):
                delivery.check_trace(phase, seen, RECEIVED if message == LOST else LOST, self.folder)
            if phase in ("before", "outage"):
                other = "transport" if phase == "outage" else "protocol"
                with self.assertRaisesRegex(RuntimeError, "client result"):
                    delivery.check_trace(phase, seen, f"received once ({other})", self.folder)
            for i, event in enumerate(seen):
                for replacement in ([], [event, event], [("outcome", (9, 0))]):
                    with self.subTest(phase=phase, index=i), self.assertRaisesRegex(RuntimeError, "operation"):
                        changed = seen[:i] + replacement + seen[i + 1:]
                        delivery.check_trace(phase, changed, message, self.folder)
            if phase in ("before", "outage"):
                with self.db:
                    self.db.execute("DELETE FROM reservations WHERE nonce=3")
                with self.assertRaisesRegex(RuntimeError, "proof count"):
                    delivery.check_trace(phase, seen, message, self.folder)

    def test_spent_continuation_is_never_retried(self):
        trace = delivery.TRACES["after"]
        delivery.check_trace("after", trace, LOST, self.folder)
        for extra in ([("continue", 200)], [("continue", 400)]):
            with self.assertRaisesRegex(RuntimeError, "operation"):
                delivery.check_trace("after", trace + extra, LOST, self.folder)
        with self.db:
            self.db.execute("DELETE FROM names WHERE kind='access'")
        with self.assertRaisesRegex(RuntimeError, "credential indexes"):
            delivery.check_trace("after", trace, LOST, self.folder)

    def test_rollback_covers_earlier_writes_and_the_outage_must_end(self):
        delivery.interrupt_index(self.folder)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "fixture unavailable"), self.db:
            self.db.execute("UPDATE grants SET revision=3")
            self.db.execute("DELETE FROM names")
            self.db.execute("INSERT INTO names VALUES(1,'management','other')")
            self.db.execute("INSERT INTO names VALUES(1,'access','other')")
        with self.assertRaisesRegex(RuntimeError, "outage still active"):
            delivery.check_trace("normal", delivery.TRACES["normal"], RECEIVED, self.folder)
        with self.db:
            self.db.execute("DROP TRIGGER outage")
        delivery.check_trace("normal", delivery.TRACES["normal"], RECEIVED, self.folder)

    def test_outcome_has_no_credential_and_requires_a_known_revision(self):
        request = {"url": "https://as.example/outcome"}
        for body, result in ((b"[1,0]", (1, 0)), (b"[2,1]", (2, 1))):
            self.assertEqual(delivery.observe(request, reply(200, body), self.folder), ("outcome", result))
        for status, body in ((503, b"[1,0]"), (200, b""), (200, b"[2,0]"), (200, b"[1,1]"),
                             (200, b"[1,false]"), (200, b'[2,1,"extra"]')):
            with self.assertRaisesRegex(RuntimeError, "inconclusive store"):
                delivery.observe(request, reply(status, body), self.folder)

    def test_http_failure_and_receipt_are_distinct(self):
        data = json.dumps({"access_token": self.receipt}).encode()
        self.assertEqual(delivery.observe(ROUTE, None, self.folder), ("continue", None))
        self.assertEqual(delivery.observe(ROUTE, reply(503), self.folder), ("continue", 503))
        self.assertEqual(delivery.observe(ROUTE, reply(200, data), self.folder), ("continue", 200))
        with self.assertRaisesRegex(RuntimeError, "partial outage"):
            delivery.observe(ROUTE, reply(503, data), self.folder)
        with self.assertRaisesRegex(RuntimeError, "receipt differs"):
            delivery.observe(ROUTE, reply(200, data.replace(b"read", b"edit")), self.folder)
        for headers in ([], HEADERS * 2, [["Cache-Control", "public"]]):
            with self.assertRaisesRegex(RuntimeError, "cache directive"):
                delivery.observe(ROUTE, reply(503) | {"headers": headers}, self.folder)

    def test_transport_never_changes_the_origin(self):
        for url in ("http://as.example/continue", "https://as.example.invalid/continue"):
            with self.assertRaisesRegex(RuntimeError, "unexpected target"):
                delivery.exchange({"url": url}, None)

    def test_a_commit_marker_is_required_exactly_for_a_receipt(self):
        success = json.dumps(reply(200))
        failure = json.dumps(reply(503))
        with patch.object(delivery.restart, "run") as run:
            for output, reason in ((success, "receipt and commit"), ("commit_ns 5\n" + failure, "receipt and commit"),
                                   ("commit_ns junk\n" + success, "incorrect commit"),
                                   ("commit_ns 2\ncommit_ns 3\n" + success, "unexpected AS output")):
                run.return_value = output
                with self.assertRaisesRegex(RuntimeError, reason):
                    delivery.route(None, self.folder, ROUTE, "route")
                self.assertFalse((self.folder / "request.json").exists())
            run.return_value = "commit_ns 5\n" + success
            self.assertEqual(delivery.route(None, self.folder, ROUTE, "route"), reply(200))
            run.return_value = failure
            self.assertEqual(delivery.route(None, self.folder, ROUTE, "route"), reply(503))
