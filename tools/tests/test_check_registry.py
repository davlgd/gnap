"""Exercise the offline comparison on isolated copies of the real inputs."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import csv
import difflib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools import check_registry as registry


class RegistryTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.csv = self.root / "registries"
        self.sources = self.root / "conformance" / "sources"
        self.original = registry.ROOT
        shutil.copytree(self.original / "registries", self.csv)
        shutil.copytree(self.original / "conformance" / "sources", self.sources)
        self.lock = self.sources.parent / "sources.lock.json"
        shutil.copyfile(self.original / "conformance" / self.lock.name, self.lock)
        self.enterContext(patch.object(registry, "ROOT", self.root))
        self.enterContext(patch.object(registry.generate_registry, "CSV_DIR", self.csv))

    @contextmanager
    def restore(self, *paths):
        originals = {path: path.read_bytes() for path in paths}
        try:
            yield
        finally:
            for path, data in originals.items():
                path.write_bytes(data)

    def pin_test_copy(self, source, doc):
        doc.write(source, encoding="utf-8")
        lock = json.loads(self.lock.read_text(encoding="utf-8"))
        item = next(d for d in lock["documents"] if source.name == Path(d["path"]).name)
        item["sha256"] = registry.ledger.digest(source.read_bytes())
        self.lock.write_text(json.dumps(lock), encoding="utf-8")

    def read(self, name):
        with (self.csv / name).open(encoding="utf-8", newline="") as stream:
            return list(csv.reader(stream))

    def write(self, name, rows):
        with (self.csv / name).open("w", encoding="utf-8", newline="") as stream:
            csv.writer(stream).writerows(rows)

    def test_dated_iana_comparison(self):
        # This specific zero-context snapshot changes consecutive records from
        # row two of each CSV. Rebuild both sides, including the three unchanged rows.
        snapshot = (self.original / "docs/iana-2026-12-14.txt").read_text(encoding="utf-8")
        sections = snapshot.split("--- a/registries/")[1:]
        paths = sorted(self.csv.glob("*.csv"))
        self.assertEqual(len(sections), 23)
        count = 0
        fetched = {}
        for path, section in zip(paths, sections, strict=True):
            name, *lines = section.splitlines(keepends=True)
            self.assertEqual(name, path.name + "\n")
            old = [line[1:] for line in lines[2:] if line.startswith("-")]
            new = [line[1:] for line in lines[2:] if line.startswith("+")]
            self.assertEqual(len(old), len(new))
            for left, right in zip(csv.reader(old), csv.reader(new), strict=True):
                self.assertEqual(left[:-1], right[:-1])
                self.assertNotEqual(left[-1], right[-1])
                self.assertEqual(registry.reference(right[-1]), left[-1])
                count += 1
            data = path.read_text(encoding="utf-8").splitlines(keepends=True)
            self.assertIn(data[1:1 + len(old)], (old, new))
            before = data[:1] + old + data[1 + len(old):]
            after = data[:1] + new + data[1 + len(new):]
            diff = difflib.unified_diff(before, after, f"a/registries/{path.name}",
                                        f"b/registries/{path.name}", n=0)
            self.assertEqual("".join(diff), "--- a/registries/" + section)
            path.write_text("".join(before), encoding="utf-8")
            fetched[path] = "".join(after)
        self.assertEqual(count, 107)
        self.assertEqual(registry.check(), (23, 110))
        for path, data in fetched.items():
            path.write_text(data, encoding="utf-8")
        self.assertEqual(registry.check(), (23, 110))

    def test_variant_names_must_form_identifiers(self):
        for value, variant in (("3d-secure", "3dSecure"), ("self", "Self"), ("---", ""), ("x.y", "X.y")):
            with self.subTest(value=value):
                with self.assertRaises(ValueError) as caught:
                    registry.variants("example", [value])
                self.assertEqual(str(caught.exception),
                                 f"example: {value!r} maps to invalid variant {variant!r}")

    def test_blank_record_fails_even_when_the_generated_names_match(self):
        stem = "gnap-access-token-flags"
        path = self.csv / f"{stem}.csv"
        self.assertEqual(registry.check(), (23, 110))
        self.write(path.name, [*self.read(path.name), []])
        self.assertEqual(registry.generate_registry.entries(stem), ["bearer", "durable"])
        with self.assertRaises(ValueError) as caught:
            registry.check()
        self.assertEqual(str(caught.exception), f"{path.name}:4: unexpected ()")

    def test_inventory_and_order(self):
        name = "gnap-error-codes.csv"
        header, *rows = self.read(name)
        self.write(name, [header, *reversed(rows)])
        self.assertEqual(registry.check(), (23, 110))

    def test_inventory_reports_missing_and_unexpected_files(self):
        (self.csv / "gnap-error-codes.csv").rename(self.csv / "other.csv")
        with self.assertRaisesRegex(ValueError, "missing .*gnap-error-codes.csv.*unexpected .*other.csv"):
            registry.check()

    def test_all_registries_use_exact_wire_names(self):
        names = sorted(self.csv.glob("*.csv"))
        self.assertEqual(len(names), 23)
        for path in names:
            with self.subTest(name=path.name), self.restore(path):
                rows = self.read(path.name)
                rows[1][0] += " "
                self.write(path.name, rows)
                with self.assertRaisesRegex(ValueError, f"{path.name}:2: unexpected"):
                    registry.check()

    def test_same_name_and_distinct_types_are_separate_records(self):
        name = "gnap-key-proofing-methods.csv"
        original = self.read(name)
        self.assertEqual([row[:2] for row in original[1:3]], [["httpsig", "string"], ["httpsig", "object"]])
        for rows in (original[:2] + original[3:], original[:2] + [original[1]] + original[3:]):
            with self.subTest(rows=rows):
                self.write(name, rows)
                with self.assertRaisesRegex(ValueError, "missing .*'httpsig', 'object'.*RFC 9635 §10.16.2"):
                    registry.check()

    def test_duplicate_row_is_not_a_second_registration(self):
        name = "gnap-key-formats.csv"
        rows = self.read(name)
        self.write(name, rows + [rows[1]])
        with self.assertRaisesRegex(ValueError, "unexpected .*'jwk'"):
            registry.check()

    def test_type_stays_with_its_source_section(self):
        name = "gnap-grant-request-parameters.csv"
        rows = self.read(name)
        rows[1][1], rows[2][1] = rows[2][1], rows[1][1]
        self.write(name, rows)
        with self.assertRaisesRegex(ValueError, "unexpected .*'access_token', 'array of objects'.*Section 2.1.1"):
            registry.check()

    def cli(self):
        script = self.root / "tools" / "check_registry.py"
        script.parent.mkdir(exist_ok=True)
        for module in (registry, registry.ledger, registry.fetch_registries, registry.generate_registry):
            shutil.copyfile(module.__file__, script.parent / Path(module.__file__).name)
        return subprocess.run([sys.executable, "-B", str(script)], text=True, capture_output=True)

    def test_cli_reports_success(self):
        run = self.cli()
        self.assertEqual(run.returncode, 0)
        self.assertEqual(run.stderr, "")
        self.assertEqual(run.stdout, "Checked 23 IANA registries (110 rows) against RFC 9635 and RFC 9767 XML\n")

    def test_cli_reports_errors_across_files_in_one_run(self):
        broken = "gnap-token-formats.csv"
        (self.csv / broken).write_text('"unterminated', encoding="utf-8")
        for name in ("gnap-key-formats.csv", "gnap-grant-request-parameters.csv"):
            rows = self.read(name)
            rows[1][0] = "unknown-name"
            self.write(name, rows)
        run = self.cli()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn(f"{broken}:unexpected end of data", run.stderr)
        self.assertIn("gnap-key-formats.csv:2: unexpected ('unknown-name'", run.stderr)
        self.assertIn("gnap-grant-request-parameters.csv:2: unexpected ('unknown-name'", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_cli_reports_unreadable_input(self):
        path = self.csv / "gnap-key-formats.csv"
        path.rename(self.root / "saved")
        path.mkdir()
        (self.csv / "gnap-token-formats.csv").write_text("wrong header", encoding="utf-8")
        run = self.cli()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn(f"{path.name}:", run.stderr)
        self.assertIn("gnap-token-formats.csv:1: expected header", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_cli_reports_missing_pinned_xml(self):
        path = self.sources / "rfc9767.xml"
        path.rename(self.root / "saved")
        run = self.cli()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn(path.name, run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_cli_reports_malformed_xml_after_digest_check(self):
        path = self.sources / "rfc9635.xml"
        path.write_bytes(b"<rfc>")
        lock = json.loads(self.lock.read_text(encoding="utf-8"))
        item = next(d for d in lock["documents"] if d["rfc"] == "9635")
        item["sha256"] = registry.ledger.digest(path.read_bytes())
        self.lock.write_text(json.dumps(lock), encoding="utf-8")
        run = self.cli()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn("no element found", run.stderr)
        self.assertNotIn("Traceback", run.stderr)

    def test_type_change_in_existing_registry_has_a_precise_cli_diagnostic(self):
        name = "gnap-grant-request-parameters.csv"
        rows = self.read(name)
        self.assertEqual(rows[-1][:2], ["existing_access_token", "string"])
        rows[-1][1] = "object"
        self.write(name, rows)
        run = self.cli()
        self.assertEqual(run.returncode, 1)
        self.assertEqual(run.stdout, "")
        self.assertIn(f"{name}:11: unexpected ('existing_access_token', 'object'", run.stderr)
        self.assertIn("missing ('existing_access_token', 'string'", run.stderr)
        self.assertIn("from RFC 9767 §5.2", run.stderr)

    def test_exact_registry_type_even_when_prose_uses_a_different_order(self):
        name = "gnap-resource-set-registration-request-parameters.csv"
        rows = self.read(name)
        self.assertEqual(rows[1][:2], ["access", "array of strings/objects"])
        rows[1][1] = "array of objects/strings"  # RFC 9767 §3.4
        self.write(name, rows)
        with self.assertRaisesRegex(ValueError, "missing .*'array of strings/objects'.*RFC 9767 §5.6.2"):
            registry.check()

    def test_header_and_width_are_checked(self):
        name = "gnap-client-instance-fields.csv"
        original = self.read(name)
        self.write(name, [["Name", "type", "Reference"], *original[1:]])
        with self.assertRaisesRegex(ValueError, "expected header"):
            registry.check()
        self.write(name, [*original[:-1], original[-1] + [""]])
        with self.assertRaisesRegex(ValueError, "unexpected .*'display'"):
            registry.check()

    def test_xml_supplies_both_the_table_and_the_additional_definition(self):
        for number, path in [(9635, ".//table[@pn='table-1']/tbody/tr/td[2]"),
                             (9767, ".//section[@pn='section-5.2']/dl/dd[2]")]:
            source = self.sources / f"rfc{number}.xml"
            with self.subTest(number=number), self.restore(source, self.lock):
                doc = ET.parse(source)
                doc.find(path).text = "new type"
                self.pin_test_copy(source, doc)
                with self.assertRaisesRegex(ValueError, f"missing .*'new type'.*RFC {number} §"):
                    registry.check()

    def test_a_missing_xml_table_is_a_failure(self):
        source = self.sources / "rfc9767.xml"
        doc = ET.parse(source)
        doc.find(".//table[@pn='table-7']").tag = "missing"
        self.pin_test_copy(source, doc)
        with self.assertRaisesRegex(ValueError, "RFC 9767 §5.9.2 Table 7: expected one"):
            registry.check()

    def test_digest_checked_before_parsing_either_document(self):
        for name in ("rfc9635.xml", "rfc9767.xml"):
            source = self.sources / name
            with self.subTest(name=name), self.restore(source):
                source.write_text("invalid XML", encoding="utf-8")
                with self.assertRaisesRegex(ValueError, f"Source hash mismatch: .*{name}"):
                    registry.check()

    def test_only_the_two_iana_citation_styles_are_equivalent(self):
        flags = "gnap-access-token-flags.csv"
        tokens = "gnap-token-formats.csv"
        rows = self.read(flags)
        formats = self.read(tokens)
        for bearer, durable, jwt in [
            ("[RFC9635, Sections 2.1.1 and 3.2.1]", "[RFC9635, Section 3.2.1]", "[RFC7519]"),
            ("[RFC 9635, Section 2.1.1, 3.2.1]", "[RFC 9635, Section 3.2.1]", "[RFC 7519]"),
        ]:
            rows[1][-1], rows[2][-1], formats[1][-1] = bearer, durable, jwt
            self.write(flags, rows)
            self.write(tokens, formats)
            self.assertEqual(registry.check(), (23, 110))
        for value in ("[RFC 9635, Section 2.1.1]", "[RFC 9635, Sections 2.1.1 and 3.2.1]",
                      "[RFC 9635, Section 2.1.1, 3.2.2]", "[RFC  9635, Section 2.1.1, 3.2.1]"):
            with self.subTest(value=value):
                rows[1][-1] = value
                self.write(flags, rows)
                with self.assertRaisesRegex(ValueError, "missing .*'bearer'"):
                    registry.check()

    def test_fetcher_annotates_unknown_registries_without_downloading_them(self):
        fetch = registry.fetch_registries
        urls = {fetch.BASE.format(name): (self.csv / f"{name}.csv").read_bytes()
                for name in fetch.REGISTRIES}
        known = " ".join(fetch.REGISTRIES)
        for extra, message in [
            ("", ""),
            ("gnap-new-2 gnap-new-1 gnap-new-2",
             "::warning::GNAP registries missing from the fetch list: gnap-new-1, gnap-new-2\n"),
        ]:
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as work:
                files = {fetch.INDEX: (known + " " + extra).encode(), **urls}
                with (patch.object(fetch, "OUT", Path(work)),
                      patch.object(fetch.urllib.request, "urlopen", side_effect=lambda url: io.BytesIO(files[url])),
                      redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors):
                    fetch.main()
                self.assertEqual(errors.getvalue(), message)
                self.assertEqual({p.stem for p in Path(work).iterdir()}, set(fetch.REGISTRIES))
                for name in fetch.REGISTRIES:
                    self.assertEqual((Path(work) / f"{name}.csv").read_bytes(), urls[fetch.BASE.format(name)])

    def test_fetcher_inventory_is_complete_and_unique(self):
        fetch = registry.fetch_registries
        items = fetch.REGISTRIES
        for changed in (items[:-1], items + ["other"], items + items[:1]):
            with self.subTest(changed=changed), patch.object(fetch, "REGISTRIES", changed):
                with self.assertRaisesRegex(ValueError, "fetch_registries.REGISTRIES"):
                    registry.check()

    def test_generator_projection_is_independent_of_fetch_inventory(self):
        gen = registry.generate_registry
        values = gen.VALUE_REGISTRIES.copy()
        fields = gen.FIELD_REGISTRIES.copy()
        fields["gnap-key-formats"] = values.pop("gnap-key-formats")
        with patch.object(gen, "VALUE_REGISTRIES", values), patch.object(gen, "FIELD_REGISTRIES", fields):
            with self.assertRaisesRegex(ValueError, "enums: missing .*gnap-key-formats"):
                registry.check()
        with patch.object(gen, "FIELD_REGISTRIES", {}):
            with self.assertRaisesRegex(ValueError, "field names: missing .*gnap-grant-request-parameters"):
                registry.check()

    def test_generator_cannot_drop_or_reorder_names(self):
        gen = registry.generate_registry
        entries = gen.entries
        for label, broken in (("dropped", lambda stem: []),
                              ("reordered", lambda stem: entries(stem)[::-1])):
            with self.subTest(label=label), patch.object(gen, "entries", side_effect=broken):
                with self.assertRaisesRegex(ValueError, "preserve distinct names in CSV order"):
                    registry.check()

    def test_public_identifiers_must_be_distinct(self):
        fields = registry.generate_registry.FIELD_REGISTRIES
        with patch.dict(fields, {"gnap-client-instance-fields": fields["gnap-grant-request-parameters"]}):
            with self.assertRaisesRegex(ValueError, "Rust identifier GRANT_REQUEST_PARAMETERS shared by"):
                registry.check()

    def test_enum_variants_cannot_collide_with_each_other_or_reserved_names(self):
        for collision, owner in (("Same", "bearer"), ("Unregistered", "fallback"),
                                 ("REGISTERED", "constant")):
            with self.subTest(collision=collision), patch.object(
                    registry.generate_registry, "variant", return_value=collision):
                with self.assertRaisesRegex(ValueError, f"maps to {collision}, already used by '{owner}'"):
                    registry.check()

    def test_xml_structure_refusals(self):
        table = ".//table[@pn='table-1']"
        body = table + "/tbody"
        reference = body + "/tr/td[3]"
        addition = ".//section[@pn='section-5.2']"
        for number, path, mutate, reason in [
            (9635, ".", lambda r: r.set("number", "9767"), "Expected RFC 9635"),
            (9635, table, lambda t: t.set("pn", "table-2"), "Table 1: unexpected table"),
            (9635, ".//section[@pn='section-10.4']/name",
             lambda t: setattr(t, "text", "GNAP Grant Request Parameters"),
             "Table 2: .*duplicate registry gnap-grant-request-parameters"),
            (9635, body, lambda b: b.append(b[0]), "Table 1: duplicate record .*access_token"),
            (9635, body, lambda b: b.clear(), "Table 1: empty registry"),
            (9635, body + "/tr", lambda r: r.remove(r[1]), "Table 1: invalid row"),
            (9635, table + "/thead/tr/th[3]", lambda h: setattr(h, "text", "Source"),
             "Table 1: invalid row"),
            (9635, reference, lambda c: c.clear(), "Table 1: missing reference target"),
            (9635, reference + "/xref", lambda x: x.attrib.pop("target"), "Table 1: missing reference target"),
            (9635, reference + "/xref", lambda x: x.set("target", "missing"), "Table 1: unresolved section"),
            (9767, ".//reference[@anchor='RFC7519']", lambda x: x.set("anchor", "removed"),
             "Table 1: unresolved section .*RFC7519"),
            (9635, ".//table[@pn='table-2']/tbody/tr/td[3]/xref",
             lambda x: x.set("target", "missing"), "Table 2: unresolved section"),
            (9767, addition + "/name", lambda n: setattr(n, "text", "Other"),
             "§5.2: expected the RFC 9635 grant request registry"),
            (9767, addition + "/dl/dt", lambda term: setattr(term, "text", "Unknown:"),
             "§5.2: expected fields"),
        ]:
            source = self.sources / f"rfc{number}.xml"
            with self.subTest(number=number, path=path, reason=reason), self.restore(source, self.lock):
                original = self.original / "conformance" / "sources" / source.name
                doc = ET.parse(original)
                node = doc.find(path)
                self.assertIsNotNone(node)
                mutate(node)
                self.pin_test_copy(source, doc)
                with self.assertRaisesRegex(ValueError, reason):
                    registry.check()

    def test_duplicate_addition_to_an_existing_registry(self):
        # Give two registrations in separate RFCs the same external citation.
        first = self.sources / "rfc9635.xml"
        doc = ET.parse(first)
        row = doc.find(".//table[@pn='table-1']/tbody/tr")
        row[0].text = "existing_access_token"
        row[1].text = "string"
        row[2].find("xref").set("target", "RFC8259")
        self.pin_test_copy(first, doc)
        second = self.sources / "rfc9767.xml"
        doc = ET.parse(second)
        doc.find(".//section[@pn='section-5.2']/dl/dd/xref").set("target", "RFC8259")
        self.pin_test_copy(second, doc)
        with self.assertRaisesRegex(ValueError, "RFC 9767 §5.2: duplicate record .*existing_access_token"):
            registry.check()
