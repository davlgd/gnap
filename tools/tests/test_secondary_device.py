"""Keep both role columns complete even when the polling client uses a subset."""

from pathlib import Path
import unittest


GUIDE = Path(__file__).resolve().parents[2] / "docs" / "secondary-device-interaction.md"


class SecondaryDeviceChecklist(unittest.TestCase):
    def test_appendix_c2_roles(self):
        # Appendix C.2 lists both starts together. Section 7.1 names the single key jwk.
        required = {
            "user_code", "user_code_uri", "push", "sha-256", "httpsig", "jwk",
            "PS256", "opaque", "id_token",
        }
        guide = GUIDE.read_text(encoding="utf-8")
        header = "| Capability | Client | AS |"
        self.assertEqual(guide.count(header), 1)
        lines = guide.splitlines()
        start = lines.index(header) + 1
        table = lines[start:lines.index("", start)]
        self.assertTrue(table, "The separator must follow the header directly")
        self.assertRegex(table[0], r"^\|(?: *:?-{3,}:? *\|){3}$")
        capabilities = []
        for row in table[1:]:
            name, client, server = (cell.strip() for cell in row.strip("|").split("|"))
            self.assertTrue(client and server, f"Missing role for {name}")
            capabilities.append(name.strip("`"))
        self.assertCountEqual(capabilities, required)
