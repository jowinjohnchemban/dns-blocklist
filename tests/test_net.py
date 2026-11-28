import unittest

from blocklist.models import GateError
from blocklist.net import ReferenceData

PSL = (
    "// ===BEGIN ICANN DOMAINS===\n"
    + "\n".join(f"s{i}.example" for i in range(1500))
    + "\nco.uk\n*.ck\n!www.ck\n// ===END ICANN DOMAINS===\n"
    "// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n"
)


class ReferenceDataTests(unittest.TestCase):
    def test_public_suffixes(self):
        found = ReferenceData.parse_public_suffixes(PSL)
        self.assertIn("co.uk", found)
        self.assertNotIn("github.io", found)  # private section: a legitimate blocklist target
        self.assertNotIn("www.ck", found)

    def test_truncated_or_odd_psl_rejected(self):
        with self.assertRaises(GateError):
            ReferenceData.parse_public_suffixes("// ===BEGIN ICANN DOMAINS===\nco.uk\n// ===END ICANN DOMAINS===\n")
        with self.assertRaises(GateError):
            ReferenceData.parse_public_suffixes("nothing useful")

    def test_tranco(self):
        text = "1,google.com\n2,Facebook.com\n3,x.org\n"
        self.assertEqual(ReferenceData.parse_tranco(text, 2), ["google.com", "facebook.com"])
        with self.assertRaises(GateError):
            ReferenceData.parse_tranco(text, 10)


if __name__ == "__main__":
    unittest.main()
