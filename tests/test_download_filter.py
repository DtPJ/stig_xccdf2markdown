import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from stig_converter import is_stig_or_srg_zip  # noqa: E402


class DownloadFilterTests(unittest.TestCase):

    def test_accepts_stig_and_srg_zip_links(self):
        self.assertTrue(is_stig_or_srg_zip("https://example.test/Product-STIG.zip"))
        self.assertTrue(is_stig_or_srg_zip("https://example.test/Product-SRG.zip"))

    def test_accepts_checklist_zip_links(self):
        self.assertTrue(is_stig_or_srg_zip("https://example.test/Product-Checklist.zip"))
        self.assertTrue(is_stig_or_srg_zip("https://example.test/Product-CHECKLIST.ZIP?download=1"))
        self.assertTrue(is_stig_or_srg_zip(
            "https://example.test/U_Traditional_Security_Checklist_V2R10.zip"
        ))
        self.assertTrue(is_stig_or_srg_zip(
            "https://example.test/U_Traditional_Security_Checklist_V2R10.ZIP?download=1"
        ))

    def test_accepts_query_strings_and_mixed_case(self):
        self.assertTrue(is_stig_or_srg_zip("https://example.test/Product-SRG.ZIP?download=1"))
        self.assertTrue(is_stig_or_srg_zip("/files/Product-STIG.zip"))

    def test_rejects_other_links(self):
        self.assertFalse(is_stig_or_srg_zip("https://example.test/readme.pdf"))
        self.assertFalse(is_stig_or_srg_zip("https://example.test/Product-SRG-Revision.zip"))
        self.assertFalse(is_stig_or_srg_zip(None))


if __name__ == '__main__':
    unittest.main()
