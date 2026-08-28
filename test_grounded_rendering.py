import unittest

from react_agent import REFUSAL_RESPONSE, render_catalog_matches


class GroundedRenderingTests(unittest.TestCase):
    def test_renders_only_the_canonical_catalog_description(self) -> None:
        response = render_catalog_matches(["CVE-2025-24813"])
        self.assertIn("CVE-2025-24813", response)
        self.assertIn("CVE\u20112026\u201134486", response)
        self.assertNotIn("chained with CVE-2025-24813", response)

    def test_deduplicates_identifiers(self) -> None:
        response = render_catalog_matches(["CVE-2021-44228", "CVE-2021-44228"])
        self.assertEqual(1, response.count("IDENTIFIER: CVE-2021-44228"))

    def test_unknown_identifier_uses_canonical_refusal(self) -> None:
        self.assertEqual(REFUSAL_RESPONSE, render_catalog_matches(["CVE-2099-12345"]))


if __name__ == "__main__":
    unittest.main()
