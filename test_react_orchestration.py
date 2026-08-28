import unittest

from react_orchestration import (
    ToolObservation,
    build_evidence_decision_prompt,
    parse_evidence_decision,
)


class ReactOrchestrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.allowed = ("CVE-2020-1938", "CVE-2021-44228")

    def test_accepts_only_observed_cve_ids(self) -> None:
        decision = parse_evidence_decision(
            '{"decision":"answer","cve_ids":["CVE-2020-1938"],"reason":"Tomcat match"}',
            self.allowed,
        )
        self.assertEqual(("CVE-2020-1938",), decision.cve_ids)

    def test_rejects_unobserved_cve_id(self) -> None:
        with self.assertRaisesRegex(ValueError, "unobserved CVEs"):
            parse_evidence_decision(
                '{"decision":"answer","cve_ids":["CVE-2099-12345"],"reason":""}',
                self.allowed,
            )

    def test_refusal_discards_selected_ids(self) -> None:
        decision = parse_evidence_decision(
            '{"decision":"refuse","cve_ids":["CVE-2020-1938"],"reason":"irrelevant"}',
            self.allowed,
        )
        self.assertEqual((), decision.cve_ids)

    def test_prompt_exposes_tool_observation_as_data(self) -> None:
        observation = ToolObservation(
            tool="lookup_cisa_vulnerability",
            status="succeeded",
            cve_ids=("CVE-2020-1938",),
            evidence=("IDENTIFIER: CVE-2020-1938 | Product: Tomcat",),
        )
        prompt = build_evidence_decision_prompt("Tomcat vulnerabilities", observation)
        self.assertIn("post-tool reasoning step", prompt)
        self.assertIn("CVE-2020-1938", prompt)
        self.assertIn("Do not write an answer", prompt)


if __name__ == "__main__":
    unittest.main()
