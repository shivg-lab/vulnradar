"""Evaluate the production routing and grounded rendering on the frozen 30-case set."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path

from react_agent import REFUSAL_RESPONSE, catalog_by_cve, run_agent_query


BASE_DIR = Path(__file__).resolve().parent
CASES_PATH = BASE_DIR / "evals" / "answerability_cases.json"
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def infer_action(response: str) -> str:
    if response.strip() == REFUSAL_RESPONSE:
        return "refuse"
    if response.rstrip().endswith("?"):
        return "clarify"
    return "answer"


async def main() -> None:
    cases = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    exact_actions = 0
    retrieval_hits = 0
    grounded_answers = 0
    failures: list[str] = []

    for case in cases:
        response = await run_agent_query(case["query"])
        action = infer_action(response)
        answer_cves = {match.upper() for match in CVE_PATTERN.findall(response)}
        expected_cves = set(case["expected_cves"])
        action_pass = action == case["expected_action"]
        grounding_pass = answer_cves.issubset(catalog_by_cve)
        hit_pass = (
            case["expected_action"] != "answer"
            or bool(expected_cves.intersection(answer_cves))
        )
        exact_actions += int(action_pass)
        grounded_answers += int(action != "answer" or grounding_pass)
        retrieval_hits += int(hit_pass)
        status = "PASS" if action_pass and grounding_pass and hit_pass else "FAIL"
        print(
            f"{case['id']} {status} expected={case['expected_action']} actual={action} "
            f"cves={','.join(sorted(answer_cves)) or '<none>'}"
        )
        if status == "FAIL":
            failures.append(case["id"])

    total = len(cases)
    print(f"Exact actions: {exact_actions}/{total}")
    print(f"Expected-CVE retrieval hits: {retrieval_hits}/{total}")
    print(f"Catalog-grounded answers: {grounded_answers}/{total}")
    if failures:
        raise SystemExit("Policy evaluation failures: " + ", ".join(failures))


if __name__ == "__main__":
    asyncio.run(main())
