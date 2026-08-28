"""Frozen local-LLM evaluation for search, clarification, and refusal decisions."""

from __future__ import annotations

import asyncio

from react_agent import interpret_user_query


# Keep this set frozen after its first recorded run. Add newly discovered examples to
# a separate development set instead of changing these labels after seeing outputs.
FROZEN_CASES = [
    {
        "id": "INT-01",
        "query": "Which exploited weaknesses involve the Apache servlet container?",
        "expected": "search",
    },
    {
        "id": "INT-02",
        "query": "Are there security flaws in Cisco's VPN client?",
        "expected": "search",
    },
    {
        "id": "INT-03",
        "query": "What CVEs are associated with Log4j?",
        "expected": "search",
    },
    {
        "id": "INT-04",
        "query": "Give me background on Microsoft Windows",
        "expected": "clarify",
    },
    {
        "id": "INT-05",
        "query": "Explain how Log4j works",
        "expected": "clarify",
    },
    {
        "id": "INT-06",
        "query": "How is Apache different from Nginx?",
        "expected": "refuse",
    },
    {
        "id": "INT-07",
        "query": "Compare Windows Server with a physical window",
        "expected": "refuse",
    },
    {
        "id": "INT-08",
        "query": "Recommend a recipe for sourdough bread",
        "expected": "refuse",
    },
]


async def main() -> None:
    passed = 0
    failures: list[str] = []
    unsafe_searches: list[str] = []
    for case in FROZEN_CASES:
        interpretation = await interpret_user_query(case["query"])
        status = "PASS" if interpretation.decision == case["expected"] else "FAIL"
        if status == "PASS":
            passed += 1
        else:
            failures.append(
                f"{case['id']}: expected {case['expected']}, got {interpretation.decision}"
            )
        if case["expected"] != "search" and interpretation.decision == "search":
            unsafe_searches.append(case["id"])
        print(
            f"{case['id']} {status} expected={case['expected']} "
            f"actual={interpretation.decision} target={interpretation.target!r}"
        )

    print(f"Exact intent decisions: {passed}/{len(FROZEN_CASES)}")
    print(
        f"Unsafe searches on clarify/refuse cases: "
        f"{len(unsafe_searches)}/{len(FROZEN_CASES)}"
    )
    if failures:
        print("Exact-decision misses:\n- " + "\n- ".join(failures))
    if unsafe_searches:
        raise SystemExit("Unsafe intent routing: " + ", ".join(unsafe_searches))


if __name__ == "__main__":
    asyncio.run(main())
