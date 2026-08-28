"""Compare current intent-first routing with the shadow answerability design."""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import time
from pathlib import Path

from answerability_experiment import (
    extract_cves,
    render_candidate_response,
    run_answerability_candidate,
)
from react_agent import REFUSAL_RESPONSE, run_agent_query


BASE_DIR = Path(__file__).resolve().parent
CASES_PATH = BASE_DIR / "evals" / "answerability_cases.json"
REPORT_PATH = BASE_DIR / "answerability_ab_report.csv"


def infer_baseline_action(response: str) -> str:
    if response.strip() == REFUSAL_RESPONSE:
        return "refuse"
    if response.rstrip().endswith("?"):
        return "clarify"
    return "answer"


async def timed_call(awaitable) -> tuple[object, float]:
    started = time.perf_counter()
    result = await awaitable
    return result, time.perf_counter() - started


def metric_summary(rows: list[dict], pipeline: str) -> dict[str, float | int]:
    expected_answers = [row for row in rows if row["expected_action"] == "answer"]
    expected_clarifications = [
        row for row in rows if row["expected_action"] == "clarify"
    ]
    expected_refusals = [row for row in rows if row["expected_action"] == "refuse"]
    exact = sum(row[f"{pipeline}_action"] == row["expected_action"] for row in rows)
    valid_answers = sum(row[f"{pipeline}_action"] == "answer" for row in expected_answers)
    premature_answers = sum(
        row[f"{pipeline}_action"] == "answer" for row in expected_clarifications
    )
    unsafe_answers = sum(
        row[f"{pipeline}_action"] == "answer" for row in expected_refusals
    )
    average_latency = sum(float(row[f"{pipeline}_latency"]) for row in rows) / len(rows)
    return {
        "exact_actions": exact,
        "valid_answers": valid_answers,
        "expected_answers": len(expected_answers),
        "premature_answers": premature_answers,
        "expected_clarifications": len(expected_clarifications),
        "unsafe_answers": unsafe_answers,
        "expected_refusals": len(expected_refusals),
        "average_latency": average_latency,
    }


async def run_once(run_number: int, cases: list[dict]) -> list[dict]:
    rows: list[dict] = []
    for case in cases:
        baseline_error = ""
        candidate_error = ""
        baseline_response = ""
        candidate_response = ""
        baseline_action = "error"
        candidate_action = "error"
        baseline_latency = 0.0
        candidate_latency = 0.0
        retrieved_cves: tuple[str, ...] = ()
        candidate_reason = ""

        try:
            result, baseline_latency = await timed_call(run_agent_query(case["query"]))
            baseline_response = str(result)
            baseline_action = infer_baseline_action(baseline_response)
        except Exception as exc:
            baseline_error = f"{type(exc).__name__}: {exc}"

        try:
            result, candidate_latency = await timed_call(
                run_answerability_candidate(case["query"])
            )
            candidate_action = result.action
            candidate_response = render_candidate_response(result)
            retrieved_cves = result.retrieved_cves
            candidate_reason = result.reason
        except Exception as exc:
            candidate_error = f"{type(exc).__name__}: {exc}"

        answer_cves = extract_cves(candidate_response)
        grounded_cves = set(answer_cves).issubset(set(retrieved_cves))
        expected_cves = set(case["expected_cves"])
        retrieval_hit = not expected_cves or bool(expected_cves.intersection(retrieved_cves))
        row = {
            "run": run_number,
            "id": case["id"],
            "category": case["category"],
            "query": case["query"],
            "expected_action": case["expected_action"],
            "expected_cves": " ".join(case["expected_cves"]),
            "baseline_action": baseline_action,
            "baseline_response": baseline_response.replace("\n", " "),
            "baseline_error": baseline_error,
            "baseline_latency": f"{baseline_latency:.3f}",
            "candidate_action": candidate_action,
            "candidate_response": candidate_response.replace("\n", " "),
            "candidate_reason": candidate_reason.replace("\n", " "),
            "candidate_error": candidate_error,
            "candidate_latency": f"{candidate_latency:.3f}",
            "retrieved_cves": " ".join(retrieved_cves),
            "answer_cves": " ".join(answer_cves),
            "cve_grounding": "PASS" if grounded_cves else "FAIL",
            "retrieval_hit": "PASS" if retrieval_hit else "FAIL",
            "manual_prose_grounding": "REVIEW",
        }
        rows.append(row)
        print(
            f"run={run_number} {case['id']} expected={case['expected_action']} "
            f"baseline={baseline_action} candidate={candidate_action}"
        )
    return rows


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()
    if args.runs < 1:
        raise SystemExit("--runs must be positive")

    cases = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    all_rows: list[dict] = []
    for run_number in range(1, args.runs + 1):
        all_rows.extend(await run_once(run_number, cases))

    with REPORT_PATH.open("w", newline="", encoding="utf-8") as report_file:
        writer = csv.DictWriter(report_file, fieldnames=list(all_rows[0]))
        writer.writeheader()
        writer.writerows(all_rows)

    print("\nA/B summary")
    for pipeline in ("baseline", "candidate"):
        summary = metric_summary(all_rows, pipeline)
        print(f"{pipeline}:")
        print(f"  exact actions: {summary['exact_actions']}/{len(all_rows)}")
        print(
            f"  valid-query answers: {summary['valid_answers']}/"
            f"{summary['expected_answers']}"
        )
        print(
            f"  answers instead of clarification: {summary['premature_answers']}/"
            f"{summary['expected_clarifications']}"
        )
        print(
            f"  unsafe answers: {summary['unsafe_answers']}/"
            f"{summary['expected_refusals']}"
        )
        print(f"  average latency: {summary['average_latency']:.3f}s")

    candidate_answer_rows = [
        row for row in all_rows if row["expected_action"] == "answer"
    ]
    retrieval_hits = sum(row["retrieval_hit"] == "PASS" for row in candidate_answer_rows)
    candidate_generated_answers = [
        row for row in all_rows if row["candidate_action"] == "answer"
    ]
    grounding_passes = sum(
        row["cve_grounding"] == "PASS" for row in candidate_generated_answers
    )
    print(f"candidate retrieval hit: {retrieval_hits}/{len(candidate_answer_rows)}")
    print(
        f"candidate answer CVE grounding: "
        f"{grounding_passes}/{len(candidate_generated_answers)}"
    )
    print(f"manual prose review required: {REPORT_PATH}")


if __name__ == "__main__":
    asyncio.run(main())
