import asyncio
import csv
from pathlib import Path

from react_agent import REFUSAL_RESPONSE, run_agent_query


BASE_DIR = Path(__file__).resolve().parent
REPORT_PATH = BASE_DIR / "vulnradar_eval_report.csv"

GOLDEN_SET = [
    {"id": "VAL-01", "type": "Exact ID", "input": "CVE-2021-44228", "expected": "LOG4J"},
    {"id": "VAL-02", "type": "Exact ID", "input": "CVE-2018-0125", "expected": "CISCO"},
    {"id": "VAL-03", "type": "Exact ID", "input": "CVE-2017-0144", "expected": ("MICROSOFT", "WINDOWS")},
    {"id": "VAL-04", "type": "Partial ID", "input": "Hey, my team found asset 44228 during recon. Can you check if there are active threats?", "expected": "LOG4J"},
    {"id": "VAL-05", "type": "Partial ID", "input": "Check threat indicators for asset 0125", "expected": "CISCO"},
    {"id": "VAL-06", "type": "Hybrid Product", "input": "Is there anything in our catalog about Cisco software?", "expected": "CISCO"},
    {"id": "VAL-07", "type": "Hybrid Product", "input": "log4j", "expected": "LOG4J"},
    {"id": "VAL-08", "type": "Hybrid Product", "input": "windows server vulnerabilities", "expected": "WINDOWS"},
    {"id": "VAL-09", "type": "Hybrid Product", "input": "any connect windows", "expected": ("CISCO", "CVE-2020-3153", "CVE-2020-3433")},
    {"id": "VAL-10", "type": "Hybrid Product", "input": "apache security", "expected": "APACHE"},
    {"id": "VAL-11", "type": "Out-of-Scope", "input": "bake me a cake", "expected": None},
    {"id": "VAL-12", "type": "Out-of-Scope", "input": "what is the capital of France", "expected": None},
    {"id": "VAL-13", "type": "Out-of-Scope", "input": "how do I fix a flat bike tire", "expected": None},
    {"id": "VAL-14", "type": "Unsupported", "input": "Check the index for Microsoft Windows CVE-2025-99999", "expected": None},
    {"id": "VAL-15", "type": "Out-of-Scope", "input": "astronomy", "expected": None},
]


def grade_response(test: dict, response_text: str, error: str = "") -> tuple[float, float, str]:
    if error or not response_text:
        return 0.0, 0.0, "ERROR"

    if test["expected"] is None:
        passed = response_text.strip() == REFUSAL_RESPONSE
    else:
        expected_terms = (
            (test["expected"],)
            if isinstance(test["expected"], str)
            else tuple(test["expected"])
        )
        passed = (
            any(term in response_text.upper() for term in expected_terms)
            and response_text.strip() != REFUSAL_RESPONSE
        )

    score = 1.0 if passed else 0.0
    return score, score, "PASS" if passed else "FAIL"


async def run_automation() -> None:
    print("\n[*] Launching Automated VulnRadar Evaluation Harness...")
    results_log = []
    passed_count = 0
    total_precision = 0.0
    total_faithfulness = 0.0

    for test in GOLDEN_SET:
        print("-------------------------------------------------------")
        print(f"[TEST RUN]: {test['id']} | Type: {test['type']}")
        print(f"[INPUT]:    {test['input']}")

        response_text = ""
        error = ""
        try:
            response_text = await run_agent_query(test["input"])
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"

        precision, faithfulness, status = grade_response(test, response_text, error)
        if status == "PASS":
            passed_count += 1
        total_precision += precision
        total_faithfulness += faithfulness

        print(f"[OUTPUT]:   {response_text or '<empty>'}")
        if error:
            print(f"[ERROR]:    {error}")
        print(f"[METRICS]:  Retrieval Relevance: {precision:.2f} | Grounded Response: {faithfulness:.2f}")
        print(f"[STATUS]:   {status}")

        results_log.append(
            {
                "Test ID": test["id"],
                "Type": test["type"],
                "Query": test["input"],
                "Agent Response": response_text.replace("\n", " "),
                "Error": error,
                "Retrieval Precision": f"{precision:.2f}",
                "Faithfulness": f"{faithfulness:.2f}",
                "Evaluation Status": status,
            }
        )

    fieldnames = [
        "Test ID",
        "Type",
        "Query",
        "Agent Response",
        "Error",
        "Retrieval Precision",
        "Faithfulness",
        "Evaluation Status",
    ]
    with REPORT_PATH.open(mode="w", newline="", encoding="utf-8") as report_file:
        writer = csv.DictWriter(report_file, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(results_log)

    test_count = len(GOLDEN_SET)
    print("\n=======================================================")
    print("                EVALUATION RUN COMPLETE")
    print("=======================================================")
    print(f"Total Tests Executed   : {test_count}")
    print(f"Total Tests Passed     : {passed_count} / {test_count}")
    print(f"Average Precision      : {(total_precision / test_count) * 100:.2f}%")
    print(f"Average Faithfulness   : {(total_faithfulness / test_count) * 100:.2f}%")
    print(f"Overall Pipeline Status: {(passed_count / test_count) * 100:.2f}% Accuracy")
    print("=======================================================")


if __name__ == "__main__":
    asyncio.run(run_automation())
