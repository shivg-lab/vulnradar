"""Evaluate the real lexical, semantic, and fusion path without calling Ollama."""

from react_agent import hybrid_retrieve
from hybrid_retrieval import format_retrieval_trace


CASES = [
    {
        "query": "log4j",
        "lexical_query": "Log4j",
        "expected_cve": "CVE-2021-44228",
        "expected_branches": {"lexical", "semantic"},
    },
    {
        "query": "any connect windows",
        "lexical_query": "Cisco AnyConnect Windows",
        "expected_cve": "CVE-2020-3433",
        "expected_branches": {"lexical", "semantic"},
    },
    {
        "query": "what are the cves related to apache",
        "lexical_query": "Apache",
        "expected_cve": "CVE-2021-40438",
        "expected_branches": {"lexical", "semantic"},
    },
    {
        "query": "i want to know kevs for tomcat",
        "lexical_query": "Apache Tomcat",
        "expected_cve": "CVE-2020-1938",
        "expected_branches": {"lexical", "semantic"},
    },
    {
        "query": "show me known vulnerabilities for Cisco AnyConnect",
        "lexical_query": "Cisco AnyConnect",
        "expected_cve": "CVE-2020-3433",
        "expected_branches": {"lexical", "semantic"},
    },
    {
        "query": "list KEVs affecting Windows Server",
        "lexical_query": "Windows Server",
        "expected_cve": "CVE-2017-0143",
        "expected_branches": {"lexical", "semantic"},
    },
    {
        "query": "bake me a cake",
        "lexical_query": "bake cake",
        "expected_cve": None,
        "expected_branches": set(),
    },
    {
        "query": "how do I fix a flat bike tire",
        "lexical_query": "fix flat bike tire",
        "expected_cve": None,
        "expected_branches": set(),
    },
    {
        "query": "what is the capital of France",
        "lexical_query": "capital France",
        "expected_cve": None,
        "expected_branches": set(),
    },
    {
        "query": "astronomy",
        "lexical_query": "astronomy",
        "expected_cve": None,
        "expected_branches": set(),
    },
]


def main() -> None:
    failures: list[str] = []
    metrics = {
        "positive_cases": 0,
        "lexical_recall_at_8": 0,
        "semantic_recall_at_8": 0,
        "fused_recall_at_4": 0,
        "expected_branch_overlap": 0,
        "negative_cases": 0,
        "negative_rejections": 0,
    }
    for case in CASES:
        result = hybrid_retrieve(case["query"], lexical_query=case["lexical_query"])
        print(format_retrieval_trace(result))
        print()

        expected_cve = case["expected_cve"]
        if expected_cve is None:
            metrics["negative_cases"] += 1
            if result.fused:
                failures.append(f"{case['query']!r}: expected no fused candidates")
            else:
                metrics["negative_rejections"] += 1
            continue

        metrics["positive_cases"] += 1
        lexical_ids = {candidate.cve_id for candidate in result.lexical}
        semantic_ids = {candidate.cve_id for candidate in result.semantic}
        fused_ids = {candidate.cve_id for candidate in result.fused}
        if expected_cve in lexical_ids:
            metrics["lexical_recall_at_8"] += 1
        if expected_cve in semantic_ids:
            metrics["semantic_recall_at_8"] += 1
        if expected_cve in fused_ids:
            metrics["fused_recall_at_4"] += 1
        if expected_cve in lexical_ids.intersection(semantic_ids):
            metrics["expected_branch_overlap"] += 1

        fused = next(
            (candidate for candidate in result.fused if candidate.cve_id == expected_cve),
            None,
        )
        if fused is None:
            failures.append(f"{case['query']!r}: {expected_cve} absent from fused top results")
            continue
        actual_branches = set(fused.source_ranks)
        if not case["expected_branches"].issubset(actual_branches):
            failures.append(
                f"{case['query']!r}: expected branches {case['expected_branches']}, "
                f"got {actual_branches}"
            )

    if failures:
        raise SystemExit("Retrieval evaluation failed:\n- " + "\n- ".join(failures))
    print(f"Retrieval evaluation passed: {len(CASES)}/{len(CASES)} cases")
    positive = metrics["positive_cases"]
    negative = metrics["negative_cases"]
    print("Direct retrieval metrics:")
    print(
        f"  Lexical Recall@8: "
        f"{metrics['lexical_recall_at_8']}/{positive}"
    )
    print(
        f"  Semantic Recall@8: "
        f"{metrics['semantic_recall_at_8']}/{positive}"
    )
    print(
        f"  Fused Recall@4: "
        f"{metrics['fused_recall_at_4']}/{positive}"
    )
    print(
        f"  Expected-CVE branch overlap: "
        f"{metrics['expected_branch_overlap']}/{positive}"
    )
    print(
        f"  Unsupported-query rejection: "
        f"{metrics['negative_rejections']}/{negative}"
    )


if __name__ == "__main__":
    main()
