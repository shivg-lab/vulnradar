import asyncio
import json
import os
import re
from pathlib import Path

# The embedding model is expected to be installed during setup, not downloaded at runtime.
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

import chromadb
from llama_index.core import VectorStoreIndex
from llama_index.embeddings.huggingface import HuggingFaceEmbedding
from llama_index.llms.ollama import Ollama
from llama_index.vector_stores.chroma import ChromaVectorStore

from hybrid_retrieval import (
    BM25Retriever,
    HybridRetrievalResult,
    LexicalDocument,
    RetrievalCandidate,
    format_retrieval_trace,
    normalize_query,
    reciprocal_rank_fusion,
)
from query_interpretation import (
    QueryInterpretation,
    build_interpretation_prompt,
    extract_general_information_subject,
    format_interpretation_trace,
    has_explicit_security_intent,
    parse_interpretation,
)
from react_orchestration import (
    EvidenceDecision,
    ToolObservation,
    build_evidence_decision_prompt,
    format_react_step,
    parse_evidence_decision,
)


BASE_DIR = Path(__file__).resolve().parent
CATALOG_PATH = BASE_DIR / "known_exploited_vulnerabilities.json"
DB_PATH = BASE_DIR / "cisa_db"
COLLECTION_NAME = "cisa_feed"
REFUSAL_RESPONSE = "Sorry, I do not have that info."
SEMANTIC_SCORE_THRESHOLD = 0.45
RETRIEVAL_BRANCH_TOP_K = 8
FUSED_TOP_K = 4
TRACE_RETRIEVAL = os.getenv("VULNRADAR_TRACE", "1").lower() not in {"0", "false", "no"}

intent_llm = Ollama(
    model="llama3",
    request_timeout=120.0,
    temperature=0.0,
    json_mode=True,
)
evidence_llm = Ollama(
    model="llama3",
    request_timeout=120.0,
    temperature=0.0,
    json_mode=True,
)
embed_model = HuggingFaceEmbedding(model_name="BAAI/bge-small-en-v1.5")


def _load_catalog() -> dict[str, dict]:
    with CATALOG_PATH.open(encoding="utf-8") as catalog_file:
        raw_data = json.load(catalog_file)

    return {
        str(item["cveID"]).strip().upper(): item
        for item in raw_data.get("vulnerabilities", [])
        if item.get("cveID")
    }


def _format_catalog_entry(item: dict) -> str:
    return (
        f"IDENTIFIER: {item.get('cveID')} | "
        f"Vendor: {item.get('vendorProject')} | "
        f"Product: {item.get('product')} | "
        f"Vulnerability: {item.get('vulnerabilityName')} | "
        f"Description: {item.get('shortDescription')}"
    )


def render_catalog_matches(cve_ids: list[str] | tuple[str, ...]) -> str:
    """Render canonical catalog fields, preserving order and removing duplicates."""
    ordered_ids = tuple(dict.fromkeys(cve_id.upper() for cve_id in cve_ids))
    records = [catalog_by_cve[cve_id] for cve_id in ordered_ids if cve_id in catalog_by_cve]
    if not records:
        return REFUSAL_RESPONSE
    if len(records) == 1:
        return _format_catalog_entry(records[0])
    lines = ["The CISA KEV catalog returned these verified matches:"]
    lines.extend(
        f"{position}. {_format_catalog_entry(item)}"
        for position, item in enumerate(records, start=1)
    )
    return "\n".join(lines)


catalog_by_cve = _load_catalog()
all_real_cves = set(catalog_by_cve)
lexical_retriever = BM25Retriever(
    LexicalDocument(
        cve_id=cve_id,
        text=_format_catalog_entry(item),
        vendor=str(item.get("vendorProject", "")),
        product=str(item.get("product", "")),
        vulnerability_name=str(item.get("vulnerabilityName", "")),
        description=str(item.get("shortDescription", "")),
    )
    for cve_id, item in catalog_by_cve.items()
)

db = chromadb.PersistentClient(path=str(DB_PATH))
chroma_collection = db.get_or_create_collection(COLLECTION_NAME)
if chroma_collection.count() == 0:
    raise RuntimeError(
        "The CISA vector index is empty. Run `.venv/bin/python build_index.py` first."
    )

vector_store = ChromaVectorStore(chroma_collection=chroma_collection)
index = VectorStoreIndex.from_vector_store(vector_store, embed_model=embed_model)


def hybrid_retrieve(query: str, lexical_query: str | None = None) -> HybridRetrievalResult:
    """Run lexical and semantic retrieval, then fuse candidates by CVE ID."""
    lexical_input = str(lexical_query or query).strip()
    lexical = lexical_retriever.retrieve(lexical_input, top_k=RETRIEVAL_BRANCH_TOP_K)

    semantic_matches = index.as_retriever(
        similarity_top_k=RETRIEVAL_BRANCH_TOP_K
    ).retrieve(query)
    semantic: list[RetrievalCandidate] = []
    for match in semantic_matches:
        score = float(match.score or 0.0)
        if score < SEMANTIC_SCORE_THRESHOLD:
            continue
        metadata = match.node.metadata or {}
        cve_id = str(metadata.get("cve_id") or match.node.node_id).strip().upper()
        text = match.node.get_content().strip()
        if not cve_id or not text:
            continue
        semantic.append(
            RetrievalCandidate(
                cve_id=cve_id,
                text=text,
                score=score,
                rank=len(semantic) + 1,
                source="semantic",
            )
        )

    fused = reciprocal_rank_fusion(
        [lexical, semantic],
        top_k=FUSED_TOP_K,
    )
    return HybridRetrievalResult(
        query=query,
        lexical_query=lexical_input,
        normalization=normalize_query(lexical_input),
        lexical=tuple(lexical),
        semantic=tuple(semantic),
        fused=tuple(fused),
    )


def _extract_cve(query: str) -> tuple[str | None, str | None]:
    """Return (unique CVE, error message) for exact or partial identifiers."""
    normalized = query.strip().upper().replace("_", "-")

    exact_match = re.search(r"\bCVE-\d{4}-\d{4,}\b", normalized)
    if exact_match:
        return exact_match.group(0), None

    year_and_id = re.search(r"(?<!\d)(\d{4}-\d{4,})(?!\d)", normalized)
    if year_and_id:
        return f"CVE-{year_and_id.group(1)}", None

    numeric_tokens = re.findall(r"(?<!\d)\d{4,}(?!\d)", normalized)
    for token in numeric_tokens:
        matches = sorted(cve for cve in all_real_cves if cve.endswith(f"-{token}"))
        if len(matches) == 1:
            return matches[0], None
        if len(matches) > 1:
            return None, f"Multiple matching CVEs found: {', '.join(matches[:5])}."

    return None, None


def lookup_cisa_vulnerability(
    user_query: str,
    lexical_target: str,
) -> ToolObservation:
    """ReAct tool: resolve an identifier or run hybrid catalog retrieval."""
    matched_cve, extraction_error = _extract_cve(user_query)
    if extraction_error:
        return ToolObservation(
            tool="lookup_cisa_vulnerability",
            status="failed",
            message=extraction_error,
        )
    if matched_cve:
        item = catalog_by_cve.get(matched_cve)
        if not item:
            return ToolObservation(
                tool="lookup_cisa_vulnerability",
                status="empty",
                message="CVE is absent from the installed CISA KEV catalog",
            )
        return ToolObservation(
            tool="lookup_cisa_vulnerability",
            status="succeeded",
            cve_ids=(matched_cve,),
            evidence=(_format_catalog_entry(item),),
            message="deterministic identifier match",
        )

    retrieval = hybrid_retrieve(user_query, lexical_query=lexical_target)
    if TRACE_RETRIEVAL:
        print(format_retrieval_trace(retrieval))
    cve_ids = tuple(
        candidate.cve_id
        for candidate in retrieval.fused
        if candidate.cve_id in catalog_by_cve
    )
    if not cve_ids:
        return ToolObservation(
            tool="lookup_cisa_vulnerability",
            status="empty",
            message="hybrid retrieval returned no supported catalog records",
        )
    return ToolObservation(
        tool="lookup_cisa_vulnerability",
        status="succeeded",
        cve_ids=cve_ids,
        evidence=tuple(_format_catalog_entry(catalog_by_cve[cve_id]) for cve_id in cve_ids),
        message="hybrid BM25/BGE retrieval fused with RRF",
    )


def signal_out_of_scope_query(reason: str) -> ToolObservation:
    """ReAct tool: record a closed-domain refusal decision."""
    return ToolObservation(
        tool="signal_out_of_scope_query",
        status="succeeded",
        message=reason or "request is outside the supported evidence domain",
    )


async def decide_from_observation(
    user_query: str,
    observation: ToolObservation,
    attempts: int = 2,
) -> EvidenceDecision:
    """Perform the post-tool reasoning step using a constrained ID-only contract."""
    matched_cve, _ = _extract_cve(user_query)
    if matched_cve and matched_cve in observation.cve_ids:
        return EvidenceDecision(
            decision="answer",
            cve_ids=(matched_cve,),
            reason="the tool observed the requested identifier",
            source="deterministic",
        )

    prompt = build_evidence_decision_prompt(user_query, observation)
    last_error: Exception | None = None
    for _ in range(attempts):
        try:
            response = await evidence_llm.acomplete(prompt)
            return parse_evidence_decision(str(response), observation.cve_ids)
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"Post-tool evidence decision failed after {attempts} attempts: {last_error}")


async def interpret_user_query(user_query: str, attempts: int = 2) -> QueryInterpretation:
    """Interpret scope and extract a lexical target using validated local-LLM JSON."""
    matched_cve, extraction_error = _extract_cve(user_query)
    if matched_cve or extraction_error:
        return QueryInterpretation(
            decision="search",
            target=user_query,
            reason="deterministic CVE identifier route",
            source="deterministic",
        )

    # Explicit domain language is already an unambiguous instruction to search.
    # The LLM is reserved for genuinely ambiguous requests such as "Tell me about
    # Tomcat" versus "Compare Tomcat with a regular cat".
    if has_explicit_security_intent(user_query):
        return QueryInterpretation(
            decision="search",
            target=user_query,
            reason="explicit vulnerability or threat language",
            source="deterministic",
        )

    # Use actual catalog vocabulary to distinguish a general software question
    # from unrelated general knowledge. Retrieval establishes that the subject is
    # recognizable; it does not itself authorize an answer to the general question.
    general_subject = extract_general_information_subject(user_query)
    if general_subject and lexical_retriever.retrieve(general_subject, top_k=1):
        return QueryInterpretation(
            decision="clarify",
            target=general_subject,
            clarification=(
                f"Do you want known exploited vulnerabilities for {general_subject}?"
            ),
            reason="general question about a catalog-recognized product",
            source="retrieval-policy",
        )

    # A short term that directly matches vendor/product fields is normal search-box
    # input. Longer or unmatched requests still need the LLM's contextual judgment.
    lexical_terms = normalize_query(user_query).lexical_terms
    if 0 < len(lexical_terms) <= 3 and lexical_retriever.retrieve(user_query, top_k=1):
        return QueryInterpretation(
            decision="search",
            target=user_query,
            reason="terse catalog term with a lexical match",
            source="retrieval-policy",
        )

    last_error: Exception | None = None
    prompt = build_interpretation_prompt(user_query)
    for _ in range(attempts):
        try:
            response = await intent_llm.acomplete(prompt)
            return parse_interpretation(str(response))
        except Exception as exc:
            last_error = exc
    raise RuntimeError(f"Intent interpretation failed after {attempts} attempts: {last_error}")


async def run_agent_query(user_query: str, attempts: int = 2) -> str:
    """Run a bounded ReAct loop with validated actions and canonical rendering."""
    interpretation = await interpret_user_query(user_query, attempts=attempts)
    if TRACE_RETRIEVAL:
        print(format_react_step(1, "REASON", format_interpretation_trace(interpretation)))
    if interpretation.decision == "refuse":
        observation = signal_out_of_scope_query(interpretation.reason)
        if TRACE_RETRIEVAL:
            print(format_react_step(2, "ACTION", f"call {observation.tool}"))
            print(format_react_step(3, "OBSERVATION", f"status={observation.status}; {observation.message}"))
        return REFUSAL_RESPONSE
    if interpretation.decision == "clarify":
        if TRACE_RETRIEVAL:
            print(format_react_step(2, "ACTION", "handoff_to_human_for_clarification"))
        return interpretation.clarification

    if TRACE_RETRIEVAL:
        print(
            format_react_step(
                2,
                "ACTION",
                f"call lookup_cisa_vulnerability(target={interpretation.target!r})",
            )
        )
    observation = lookup_cisa_vulnerability(user_query, interpretation.target)
    if TRACE_RETRIEVAL:
        observed = ", ".join(observation.cve_ids) or "<none>"
        print(
            format_react_step(
                3,
                "OBSERVATION",
                f"status={observation.status}; cves={observed}; {observation.message}",
            )
        )
    if observation.status == "failed":
        return observation.message
    if observation.status == "empty":
        return REFUSAL_RESPONSE

    decision = await decide_from_observation(user_query, observation, attempts=attempts)
    if TRACE_RETRIEVAL:
        selected = ", ".join(decision.cve_ids) or "<none>"
        print(
            format_react_step(
                4,
                "REASON",
                f"decision={decision.decision}; selected={selected}; "
                f"reason={decision.reason}; source={decision.source}",
            )
        )
    if decision.decision == "refuse":
        return REFUSAL_RESPONSE
    return render_catalog_matches(decision.cve_ids)


async def main() -> None:
    print("[*] VulnRadar Validated ReAct Pipeline Online! Type 'exit' to stop.")
    while True:
        user_query = input("\nEnter your investigative instruction: ").strip()
        if user_query.lower() == "exit":
            break
        if not user_query:
            continue

        try:
            response = await run_agent_query(user_query)
            print(f"\n[FINAL RESPONSE]:\n{response}")
        except RuntimeError as exc:
            print(f"\n[ERROR]: {exc}")


if __name__ == "__main__":
    asyncio.run(main())
