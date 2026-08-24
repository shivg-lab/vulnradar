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
from llama_index.core.agent.workflow import ReActAgent
from llama_index.core.tools import FunctionTool
from llama_index.embeddings.huggingface import HuggingFaceEmbedding
from llama_index.llms.ollama import Ollama
from llama_index.vector_stores.chroma import ChromaVectorStore


BASE_DIR = Path(__file__).resolve().parent
CATALOG_PATH = BASE_DIR / "known_exploited_vulnerabilities.json"
DB_PATH = BASE_DIR / "cisa_db"
COLLECTION_NAME = "cisa_feed"
REFUSAL_RESPONSE = "Sorry, I do not have that info."
SEMANTIC_SCORE_THRESHOLD = 0.45
# ReActAgent executes tools in child tasks. These audit fields let the sequential CLI
# and evaluation harness verify that a response was actually grounded by a tool call.
_last_tool_name: str | None = None
_last_tool_result: str | None = None
_active_user_query: str | None = None
_agent_query_active = False

llm = Ollama(model="llama3", request_timeout=120.0)
embed_model = HuggingFaceEmbedding(model_name="BAAI/bge-small-en-v1.5")


def _load_catalog() -> dict[str, dict]:
    with CATALOG_PATH.open(encoding="utf-8") as catalog_file:
        raw_data = json.load(catalog_file)

    return {
        str(item["cveID"]).strip().upper(): item
        for item in raw_data.get("vulnerabilities", [])
        if item.get("cveID")
    }


catalog_by_cve = _load_catalog()
all_real_cves = set(catalog_by_cve)

db = chromadb.PersistentClient(path=str(DB_PATH))
chroma_collection = db.get_or_create_collection(COLLECTION_NAME)
if chroma_collection.count() == 0:
    raise RuntimeError(
        "The CISA vector index is empty. Run `.venv/bin/python build_index.py` first."
    )

vector_store = ChromaVectorStore(chroma_collection=chroma_collection)
index = VectorStoreIndex.from_vector_store(vector_store, embed_model=embed_model)


def _format_catalog_entry(item: dict) -> str:
    return (
        f"IDENTIFIER: {item.get('cveID')} | "
        f"Vendor: {item.get('vendorProject')} | "
        f"Product: {item.get('product')} | "
        f"Vulnerability: {item.get('vulnerabilityName')} | "
        f"Description: {item.get('shortDescription')}"
    )


def _record_tool_result(tool_name: str, result: str) -> str:
    global _last_tool_name, _last_tool_result
    _last_tool_name = tool_name
    _last_tool_result = result
    return result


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


def lookup_cisa_vulnerability(query_target: str) -> str:
    """
    Search the local CISA Known Exploited Vulnerabilities catalog.

    Use this tool for CVE identifiers, partial CVE numbers, vendors, products,
    software names, and vulnerability or cyber-threat investigations. Return
    the retrieved catalog evidence without adding outside knowledge.
    """
    # Preserve the user's complete query when the model shortens or rewrites a tool argument.
    raw_query = str(
        _active_user_query if _agent_query_active and _active_user_query else query_target
    ).strip()
    if not raw_query:
        return _record_tool_result("lookup", "doesnt have that info")

    matched_cve, extraction_error = _extract_cve(raw_query)
    if extraction_error:
        return _record_tool_result("lookup", extraction_error)

    if matched_cve:
        item = catalog_by_cve.get(matched_cve)
        result = _format_catalog_entry(item) if item else "doesnt have that info"
        return _record_tool_result("lookup", result)

    retriever = index.as_retriever(similarity_top_k=4)
    matches = retriever.retrieve(raw_query)
    if not matches or (matches[0].score or 0.0) < SEMANTIC_SCORE_THRESHOLD:
        return _record_tool_result("lookup", "doesnt have that info")

    evidence = [match.node.get_content().strip() for match in matches]
    evidence = [text for text in evidence if text]
    if not evidence:
        return _record_tool_result("lookup", "doesnt have that info")

    result = "Verified CISA KEV matches:\n" + "\n".join(
        f"{position}. {text}" for position, text in enumerate(evidence, start=1)
    )
    return _record_tool_result("lookup", result)


def signal_out_of_scope_query(reason_description: str) -> str:
    """
    Use this tool when a request is unrelated to cybersecurity vulnerabilities
    or the CISA Known Exploited Vulnerabilities catalog.
    """
    return _record_tool_result("out_of_scope", "doesnt have that info")


cisa_tool = FunctionTool.from_defaults(fn=lookup_cisa_vulnerability)
exit_tool = FunctionTool.from_defaults(fn=signal_out_of_scope_query)

AGENT_SYSTEM_PROMPT = (
    "You are VulnRadar, a closed-domain Cyber Threat Intelligence Agent.\n"
    "You must use exactly one of the available tools before answering.\n"
    "Use lookup_cisa_vulnerability for CVEs, partial CVE numbers, vendors, products, "
    "software, or vulnerability investigations. Use signal_out_of_scope_query for "
    "anything outside that domain.\n"
    "Use only facts returned by the selected tool; never use background knowledge.\n"
    "If a tool returns 'doesnt have that info', reply exactly: "
    f"'{REFUSAL_RESPONSE}'\n"
    "Otherwise, faithfully summarize the returned CISA evidence and preserve relevant "
    "CVE, vendor, product, and vulnerability names."
)


def create_agent() -> ReActAgent:
    return ReActAgent(
        tools=[cisa_tool, exit_tool],
        llm=llm,
        system_prompt=AGENT_SYSTEM_PROMPT,
        timeout=180.0,
    )


async def run_agent_query(user_query: str, attempts: int = 2) -> str:
    """Run isolated agent attempts and reject empty model responses."""
    global _active_user_query, _agent_query_active, _last_tool_name, _last_tool_result
    _active_user_query = user_query
    last_error: Exception | None = None
    grounded_fallback: str | None = None
    for _ in range(attempts):
        _last_tool_name = None
        _last_tool_result = None
        try:
            _agent_query_active = True
            try:
                response = await create_agent().run(user_msg=user_query)
            finally:
                _agent_query_active = False
            response_text = str(response).strip()

            tool_name = _last_tool_name
            tool_result = _last_tool_result
            if tool_name is None:
                last_error = RuntimeError("Model answered without using a tool")
                continue
            if tool_name == "out_of_scope":
                # Validate the model's route using semantic relevance, not input keywords.
                validated_result = lookup_cisa_vulnerability(user_query)
                if validated_result == "doesnt have that info":
                    return REFUSAL_RESPONSE
                grounded_fallback = validated_result
                last_error = RuntimeError("Model rejected a high-relevance CISA match")
                continue
            if tool_result == "doesnt have that info":
                return REFUSAL_RESPONSE

            if tool_name == "lookup" and tool_result:
                grounded_fallback = tool_result
                refusal_markers = ("DO NOT HAVE", "DON'T HAVE", "APOLOG")
                if any(marker in response_text.upper() for marker in refusal_markers):
                    last_error = RuntimeError("Model rejected retrieved CISA evidence")
                    continue

            if response_text:
                return response_text
            last_error = RuntimeError("Ollama returned an empty agent response")
        except Exception as exc:  # Keep the interactive loop alive after local model errors.
            last_error = exc

    if grounded_fallback:
        return grounded_fallback
    if isinstance(last_error, RuntimeError) and "without using a tool" in str(last_error):
        return REFUSAL_RESPONSE
    raise RuntimeError(f"Agent query failed after {attempts} attempts: {last_error}")


async def main() -> None:
    print("[*] ReAct Agent Pipeline Online! Type 'exit' to stop.")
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
