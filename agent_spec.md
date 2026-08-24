# VulnRadar Maintainer Specification

This file defines the architecture and invariants that future changes must preserve. For installation and usage instructions, see `README.md`.

## Objective and trust boundary

VulnRadar is a closed-domain retrieval agent over a local snapshot of the CISA Known Exploited Vulnerabilities catalog. The catalog is the only authoritative source for final-answer facts.

The system must fail closed:

- If no catalog evidence exists, return `Sorry, I do not have that info.`
- If the model answers without a completed tool call, reject that answer.
- Never supplement retrieved evidence with model background knowledge.
- Never introduce a cloud LLM or API key as a fallback.

The system does not claim to cover CVEs absent from CISA KEV.

## Component ownership

| Component | Responsibility | May mutate `cisa_db`? |
|---|---|---:|
| `build_index.py` | Parse the JSON, embed documents, and create a clean collection | Yes |
| `react_agent.py` | Load the catalog/index, expose tools, and run the agent | No |
| `run_evals.py` | Execute isolated regression cases and write the CSV report | No |
| `inspect_db.py` | Display collection count, sample metadata, and embedding shape | No |
| `app.py` | Compatibility entry point for the interactive runtime | No |

## Index contract

`build_index.py` is the only ingestion path.

Required behavior:

1. Resolve all paths from `Path(__file__).resolve().parent`.
2. Read `known_exploited_vulnerabilities.json` using UTF-8.
3. Ignore entries without a usable `cveID`.
4. Normalize each CVE ID to stripped uppercase text.
5. Create one document per valid source entry.
6. Store `cve_id`, `vendor`, and `product` metadata.
7. Replace the generated `cisa_db` directory before rebuilding so stale SQLite and HNSW data cannot survive.
8. Use the local `BAAI/bge-small-en-v1.5` embedding model.

Runtime modules must load the existing database with `VectorStoreIndex.from_vector_store`. They must not call `VectorStoreIndex.from_documents` or otherwise insert documents during import.

## Query contract

### Identifier extraction

The deterministic extractor must support:

- Canonical identifiers: `CVE-2021-44228`
- Underscore separators: `CVE_2021_44228`
- Missing CVE prefix: `2021-44228`
- Unique trailing numbers: `44228`
- Identifiers contained within longer natural-language queries

Exact and extracted CVEs must use the in-memory catalog dictionary rather than semantic search. A syntactically valid identifier absent from the catalog is unsupported.

If a partial trailing number matches multiple entries, the tool must report the ambiguity instead of selecting one arbitrarily.

### Semantic retrieval

Queries without an extracted CVE use Chroma retrieval with:

- `similarity_top_k=4`
- `SEMANTIC_SCORE_THRESHOLD=0.45`

The best match must meet the threshold. Otherwise, the tool records `doesnt have that info`.

The threshold is a calibrated policy value, not a universal constant. Any change requires evaluation against both relevant queries and adversarial near-matches.

### Original-query preservation

During an agent run, the lookup tool must search using the original user query. This prevents the LLM from degrading retrieval by shortening or rewriting tool arguments, such as changing `any connect windows` to `connect windows`.

## Agent contract

The top-level module must continue to expose:

- `llm`
- `cisa_tool`
- `exit_tool`
- `AGENT_SYSTEM_PROMPT`
- `create_agent()`
- `run_agent_query()`

The ReAct agent has two allowed actions:

1. `lookup_cisa_vulnerability` for CVEs, products, vendors, software, and vulnerability investigations.
2. `signal_out_of_scope_query` for requests outside the CISA KEV domain.

Every response must be checked against the runtime tool audit:

- No tool call: retry, then fail closed.
- Out-of-scope tool: validate the route against semantic relevance and return the canonical refusal when unsupported.
- Lookup returning no evidence: return the canonical refusal.
- Lookup returning evidence but model refusing it: retry, then return the retrieved evidence as the grounded fallback.
- Empty output or runtime exception: retry once, then raise a descriptive error unless grounded evidence is available.

The current audit variables are module-level state because LlamaIndex executes tools in child tasks and context-local writes do not propagate to the caller. Therefore, the supported runtime is sequential. Do not add concurrent query execution without replacing this mechanism with request-scoped state that survives tool-task boundaries.

## Offline execution contract

Both index building and runtime must set:

```text
HF_HUB_OFFLINE=1
TRANSFORMERS_OFFLINE=1
```

These variables must be configured before importing the Hugging Face embedding integration. The embedding model is expected to be cached during setup. Ollama must be local and configured with `llama3`.

Do not add OpenAI, Anthropic, or other hosted model clients as automatic fallbacks.

## Evaluation contract

`run_evals.py` currently contains 15 sequential cases:

| Category | Count | Acceptance rule |
|---|---:|---|
| Exact CVE | 3 | Expected product/vendor appears; response is not a refusal |
| Partial CVE | 2 | Expected product/vendor appears; response is not a refusal |
| Semantic product/vendor | 5 | Expected product/vendor appears; response is not a refusal |
| Out-of-scope | 4 | Exact canonical refusal |
| Unsupported CVE | 1 | Exact canonical refusal |

Required grading behavior:

- A refusal must never pass a known in-scope case.
- Generic terms such as `vulnerability`, `context`, or `router` must not count as evidence of correctness.
- An empty response or exception must be recorded as `ERROR`.
- Each case must use an isolated agent run.
- The CSV must retain any runtime error text.

The report columns named `Retrieval Precision` and `Faithfulness` currently contain binary response-level regression scores. They are not formal information-retrieval precision or model-graded faithfulness metrics. Do not describe them as statistically validated metrics without implementing appropriate retrieval-level labels and evidence attribution.

## Verification checklist

After changing ingestion, routing, prompts, dependencies, or thresholds:

1. Compile all Python entry points.
2. Rebuild the index if the schema or source data changed.
3. Confirm collection count equals the number of valid source CVEs.
4. Confirm selected exact CVEs have exactly one stored record.
5. Test exact, partial, unknown, semantic, and unrelated queries.
6. Run all 15 evaluation cases.
7. Inspect `vulnradar_eval_report.csv` for `FAIL`, `ERROR`, blank output, or unexpected refusals.
8. Update `README.md` when commands, limitations, or behavior change.

## Repository layout

```text
├── agent_spec.md
├── app.py
├── build_index.py
├── cisa_db/
├── inspect_db.py
├── known_exploited_vulnerabilities.json
├── react_agent.py
├── requirements.txt
├── run_evals.py
└── vulnradar_eval_report.csv
```
