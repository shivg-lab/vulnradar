# VulnRadar Maintainer Specification

This file defines the architecture and invariants that future changes must preserve. For installation and usage instructions, see `README.md`.

## Objective and trust boundary

VulnRadar is a closed-domain retrieval agent over a local snapshot of the CISA Known Exploited Vulnerabilities catalog. The catalog is the only authoritative source for final-answer facts.

The system must fail closed:

- If no catalog evidence exists, return `Sorry, I do not have that info.`
- Never let model-generated prose become catalog evidence.
- Render final vulnerability facts from canonical source records only.
- Never introduce a cloud LLM or API key as a fallback.

The system does not claim to cover CVEs absent from CISA KEV.

## Component ownership

| Component | Responsibility | May mutate `cisa_db`? |
|---|---|---:|
| `build_index.py` | Parse the JSON, embed documents, and create a clean collection | Yes |
| `react_agent.py` | Run the validated ReAct controller, tools, retrieval, and canonical renderer | No |
| `react_orchestration.py` | Define validated tool-observation and post-tool decision contracts | No |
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

### Structured intent interpretation

Routing is layered: deterministic identifier and explicit-security routes first; retrieval-backed policies for general product questions and terse catalog terms second; structured LLM interpretation only for residual ambiguity. The LLM decision must be validated JSON with exactly one decision: `search`, `clarify`, or `refuse`. Malformed output is retried and then fails closed with an explicit runtime error.

BM25 receives only the interpreted lexical target. Semantic retrieval receives the preserved original query. Exact and partial CVE extraction remains deterministic and bypasses LLM interpretation.

### Identifier extraction

The deterministic extractor must support:

- Canonical identifiers: `CVE-2021-44228`
- Underscore separators: `CVE_2021_44228`
- Missing CVE prefix: `2021-44228`
- Unique trailing numbers: `44228`
- Identifiers contained within longer natural-language queries

Exact and extracted CVEs must use the in-memory catalog dictionary rather than semantic search. A syntactically valid identifier absent from the catalog is unsupported.

If a partial trailing number matches multiple entries, the tool must report the ambiguity instead of selecting one arbitrarily.

### Hybrid lexical-semantic retrieval

Queries without an extracted CVE run both BM25 lexical retrieval and Chroma semantic retrieval with:

- `RETRIEVAL_BRANCH_TOP_K=8`
- `SEMANTIC_SCORE_THRESHOLD=0.45`
- `FUSED_TOP_K=4`

Semantic candidates below the threshold are removed. The semantic branch must receive the complete original query. After deterministic identifier extraction, the lexical branch may remove conversational and corpus-generic terms such as `CVE` and `KEV`; this normalization must never modify the preserved original query. BM25 must weight product, vendor, vulnerability-name, and description fields in descending order of lexical importance, and candidates require sufficient discriminating-term coverage. Reciprocal Rank Fusion combines the rankings by CVE ID using `1 / (60 + rank)` and returns at most four records. If neither branch returns evidence, the tool records `doesnt have that info`.

The threshold is a calibrated policy value, not a universal constant. Any change requires evaluation against both relevant queries and adversarial near-matches.

The runtime trace must expose the intent decision, interpreted target, ignored and retained lexical terms, lexical candidates, semantic candidates, empty-branch reasons, and the fused ranking separately. Raw BM25 and similarity scores are diagnostic signals and must not be added together directly.

### Original-query preservation

Semantic retrieval must always use the original user query. The lexical branch may use a validated subject extracted by policy, but no LLM-generated tool argument may replace the original semantic input.

## Runtime and grounding contract

The top-level module must continue to expose `run_agent_query()`, `lookup_cisa_vulnerability()`, and `signal_out_of_scope_query()`. The bounded ReAct sequence is:

1. Reason about `search`, `clarify`, or `refuse` using the layered policy.
2. Execute the selected lookup, refusal, or human-handoff action.
3. Record a typed `ToolObservation` with status, candidate CVE IDs, and evidence.
4. For successful descriptive searches, ask the LLM for an `answer|refuse` decision and a subset of observed CVE IDs.
5. Validate that every selected ID occurred in the observation.
6. Resolve selected IDs through `catalog_by_cve` and call `render_catalog_matches()`.

The LLM must not paraphrase final catalog facts. Unknown identifiers, empty retrieval, and out-of-scope requests return the canonical refusal. The loop must remain bounded; no step may recursively schedule another search.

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
5. Test exact, partial, unknown, lexical, semantic, fused, and unrelated queries.
6. Run `python -m unittest discover -p 'test_*.py'` and `python run_retrieval_evals.py`.
7. Run the 15-case end-to-end suite and the frozen 30-case policy suite.
8. Inspect `vulnradar_eval_report.csv` for `FAIL`, `ERROR`, blank output, or unexpected refusals.
9. Update `README.md` when commands, limitations, or behavior change.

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
├── run_policy_evals.py
└── vulnradar_eval_report.csv
```
