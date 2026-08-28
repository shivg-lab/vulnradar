# VulnRadar

VulnRadar is a local, closed-domain cyber threat intelligence agent for searching the CISA Known Exploited Vulnerabilities (KEV) catalog. It accepts exact CVE identifiers, partial identifiers, vendors, products, and natural-language security queries while refusing questions that cannot be supported by the local catalog.

For the full design narrative, development history, results, and references, see [PROJECT_REPORT.md](PROJECT_REPORT.md).

The embedding model, vector database, and language model all run locally. After initial dependency and model setup, runtime queries do not require a cloud API or transmit prompts to a third-party model provider.

## Scope

VulnRadar answers one specific question: does the local CISA KEV catalog contain relevant evidence for this CVE, vendor, product, or vulnerability query?

It is not:

- A complete database of every published CVE.
- A replacement for vulnerability scanning or asset inventory.
- A source of live threat intelligence beyond the installed KEV JSON snapshot.
- A general-purpose cybersecurity or knowledge assistant.

If the catalog does not support a request, the response is:

```text
Sorry, I do not have that info.
```

## Architecture

```text
known_exploited_vulnerabilities.json
              │
              ▼
       build_index.py
              │ local embeddings
              ▼
       ChromaDB: cisa_db
              │
User query ─► REASON: layered intent policy ─┬─ clarify/human handoff
                                            ├─ refuse ─► out-of-scope tool
                                            └─ search
                                                  │
                                                  ▼
                                  ACTION: lookup_cisa_vulnerability
                                                  │
                         ┌────────────────────────┴───────────────────────┐
                         │                                                │
                  exact/partial CVE                         product/vendor text
                         │                                                │
                         ▼                                                ▼
              deterministic lookup                  BM25 + BGE ─► RRF top 4
                         │                                                │
                         └────────────────────────┬───────────────────────┘
                                                  ▼
                                  OBSERVATION: candidate CVE records
                                                  │
                                                  ▼
                               REASON: validated LLM CVE-ID selection
                                                  │
                                                  ▼
                               FINAL: canonical catalog renderer
```

The main components are:

- **Layered intent policy:** Uses deterministic identifier/security routes, catalog evidence for terse and general-product requests, and a structured LLM decision for genuinely ambiguous residual cases.
- **Validated ReAct controller:** Executes a bounded reason/action/observation/reason/final loop with explicit tool and handoff states.
- **Hybrid lookup tool:** Performs exact lookup or BM25/BGE retrieval followed by RRF.
- **Structured LLM interpreter:** Returns validated JSON with `search`, `clarify`, or `refuse` when higher-confidence policies cannot decide safely.
- **ChromaDB:** Persists the semantic vector index locally.
- **BM25:** Ranks exact lexical overlap against complete catalog records in memory.
- **Reciprocal Rank Fusion (RRF):** Combines lexical and semantic ranks by CVE ID.
- **BAAI/bge-small-en-v1.5:** Generates 384-dimensional embeddings locally.
- **Ollama with Llama 3:** Resolves ambiguous intent and selects relevant CVE IDs after observing tool evidence; it does not generate catalog facts.
- **Canonical renderer:** Emits final facts directly from retrieved catalog records.
- **CISA KEV JSON:** Supplies the only authoritative answer content.

## Retrieval and grounding behavior

### Exact and partial CVEs

Exact identifiers such as `CVE-2021-44228` bypass semantic retrieval and use a deterministic dictionary lookup against the source catalog.

The extractor also supports:

- Underscores: `CVE_2021_44228`
- Missing prefix: `2021-44228`
- A unique trailing identifier: `44228`
- Identifiers embedded in a sentence: `Check asset 44228`

Unknown CVEs return the canonical refusal. Ambiguous partial identifiers return a short list of possible matches.

### Hybrid lexical and semantic queries

Routing is layered. Exact identifiers and explicit security language take deterministic search routes. A general-information phrase about a product recognized by lexical catalog evidence produces a clarification, while a terse recognized vendor/product term behaves like search-box input. Only residual ambiguous requests go to temperature-zero local Llama 3 in JSON mode for a validated `search`, `clarify`, or `refuse` decision. No rule is tied to a specific vendor or product.

Vendor and product searches then run through two independent branches. The semantic branch receives the complete untouched question. The lexical branch receives the interpreted target and applies field-weighted BM25. Product matches receive the highest lexical weight, followed by vendor, vulnerability name, and description matches. A small fixed normalization layer remains for indexing, but conversational phrasing is no longer the primary way a lexical target is discovered.

ChromaDB ranks the eight closest embedding matches and retains semantic candidates meeting the calibrated `0.45` threshold. Reciprocal Rank Fusion combines the two rankings without treating their incompatible raw scores as directly comparable, deduplicates candidates by CVE ID, and returns the top four records.

The post-tool reasoning step receives the original query and those four canonical records. It may return only `answer` or `refuse` plus a subset of the observed CVE IDs. The runtime rejects IDs absent from the observation. Selected IDs are resolved back to the source dictionary and rendered without free-form LLM prose.

The CLI prints a retrieval trace for every descriptive query. It shows ignored and retained lexical terms, confirms that semantic retrieval received the complete query, reports why a branch returned no candidates, displays both raw score lists, and shows the final RRF score with each candidate's contributing branch ranks. Set `VULNRADAR_TRACE=0` to suppress this output.

The CLI also prints each ReAct phase: initial reasoning, tool action, observation status and CVEs, post-observation decision, and final response.

### Runtime safeguards

- Exact lookups and fused retrieval results are resolved back to canonical source records.
- The LLM cannot add, rewrite, or summarize catalog facts in the final answer.
- Malformed intent or evidence-selection JSON is retried once and then raises an explicit error.
- Post-tool CVE selections must be a subset of observed CVE IDs.
- The loop has a fixed maximum path and cannot continue autonomously after its final decision.
- The semantic branch always receives the original user query.
- Unsupported and out-of-scope requests are normalized to one refusal sentence.

## Requirements

- Python 3.12 recommended
- `uv` package manager
- Ollama installed and running
- Approximately 5 GB available for `llama3:latest`
- A local copy of `known_exploited_vulnerabilities.json`

## Installation

Create and activate the environment:

```bash
uv venv --python 3.12
source .venv/bin/activate
```

Install the pinned direct dependencies:

```bash
uv pip install -r requirements.txt
```

Install the local language model:

```bash
ollama pull llama3
```

Place the CISA KEV feed at:

```text
known_exploited_vulnerabilities.json
```

Build the local vector index:

```bash
.venv/bin/python build_index.py
```

The embedding model must already be present in the local Hugging Face cache when the build runs. Both build and runtime code enable Hugging Face offline mode.

## Running VulnRadar

Start the interactive agent:

```bash
.venv/bin/python react_agent.py
```

`app.py` is retained as a compatible alternative entry point:

```bash
.venv/bin/python app.py
```

Example session:

```text
Enter your investigative instruction: CVE-2021-44228

[FINAL RESPONSE]:
The CVE-2021-44228 entry describes the Apache Log4j2 remote code execution vulnerability.
```

Enter `exit` to stop the interactive loop.

## Index lifecycle

`build_index.py` is the only ingestion path. It deliberately replaces the generated `cisa_db` directory and creates one Chroma record per valid source vulnerability.

Run it when:

- Setting up the project for the first time.
- Replacing the CISA JSON with a newer snapshot.
- Changing document text or metadata fields.
- Recovering from a missing or damaged vector database.

Do not place ingestion code in `react_agent.py`. Importing the runtime or evaluation modules must never modify the index.

Inspect the active database with:

```bash
.venv/bin/python inspect_db.py
```

The record count should equal the number of valid `cveID` entries in the JSON. The currently verified snapshot contains `1,674` records.

## Evaluation

Run the 15-case evaluation suite:

```bash
.venv/bin/python run_evals.py
```

To verify both retrieval branches and their fusion without invoking Ollama:

```bash
.venv/bin/python -m unittest -v test_hybrid_retrieval.py
.venv/bin/python run_retrieval_evals.py
.venv/bin/python run_intent_evals.py
.venv/bin/python run_policy_evals.py
```

The real-corpus harness reports Lexical Recall@8, Semantic Recall@8, Fused Recall@4, expected-CVE branch overlap, and unsupported-query rejection. Its labeled calibration set currently contains six positive and four negative queries; it complements rather than replaces the 15-case end-to-end LLM evaluation.

An isolated retrieval-first answerability experiment is also available for architecture comparison. It does not change the production CLI:

```bash
VULNRADAR_TRACE=0 .venv/bin/python run_answerability_ab.py --runs 3
```

The generated A/B report and model responses remain local and are excluded from Git. Production uses the validated ReAct controller and canonical renderer; the historical experiment remains reproducible for comparison.

The suite covers:

- Three exact CVE queries.
- Two partial CVE queries.
- Five hybrid lexical-semantic product/vendor queries.
- Four unrelated queries.
- One syntactically valid but unsupported CVE.

The harness writes a local `vulnradar_eval_report.csv`, which is excluded from Git because it contains executed queries and model responses. Its scores are deterministic response-level acceptance checks:

- An in-scope response passes when it contains the expected product or vendor and is not a refusal.
- An unsupported response passes only when it exactly equals the canonical refusal.
- Empty outputs and exceptions are recorded as `ERROR`.

These checks are useful regression tests, but they are not statistical estimates of performance on all possible queries. The latest verified local runs passed the original `15/15` suite and the frozen `30/30` routing-and-grounding suite.

## Project layout

```text
├── agent_spec.md                         # Maintainer architecture contract
├── app.py                                # Compatibility CLI entry point
├── build_index.py                        # Explicit clean index builder
├── cisa_db/                              # Generated persistent Chroma database
├── hybrid_retrieval.py                   # BM25, RRF, and retrieval trace primitives
├── query_interpretation.py               # Validated search/clarify/refuse JSON contract
├── inspect_db.py                         # Database integrity inspection
├── known_exploited_vulnerabilities.json  # Local CISA KEV source snapshot
├── PROJECT_REPORT.md                     # Full project narrative and results
├── react_agent.py                        # Validated ReAct controller and tools
├── react_orchestration.py                # Observation and post-tool decision contracts
├── requirements.txt                      # Pinned direct dependencies
├── run_evals.py                          # Automated regression harness
├── run_retrieval_evals.py                # Real-corpus branch and fusion checks
├── run_intent_evals.py                   # Frozen local-LLM intent decision checks
├── run_policy_evals.py                   # Frozen 30-case production policy checks
├── test_grounded_rendering.py            # Canonical evidence rendering regressions
├── test_hybrid_retrieval.py              # Deterministic BM25 and RRF unit tests
├── test_query_interpretation.py           # Intent JSON parser and prompt-contract tests
├── test_react_orchestration.py            # ReAct action/observation contract tests
└── vulnradar_eval_report.csv             # Generated locally; ignored by Git
```

## Troubleshooting

### The vector index is empty

```text
RuntimeError: The CISA vector index is empty.
```

Run:

```bash
.venv/bin/python build_index.py
```

### Ollama cannot be reached

Confirm that the service is running and the model exists:

```bash
ollama list
```

If needed:

```bash
ollama pull llama3
```

### The embedding model is unavailable offline

Install or cache `BAAI/bge-small-en-v1.5` while network access is available, then rerun the index build. Runtime intentionally does not fall back to downloading model files.

### Hybrid results are too broad or too narrow

Inspect the printed lexical, semantic, and fused rankings first. Review `SEMANTIC_SCORE_THRESHOLD`, `RETRIEVAL_BRANCH_TOP_K`, and `FUSED_TOP_K` in `react_agent.py`. The semantic threshold is currently calibrated to `0.45`; RRF uses the conventional rank constant `60`. Any change should be followed by both retrieval-level and end-to-end evaluations.

### The catalog was updated but results did not change

Replacing the JSON does not automatically update ChromaDB. Run `build_index.py` after every catalog update.

## Current limitations

- The CLI processes one query at a time; a server deployment would need explicit concurrency and resource controls.
- The semantic threshold is corpus- and embedding-model-specific.
- Residual ambiguous-intent decisions may vary if the Ollama model or prompt changes; final catalog facts remain deterministic.
- Evaluation coverage is intentionally small and should be expanded before production deployment.
