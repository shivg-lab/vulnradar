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
User query ────┼──── exact/partial CVE ──► deterministic catalog lookup
              │
              └──── product/vendor text ─► semantic retrieval (top 4)
                                            │
                                            ▼
                                     ReAct tool evidence
                                            │
                                            ▼
                                      local Llama 3
                                            │
                                            ▼
                              grounded answer or canonical refusal
```

The main components are:

- **LlamaIndex ReActAgent:** Selects either the CISA lookup tool or the out-of-scope tool.
- **ChromaDB:** Persists the semantic vector index locally.
- **BAAI/bge-small-en-v1.5:** Generates 384-dimensional embeddings locally.
- **Ollama with Llama 3:** Converts retrieved evidence into a readable response.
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

### Semantic queries

Vendor and product queries such as `Cisco software`, `log4j`, or `windows server vulnerabilities` use the four most similar local Chroma records. The highest match must meet the calibrated similarity threshold of `0.45`; lower-scoring results are treated as unsupported to reduce false positives.

### Runtime safeguards

- Every accepted response must follow a completed tool call.
- Answers produced from the model's background knowledge without a tool call are rejected.
- The original user query is preserved if the model shortens or rewrites a tool argument.
- Agent calls are isolated and retried once after an empty or improperly rejected result.
- The agent uses only retrieved CISA text when composing an answer.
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

The suite covers:

- Three exact CVE queries.
- Two partial CVE queries.
- Five semantic product/vendor queries.
- Four unrelated queries.
- One syntactically valid but unsupported CVE.

The harness writes [vulnradar_eval_report.csv](vulnradar_eval_report.csv). Its scores are deterministic response-level acceptance checks:

- An in-scope response passes when it contains the expected product or vendor and is not a refusal.
- An unsupported response passes only when it exactly equals the canonical refusal.
- Empty outputs and exceptions are recorded as `ERROR`.

These checks are useful regression tests, but they are not statistical estimates of production retrieval precision or LLM faithfulness. The latest verified local run passed `15/15` cases.

## Project layout

```text
├── agent_spec.md                         # Maintainer architecture contract
├── app.py                                # Compatibility CLI entry point
├── build_index.py                        # Explicit clean index builder
├── cisa_db/                              # Generated persistent Chroma database
├── inspect_db.py                         # Database integrity inspection
├── known_exploited_vulnerabilities.json  # Local CISA KEV source snapshot
├── PROJECT_REPORT.md                     # Full project narrative and results
├── react_agent.py                        # Retrieval tools and ReAct runtime
├── requirements.txt                      # Pinned direct dependencies
├── run_evals.py                          # Automated regression harness
└── vulnradar_eval_report.csv             # Generated evaluation report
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

### Semantic results are too broad or too narrow

Review `SEMANTIC_SCORE_THRESHOLD` in `react_agent.py`. It is currently calibrated to `0.45` for the included golden set. Any change should be followed by a complete evaluation run and additional boundary tests.

### The catalog was updated but results did not change

Replacing the JSON does not automatically update ChromaDB. Run `build_index.py` after every catalog update.

## Current limitations

- The runtime and evaluation harness process one query at a time. The tool-audit state is not designed for concurrent requests.
- The semantic threshold is corpus- and embedding-model-specific.
- Generated summaries may vary slightly between Ollama runs even when retrieval evidence is unchanged.
- Evaluation coverage is intentionally small and should be expanded before production deployment.
