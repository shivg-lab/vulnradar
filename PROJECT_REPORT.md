# VulnRadar Project Report

## Application profile

| Field | Description |
|---|---|
| Application | VulnRadar |
| Domain | Cyber threat intelligence and penetration testing support |
| Interface | Local command-line interface |
| Architecture | Metadata-aware, hybrid-routed ReAct RAG pipeline |
| Knowledge source | CISA Known Exploited Vulnerabilities catalog |
| Local LLM | Llama 3 through Ollama |
| Embedding model | BAAI/bge-small-en-v1.5 |
| Vector store | ChromaDB |
| Author | Penetration Testing AI Systems Engineering |

## Executive summary

VulnRadar helps penetration testers determine whether a discovered CVE, software product, or vendor has a corresponding entry in a local snapshot of the CISA Known Exploited Vulnerabilities (KEV) catalog. CISA describes KEV as an authoritative source of vulnerabilities known to have been exploited in the wild and recommends using it as an input to vulnerability-management prioritization ([CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)).

The application combines deterministic CVE lookup, dense semantic retrieval, and a local ReAct agent. Exact identifiers are resolved directly against catalog records, while broader vendor and product questions are embedded and matched against ChromaDB. A local Llama 3 model summarizes only the evidence returned by the tools.

The system is intentionally closed-domain. It does not answer from the model's general training knowledge, and it returns a canonical refusal when a request is unrelated or unsupported by the installed catalog:

```text
Sorry, I do not have that info.
```

The latest local regression run passed all 15 golden-set cases. This result demonstrates correctness on the defined test suite; it does not establish universal 100% precision or faithfulness for unseen production queries.

## Problem statement

Penetration testers frequently collect incomplete or inconsistent identifiers during reconnaissance. Examples include a trailing CVE number copied from a scanner, a vendor name, a product family, or a short phrase such as `any connect windows`. Searching a large JSON feed manually interrupts the assessment workflow and makes it easy to miss a known-exploited entry.

VulnRadar bridges that gap by converting loose analyst input into a grounded catalog lookup. Its design goals are:

1. Resolve exact and partial CVE identifiers without fuzzy numeric matching.
2. Support vendor and product discovery through semantic retrieval.
3. Keep client-related prompts and retrieved evidence on the assessment machine.
4. Refuse answers that lack support in the installed CISA KEV snapshot.
5. Produce a repeatable evaluation report for routing and grounding regressions.

## Technical foundation

Retrieval-augmented generation combines a language model with external, non-parametric knowledge retrieved at query time. This project follows that broad pattern while using a small, domain-specific corpus rather than an open-domain knowledge base ([Lewis et al., 2020](https://arxiv.org/abs/2005.11401)).

The outer agent follows the ReAct pattern: the model selects an action, observes tool output, and then produces an answer grounded in that observation. ReAct was introduced as a way to interleave model reasoning with actions against external environments or knowledge sources ([Yao et al., 2022](https://arxiv.org/abs/2210.03629)).

VulnRadar adds deterministic and runtime guardrails around those patterns because neither retrieval nor agent prompting alone guarantees correct behavior.

## System architecture

```text
                     OFFLINE INDEX BUILD

CISA KEV JSON ──► record validation ──► one Document per CVE
                                             │
                                             ▼
                                BGE local embeddings
                                             │
                                             ▼
                                  persistent ChromaDB


                       QUERY-TIME PIPELINE

Analyst query ──► ReAct tool selection ──► route validation
                                              │
                    ┌─────────────────────────┴──────────────────────┐
                    │                                                │
             CVE found in query                              vendor/product text
                    │                                                │
                    ▼                                                ▼
         deterministic catalog lookup                    top-4 semantic retrieval
                                                             score threshold 0.45
                    │                                                │
                    └─────────────────────────┬──────────────────────┘
                                              ▼
                                      verified tool evidence
                                              │
                                              ▼
                                       local Llama 3
                                              │
                                              ▼
                               grounded answer or exact refusal
```

## Corpus and data model

The knowledge base is the local `known_exploited_vulnerabilities.json` file. The snapshot currently used by this project contains 1,674 valid vulnerability records and is approximately 1.5 MB on disk.

Each indexed document contains:

- `cveID`
- `vendorProject`
- `product`
- `vulnerabilityName`
- `shortDescription`

The build process flattens these fields into one structured text record:

```text
IDENTIFIER: <cveID> | Vendor: <vendorProject> | Product: <product> |
Vulnerability: <vulnerabilityName> | Description: <shortDescription>
```

One vulnerability record maps to one LlamaIndex `Document`. This boundary avoids arbitrary text splitting and keeps each embedding aligned with a complete catalog entry.

## Ingestion and freshness

`build_index.py` is the only component authorized to ingest data. It:

1. Reads and validates the local JSON feed.
2. Normalizes CVE identifiers.
3. Creates one document for each valid entry.
4. Replaces the existing generated `cisa_db` directory.
5. Embeds all documents locally.
6. Creates the persistent `cisa_feed` Chroma collection.

The rebuild is deliberately explicit. Importing `react_agent.py` or `run_evals.py` never inserts data, preventing the duplicate-record growth found in an earlier implementation.

Freshness depends on operations, not automatic synchronization. To target a freshness objective of less than 24 hours during an assessment, an operator must download a current CISA feed and run `build_index.py` within that period. The application does not itself guarantee or verify that SLA.

## Hybrid retrieval design

### Deterministic identifier route

Vector similarity is inappropriate for exact identifiers because nearby digit patterns do not imply related vulnerabilities. VulnRadar therefore extracts and normalizes CVE-like input before semantic retrieval.

Supported forms include:

- `CVE-2021-44228`
- `CVE_2021_44228`
- `2021-44228`
- `44228`, when the trailing number has a unique match
- `Check asset 44228`, when the identifier occurs inside a sentence

The normalized identifier is looked up directly in an in-memory dictionary constructed from the source JSON. Unknown identifiers fail closed, while ambiguous partial identifiers are reported rather than guessed.

### Semantic vendor and product route

Queries without an identifier use `BAAI/bge-small-en-v1.5`, a 384-dimensional English embedding model ([BAAI model information](https://huggingface.co/BAAI/bge-small-en)). ChromaDB returns the four closest documents.

The top result must have a similarity score of at least `0.45`. This rejects low-relevance matches that a vector database will otherwise return for unrelated queries. The threshold was calibrated using the current corpus and evaluation set and should be reassessed when the corpus or embedding model changes.

### Original-query preservation

Small local models sometimes shorten tool arguments. For example, the agent previously converted `any connect windows` to `connect windows`, which caused ConnectWise results to outrank Cisco AnyConnect. The runtime preserves the original analyst query and uses it for retrieval even when the model supplies a degraded argument.

## Agent design and grounding controls

The ReAct agent can call two tools:

| Tool | Purpose |
|---|---|
| `lookup_cisa_vulnerability` | Search exact CVEs, partial identifiers, vendors, products, and vulnerability concepts |
| `signal_out_of_scope_query` | Reject requests outside the CISA KEV domain |

The system prompt requires the model to use a tool and limits final answers to tool evidence. The prompt alone is not treated as a sufficient security boundary. Runtime code also audits execution:

- A response without a tool call is rejected and retried.
- A low-relevance semantic result becomes a refusal.
- An out-of-scope route is checked against semantic relevance to recover incorrectly rejected security queries.
- If the lookup returns no evidence, the response is normalized to the canonical refusal.
- If the model rejects valid retrieved evidence, the query is retried and the evidence can be returned as a grounded fallback.
- Empty outputs and runtime exceptions are surfaced rather than counted as successful answers.

These controls reduce hallucination risk, but they do not prove that hallucination is impossible. Evaluation must continue to include adversarial and previously failing queries.

## Privacy and local execution

The runtime uses:

- Local JSON source data
- Local Hugging Face embedding weights
- Local ChromaDB persistence
- Local Ollama inference

No cloud model client is configured. Hugging Face offline flags prevent runtime fallback downloads after setup.

ChromaDB persistence is not encrypted by this application. Protecting `cisa_db`, query logs, terminal history, and the assessment workstation remains an operating-system and deployment responsibility.

## Development history

### Iteration 1: unstructured JSON ingestion

The first approach treated the JSON feed like a directory of prose documents. That introduced unnecessary parsing overhead and produced poor document boundaries.

**Lesson:** Structured feeds should be parsed using their native schema instead of generic file readers.

### Iteration 2: partial-corpus indexing

To reduce resource use, ingestion was limited to the first 300 records. Important entries elsewhere in the feed, including Log4Shell, were unavailable to retrieval.

**Lesson:** Corpus truncation silently changes the application's coverage and invalidates closed-domain refusals.

### Iteration 3: vector-only retrieval

All records were indexed, but identifiers such as `44228` were sent through semantic similarity. The retriever returned unrelated CVEs with superficially similar numeric patterns.

**Lesson:** Structured identifiers require deterministic parsing and lookup rather than dense-vector approximation.

### Iteration 4: hybrid ReAct pipeline

The design added exact/partial identifier extraction, semantic product retrieval, and a ReAct tool boundary. Testing then exposed additional issues:

- Import-time ingestion duplicated the complete corpus on every run.
- Generic grading rules counted refusals as successful known-CVE answers.
- Llama 3 occasionally answered general-knowledge questions without calling a tool.
- The model sometimes rewrote a useful product query before retrieval.
- Low-scoring semantic results produced false-positive matches for unrelated terms.

The current implementation addresses these failures with an explicit index builder, strict evaluation, tool-call auditing, original-query preservation, and relevance gating.

## Evaluation methodology

The automated golden set contains 15 cases:

| Category | Cases | Expected behavior |
|---|---:|---|
| Exact CVE | 3 | Return the expected product or vendor |
| Partial CVE | 2 | Resolve the partial number and return the expected product or vendor |
| Semantic product/vendor | 5 | Retrieve and retain the expected product or vendor |
| Out-of-scope | 4 | Return the exact refusal |
| Unsupported CVE | 1 | Return the exact refusal |

The latest verified result is:

| Measurement | Result |
|---|---:|
| Tests passed | 15/15 |
| Binary retrieval-relevance score | 100% |
| Binary grounded-response score | 100% |

These percentages describe only the checked examples in `run_evals.py`. They are regression acceptance scores, not estimates with statistical confidence and not proof of performance on all future queries.

The generated row-level evidence is stored in `vulnradar_eval_report.csv`.

## Key engineering lessons

1. **Schema-aware ingestion matters more than arbitrary chunking.** One complete vulnerability per document preserves meaning and metadata alignment.
2. **Deterministic identifiers should not use fuzzy retrieval.** Hybrid routing prevents numeric similarity from overriding exact semantics.
3. **An agent prompt is not an enforcement boundary.** Tool-call auditing and fail-closed postconditions are necessary when a local model ignores routing instructions.
4. **Evaluation logic must be stricter than the model.** A refusal for a known CVE is a failure, even if the refusal is well grounded.
5. **Persistent vector stores require an explicit lifecycle.** Runtime ingestion can create silent duplicates and misleading retrieval behavior.
6. **Local execution improves data control but does not automatically provide encryption.** Host and filesystem security remain essential.

## Limitations and future work

- Expand the golden set with more vendors, ambiguous identifiers, paraphrases, and adversarial near-matches.
- Measure retrieval quality directly using labeled relevant-document IDs rather than response keywords alone.
- Add evidence citations or CVE source IDs to every generated statement.
- Replace module-level tool-audit state before adding concurrent request handling.
- Add catalog timestamp validation so the tool can warn when the local feed is stale.
- Evaluate stronger local instruction-following models while retaining the same closed-domain controls.
- Consider encrypted storage or full-disk encryption when assessment data is sensitive.

## Reproduction commands

```bash
uv venv --python 3.12
source .venv/bin/activate
uv pip install -r requirements.txt
ollama pull llama3
.venv/bin/python build_index.py
.venv/bin/python inspect_db.py
.venv/bin/python react_agent.py
.venv/bin/python run_evals.py
```

## References

1. CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
2. Patrick Lewis et al., [Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks](https://arxiv.org/abs/2005.11401), NeurIPS 2020.
3. Shunyu Yao et al., [ReAct: Synergizing Reasoning and Acting in Language Models](https://arxiv.org/abs/2210.03629), ICLR 2023.
4. BAAI, [BGE English embedding model information](https://huggingface.co/BAAI/bge-small-en).
