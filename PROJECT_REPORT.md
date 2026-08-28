# VulnRadar Project Report

## Application profile

| Field | Description |
|---|---|
| Application | VulnRadar |
| Domain | Cyber threat intelligence and penetration testing support |
| Interface | Local command-line interface |
| Architecture | Validated ReAct pipeline with hybrid retrieval and canonical evidence rendering |
| Knowledge source | CISA Known Exploited Vulnerabilities catalog |
| Local LLM | Llama 3 through Ollama |
| Embedding model | BAAI/bge-small-en-v1.5 |
| Vector store | ChromaDB |
| Author | Penetration Testing AI Systems Engineering |

## Executive summary

VulnRadar helps penetration testers determine whether a discovered CVE, software product, or vendor has a corresponding entry in a local snapshot of the CISA Known Exploited Vulnerabilities (KEV) catalog. CISA describes KEV as an authoritative source of vulnerabilities known to have been exploited in the wild and recommends using it as an input to vulnerability-management prioritization ([CISA KEV Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)).

The application combines deterministic CVE lookup, BM25 lexical retrieval, dense semantic retrieval, Reciprocal Rank Fusion, and a bounded ReAct controller backed by local Llama 3. Exact identifiers are resolved directly. Broader questions invoke the hybrid lookup tool, observe fused records, and use a validated post-tool decision to select only observed CVE IDs before canonical rendering.

The system is intentionally closed-domain. It does not answer from the model's general training knowledge, and it returns a canonical refusal when a request is unrelated or unsupported by the installed catalog:

```text
Sorry, I do not have that info.
```

The latest local regression runs passed all 15 original golden-set cases and all 30 frozen routing-and-grounding cases. These results demonstrate correctness on the defined suites; they do not establish universal precision on unseen production queries.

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

The project follows the ReAct pattern of interleaving reasoning, actions, and observations ([Yao et al., 2022](https://arxiv.org/abs/2210.03629)). Unlike an unrestricted agent loop, VulnRadar validates every action and observation, bounds the loop, restricts post-tool output to observed CVE IDs, and renders final facts deterministically from catalog records.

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

Analyst query ──► REASON: layered intent policy ──► search / clarify / refuse
                                              │
                                         ACTION: search only
                                              │
                    ┌─────────────────────────┴──────────────────────┐
                    │                                                │
             CVE found in query                              vendor/product text
                    │                                                │
                    ▼                                                ▼
         deterministic catalog lookup             ┌──── BM25 lexical top 8
                                                  └──── BGE semantic top 8
                                                        threshold 0.45
                                                              │
                                                              ▼
                                                   Reciprocal Rank Fusion
                                                       fused top 4
                    │                                                │
                    └─────────────────────────┬──────────────────────┘
                                              ▼
                                      OBSERVATION: candidate records
                                              │
                                              ▼
                              REASON: select observed CVE IDs only
                                              │
                                              ▼
                              FINAL: canonical records or refusal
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

### Lexical and semantic vendor/product route

Queries without an identifier first pass through a temperature-zero local Llama 3 interpreter constrained to JSON mode. Its schema permits only `search`, `clarify`, or `refuse`; search requires a concise lexical target and clarification requires a user-facing question. The JSON is parsed and validated deterministically before control flow changes. Exact and partial CVEs bypass this interpretation through the existing deterministic route.

Approved searches run against both an in-memory field-weighted BM25 index and `BAAI/bge-small-en-v1.5`, a 384-dimensional English embedding model ([BAAI model information](https://huggingface.co/BAAI/bge-small-en)). BM25 receives the interpreted vendor/product target, while semantic retrieval receives the untouched original question. Each branch produces an independent top-eight ranking over complete CVE records.

The semantic branch receives the complete original question. The lexical branch removes conversational and corpus-generic terms only after exact/partial CVE extraction, so `CVE` and `KEV` remain available for routing without diluting document ranking. BM25 weights product matches most heavily, followed by vendor, vulnerability name, and description fields. Candidates must also satisfy term-coverage gating, preventing one incidental word in an unrelated query from becoming evidence.

Semantic candidates must have a similarity score of at least `0.45`. This rejects low-relevance matches that a vector database will otherwise return for unrelated queries.

Reciprocal Rank Fusion uses `1 / (60 + rank)` for each branch contribution, sums contributions for the same CVE ID, and returns the four highest fused candidates. This favors records supported by both branches while avoiding invalid comparisons between BM25 scores and embedding similarity scores. A runtime trace exposes query normalization, both source rankings, branch-rejection reasons, raw scores, and the final fused ranking for each descriptive query.

### Original-query preservation

The semantic branch always receives the original analyst query. The lexical branch may receive a policy-extracted product subject, preventing a model-generated tool argument from silently degrading retrieval.

## ReAct and grounding controls

The controller uses high-confidence deterministic reasoning for identifiers and explicit vulnerability language, retrieval-backed policy for recognized software subjects, and validated local-LLM JSON for remaining ambiguity. Its search action calls `lookup_cisa_vulnerability`; refusals call `signal_out_of_scope_query`; ambiguous general-product requests hand off to the user. After a successful observation, a second constrained LLM decision may select only CVE IDs contained in that observation. Final answers bypass free-form generation and render canonical vendor, product, vulnerability, and description fields directly.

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

### Iteration 4: routed ReAct pipeline

The design added exact/partial identifier extraction, semantic product retrieval, and a ReAct tool boundary. Testing then exposed additional issues:

- Import-time ingestion duplicated the complete corpus on every run.
- Generic grading rules counted refusals as successful known-CVE answers.
- Llama 3 occasionally answered general-knowledge questions without calling a tool.
- The model sometimes rewrote a useful product query before retrieval.
- Low-scoring semantic results produced false-positive matches for unrelated terms.

The implementation first addressed these failures with an explicit index builder, strict evaluation, tool-call auditing, original-query preservation, and relevance gating. Later evaluation showed that prompt and audit controls still allowed distorted free-form prose, motivating canonical rendering.

### Iteration 5: genuine lexical-semantic hybrid retrieval

Reviewer feedback identified that the routed design did not demonstrate two retrieval branches or their fusion. The current implementation adds BM25 and semantic rankings for the same descriptive query, CVE-keyed Reciprocal Rank Fusion, an explicit runtime trace, deterministic unit tests, and real-corpus retrieval evaluations.

### Iteration 6: layered routing and canonical grounding

Frozen intent and answerability evaluations exposed false refusals on valid Windows vulnerability questions, premature answers to ambiguous software questions, and a repeated distortion of a cross-CVE relationship. Production now uses category-level routing policies, catalog-backed recognition, LLM classification only for residual ambiguity, and deterministic rendering of source records.

### Iteration 7: validated ReAct restoration

The safe routing and renderer were retained inside an explicit bounded ReAct controller. The runtime now exposes reason, action, observation, post-observation reasoning, and final phases. Post-tool LLM output is limited to a validated subset of observed CVE IDs, which improves candidate precision without allowing generated vulnerability facts.

## Evaluation methodology

The automated golden set contains 15 cases:

| Category | Cases | Expected behavior |
|---|---:|---|
| Exact CVE | 3 | Return the expected product or vendor |
| Partial CVE | 2 | Resolve the partial number and return the expected product or vendor |
| Hybrid product/vendor | 5 | Retrieve and retain the expected product or vendor |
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

A separate real-corpus retrieval harness labels expected CVE IDs directly rather than grading final-answer words. Its current ten-case calibration set measures Lexical Recall@8, Semantic Recall@8, Fused Recall@4, expected-CVE branch overlap, and unsupported-query rejection. The verified calibration result is 6/6 on each positive retrieval/overlap measure and 4/4 on unrelated-query rejection.

A frozen eight-case intent set reports exact routing separately from unsafe searches. The layered policy scores 8/8 exact with zero unsafe searches. A separate frozen 30-case production set scores 30/30 exact actions, 30/30 expected-CVE retrieval checks, and 30/30 catalog-grounding checks.

## Key engineering lessons

1. **Schema-aware ingestion matters more than arbitrary chunking.** One complete vulnerability per document preserves meaning and metadata alignment.
2. **Deterministic identifiers should not use fuzzy retrieval.** Hybrid routing prevents numeric similarity from overriding exact semantics.
3. **A prompt is not a grounding boundary.** Final factual output should be structurally constrained when exact source fidelity matters.
4. **Evaluation logic must be stricter than the model.** A refusal for a known CVE is a failure, even if the refusal is well grounded.
5. **Persistent vector stores require an explicit lifecycle.** Runtime ingestion can create silent duplicates and misleading retrieval behavior.
6. **Local execution improves data control but does not automatically provide encryption.** Host and filesystem security remain essential.

## Limitations and future work

- Expand the golden set with more vendors, ambiguous identifiers, paraphrases, and adversarial near-matches.
- Measure retrieval quality directly using labeled relevant-document IDs rather than response keywords alone.
- Improve presentation while preserving canonical source fidelity.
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
.venv/bin/python run_policy_evals.py
```

## References

1. CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
2. Patrick Lewis et al., [Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks](https://arxiv.org/abs/2005.11401), NeurIPS 2020.
3. Shunyu Yao et al., [ReAct: Synergizing Reasoning and Acting in Language Models](https://arxiv.org/abs/2210.03629), ICLR 2023.
4. BAAI, [BGE English embedding model information](https://huggingface.co/BAAI/bge-small-en).
