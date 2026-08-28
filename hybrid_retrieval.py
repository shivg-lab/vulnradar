"""Dependency-free lexical retrieval and rank fusion for VulnRadar."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable, Sequence


TOKEN_PATTERN = re.compile(r"[a-z0-9]+")
STOP_WORDS = {
    "a",
    "about",
    "affected",
    "affecting",
    "an",
    "and",
    "anything",
    "are",
    "can",
    "catalog",
    "check",
    "cve",
    "cves",
    "do",
    "find",
    "for",
    "found",
    "give",
    "have",
    "help",
    "i",
    "in",
    "is",
    "kev",
    "kevs",
    "known",
    "know",
    "list",
    "me",
    "my",
    "of",
    "on",
    "our",
    "please",
    "related",
    "security",
    "show",
    "software",
    "tell",
    "the",
    "there",
    "to",
    "vulnerabilities",
    "vulnerability",
    "we",
    "what",
    "with",
    "want",
}


def _expanded_tokens(text: str) -> list[str]:
    """Split words, CamelCase product names, and trailing product versions."""
    expanded: list[str] = []
    for word in re.findall(r"[A-Za-z0-9]+", text):
        variants = [word.lower()]
        camel_parts = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", word).lower().split()
        if len(camel_parts) > 1:
            variants.extend(camel_parts)
        for token in variants:
            expanded.append(token)
            # Product families commonly append a version digit: Log4j2 should still
            # match an analyst's "log4j" query without maintaining a vendor alias list.
            versionless = re.sub(r"(?<=[a-z])\d+$", "", token)
            if versionless != token and len(versionless) > 1:
                expanded.append(versionless)
    return expanded


def _unique(tokens: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(tokens))


@dataclass(frozen=True)
class QueryNormalization:
    original: str
    lexical_terms: tuple[str, ...]
    ignored_terms: tuple[str, ...]


def normalize_query(text: str) -> QueryNormalization:
    """Separate non-discriminating query language from lexical search terms."""
    expanded = _expanded_tokens(text)
    lexical_terms = _unique(
        token for token in expanded if token not in STOP_WORDS and len(token) > 1
    )
    ignored_terms = _unique(
        token for token in expanded if token in STOP_WORDS or len(token) <= 1
    )
    return QueryNormalization(text, lexical_terms, ignored_terms)


def tokenize(text: str) -> list[str]:
    """Return normalized terms for indexing or lexical matching."""
    return list(normalize_query(text).lexical_terms)


@dataclass(frozen=True)
class LexicalDocument:
    cve_id: str
    text: str
    vendor: str = ""
    product: str = ""
    vulnerability_name: str = ""
    description: str = ""


@dataclass(frozen=True)
class RetrievalCandidate:
    cve_id: str
    text: str
    score: float
    rank: int
    source: str


@dataclass
class FusedCandidate:
    cve_id: str
    text: str
    fused_score: float = 0.0
    source_ranks: dict[str, int] = field(default_factory=dict)
    source_scores: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class HybridRetrievalResult:
    query: str
    lexical_query: str
    normalization: QueryNormalization
    lexical: tuple[RetrievalCandidate, ...]
    semantic: tuple[RetrievalCandidate, ...]
    fused: tuple[FusedCandidate, ...]


class BM25Retriever:
    """A compact field-weighted BM25 implementation over CISA KEV records."""

    def __init__(self, records: Iterable[LexicalDocument], k1: float = 1.5, b: float = 0.75):
        self.k1 = k1
        self.b = b
        self._records = list(records)
        self._term_frequencies = [self._weighted_terms(record) for record in self._records]
        self._lengths = [sum(frequencies.values()) for frequencies in self._term_frequencies]
        self._average_length = (
            sum(self._lengths) / len(self._lengths) if self._lengths else 0.0
        )
        document_frequency: Counter[str] = Counter()
        for frequencies in self._term_frequencies:
            document_frequency.update(frequencies.keys())
        document_count = len(self._records)
        self._inverse_document_frequency = {
            term: math.log(1.0 + (document_count - frequency + 0.5) / (frequency + 0.5))
            for term, frequency in document_frequency.items()
        }

    @staticmethod
    def _weighted_terms(record: LexicalDocument) -> Counter[str]:
        """Favor exact product/vendor fields over incidental description text."""
        frequencies: Counter[str] = Counter()
        fields = (
            (record.vendor, 3),
            (record.product, 4),
            (record.vulnerability_name, 2),
            (record.description, 1),
        )
        if not any(text for text, _ in fields):
            fields = ((record.text, 1),)
        for text, weight in fields:
            for term, count in Counter(tokenize(text)).items():
                frequencies[term] += count * weight
        return frequencies

    def retrieve(self, query: str, top_k: int = 8) -> list[RetrievalCandidate]:
        query_terms = list(normalize_query(query).lexical_terms)
        if not query_terms or not self._records:
            return []
        unique_query_terms = set(query_terms)
        minimum_term_matches = max(1, math.ceil(len(unique_query_terms) * 0.5))

        scored: list[tuple[float, str, str]] = []
        for record, frequencies, length in zip(
            self._records, self._term_frequencies, self._lengths
        ):
            if len(unique_query_terms.intersection(frequencies)) < minimum_term_matches:
                continue
            score = 0.0
            length_ratio = length / self._average_length if self._average_length else 0.0
            for term in query_terms:
                term_frequency = frequencies.get(term, 0)
                if not term_frequency:
                    continue
                numerator = term_frequency * (self.k1 + 1.0)
                denominator = term_frequency + self.k1 * (
                    1.0 - self.b + self.b * length_ratio
                )
                score += self._inverse_document_frequency.get(term, 0.0) * numerator / denominator
            if score > 0.0:
                scored.append((score, record.cve_id, record.text))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            RetrievalCandidate(
                cve_id=cve_id,
                text=text,
                score=score,
                rank=rank,
                source="lexical",
            )
            for rank, (score, cve_id, text) in enumerate(scored[:top_k], start=1)
        ]


def reciprocal_rank_fusion(
    rankings: Sequence[Sequence[RetrievalCandidate]],
    *,
    rrf_k: int = 60,
    top_k: int = 4,
) -> list[FusedCandidate]:
    """Fuse independent rankings without comparing incompatible raw scores."""
    fused_by_id: dict[str, FusedCandidate] = {}
    for ranking in rankings:
        for candidate in ranking:
            fused = fused_by_id.setdefault(
                candidate.cve_id,
                FusedCandidate(cve_id=candidate.cve_id, text=candidate.text),
            )
            fused.fused_score += 1.0 / (rrf_k + candidate.rank)
            fused.source_ranks[candidate.source] = candidate.rank
            fused.source_scores[candidate.source] = candidate.score

    return sorted(
        fused_by_id.values(),
        key=lambda candidate: (
            -candidate.fused_score,
            min(candidate.source_ranks.values()),
            candidate.cve_id,
        ),
    )[:top_k]


def format_retrieval_trace(result: HybridRetrievalResult) -> str:
    """Render both retrieval signals and their fusion for a runnable audit trace."""

    def render_branch(name: str, candidates: Sequence[RetrievalCandidate]) -> list[str]:
        lines = [f"[{name}] candidates={len(candidates)}"]
        if not candidates:
            lines.append("  <none>")
        for candidate in candidates:
            lines.append(
                f"  {candidate.rank}. {candidate.cve_id} raw_score={candidate.score:.4f}"
            )
        return lines

    ignored = ", ".join(result.normalization.ignored_terms) or "<none>"
    lexical_terms = ", ".join(result.normalization.lexical_terms) or "<none>"
    lines = [f"[RETRIEVAL TRACE] query={result.query!r}"]
    lines.append(f"[INTERPRETED LEXICAL TARGET] {result.lexical_query!r}")
    lines.append("[QUERY NORMALIZATION]")
    lines.append(f"  ignored: {ignored}")
    lines.append(f"  lexical: {lexical_terms}")
    lines.append("  semantic: full original query")
    lexical_lines = render_branch("LEXICAL/BM25", result.lexical)
    if not result.lexical:
        reason = (
            "no discriminating lexical terms"
            if not result.normalization.lexical_terms
            else "no record met minimum term coverage"
        )
        lexical_lines.append(f"  reason={reason}")
    lines.extend(lexical_lines)
    lines.extend(render_branch("SEMANTIC/BGE", result.semantic))
    lines.append(f"[FUSION/RRF] candidates={len(result.fused)} k=60")
    if not result.fused:
        lines.append("  <none>")
    for rank, candidate in enumerate(result.fused, start=1):
        sources = ", ".join(
            f"{source}:rank={source_rank}"
            for source, source_rank in sorted(candidate.source_ranks.items())
        )
        lines.append(
            f"  {rank}. {candidate.cve_id} fused_score={candidate.fused_score:.6f} "
            f"sources=[{sources}]"
        )
    return "\n".join(lines)
