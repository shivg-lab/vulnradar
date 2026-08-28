import unittest

from hybrid_retrieval import (
    BM25Retriever,
    HybridRetrievalResult,
    LexicalDocument,
    QueryNormalization,
    RetrievalCandidate,
    format_retrieval_trace,
    normalize_query,
    reciprocal_rank_fusion,
)


class BM25RetrieverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.retriever = BM25Retriever(
            [
                LexicalDocument("CVE-1", "Cisco AnyConnect", "Cisco", "AnyConnect for Windows"),
                LexicalDocument("CVE-2", "Apache Log4j2", "Apache", "Log4j2"),
                LexicalDocument("CVE-3", "Microsoft Windows", "Microsoft", "Windows Server"),
            ]
        )

    def test_lexical_retrieval_ranks_matching_product_first(self) -> None:
        matches = self.retriever.retrieve("any connect windows")
        self.assertEqual("CVE-1", matches[0].cve_id)
        self.assertEqual("lexical", matches[0].source)

    def test_lexical_retrieval_normalizes_product_family_versions(self) -> None:
        matches = self.retriever.retrieve("log4j")
        self.assertEqual("CVE-2", matches[0].cve_id)

    def test_lexical_retrieval_rejects_unmatched_query(self) -> None:
        self.assertEqual([], self.retriever.retrieve("bake me a cake"))

    def test_lexical_retrieval_rejects_single_incidental_term(self) -> None:
        self.assertEqual([], self.retriever.retrieve("fix flat windows bicycle"))

    def test_conversational_and_corpus_terms_do_not_reduce_coverage(self) -> None:
        matches = self.retriever.retrieve("i want to know kevs for Apache Log4j")
        self.assertEqual("CVE-2", matches[0].cve_id)

    def test_product_field_outweighs_description_only_match(self) -> None:
        retriever = BM25Retriever(
            [
                LexicalDocument("CVE-PRODUCT", "product match", product="Tomcat"),
                LexicalDocument("CVE-DESCRIPTION", "description match", description="Tomcat"),
            ]
        )
        matches = retriever.retrieve("Tomcat")
        self.assertEqual("CVE-PRODUCT", matches[0].cve_id)


class QueryNormalizationTests(unittest.TestCase):
    def test_preserves_only_discriminating_lexical_terms(self) -> None:
        normalized = normalize_query("i want to know kevs for tomcat")
        self.assertEqual(("tomcat",), normalized.lexical_terms)
        self.assertIn("kevs", normalized.ignored_terms)


class ReciprocalRankFusionTests(unittest.TestCase):
    def candidate(self, cve_id: str, rank: int, source: str) -> RetrievalCandidate:
        return RetrievalCandidate(cve_id, f"evidence for {cve_id}", 0.8, rank, source)

    def test_overlap_from_both_branches_outranks_single_branch_results(self) -> None:
        lexical = [self.candidate("CVE-A", 1, "lexical"), self.candidate("CVE-B", 2, "lexical")]
        semantic = [self.candidate("CVE-B", 1, "semantic"), self.candidate("CVE-C", 2, "semantic")]

        fused = reciprocal_rank_fusion([lexical, semantic])

        self.assertEqual("CVE-B", fused[0].cve_id)
        self.assertEqual({"lexical", "semantic"}, set(fused[0].source_ranks))
        self.assertEqual(3, len(fused))

    def test_trace_exposes_each_branch_and_fusion(self) -> None:
        lexical = (self.candidate("CVE-A", 1, "lexical"),)
        semantic = (self.candidate("CVE-A", 1, "semantic"),)
        fused = tuple(reciprocal_rank_fusion([lexical, semantic]))
        trace = format_retrieval_trace(
            HybridRetrievalResult(
                "show me CVEs for Cisco",
                "Cisco",
                QueryNormalization("show me CVEs for Cisco", ("cisco",), ("show", "me", "cves", "for")),
                lexical,
                semantic,
                fused,
            )
        )

        self.assertIn("[QUERY NORMALIZATION]", trace)
        self.assertIn("[INTERPRETED LEXICAL TARGET] 'Cisco'", trace)
        self.assertIn("lexical: cisco", trace)
        self.assertIn("[LEXICAL/BM25]", trace)
        self.assertIn("[SEMANTIC/BGE]", trace)
        self.assertIn("[FUSION/RRF]", trace)
        self.assertIn("sources=[lexical:rank=1, semantic:rank=1]", trace)


if __name__ == "__main__":
    unittest.main()
