import json
import os
import re
from typing import List, Dict, Any
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

class DualRAGRetriever:
    """
    Optimized Local Dual-RAG Retrieval Engine:
      - RAG 1: Multi-field weighted TF-IDF vector matching for SIEM rules.
      - RAG 2: Direct cross-reference and semantic matching for MITRE mitigations.
    Runs 100% offline with zero cloud API token usage.
    """
    def __init__(self, 
                 rag1_path: str = "siem_rules_corpus.json", 
                 rag2_path: str = "mitre_mitigations_corpus.json"):
        self.rag1_path = rag1_path
        self.rag2_path = rag2_path
        
        self.rules: List[Dict[str, Any]] = []
        self.mitigations: List[Dict[str, Any]] = []
        
        # Word + Character n-gram vectorizer with sublinear term-frequency scaling
        self.rag1_vectorizer = TfidfVectorizer(
            ngram_range=(1, 3),
            sublinear_tf=True,
            token_pattern=r"(?u)\b[\w\.\-\=\:\/]{2,}\b"
        )
        self.rag1_matrix = None
        
        self.rag2_vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2))
        self.rag2_matrix = None
        
        self._load_and_index_rag1()
        self._load_and_index_rag2()

    def _load_and_index_rag1(self):
        """Loads and vectorizes RAG 1 SIEM Detection Rules with field weighting."""
        if not os.path.exists(self.rag1_path):
            raise FileNotFoundError(f"Missing RAG 1 file: {self.rag1_path}")
        with open(self.rag1_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            self.rules = data.get("records", [])

        corpus_docs = []
        for r in self.rules:
            patterns = " ".join(r.get("detection_patterns", []))
            match_ctx = r.get("match_context", {})
            proc = match_ctx.get("process_or_service", "")
            cond = match_ctx.get("condition", "")
            variant = match_ctx.get("variant", "")
            
            # Weighted document construction: patterns & process signatures are prioritized
            doc = (
                f"{r.get('rule_id', '')} "
                f"{r.get('rule_name', '')} {r.get('rule_name', '')} "
                f"{patterns} {patterns} {patterns} "
                f"{proc} {proc} "
                f"{variant} {cond} "
                f"{r.get('target_vulnerability', '')} "
                f"{r.get('technique_id', '')} "
                f"{r.get('description', '')}"
            )
            corpus_docs.append(doc)
        
        self.rag1_matrix = self.rag1_vectorizer.fit_transform(corpus_docs)

    def _load_and_index_rag2(self):
        """Loads and vectorizes RAG 2 MITRE Mitigations."""
        if not os.path.exists(self.rag2_path):
            raise FileNotFoundError(f"Missing RAG 2 file: {self.rag2_path}")
        with open(self.rag2_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            self.mitigations = data.get("mitigations", [])

        corpus_docs = []
        for m in self.mitigations:
            tech_ids = " ".join(m.get("related_technique_ids", []))
            doc = (
                f"{m.get('mitigation_id', '')} "
                f"{m.get('mitigation_name', '')} "
                f"{m.get('description', '')} "
                f"{tech_ids} "
                f"{m.get('actionable_controls', '')}"
            )
            corpus_docs.append(doc)
        
        self.rag2_matrix = self.rag2_vectorizer.fit_transform(corpus_docs)

    def retrieve_rag1_rules(self, log_line: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Queries RAG 1 index with the raw log line to find candidate SIEM detection rules."""
        query_vec = self.rag1_vectorizer.transform([log_line])
        scores = cosine_similarity(query_vec, self.rag1_matrix).flatten()
        
        # Rank by highest similarity score
        ranked_indices = scores.argsort()[::-1][:top_k]

        candidates = []
        for idx in ranked_indices:
            score = float(scores[idx])
            match = dict(self.rules[idx])
            match["similarity_score"] = round(score, 4)
            candidates.append(match)
        return candidates

    def retrieve_rag2_mitigations(self, technique_id: str, log_context: str = "", top_k: int = 2) -> List[Dict[str, Any]]:
        """
        Queries RAG 2 index:
          - First performs exact key lookup using technique_id (and its parent technique).
          - Falls back to semantic similarity over actionable controls if needed.
        """
        matched_mitigations = []
        parent_id = technique_id.split(".")[0] if "." in technique_id else technique_id

        # 1. Deterministic Cross-Reference Match
        for m in self.mitigations:
            related = m.get("related_technique_ids", [])
            if technique_id in related or parent_id in related:
                copy_m = dict(m)
                copy_m["match_type"] = "exact_technique_link"
                matched_mitigations.append(copy_m)
                if len(matched_mitigations) >= top_k:
                    return matched_mitigations

        # 2. Semantic Fallback if not matched by ID
        if not matched_mitigations and log_context:
            query = f"{technique_id} {log_context}"
            query_vec = self.rag2_vectorizer.transform([query])
            scores = cosine_similarity(query_vec, self.rag2_matrix).flatten()
            ranked_indices = scores.argsort()[::-1][:top_k]
            for idx in ranked_indices:
                copy_m = dict(self.mitigations[idx])
                copy_m["match_type"] = "semantic_fallback"
                copy_m["similarity_score"] = round(float(scores[idx]), 4)
                matched_mitigations.append(copy_m)

        return matched_mitigations

    def run_dual_retrieval(self, log_line: str, top_k_rules: int = 3) -> Dict[str, Any]:
        """Executes the full local Dual-RAG retrieval pipeline."""
        candidate_rules = self.retrieve_rag1_rules(log_line, top_k=top_k_rules)
        if not candidate_rules:
            return {"status": "NO_MATCH", "candidate_rules": [], "mitigations": []}

        top_rule = candidate_rules[0]
        technique_id = top_rule.get("technique_id", "")
        mitigations = self.retrieve_rag2_mitigations(technique_id, log_context=log_line, top_k=2)

        return {
            "status": "SUCCESS",
            "top_rule": top_rule,
            "candidate_rules": candidate_rules,
            "mitigations": mitigations
        }

if __name__ == "__main__":
    retriever = DualRAGRetriever()
    test_sample = "Oct 29 18:07:00 LINUX-APP-02 sshd[2140]: Failed password for invalid user admin from 203.0.113.77 port 51021 ssh2"
    print("\n--- Testing Optimized Local Dual-RAG Retrieval ---")
    result = retriever.run_dual_retrieval(test_sample)
    print(f"Top Rule   : {result['top_rule']['rule_id']} - {result['top_rule']['rule_name']}")
    print(f"Technique  : {result['top_rule']['technique_id']}")
    print(f"Mitigations: {[m['mitigation_id'] + ' (' + m['mitigation_name'] + ')' for m in result['mitigations']]}")