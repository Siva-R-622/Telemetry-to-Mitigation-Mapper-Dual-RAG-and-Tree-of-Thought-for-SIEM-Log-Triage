# Telemetry-to-Mitigation Mapper

### Dual-RAG and Tree-of-Thought for SIEM Log Triage

An AI-powered cybersecurity decision-support system designed to transform raw security telemetry into evidence-grounded detection and mitigation recommendations.

The project combines Dual Retrieval-Augmented Generation (Dual-RAG), Tree-of-Thought (ToT) verification, Google Gemini, and the MITRE ATT&CK framework to support SOC analysts in security log triage, threat analysis, detection rule verification, and mitigation selection.

## Key Features

- Dual-RAG architecture with separate detection and mitigation knowledge bases.
- 110 custom SIEM detection rules.
- 44 MITRE ATT&CK mitigation records and 25 technique references.
- Local retrieval using TF-IDF and cosine similarity with zero LLM token consumption.
- Three-branch Tree-of-Thought verification.
- Indicators of Compromise (IoC) extraction.
- Detection rule verification and hypothesis pruning.
- MITRE ATT&CK mitigation mapping.
- Four-Link Provenance for evidence traceability.
- Strict grounding and Pydantic schema validation.
- Multiple API key failover.
- Interactive Streamlit dashboard.
- Execution telemetry and automated SOC triage PDF reporting.

## System Workflow

Raw Security Logs → Dual-RAG Retrieval → Grounded Prompt → Tree-of-Thought Verification → Grounding Validation → Four-Link Provenance → SOC Triage Report

## Experimental Results

Evaluated using 110 gold-labelled test cases containing 171 security log events across 32 cybersecurity scenarios.

| Evaluation Metric | Result |
|---|---|
| Exact SIEM Rule Recall@5 | 61.82% |
| Technique Matching Recall@5 | 72.73% |
| Mitigation Hit Rate | 79.09% |
| Local Retrieval Latency | Below 0.01 seconds |
| Live LLM Grounding Validation | 2/2 completed cases |

Live LLM evaluation was limited by API availability, with exact rule accuracy of 50% across two completed cases.

## Technology Stack

Python, Streamlit, Google Gemini API, Dual-RAG, Tree-of-Thought, TF-IDF, Cosine Similarity, MITRE ATT&CK, JSON, Pydantic and FPDF.

## Research Foundation

Inspired by Rule-ATT&CK Mapper (RAM): Mapping SIEM Rules to TTPs Using LLMs — Wudali et al. (2025).

## Academic Information

- Programme: M.Sc. Cyber Security
- Department: Computer Applications
- University: Bharathiar University, Coimbatore
- Project Guide: Dr. V. Bhuvaneswari
- Completion: December 2026

This project explores the integration of Generative AI with cybersecurity operations to enable explainable, traceable, and evidence-driven security analysis.
