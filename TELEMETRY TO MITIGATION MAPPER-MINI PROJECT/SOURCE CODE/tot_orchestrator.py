import os
import json
import time
from typing import List, Dict, Any, Optional, Tuple
from pydantic import BaseModel, Field
from google import genai
from google.genai import types
from google.genai.errors import ServerError, APIError

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


# --- Pydantic Schema for Structured ToT Output ---
class IoCEvidence(BaseModel):
    ip_address: str = Field(description="Extracted IP address or 'N/A'")
    port: str = Field(description="Extracted port or 'N/A'")
    target_resource: str = Field(description="Target file, URL, or resource or 'N/A'")
    user_or_process: str = Field(description="User account, process, or binary or 'N/A'")


class ThoughtBranch1_Evidence(BaseModel):
    extracted_iocs: IoCEvidence
    behavior_summary: str = Field(description="Concise description of the observed log activity")
    evidence_validity: str = Field(description="'CONFIRMED_ANOMALY' or 'BENIGN_ADMIN'")


class ThoughtBranch2_RuleVerification(BaseModel):
    evaluated_rule_id: str = Field(description="Rule ID from RAG 1 candidates being evaluated")
    rule_condition_met: bool = Field(description="True if log evidence strictly satisfies detection logic")
    selection_confidence: float = Field(description="Confidence score between 0.0 and 1.0")
    reasoning: str = Field(description="Why this rule matches or why competitors were eliminated")


class ThoughtBranch3_MitigationSelection(BaseModel):
    primary_mitigation_id: str = Field(description="Selected MITRE Mitigation ID (e.g. M1027, M1032, M1036)")
    mitigation_name: str = Field(description="Name of the selected mitigation")
    actionable_controls: str = Field(description="Specific hardening steps relevant to this intrusion")


class ToTVerificationOutput(BaseModel):
    branch_1_evidence: ThoughtBranch1_Evidence
    branch_2_rule: ThoughtBranch2_RuleVerification
    branch_3_mitigation: ThoughtBranch3_MitigationSelection
    final_triggered: bool = Field(description="Final verdict: True if attack is verified and mapped")
    provenance_chain: List[str] = Field(
        description="4 items: [Log Summary, Vulnerability, SIEM Rule ID + Name, Mitigation ID + Name]"
    )
    grounding_verified: bool = Field(
        default=True,
        description="Programmatically verified that rule_id and mitigation_id exist in retrieved corpora"
    )
    grounding_warnings: List[str] = Field(
        default_factory=list,
        description="Audit warnings if any returned ID was not present in retrieved candidates"
    )


# --- ToT Orchestrator Engine (gemini-3.8-flash + 2-Account Failover) ---
class TreeOfThoughtOrchestrator:
    def __init__(self, api_key: Optional[str] = None):
        raw_keys: List[str] = []
        if api_key:
            raw_keys.append(api_key.strip())

        env_multi = os.getenv("GEMINI_API_KEYS", "")
        if env_multi:
            raw_keys.extend([k.strip() for k in env_multi.split(",") if k.strip()])

        env_single = os.getenv("GEMINI_API_KEY", "")
        if env_single and env_single.strip() not in raw_keys:
            raw_keys.append(env_single.strip())

        self.api_keys = [
            k for k in dict.fromkeys(raw_keys)
            if k and not k.startswith("AQ.REPLACE") and not k.startswith("AIzaSy_REPLACE")
        ]

        if not self.api_keys:
            raise ValueError(
                "No valid API keys found. Set GEMINI_API_KEYS=key1,key2 in your .env file."
            )

        self.client = genai.Client(api_key=self.api_keys[0])
        self.model_name = "gemini-3.8-flash"

    def build_tot_prompt(
        self,
        log_line: str,
        candidate_rules: List[Dict[str, Any]],
        mitigations: List[Dict[str, Any]],
    ) -> str:
        """Constructs an explicit 3-branch Tree-of-Thought grounded prompt."""
        return f"""You are a Principal SOC Verification and Triage Specialist conducting Grounded Tree-of-Thought (ToT) evaluation.
You MUST strictly evaluate across 3 reasoning branches without hallucinating rules or external mitigations.

========================= INCOMING RAW LOG =========================
"{log_line}"

=================== CANDIDATE RULES (FROM RAG 1) ===================
{json.dumps(candidate_rules, indent=2)}

================= RELEVANT MITIGATIONS (FROM RAG 2) =================
{json.dumps(mitigations, indent=2)}

================== TREE-OF-THOUGHT EXECUTION TASKS ==================
Branch 1 (Evidence & IoC Extraction):
- Extract specific IoCs (IP, Port, Target Resource, User/Process).
- Summarize observed behavior and state if evidence represents a confirmed anomaly.

Branch 2 (SIEM Rule Verification & Hypothesis Pruning):
- Evaluate the candidate rules from RAG 1. Check which rule condition is strictly satisfied.
- Eliminate mismatched candidates and record why the selected rule fits.

Branch 3 (Mitigation & Hardening Selection):
- Cross-reference the winning rule's technique with the provided RAG 2 mitigations.
- Select the primary mitigation ID and actionable controls best suited to neutralize this attack.

Final Provenance Synthesis:
- Formulate the 4-link chain:
  Link 1: Brief log summary
  Link 2: Target vulnerability category from the winning rule
  Link 3: Matched SIEM Rule ID + Rule Name
  Link 4: MITRE Mitigation ID + Mitigation Name
"""

    def validate_grounding(
        self,
        parsed: ToTVerificationOutput,
        candidate_rules: List[Dict[str, Any]],
        mitigations: List[Dict[str, Any]],
        strict_grounding: bool = True,
    ) -> ToTVerificationOutput:
        """
        Programmatic Post-Generation Grounding Validator:
        Verifies that the LLM's chosen rule_id and mitigation_id strictly exist
        in the locally retrieved RAG 1 and RAG 2 candidates.
        """
        allowed_rule_ids = {
            r.get("rule_id", "").strip() for r in candidate_rules if r.get("rule_id")
        }
        allowed_mitigation_ids = {
            m.get("mitigation_id", "").strip() for m in mitigations if m.get("mitigation_id")
        }

        chosen_rule_id = parsed.branch_2_rule.evaluated_rule_id.strip()
        chosen_mitigation_id = parsed.branch_3_mitigation.primary_mitigation_id.strip()

        warnings: List[str] = []

        if chosen_rule_id not in allowed_rule_ids:
            warnings.append(
                f"UNGROUNDED_RULE_ID: '{chosen_rule_id}' not in retrieved RAG 1 candidates {sorted(allowed_rule_ids)}"
            )

        if chosen_mitigation_id not in allowed_mitigation_ids:
            warnings.append(
                f"UNGROUNDED_MITIGATION_ID: '{chosen_mitigation_id}' not in retrieved RAG 2 candidates {sorted(allowed_mitigation_ids)}"
            )

        if warnings:
            parsed.grounding_verified = False
            parsed.grounding_warnings = warnings
            parsed.final_triggered = False
            if strict_grounding:
                raise ValueError(f"Grounding validation failed: {' | '.join(warnings)}")
        else:
            parsed.grounding_verified = True
            parsed.grounding_warnings = []

        return parsed

    def evaluate_log_tot(
        self,
        log_line: str,
        retrieval_result: Dict[str, Any],
        prompt_override: Optional[str] = None,
        strict_grounding: bool = True,
    ) -> Tuple[ToTVerificationOutput, Dict[str, Any]]:
        """
        Executes grounded ToT verification on gemini-3.8-flash across configured API keys.
        Automatically rotates from Account #1 to Account #2 if quota or availability fails.
        """
        candidate_rules = retrieval_result.get("candidate_rules", [])
        mitigations = retrieval_result.get("mitigations", [])
        prompt = prompt_override or self.build_tot_prompt(log_line, candidate_rules, mitigations)
        last_error = None

        for key_idx, current_key in enumerate(self.api_keys, start=1):
            active_client = genai.Client(api_key=current_key)

            for attempt in range(2):
                try:
                    start_time = time.time()
                    response = active_client.models.generate_content(
                        model=self.model_name,
                        contents=prompt,
                        config=types.GenerateContentConfig(
                            temperature=0.0,
                            response_mime_type="application/json",
                            response_schema=ToTVerificationOutput,
                        ),
                    )
                    latency = time.time() - start_time
                    parsed = ToTVerificationOutput.model_validate_json(response.text)

                    parsed = self.validate_grounding(
                        parsed=parsed,
                        candidate_rules=candidate_rules,
                        mitigations=mitigations,
                        strict_grounding=strict_grounding,
                    )

                    usage = getattr(response, "usage_metadata", None)
                    telemetry = {
                        "model_used": f"{self.model_name} (Key #{key_idx})",
                        "api_key_slot": f"Key #{key_idx}/{len(self.api_keys)}",
                        "latency_sec": round(latency, 2),
                        "prompt_tokens": getattr(usage, "prompt_token_count", 0) if usage else 0,
                        "completion_tokens": getattr(usage, "candidates_token_count", 0) if usage else 0,
                        "total_tokens": getattr(usage, "total_token_count", 0) if usage else 0,
                        "grounding_verified": parsed.grounding_verified,
                    }
                    return parsed, telemetry

                except ValueError as ve:
                    raise ve
                except ServerError as e:
                    time.sleep(2 ** attempt)
                    last_error = e
                except APIError as e:
                    last_error = e
                    break
                except Exception as e:
                    last_error = e
                    break

        raise RuntimeError(
            f"All {len(self.api_keys)} API key(s) failed on {self.model_name}. Last error: {last_error}"
        )


if __name__ == "__main__":
    from retrieval_engine import DualRAGRetriever

    print("\n" + "=" * 70)
    print("[+] PHASE 3 SELF-TEST: Tree-of-Thought + Multi-Account Validator")
    print("=" * 70)

    retriever = DualRAGRetriever()
    orchestrator = TreeOfThoughtOrchestrator()
    print(f"[*] Model Locked : {orchestrator.model_name}")
    print(f"[*] Keys Armed   : {len(orchestrator.api_keys)} Account(s)")

    sample = "Oct 29 18:07:00 LINUX-APP-02 sshd[2140]: Failed password for invalid user admin from 203.0.113.77 port 51021 ssh2"
    print(f"[*] Input Log:\n    {sample}\n")

    ret_res = retriever.run_dual_retrieval(sample)
    print(f"[*] Local Dual-RAG: Selected {ret_res['top_rule']['rule_id']} ({ret_res['top_rule']['rule_name']})")

    print("[*] Executing Tree-of-Thought Reasoning & Post-Generation Validation...")
    tot_result, metrics = orchestrator.evaluate_log_tot(sample, ret_res, strict_grounding=True)

    print("\n" + "-" * 70)
    print(f"GROUNDING VERIFIED: {tot_result.grounding_verified}")
    print("TREE-OF-THOUGHT INVENTORY OF DECISIONS:")
    print(f"  Branch 1 (Evidence)   : IP={tot_result.branch_1_evidence.extracted_iocs.ip_address}, Port={tot_result.branch_1_evidence.extracted_iocs.port}")
    print(f"  Branch 2 (Rule Match) : {tot_result.branch_2_rule.evaluated_rule_id} (Condition Met: {tot_result.branch_2_rule.rule_condition_met})")
    print(f"  Branch 3 (Mitigation) : {tot_result.branch_3_mitigation.primary_mitigation_id} - {tot_result.branch_3_mitigation.mitigation_name}")
    print("\n4-LINK PROVENANCE CHAIN:")
    for idx, link in enumerate(tot_result.provenance_chain, 1):
        print(f"  Link {idx}: {link}")

    print("\nEXECUTION TELEMETRY:")
    print(
        f"  Model Used: {metrics['model_used']} | Latency: {metrics['latency_sec']}s | "
        f"Prompt Tokens: {metrics['prompt_tokens']} | Completion Tokens: {metrics['completion_tokens']}"
    )
    print("=" * 70)