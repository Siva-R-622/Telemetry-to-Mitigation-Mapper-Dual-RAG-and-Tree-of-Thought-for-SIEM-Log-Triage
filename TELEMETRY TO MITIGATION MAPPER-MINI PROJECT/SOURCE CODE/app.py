import os
from datetime import datetime
import streamlit as st
from dotenv import load_dotenv
from fpdf import FPDF
from retrieval_engine import DualRAGRetriever
from tot_orchestrator import TreeOfThoughtOrchestrator

load_dotenv()

# 1. Page Configuration
st.set_page_config(
    page_title="Dual-RAG SIEM & ToT Mitigation Console",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Dual-RAG SIEM Triage & Tree-of-Thought (ToT) Console")
st.caption("Grounded 4-Link Pipeline: Telemetry → Vulnerability → SIEM Rule (RAG 1) → MITRE Mitigation (RAG 2)")


# --- PDF Report Generator Helper ---
def _safe_latin1(text: str) -> str:
    """Sanitizes Unicode characters for standard PDF fonts."""
    replacements = {
        "—": "-",
        "–": "-",
        "→": "->",
        "’": "'",
        "‘": "'",
        "“": '"',
        "”": '"',
    }
    cleaned = str(text)
    for k, v in replacements.items():
        cleaned = cleaned.replace(k, v)
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


def generate_triage_pdf(raw_log: str, top_rule: dict, parsed, metrics: dict) -> bytes:
    """Builds a structured SOC Incident Triage PDF report in memory."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 10, "Dual-RAG & Tree-of-Thought SOC Triage Report", ln=True)
    pdf.set_font("Helvetica", "", 9)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pdf.cell(
        0,
        6,
        _safe_latin1(
            f"Generated: {timestamp} | Model: {metrics.get('model_used')} | "
            f"Latency: {metrics.get('latency_sec')}s | Grounding Verified: {parsed.grounding_verified}"
        ),
        ln=True,
    )
    pdf.ln(4)

    def add_section(title: str, body: str):
        pdf.set_font("Helvetica", "B", 11)
        pdf.set_fill_color(235, 240, 248)
        pdf.cell(0, 8, _safe_latin1(title), ln=True, fill=True)
        pdf.set_font("Helvetica", "", 10)
        pdf.multi_cell(0, 6, _safe_latin1(body))
        pdf.ln(3)

    add_section("1. Input Telemetry (Raw Log Event)", raw_log)

    chain = parsed.provenance_chain
    link_1 = chain[0] if len(chain) > 0 else raw_log
    link_2 = chain[1] if len(chain) > 1 else top_rule.get("target_vulnerability", "N/A")
    link_3 = chain[2] if len(chain) > 2 else top_rule.get("rule_id", "N/A")
    link_4 = chain[3] if len(chain) > 3 else parsed.branch_3_mitigation.primary_mitigation_id

    provenance_text = (
        f"[Link 1 - Input Log Event]       : {link_1}\n"
        f"[Link 2 - Identified Weakness]   : {link_2}\n"
        f"[Link 3 - Matched SIEM Rule]     : {link_3} (Cosine Sim: {top_rule.get('similarity_score', 0.0):.4f})\n"
        f"[Link 4 - MITRE Mitigation]      : {link_4}"
    )
    add_section("2. Strict 4-Link Provenance Chain", provenance_text)

    ioc = parsed.branch_1_evidence.extracted_iocs
    b1_text = (
        f"Status: {parsed.branch_1_evidence.evidence_validity}\n"
        f"Summary: {parsed.branch_1_evidence.behavior_summary}\n"
        f"IoCs -> IP: {ioc.ip_address} | Port: {ioc.port} | Resource: {ioc.target_resource} | Process/User: {ioc.user_or_process}"
    )
    add_section("3. Branch 1 - Evidence & IoC Extraction", b1_text)

    b2_text = (
        f"Evaluated Rule ID : {parsed.branch_2_rule.evaluated_rule_id}\n"
        f"Condition Met     : {parsed.branch_2_rule.rule_condition_met} "
        f"(Confidence: {parsed.branch_2_rule.selection_confidence * 100:.1f}%)\n"
        f"Reasoning         : {parsed.branch_2_rule.reasoning}"
    )
    add_section("4. Branch 2 - SIEM Rule Verification & Pruning", b2_text)

    b3_text = (
        f"Mitigation ID       : {parsed.branch_3_mitigation.primary_mitigation_id} - {parsed.branch_3_mitigation.mitigation_name}\n"
        f"Actionable Controls : {parsed.branch_3_mitigation.actionable_controls}"
    )
    add_section("5. Branch 3 - MITRE ATT&CK Mitigation & Hardening", b3_text)

    telemetry_text = (
        f"Prompt Tokens: {metrics.get('prompt_tokens', 0)} | "
        f"Completion Tokens: {metrics.get('completion_tokens', 0)} | "
        f"Total Tokens: {metrics.get('total_tokens', 0)}"
    )
    add_section("6. Execution Telemetry", telemetry_text)

    return bytes(pdf.output())


# 2. Pipeline Initialization
@st.cache_resource
def init_system():
    retriever = DualRAGRetriever(
        rag1_path="siem_rules_corpus.json",
        rag2_path="mitre_mitigations_corpus.json",
    )
    orchestrator = TreeOfThoughtOrchestrator()
    return retriever, orchestrator


try:
    retriever, orchestrator = init_system()
    st.sidebar.success(f"🔑 API Key Pool Armed: {len(orchestrator.api_keys)} Account(s)")
except Exception as e:
    st.error(f"Failed to initialize pipeline: {e}")
    st.info("Verify that GEMINI_API_KEYS is properly set inside your .env file.")
    st.stop()

# 3. Sidebar: Pre-loaded Demo Test Scenarios (All Multi-Line Cases)
st.sidebar.header("🎯 Telemetry Scenarios")


@st.cache_data
def load_all_log_scenarios():
    scenarios = {}
    current_case = None
    current_lines = []
    log_file = "security_log.log"

    if not os.path.exists(log_file):
        return {
            "CASE-001: SSH Password Spray": "Oct 29 18:07:00 LINUX-APP-02 sshd[2140]: Failed password for invalid user admin from 203.0.113.77 port 51021 ssh2",
        }

    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            line_str = line.strip()
            if not line_str:
                continue
            if line_str.startswith("# CASE="):
                if current_case and current_lines:
                    scenarios[current_case] = " | ".join(current_lines)
                parts = line_str.split("|")
                case_id = parts[0].replace("#", "").strip()
                scenario_name = parts[-1].strip() if len(parts) > 1 else case_id
                current_case = f"{case_id}: {scenario_name}"
                current_lines = []
            elif not line_str.startswith("#") and current_case:
                current_lines.append(line_str)

    if current_case and current_lines:
        scenarios[current_case] = " | ".join(current_lines)

    return scenarios


all_scenarios = load_all_log_scenarios()
selected_scenario = st.sidebar.selectbox(
    f"Choose from {len(all_scenarios)} test cases:",
    list(all_scenarios.keys()),
)

if st.sidebar.button("Load Selected Scenario"):
    chosen_log = all_scenarios[selected_scenario]
    st.session_state["active_log"] = chosen_log
    ret_result = retriever.run_dual_retrieval(chosen_log)
    st.session_state["ret_result"] = ret_result
    st.session_state["active_prompt"] = orchestrator.build_tot_prompt(
        chosen_log,
        ret_result.get("candidate_rules", []),
        ret_result.get("mitigations", []),
    )
    st.session_state.pop("last_tot_run", None)
    st.rerun()

# 4. Step 1: Telemetry Input Section
st.subheader("Step 1: Telemetry Input (Raw Log)")
current_log = st.text_area(
    "Enter or select raw log line(s):",
    value=st.session_state.get("active_log", ""),
    height=90,
    placeholder="Paste raw log string here...",
)

col_search, _ = st.columns([1, 4])
with col_search:
    if st.button("🔍 Execute Dual-RAG Retrieval"):
        if not current_log.strip():
            st.warning("Please enter a log line first.")
        else:
            ret_result = retriever.run_dual_retrieval(current_log)
            st.session_state["active_log"] = current_log
            st.session_state["ret_result"] = ret_result
            st.session_state["active_prompt"] = orchestrator.build_tot_prompt(
                current_log,
                ret_result.get("candidate_rules", []),
                ret_result.get("mitigations", []),
            )
            st.session_state.pop("last_tot_run", None)
            st.rerun()

# 5. Step 2: Dual-RAG Candidate Previews & Editable Grounded Prompt
if "ret_result" in st.session_state:
    ret_res = st.session_state["ret_result"]
    top_rule = ret_res.get("top_rule", {})
    mitigations = ret_res.get("mitigations", [])

    st.markdown("---")
    st.subheader("Step 2: Local Dual-RAG Retrieval Candidates (0 LLM Tokens)")
    col_rag1, col_rag2 = st.columns(2)

    with col_rag1:
        st.markdown("**RAG 1 Candidate (SIEM Detection):**")
        st.info(
            f"**Rule ID:** `{top_rule.get('rule_id')}`\n\n"
            f"**Rule Name:** {top_rule.get('rule_name')}\n\n"
            f"**Target Weakness:** `{top_rule.get('target_vulnerability')}`\n\n"
            f"**Technique ID:** `{top_rule.get('technique_id')}` (Similarity: `{top_rule.get('similarity_score', 0.0):.4f}`)"
        )

    with col_rag2:
        st.markdown("**RAG 2 Candidates (MITRE Mitigations):**")
        if mitigations:
            mit_display = "\n\n".join(
                [
                    f"- **`{m.get('mitigation_id')}` - {m.get('mitigation_name')}**\n  *{m.get('actionable_controls')}*"
                    for m in mitigations
                ]
            )
            st.success(mit_display)
        else:
            st.warning("No linked mitigations found.")

    st.subheader("Step 3: Grounded Tree-of-Thought (ToT) Prompt (Editable)")
    st.caption("Inspect and modify the prompt instructions before sending to Gemini:")
    user_prompt = st.text_area(
        "Grounded Multi-Branch Prompt:",
        value=st.session_state.get("active_prompt", ""),
        height=220,
    )

    # 6. Step 4: Tree-of-Thought Evaluation, 4-Link Output & PDF Export
    if st.button("🚀 Run Tree-of-Thought Verification", type="primary"):
        with st.spinner("Executing Grounded Tree-of-Thought evaluation..."):
            try:
                parsed, metrics = orchestrator.evaluate_log_tot(
                    log_line=current_log,
                    retrieval_result=ret_res,
                    prompt_override=user_prompt,
                    strict_grounding=True,
                )
                pdf_bytes = generate_triage_pdf(current_log, top_rule, parsed, metrics)
                st.session_state["last_tot_run"] = {
                    "parsed": parsed,
                    "metrics": metrics,
                    "pdf_bytes": pdf_bytes,
                }
            except Exception as ex:
                st.error(f"Error during verification: {ex}")

    if "last_tot_run" in st.session_state:
        run_data = st.session_state["last_tot_run"]
        parsed = run_data["parsed"]
        metrics = run_data["metrics"]

        st.markdown("---")
        st.subheader("📋 Tree-of-Thought Decision Audit")

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Model & Key Slot", metrics["model_used"])
        m2.metric("Latency", f"{metrics['latency_sec']}s")
        m3.metric("Prompt Tokens", metrics["prompt_tokens"])
        m4.metric("Completion Tokens", metrics["completion_tokens"])
        m5.metric("Corpus Grounding", "VERIFIED" if parsed.grounding_verified else "FLAGGED")

        b1, b2, b3 = st.columns(3)
        with b1:
            st.markdown("#### Branch 1: Evidence & IoCs")
            ioc = parsed.branch_1_evidence.extracted_iocs
            st.markdown(
                f"- **IP:** `{ioc.ip_address}`\n"
                f"- **Port:** `{ioc.port}`\n"
                f"- **Resource:** `{ioc.target_resource}`\n"
                f"- **Process:** `{ioc.user_or_process}`\n"
                f"- **Status:** `{parsed.branch_1_evidence.evidence_validity}`"
            )

        with b2:
            st.markdown("#### Branch 2: Rule Verification")
            st.markdown(
                f"- **Rule ID:** `{parsed.branch_2_rule.evaluated_rule_id}`\n"
                f"- **Condition Met:** `{parsed.branch_2_rule.rule_condition_met}`\n"
                f"- **Confidence:** `{parsed.branch_2_rule.selection_confidence * 100:.1f}%`\n"
                f"- **Decision:** *{parsed.branch_2_rule.reasoning}*"
            )

        with b3:
            st.markdown("#### Branch 3: MITRE Mitigation")
            st.markdown(
                f"- **Mitigation ID:** `{parsed.branch_3_mitigation.primary_mitigation_id}`\n"
                f"- **Name:** `{parsed.branch_3_mitigation.mitigation_name}`\n"
                f"- **Actionable Controls:** *{parsed.branch_3_mitigation.actionable_controls}*"
            )

        st.subheader("🔗 Strict 4-Link Provenance Table")
        chain = parsed.provenance_chain
        table_md = f"""
| Link # | Provenance Stage | Grounded Value |
| :---: | :--- | :--- |
| **1** | **Input Log Event** | `{chain[0] if len(chain) > 0 else current_log}` |
| **2** | **Identified Vulnerability** | **{chain[1] if len(chain) > 1 else top_rule.get('target_vulnerability')}** |
| **3** | **Matched SIEM Rule** | `{chain[2] if len(chain) > 2 else top_rule.get('rule_id')}` *(Local Cosine Similarity: {top_rule.get('similarity_score', 0.0):.4f})* |
| **4** | **MITRE ATT&CK Mitigation** | **{chain[3] if len(chain) > 3 else parsed.branch_3_mitigation.primary_mitigation_id}** |
"""
        st.markdown(table_md, unsafe_allow_html=True)
        st.success("Triage Completed via Schema-Constrained, Corpus-Grounded Dual-RAG & Tree-of-Thought.")

        rule_tag = parsed.branch_2_rule.evaluated_rule_id.strip() or "SOC_TRIAGE"
        st.download_button(
            label="📄 Download Triage Audit Report (PDF)",
            data=run_data["pdf_bytes"],
            file_name=f"SIEM_Triage_Report_{rule_tag}.pdf",
            mime="application/pdf",
        )