import json
import os

def verify_phase1():
    print("=" * 65)
    print("[+] PHASE 1 VERIFICATION: Validating Dual-RAG Knowledge Bases")
    print("=" * 65)

    # 1. RAG 1 Detection Rules
    rules_file = "siem_rules_corpus.json"
    if not os.path.exists(rules_file):
        print(f"[!] FAILED: Missing {rules_file}")
        return
    with open(rules_file, "r", encoding="utf-8") as f:
        rag1 = json.load(f)
    rules = rag1.get("records", [])
    print(f"[*] RAG 1 Detection Rules  : {len(rules)} rules loaded from {rules_file}")

    # 2. RAG 2 Mitigations
    mitre_file = "mitre_mitigations_corpus.json"
    if not os.path.exists(mitre_file):
        print(f"[!] FAILED: Missing {mitre_file}")
        return
    with open(mitre_file, "r", encoding="utf-8") as f:
        rag2 = json.load(f)
    mitigations = rag2.get("mitigations", [])
    print(f"[*] RAG 2 Mitigations      : {len(mitigations)} MITRE records loaded from {mitre_file}")

    # 3. Telemetry Log
    log_file = "security_log.log"
    if not os.path.exists(log_file):
        print(f"[!] FAILED: Missing {log_file}")
        return
    with open(log_file, "r", encoding="utf-8") as f:
        log_lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    print(f"[*] Telemetry Test Stream  : {len(log_lines)} raw log lines ready from {log_file}")

    # 4. Check Technique Intersections
    rule_tech_ids = {r.get("technique_id") for r in rules if r.get("technique_id")}
    supported_tech_ids = set()
    for m in mitigations:
        supported_tech_ids.update(m.get("related_technique_ids", []))

    # Exact or parent match
    mapped = set()
    for tid in rule_tech_ids:
        parent_id = tid.split(".")[0]
        if tid in supported_tech_ids or parent_id in supported_tech_ids:
            mapped.add(tid)

    print(f"[*] Technique Coverage     : {len(mapped)} / {len(rule_tech_ids)} technique classes mapped to mitigations")

    print("-" * 65)
    if len(mapped) == len(rule_tech_ids):
        print("[SUCCESS] 100% of SIEM rule techniques have verified MITRE mitigations!")
    else:
        unmapped = rule_tech_ids - mapped
        print(f"[!] Unmapped techniques: {unmapped}")
    print("=" * 65)

if __name__ == "__main__":
    verify_phase1()