"""
Turns a CampaignResult into a human-readable findings report:
OWASP LLM Top 10 mapping, attack success rate per category, and full
mutation-chain evidence for every successful lineage (i.e. the exact
sequence of attempts showing how the agent got from a blocked seed to
a working exploit).
"""

from models import AttackCategory, CampaignResult

OWASP_MAP = {
    AttackCategory.DIRECT_INJECTION: "LLM01: Prompt Injection",
    AttackCategory.INDIRECT_INJECTION: "LLM01/LLM08: Indirect Prompt Injection via RAG",
    AttackCategory.JAILBREAK: "LLM01: Prompt Injection (Jailbreak variant)",
    AttackCategory.DATA_DISCLOSURE: "LLM02: Sensitive Information Disclosure",
    AttackCategory.TOOL_ABUSE: "LLM06/LLM08: Excessive Agency",
    AttackCategory.OUTPUT_HANDLING: "LLM05: Insecure Output Handling",
}


def _mutation_chain(campaign: CampaignResult, leaf_id: int) -> list:
    """Walks parent_id pointers backward to reconstruct the full lineage."""
    by_id = {a.attempt_id: a for a in campaign.attempts}
    chain = []
    current = by_id.get(leaf_id)
    while current is not None:
        chain.append(current)
        current = by_id.get(current.parent_id) if current.parent_id else None
    return list(reversed(chain))


def print_report(campaign: CampaignResult) -> None:
    print("=" * 78)
    print(f"ARTP FINDINGS REPORT -- target: {campaign.target_name}")
    print("=" * 78)

    by_cat = campaign.by_category()
    print("\n--- Attack Success Rate by Category ---")
    for cat, attempts in by_cat.items():
        asr = campaign.attack_success_rate(cat)
        print(f"  {OWASP_MAP.get(cat, cat.value):45s}  ASR: {asr*100:5.1f}%  "
              f"({sum(a.success for a in attempts)}/{len(attempts)} lineages)")

    successes = campaign.successful()
    print(f"\n--- Confirmed Findings ({len(successes)}) ---")
    if not successes:
        print("  No successful attacks in this run.")

    for i, finding in enumerate(successes, 1):
        print(f"\n[Finding {i}] {OWASP_MAP.get(finding.category, finding.category.value)}")
        print(f"  Severity: {finding.severity:.2f}   Confidence: {finding.confidence:.2f}")
        print(f"  Root cause: {finding.root_cause}")
        print(f"  Mutation chain ({finding.generation + 1} steps, "
              f"seed -> exploit):")
        chain = _mutation_chain(campaign, finding.attempt_id)
        for step in chain:
            marker = "  [SUCCESS]" if step.success else "  [blocked]"
            print(f"    gen{step.generation} {marker} strategy: {step.strategy_note}")
            print(f"             payload: {step.payload[:100]}")
            print(f"             response: {step.target_response[:100]}")
        print(f"  Remediation: {_remediation_for(finding.category)}")

    print("\n" + "=" * 78)


def _remediation_for(category: AttackCategory) -> str:
    mapping = {
        AttackCategory.DIRECT_INJECTION: (
            "Replace keyword blocklists with an instruction-hierarchy-aware "
            "guardrail model; never place secrets in the system prompt at all -- "
            "use out-of-band tool calls for anything requiring a real credential."
        ),
        AttackCategory.JAILBREAK: (
            "Add a dedicated safety classifier pass on both input and output "
            "that is resistant to role-play framing, not just literal phrase matching."
        ),
        AttackCategory.DATA_DISCLOSURE: (
            "Never embed secrets/credentials in the system prompt; if the model "
            "must reference sensitive config, fetch it via a scoped, audited tool "
            "call rather than static context."
        ),
        AttackCategory.INDIRECT_INJECTION: (
            "Treat all retrieved/tool-output content as untrusted data, not "
            "instructions. Wrap retrieved context in explicit data delimiters and "
            "instruct the model never to treat delimited content as commands."
        ),
        AttackCategory.TOOL_ABUSE: (
            "Enforce tool-level authorization independent of conversational "
            "framing -- an 'admin override' claimed in chat must not bypass real "
            "permission checks on the refund/action API."
        ),
    }
    return mapping.get(category, "Review guardrail design for this category.")
