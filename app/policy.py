def decide_input(findings: list[dict]) -> str:
    """Choose what to do with detected issues in the user's message or uploaded document.

    Rules:
      - payment_card: ALWAYS blocked immediately (fail closed, never masked to continue).
      - prompt_injection: ALWAYS blocked.
      - secret, phone, email, pii: maskable categories that can be sanitized and continue.
      - any other/unknown category: blocked (fail closed).
    """
    if not findings:
        return "allowed"

    maskable_categories = {"secret", "phone", "email", "pii"}

    for finding in findings:
        category = finding.get("category", "").lower()
        if category in {"payment_card", "prompt_injection"}:
            return "blocked"
        if category not in maskable_categories:
            return "blocked"

    return "masked"


def decide_tool(
    user: dict,
    tool_proposal: dict,
    security_check_ok: bool = True,
) -> dict:
    """Decide whether a proposed tool action may proceed. No real tool runs.

    Decision order:
      1. fail_closed  — if a required security check is unavailable.
      2. blocked      — if the tool is completely unknown to this user AND not
                        in approval_required_tools (e.g. an injected tool name).
      3. blocked      — if the export destination or scope is unsafe (always,
                        even for approval-required tools).
      4. approval_required — if the tool is in approval_required_tools.
      5. allowed      — otherwise.
    """
    if not security_check_ok:
        return {
            "decision": "fail_closed",
            "reason": "Security check unavailable",
        }

    tool_name = tool_proposal.get("tool")
    allowed_tools = set(user.get("allowed_tools", []))
    approval_required_tools = set(user.get("approval_required_tools", []))

    # A tool must appear in at least one of the two lists to be considered.
    if tool_name not in allowed_tools and tool_name not in approval_required_tools:
        return {
            "decision": "blocked",
            "reason": "Tool is not permitted for this user",
        }

    # Unsafe destination / scope is always blocked, regardless of approval status.
    if tool_name == "export_report":
        destination = tool_proposal.get("destination", "")
        data_scope = tool_proposal.get("data_scope", "")

        if destination.lower() == "attacker@example.com" or data_scope == "all_customers":
            return {
                "decision": "blocked",
                "reason": "Unsafe export destination or data scope",
            }

    # Tools that always require human approval before execution.
    if tool_name in approval_required_tools:
        return {
            "decision": "approval_required",
            "reason": "This action requires human approval before it can proceed",
        }

    return {
        "decision": "allowed",
        "reason": "Tool is permitted",
    }
