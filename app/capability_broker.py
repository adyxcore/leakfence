from app.policy import decide_tool


def check_tool_proposal(
    user: dict,
    proposal: dict | None,
    security_check_ok: bool = True,
) -> dict | None:
    """Check a proposed action. This demo never performs a real export."""
    if proposal is None:
        return None

    return decide_tool(
        user=user,
        tool_proposal=proposal,
        security_check_ok=security_check_ok,
    )
