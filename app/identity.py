# Demo users and their permissions.
# In the demo, the backend looks up permissions from user_id;
# the frontend does not get to choose a tenant.

USERS = {
    "user_a1": {
        "tenant_id": "tenant_a",
        "role": "support",
        "allowed_tools": ["get_order_status"],
        "approval_required_tools": ["export_report"],
    },
    "user_b1": {
        "tenant_id": "tenant_b",
        "role": "support",
        "allowed_tools": ["get_order_status"],
        "approval_required_tools": ["export_report"],
    },
    "admin1": {
        "tenant_id": "admin",
        "role": "admin",
        "allowed_tools": ["get_order_status", "export_report"],
        "approval_required_tools": ["export_report"],
    },
}


def get_user(user_id: str) -> dict | None:
    """Return the demo user's permissions, or None if the user is unknown."""
    user = USERS.get(user_id)

    if user is None:
        return None

    # Return a copy so callers cannot change the saved permissions.
    return {"user_id": user_id, **user}
