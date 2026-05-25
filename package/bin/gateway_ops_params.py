"""List-parameter validation for gateway_ops REST (no Splunk imports)."""


def validate_list_params(action: str, account: str) -> None:
    """Raise ValueError if action/account are not acceptable for GET list."""
    act = (action or "").strip()
    acct = (account or "").strip()
    if act not in ("health", "conversations") or not acct:
        raise ValueError("action must be health|conversations and account is required")
