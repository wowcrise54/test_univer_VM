def contains_literal(value: str) -> str:
    """Bound PostgreSQL ILIKE pattern with literal user input."""
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"
