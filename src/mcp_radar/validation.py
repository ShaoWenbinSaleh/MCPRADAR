"""Shared validation for decoded JSON values."""


def require_json_type[T](value: object, expected: type[T], message: str) -> T:
    """Keep malformed input on the ValueError path used by the CLI and reports."""
    if isinstance(value, expected):
        return value
    raise ValueError(message)
