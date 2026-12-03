"""Shannon entropy and redaction helpers for unknown secret detection."""

from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def looks_like_placeholder(value: str) -> bool:
    """Filter obvious template/example placeholders to keep false positives low."""
    lowered = value.strip().lower()
    if not lowered:
        return True
    markers = (
        "your_",
        "your-",
        "replace_me",
        "changeme",
        "change_me",
        "example",
        "placeholder",
        "dummy",
        "sample",
        "test_key",
        "fake",
        "<",
        ">",
        "xxx",
        "todo",
    )
    if any(marker in lowered for marker in markers):
        return True
    if lowered.startswith(("http://localhost", "https://localhost", "postgresql://postgres:postgres@")):
        return True
    if set(lowered) <= {"x", "*", ".", "-", "_"}:
        return True
    return False


def is_high_entropy_secret(value: str, min_length: int = 20, threshold: float = 3.8) -> bool:
    """Return True when a token has sufficient length, character variety, and entropy."""
    token = value.strip()
    if len(token) < min_length or looks_like_placeholder(token):
        return False
    if any(ch.isspace() for ch in token):
        return False
    # Paths, URLs without credentials, and hex hashes without context should not trigger blindly.
    if token.startswith(("/", "./", "../")):
        return False
    if "://" in token and "@" not in token:
        return False
    has_digit = any(ch.isdigit() for ch in token)
    has_alpha = any(ch.isalpha() for ch in token)
    if not (has_digit and has_alpha):
        return False
    return shannon_entropy(token) >= threshold


def mask_secret(value: str, keep: int = 4) -> str:
    """Redact middle characters of a secret before printing to logs or terminal."""
    text = value.strip()
    if len(text) <= keep * 2:
        return "*" * len(text)
    return f"{text[:keep]}...{text[-keep:]}"
