"""
strength_checker.py
===================
Evaluates password strength against six security criteria and maps the
result to one of four human-readable strength levels.

Criteria (each contributes 1 point to the raw score):
    1. length_8   — password is at least  8 characters long
    2. length_12  — password is at least 12 characters long
    3. uppercase  — contains one or more uppercase letters (A–Z)
    4. lowercase  — contains one or more lowercase letters (a–z)
    5. numbers    — contains one or more digit characters (0–9)
    6. special    — contains one or more special/punctuation characters

Strength Level → Score Base:
    Weak        (0–2 criteria) → 20
    Medium      (3–4 criteria) → 50
    Strong      (5   criteria) → 80
    Very Strong (6   criteria) → 100
"""

import re
from typing import TypedDict

# ---------------------------------------------------------------------------
# Type definitions
# ---------------------------------------------------------------------------

class StrengthCriteria(TypedDict):
    """Boolean pass/fail for each individual strength criterion."""
    length_8:  bool
    length_12: bool
    uppercase: bool
    lowercase: bool
    numbers:   bool
    special:   bool


class StrengthResult(TypedDict):
    """Complete result returned by :func:`evaluate_strength`."""
    criteria:   StrengthCriteria
    level:      str   # "weak" | "medium" | "strong" | "very_strong"
    score_base: int   # 20 | 50 | 80 | 100


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Matches any character that is not a letter, digit, or whitespace
_SPECIAL_CHAR_RE = re.compile(r"[!@#$%^&*()\-_=+\[\]{}|;:'\",.<>?/\\`~]")

# Mapping from criteria count to (level, score_base)
_LEVEL_MAP: dict[int, tuple[str, int]] = {
    0: ("weak",        20),
    1: ("weak",        20),
    2: ("weak",        20),
    3: ("medium",      50),
    4: ("medium",      50),
    5: ("strong",      80),
    6: ("very_strong", 100),
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def evaluate_strength(password: str) -> StrengthResult:
    """
    Analyse the strength of the given password.

    Args:
        password: The plain-text password string to evaluate.
                  This function does not store or log the value.

    Returns:
        A :class:`StrengthResult` dictionary with three keys:
            - ``criteria``   — per-criterion pass/fail flags
            - ``level``      — strength level string
            - ``score_base`` — integer base score (20/50/80/100)
    """
    criteria: StrengthCriteria = {
        "length_8":  len(password) >= 8,
        "length_12": len(password) >= 12,
        "uppercase": bool(re.search(r"[A-Z]", password)),
        "lowercase": bool(re.search(r"[a-z]", password)),
        "numbers":   bool(re.search(r"\d",    password)),
        "special":   bool(_SPECIAL_CHAR_RE.search(password)),
    }

    met = sum(criteria.values())            # 0–6
    level, score_base = _LEVEL_MAP[met]

    return StrengthResult(criteria=criteria, level=level, score_base=score_base)
