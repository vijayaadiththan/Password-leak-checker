"""
recommendations.py
==================
Rule-based security recommendation engine.

Generates a prioritised, deduplicated list of actionable advice based on:
    - Whether the password was found in the leak database (highest priority)
    - The evaluated strength level of the password

Output is capped at 6 items to keep the UI focused and readable.
"""

from __future__ import annotations

from typing import List

# ---------------------------------------------------------------------------
# Recommendation libraries (ordered by importance within each category)
# ---------------------------------------------------------------------------

_LEAK_RECS: List[str] = [
    "⚠️ Change this password immediately on every account where it is used.",
    "Never reuse a password that has appeared in a known data breach.",
    "Use a reputable password manager (e.g. Bitwarden, 1Password) to create and store unique passwords.",
    "Enable Multi-Factor Authentication (MFA) on all your accounts right away.",
    "Check haveibeenpwned.com to discover which of your accounts may have been compromised.",
    "Create a completely new, unique password — do not modify this one.",
]

_WEAK_RECS: List[str] = [
    "Increase your password length to at least 12 characters.",
    "Add a mix of uppercase and lowercase letters (e.g. 'My' instead of 'my').",
    "Include at least one digit (0–9) somewhere in the password.",
    "Add special characters such as !, @, #, $, %, ^, or & to greatly increase complexity.",
    "Avoid keyboard patterns like 'qwerty', '12345', or 'asdfgh'.",
    "Avoid using predictable words, your name, or common phrases.",
    "Try a passphrase — four or more random unrelated words strung together.",
]

_MEDIUM_RECS: List[str] = [
    "Extend your password to at least 12 characters for stronger security.",
    "Add special characters (!, @, #, $, etc.) to increase complexity.",
    "Avoid personal information such as birthdays, names, or favourite teams.",
    "Mix uppercase and lowercase letters throughout — not just at the start.",
    "Consider using a password manager to generate truly random, longer passwords.",
]

_STRONG_RECS: List[str] = [
    "Consider extending your password to 16 or more characters for maximum security.",
    "Ensure this password is unique and not reused on any other account.",
    "Enable Multi-Factor Authentication (MFA) wherever possible.",
    "Use a password manager to store and manage all your unique passwords securely.",
]

_VERY_STRONG_RECS: List[str] = [
    "Excellent password strength! Enable MFA for an additional security layer.",
    "Store this password securely using a trusted password manager.",
    "Never share this password with anyone, including support staff.",
    "Rotate this password periodically (every 6–12 months) as a best practice.",
]

_GENERAL_RECS: List[str] = [
    "Use a unique password for every account you own.",
    "Enable two-factor authentication (2FA) wherever it is available.",
    "Regularly review your accounts for any signs of unauthorised access.",
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_recommendations(strength_level: str, is_leaked: bool) -> List[str]:
    """
    Build a prioritised list of security recommendations.

    Args:
        strength_level: One of ``"weak"``, ``"medium"``, ``"strong"``,
                        or ``"very_strong"`` as returned by
                        :func:`strength_checker.evaluate_strength`.
        is_leaked:      ``True`` if the password was found in the leak database.

    Returns:
        A deduplicated list of recommendation strings, ordered from most
        critical to least critical. The list contains at most 6 items.
    """
    recommendations: List[str] = []

    # Leaked passwords receive the highest-priority warnings first
    if is_leaked:
        recommendations.extend(_LEAK_RECS[:4])

    # Append strength-specific recommendations
    _strength_map: dict[str, List[str]] = {
        "weak":        _WEAK_RECS[:4],
        "medium":      _MEDIUM_RECS[:3],
        "strong":      _STRONG_RECS[:2],
        "very_strong": _VERY_STRONG_RECS[:2],
    }
    recommendations.extend(_strength_map.get(strength_level, _GENERAL_RECS))

    # Deduplicate while preserving insertion order
    seen: set[str] = set()
    unique: List[str] = []
    for rec in recommendations:
        if rec not in seen:
            seen.add(rec)
            unique.append(rec)

    return unique[:6]  # UI cap
