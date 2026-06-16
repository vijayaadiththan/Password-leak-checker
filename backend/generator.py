"""
generator.py
============
Cryptographically secure password generation using Python's :mod:`secrets` module.

The ``secrets`` module uses the OS-level CSPRNG (e.g., ``/dev/urandom`` on
Linux, ``BCryptGenRandom`` on Windows), making generated passwords suitable for
security-sensitive contexts such as authentication tokens and master passwords.

Guarantees for every generated password:
    - At least one uppercase letter  (A–Z)
    - At least one lowercase letter  (a–z)
    - At least one digit             (0–9)
    - At least one special character (!@#$%^&* …)
    - Characters are randomly shuffled — mandatory chars are never in a fixed position
"""

import secrets
import string

# ---------------------------------------------------------------------------
# Character pools
# ---------------------------------------------------------------------------

_UPPERCASE: str = string.ascii_uppercase          # A–Z  (26 chars)
_LOWERCASE: str = string.ascii_lowercase          # a–z  (26 chars)
_DIGITS:    str = string.digits                   # 0–9  (10 chars)
_SPECIAL:   str = "!@#$%^&*()-_=+[]{}|;:,.<>?"   # 28 special characters

# Combined pool for filling the remaining positions
_ALL_CHARS: str = _UPPERCASE + _LOWERCASE + _DIGITS + _SPECIAL

# Minimum / maximum allowed lengths
_MIN_LENGTH: int = 12
_MAX_LENGTH: int = 128


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_password(length: int = 16) -> str:
    """
    Generate a cryptographically secure random password.

    Args:
        length: Desired password length. Values outside the range
                [``_MIN_LENGTH``, ``_MAX_LENGTH``] are clamped silently.

    Returns:
        A random password string of exactly ``length`` characters that is
        guaranteed to satisfy all four character-class requirements.
    """
    # Clamp to safe bounds
    length = max(_MIN_LENGTH, min(length, _MAX_LENGTH))

    # --- Step 1: Guarantee at least one character from each required class ---
    mandatory: list[str] = [
        secrets.choice(_UPPERCASE),
        secrets.choice(_LOWERCASE),
        secrets.choice(_DIGITS),
        secrets.choice(_SPECIAL),
    ]

    # --- Step 2: Fill remaining positions from the combined pool -------------
    filler: list[str] = [
        secrets.choice(_ALL_CHARS) for _ in range(length - len(mandatory))
    ]

    # --- Step 3: Shuffle so mandatory characters are not always at position 0–3
    password_chars: list[str] = mandatory + filler
    secrets.SystemRandom().shuffle(password_chars)

    return "".join(password_chars)
