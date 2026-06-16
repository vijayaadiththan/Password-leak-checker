"""
password_checker.py
===================
Handles password hashing (SHA-256) and database leak detection.

Security Contract:
    - The raw password string is NEVER stored, logged, or passed beyond this module.
    - Only the hexadecimal SHA-256 digest is used for all comparisons.
    - Log statements are carefully crafted to omit any password or hash values.
"""

import hashlib
import logging

from . import database

# Logger — password values must NEVER appear in log output
logger = logging.getLogger(__name__)


def hash_password(password: str) -> str:
    """
    Compute the SHA-256 hash of a password.

    Args:
        password: The plain-text password string to hash.

    Returns:
        A lowercase hexadecimal string (64 characters) representing
        the SHA-256 digest of the UTF-8 encoded password.
    """
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def check_leak(password: str) -> bool:
    """
    Determine whether a password exists in the leaked-password database.

    The password is immediately hashed upon entry; only the hash is used
    for the database lookup. The plain-text password is never persisted,
    passed to another function, or included in any log message.

    Args:
        password: The plain-text password to check.

    Returns:
        True  — if the SHA-256 hash is found in the leak database.
        False — if the hash is not found.

    Raises:
        RuntimeError: If the underlying database query fails.
    """
    password_hash = hash_password(password)

    # Log only that a check was performed — never the password or its hash
    logger.info("Leak check performed [password and hash omitted]")

    return database.check_hash(password_hash)
