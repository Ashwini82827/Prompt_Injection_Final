import hashlib
import hmac
import secrets
from typing import Tuple


def generate_api_key(prefix: str = "gw_live_") -> Tuple[str, str, str]:
    """
    Generate a high-entropy API key.
    Returns (plaintext_key_once, key_prefix, sha256_hash).
    Plaintext is returned ONLY at creation time and never stored.
    """
    secret = secrets.token_urlsafe(32)
    plaintext = f"{prefix}{secret}"
    key_prefix = plaintext[:14]
    key_hash = hash_api_key(plaintext)
    return plaintext, key_prefix, key_hash


def hash_api_key(plaintext_key: str) -> str:
    return hashlib.sha256((plaintext_key or "").encode("utf-8")).hexdigest()


def verify_api_key_hash(plaintext_key: str, stored_hash: str) -> bool:
    computed = hash_api_key(plaintext_key)
    return hmac.compare_digest(computed, stored_hash or "")
