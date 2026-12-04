"""
Cryptographic password hashing and session token helpers.
Uses Python stdlib scrypt with per-password random salts and constant-time comparisons.
"""

import base64
import hashlib
import hmac
import os
import secrets

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
MIN_PASSWORD_LENGTH = 10

IS_PRODUCTION = (
    os.getenv("ENVIRONMENT", "").strip().lower() == "production"
    or os.getenv("RENDER", "").strip().lower() in ("1", "true", "yes")
    or os.getenv("VERCEL", "").strip().lower() in ("1", "true", "yes")
)

SESSION_COOKIE_NAME = os.getenv("AUTH_COOKIE_NAME", "nexusguard_session")
SESSION_TTL_MINUTES = int(os.getenv("AUTH_SESSION_TTL_MINUTES", "480"))

_raw_cookie_secure = os.getenv("AUTH_COOKIE_SECURE", "").strip().lower()
COOKIE_SECURE = (
    _raw_cookie_secure == "true" if _raw_cookie_secure in ("true", "false") else IS_PRODUCTION
)

_default_samesite = "none" if IS_PRODUCTION else "lax"
COOKIE_SAMESITE = os.getenv("AUTH_COOKIE_SAMESITE", _default_samesite).strip().lower()
if COOKIE_SAMESITE not in ("lax", "strict", "none"):
    COOKIE_SAMESITE = _default_samesite
if COOKIE_SAMESITE == "none" and IS_PRODUCTION:
    COOKIE_SECURE = True

SESSION_SECRET = (os.getenv("AUTH_SESSION_SECRET") or os.getenv("SECRET_KEY") or "").strip()


def hash_password(password: str) -> str:
    """Hash a plaintext password using scrypt with a fresh 16-byte random salt."""
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    digest_b64 = base64.b64encode(digest).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${digest_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    try:
        scheme, n_str, r_str, p_str, salt_b64, expected_b64 = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(expected_b64.encode("ascii"))
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


# Dummy hash evaluated when an unknown email is supplied to equalize timing
DUMMY_PASSWORD_HASH = hash_password("nexusguard-constant-time-dummy-secret")


def generate_session_token() -> str:
    """Generate a high-entropy opaque session token."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Compute HMAC-SHA256 (when AUTH_SESSION_SECRET/SECRET_KEY is set) or SHA-256 hex digest."""
    if SESSION_SECRET:
        return hmac.new(
            SESSION_SECRET.encode("utf-8"),
            raw_token.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
