"""
ShareHost — authentication.

Two distinct layers, intentionally kept separate (per spec section 6):
  1. Device identity auth: ed25519 public/private keypair, challenge-response.
     Private key never leaves the device. Backend only ever sees + stores the
     public key.
  2. Session credentials: short-lived, high-entropy tokens issued once a
     device has proven identity and been authorized for a given session.
     The session_id itself is just a routing/display identifier and must
     NEVER be treated as a secret/credential on its own.
"""

import base64
import hashlib
import hmac
import secrets
import time

import nacl.signing
import nacl.exceptions

CHALLENGE_TTL_SECONDS = 60
SESSION_CREDENTIAL_TTL_SECONDS = 12 * 3600  # short-lived; refreshed while session is active

# In-memory challenge store: device_id -> (challenge_bytes, expires_at)
# A production deployment should back this with Redis or similar for multi-node.
_challenges: dict[str, tuple[bytes, float]] = {}


def issue_challenge(device_id: str) -> str:
    challenge = secrets.token_bytes(32)
    _challenges[device_id] = (challenge, time.time() + CHALLENGE_TTL_SECONDS)
    return base64.b64encode(challenge).decode()


def verify_challenge_response(device_id: str, public_key_b64: str, signature_b64: str) -> bool:
    entry = _challenges.get(device_id)
    if not entry:
        return False
    challenge, expires_at = entry
    if time.time() > expires_at:
        del _challenges[device_id]
        return False

    try:
        verify_key = nacl.signing.VerifyKey(base64.b64decode(public_key_b64))
        verify_key.verify(challenge, base64.b64decode(signature_b64))
    except (nacl.exceptions.BadSignatureError, ValueError, TypeError):
        return False

    # Challenge is single-use.
    del _challenges[device_id]
    return True


def generate_session_credential() -> tuple[str, str]:
    """Returns (plaintext_credential, hash_to_store)."""
    credential = secrets.token_urlsafe(32)
    return credential, hash_credential(credential)


def hash_credential(credential: str) -> str:
    return hashlib.sha256(credential.encode()).hexdigest()


def verify_credential(credential: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_credential(credential), stored_hash)


def generate_session_id() -> str:
    """High-entropy, non-sequential session identifier for routing/display only."""
    # 16 URL-safe chars ~ 96 bits of entropy, matches the style shown in the spec.
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(16))
