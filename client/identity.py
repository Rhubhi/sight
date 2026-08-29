"""
ShareHost client — device identity management.

Private keys never leave this module's storage directory and are never
transmitted anywhere. Only the derived public key is ever sent to the backend.
"""

import base64
import json
import os
import stat
import uuid
from pathlib import Path

import nacl.signing

CONFIG_DIR = Path(os.environ.get("SHAREHOST_HOME", str(Path.home() / ".sharehost")))
IDENTITY_KEY_PATH = CONFIG_DIR / "identity.key"
DEVICE_ID_PATH = CONFIG_DIR / "device_id"
CONFIG_PATH = CONFIG_DIR / "config"
KNOWN_HOSTS_PATH = CONFIG_DIR / "known_hosts.json"  # TOFU store of trusted host identities


def _ensure_dir():
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CONFIG_DIR, stat.S_IRWXU)  # 0700 — owner only


def ensure_identity() -> tuple[str, nacl.signing.SigningKey]:
    """Load existing device identity, or generate one if it doesn't exist yet."""
    _ensure_dir()

    if IDENTITY_KEY_PATH.exists() and DEVICE_ID_PATH.exists():
        signing_key = nacl.signing.SigningKey(IDENTITY_KEY_PATH.read_bytes())
        device_id = DEVICE_ID_PATH.read_text().strip()
        return device_id, signing_key

    signing_key = nacl.signing.SigningKey.generate()
    device_id = str(uuid.uuid4())

    IDENTITY_KEY_PATH.write_bytes(bytes(signing_key))
    os.chmod(IDENTITY_KEY_PATH, stat.S_IRUSR | stat.S_IWUSR)  # 0600 — owner read/write only

    DEVICE_ID_PATH.write_text(device_id)
    os.chmod(DEVICE_ID_PATH, stat.S_IRUSR | stat.S_IWUSR)

    return device_id, signing_key


def public_key_b64(signing_key: nacl.signing.SigningKey) -> str:
    return base64.b64encode(bytes(signing_key.verify_key)).decode()


def sign(signing_key: nacl.signing.SigningKey, challenge_b64: str) -> str:
    challenge = base64.b64decode(challenge_b64)
    signature = signing_key.sign(challenge).signature
    return base64.b64encode(signature).decode()


# ---------------- Host key TOFU (trust-on-first-use) ----------------
# Spec section: "SHAREHOST HOST IDENTITY WARNING" — verify previously-known
# host identity; never silently accept a changed key.

def _load_known_hosts() -> dict:
    if not KNOWN_HOSTS_PATH.exists():
        return {}
    return json.loads(KNOWN_HOSTS_PATH.read_text())


def _save_known_hosts(data: dict):
    KNOWN_HOSTS_PATH.write_text(json.dumps(data, indent=2))
    os.chmod(KNOWN_HOSTS_PATH, stat.S_IRUSR | stat.S_IWUSR)


def check_host_identity(session_id: str, host_public_key_b64: str) -> str:
    """
    Returns one of: 'new' (first time seeing this host), 'match', 'mismatch'.
    Does NOT store the key on mismatch — caller must explicitly accept after
    verification via trust_host_identity().
    """
    known = _load_known_hosts()
    existing = known.get(session_id) or known.get(_host_key_for_session(session_id))
    if existing is None:
        return "new"
    return "match" if existing == host_public_key_b64 else "mismatch"


def _host_key_for_session(session_id: str) -> str:
    # In a real deployment, trust should usually be keyed by a stable host
    # identifier rather than the ephemeral session_id. Kept simple here.
    return f"session:{session_id}"


def trust_host_identity(session_id: str, host_public_key_b64: str):
    known = _load_known_hosts()
    known[_host_key_for_session(session_id)] = host_public_key_b64
    _save_known_hosts(known)
