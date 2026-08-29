import json
import os
import stat
from pathlib import Path

from identity import CONFIG_DIR

DEFAULT_BACKEND_HTTP = "https://sharehost.indevs.in"
DEFAULT_BACKEND_WS = "wss://sharehost.indevs.in/ws/relay"

STATE_PATH = CONFIG_DIR / "state.json"  # tracks the currently running session, for `status`/`stop`


def backend_http() -> str:
    return os.environ.get("SHAREHOST_BACKEND_HTTP", DEFAULT_BACKEND_HTTP)


def backend_ws() -> str:
    return os.environ.get("SHAREHOST_BACKEND_WS", DEFAULT_BACKEND_WS)


def save_state(state: dict):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(state, indent=2))
    os.chmod(STATE_PATH, stat.S_IRUSR | stat.S_IWUSR)


def load_state() -> dict | None:
    if not STATE_PATH.exists():
        return None
    return json.loads(STATE_PATH.read_text())


def clear_state():
    if STATE_PATH.exists():
        STATE_PATH.unlink()
