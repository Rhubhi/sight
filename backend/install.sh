#!/usr/bin/env bash
# ShareHost installer
# Usage: curl -fsSL https://sharehost.indevs.in/install.sh | bash
#
# Downloads a prebuilt binary from this same backend's /releases endpoint
# (see backend/releases/ and client/build_release.sh). If no binary exists
# yet for this OS/arch, falls back to installing from source via pip.
set -euo pipefail

REPO_BASE="${SHAREHOST_REPO_BASE:-https://sharehost.indevs.in/releases}"
INSTALL_DIR="${SHAREHOST_INSTALL_DIR:-$HOME/.local/share/sharehost}"
SHAREHOST_HOME="${SHAREHOST_HOME:-$HOME/.sharehost}"

# Running as root (the normal case on a fresh VPS) gets a system-wide bin
# dir that's already on PATH for every shell — no "add this to your PATH"
# follow-up step needed. Non-root installs stay user-local as before.
if [ "$(id -u)" = "0" ]; then
  BIN_DIR="${SHAREHOST_BIN_DIR:-/usr/local/bin}"
else
  BIN_DIR="${SHAREHOST_BIN_DIR:-$HOME/.local/bin}"
fi

log()  { printf '\033[1;36m==>\033[0m %s\n' "$1"; }
warn() { printf '\033[1;33mNote:\033[0m %s\n' "$1"; }
fail() { printf '\033[1;31mERROR:\033[0m %s\n' "$1" >&2; exit 1; }

# 1. Detect OS and architecture.
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) fail "unsupported architecture: $ARCH" ;;
esac
case "$OS" in
  linux|darwin) ;;
  *) fail "unsupported OS: $OS" ;;
esac
log "Detected platform: ${OS}/${ARCH}"

# Detect whether this is an AWS EC2 instance. Amazon Linux images generally
# don't enforce PEP 668 (the "externally-managed-environment" restriction
# that Debian/Ubuntu apply to system pip), so on AWS we skip
# --break-system-packages — passing it to a pip build that doesn't recognize
# the flag at all would itself cause an error. This is a heuristic, not a
# guarantee: it checks the DMI system vendor string, which EC2 sets to
# "Amazon EC2" on all standard instance types, and requires no network call
# or root privileges.
IS_AWS=false
if [ -r /sys/class/dmi/id/sys_vendor ] && grep -qi "amazon" /sys/class/dmi/id/sys_vendor 2>/dev/null; then
  IS_AWS=true
  log "Detected AWS EC2 instance."
fi

mkdir -p "$INSTALL_DIR" "$BIN_DIR"
ARCHIVE="sharehost-${OS}-${ARCH}.tar.gz"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 2. Try to download a prebuilt binary for this exact OS/arch first.
BINARY_AVAILABLE=false
if curl -fsSL "${REPO_BASE}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}" 2>/dev/null; then
  if curl -fsSL "${REPO_BASE}/${ARCHIVE}.sha256" -o "${TMP_DIR}/${ARCHIVE}.sha256" 2>/dev/null; then
    BINARY_AVAILABLE=true
  fi
fi

if [ "$BINARY_AVAILABLE" = true ]; then
  log "Downloading ${ARCHIVE}..."

  # 3. Verify the downloaded release (checksum; a real release should also
  #    verify a detached signature against a pinned ShareHost release key).
  log "Verifying checksum..."
  ( cd "$TMP_DIR" && sha256sum -c "${ARCHIVE}.sha256" ) \
    || fail "checksum verification failed — aborting install"

  # 4. Install the client.
  log "Installing to ${INSTALL_DIR}..."
  tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$INSTALL_DIR"
  ln -sf "${INSTALL_DIR}/sharehost" "${BIN_DIR}/sharehost"
  chmod +x "${INSTALL_DIR}/sharehost"

else
  # No prebuilt binary for this OS/arch (yet) — fall back to installing
  # from source with pip. Requires python3 + pip.
  warn "No prebuilt binary available for ${OS}/${ARCH} — installing from source via pip instead."
  command -v python3 >/dev/null 2>&1 || fail "python3 is required for the source-install fallback"
  command -v pip3 >/dev/null 2>&1 || command -v pip >/dev/null 2>&1 \
    || fail "pip is required for the source-install fallback"
  PIP_CMD="$(command -v pip3 || command -v pip)"

  curl -fsSL "${REPO_BASE}/sharehost-client-src.tar.gz" -o "${TMP_DIR}/sharehost-client-src.tar.gz" \
    || fail "could not download source package from ${REPO_BASE}"

  PIP_FLAGS=(--user)
  if [ "$IS_AWS" = false ]; then
    # Debian/Ubuntu (and most non-AWS distros with a recent pip) require
    # this flag to install outside a virtualenv; AWS images typically don't
    # need or support it.
    PIP_FLAGS+=(--break-system-packages)
  fi

  log "Installing via: ${PIP_CMD} install ${PIP_FLAGS[*]} <source package>"
  "$PIP_CMD" install "${PIP_FLAGS[@]}" "${TMP_DIR}/sharehost-client-src.tar.gz" \
    || fail "pip install failed"

  PY_USER_BIN="$(python3 -m site --user-base 2>/dev/null)/bin"
  if [ -x "${PY_USER_BIN}/sharehost" ]; then
    ln -sf "${PY_USER_BIN}/sharehost" "${BIN_DIR}/sharehost"
  fi
  # The systemd template still needs to exist alongside the install for step 5.
  curl -fsSL "${REPO_BASE}/sharehost-tunnel.service.template" \
    -o "${INSTALL_DIR}/sharehost-tunnel.service.template" 2>/dev/null || true
fi

if ! echo "$PATH" | tr ':' '\n' | grep -qx "$BIN_DIR"; then
  # Auto-fix instead of just warning — append to whichever shell rc file
  # actually exists, so `sharehost` works after the next login without the
  # user having to do anything extra.
  for rc in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.zshrc"; do
    if [ -f "$rc" ] && ! grep -q "SHAREHOST_PATH_ADDED" "$rc" 2>/dev/null; then
      {
        echo ""
        echo "# Added by ShareHost installer (SHAREHOST_PATH_ADDED)"
        echo "export PATH=\"${BIN_DIR}:\$PATH\""
      } >> "$rc"
    fi
  done
  export PATH="${BIN_DIR}:$PATH"
  warn "added ${BIN_DIR} to PATH in your shell rc file(s) — restart your shell, or run: export PATH=\"${BIN_DIR}:\$PATH\""
fi

# 5. Install its systemd service.
# A system-wide unit is used instead of a --user unit whenever there's no
# active user D-Bus session (XDG_RUNTIME_DIR/DBUS_SESSION_BUS_ADDRESS unset)
# — which is the normal case for a fresh non-interactive SSH login, and
# always the case when running as root on a VPS. systemctl --user simply
# fails with a confusing "Failed to connect to bus" error in that situation.
if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1 \
   && [ -f "${INSTALL_DIR}/sharehost-tunnel.service.template" ]; then

  HAS_USER_BUS=false
  if [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
    HAS_USER_BUS=true
  fi

  if [ "$(id -u)" = "0" ] || [ "$HAS_USER_BUS" = false ]; then
    if [ "$(id -u)" = "0" ]; then
      log "Installing systemd system service..."
      sed \
        -e "s|__SHAREHOST_BIN__|${BIN_DIR}/sharehost|g" \
        -e "s|%h/.sharehost|${SHAREHOST_HOME}|g" \
        -e "/^\[Install\]/,/^WantedBy=/ s|WantedBy=default.target|WantedBy=multi-user.target|" \
        "${INSTALL_DIR}/sharehost-tunnel.service.template" \
        > /etc/systemd/system/sharehost-tunnel.service.disabled
      systemctl daemon-reload || true
      log "System service installed (enable it once you run: sharehost tunnel <port>)."
    else
      warn "no active user D-Bus session detected — skipping systemd setup. Run 'sharehost tunnel <port>' directly, or re-run this installer as root, or inside a full login session, to get systemd persistence."
    fi
  else
    log "Installing systemd user service..."
    mkdir -p "$HOME/.config/systemd/user"
    sed \
      -e "s|__SHAREHOST_BIN__|${BIN_DIR}/sharehost|g" \
      "${INSTALL_DIR}/sharehost-tunnel.service.template" \
      > "$HOME/.config/systemd/user/sharehost-tunnel.service.disabled"
    systemctl --user daemon-reload || true
  fi
  # Left disabled/templated until the user actually starts a tunnel with a
  # concrete port — `sharehost tunnel <port>` fills in __PORT__ and enables it.
fi

# 6. Enable/start the service — deferred until a tunnel/session is created,
#    since there's nothing to run yet immediately after install.

# 7. Register the device with the backend + 8. Generate a device identity
#    keypair if one does not already exist. Both happen on first run of any
#    sharehost command (see client/identity.py: ensure_identity()), not here,
#    so no long-lived secrets are ever embedded in this installer script.
mkdir -p "$SHAREHOST_HOME"
chmod 700 "$SHAREHOST_HOME"

log "ShareHost installed."
echo
echo "ShareHost Setup Complete"
echo
echo "What do you want to do?"
echo
echo "  sharehost host           # start hosting a terminal session"
echo "  sharehost connect <id>   # connect to someone else's session"
echo "  sharehost tunnel <port>  # expose a local port"
