#!/usr/bin/env bash
# Builds a single-file sharehost binary for the CURRENT platform, and
# produces the .tar.gz + .sha256 that install.sh expects to download.
#
# You need to run this once per platform you want to support (e.g. once on
# a Linux x86_64 machine, once on an Apple Silicon Mac, etc) — PyInstaller
# builds for whatever OS/arch it's actually running on, it can't cross-compile.
#
# Usage: ./build_release.sh
set -euo pipefail
cd "$(dirname "$0")"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
esac

echo "==> Installing build + runtime dependencies"
pip install --quiet --break-system-packages pyinstaller click httpx websockets pynacl 2>/dev/null \
  || pip install --quiet pyinstaller click httpx websockets pynacl

echo "==> Building binary for ${OS}/${ARCH}"
rm -rf build dist sharehost.spec
pyinstaller --onefile --name sharehost sharehost_cli.py

ARCHIVE="sharehost-${OS}-${ARCH}.tar.gz"
mkdir -p release

# Ship the systemd unit template alongside the binary — install.sh expects
# to find it in the same extracted directory.
cp ../systemd/sharehost-tunnel.service.template dist/

tar -czf "release/${ARCHIVE}" -C dist sharehost sharehost-tunnel.service.template

cd release
sha256sum "${ARCHIVE}" > "${ARCHIVE}.sha256"
cd ..

echo
echo "==> Done. Built:"
echo "    release/${ARCHIVE}"
echo "    release/${ARCHIVE}.sha256"
echo
echo "Next: upload both files as assets on a GitHub Release, then point"
echo "installer/install.sh's REPO_BASE at that release's download URL."
