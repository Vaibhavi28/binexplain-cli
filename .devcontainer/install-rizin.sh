#!/usr/bin/env bash
# Reproducibly install rizin for the BinExplain recon engine.
#
# rizin is NOT in the Ubuntu 24.04 (noble) apt repositories, so we install the
# official static x86_64 release tarball from rizinorg/rizin. The static build is
# self-contained (no shared-lib dependencies), which makes it reproducible across
# rebuilds. Binaries land in /opt/rizin and are symlinked onto PATH.
#
# Verifies `rizin -v` succeeds before exiting non-zero on failure.
set -euo pipefail

RIZIN_VERSION="${RIZIN_VERSION:-0.9.1}"
ARCH="$(uname -m)"
PREFIX="/opt/rizin"

if command -v rizin >/dev/null 2>&1; then
  echo "rizin already on PATH: $(rizin -v | head -1)"
  exit 0
fi

if [ "$ARCH" != "x86_64" ]; then
  echo "ERROR: this installer only handles x86_64; got '$ARCH'." >&2
  echo "Build rizin from source or fetch the matching release for your arch." >&2
  exit 1
fi

TARBALL="rizin-v${RIZIN_VERSION}-static-x86_64.tar.xz"
URL="https://github.com/rizinorg/rizin/releases/download/v${RIZIN_VERSION}/${TARBALL}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ${URL} ..."
curl -fsSL -o "$tmp/rizin.tar.xz" "$URL"

echo "Extracting to ${PREFIX} ..."
sudo mkdir -p "$PREFIX"
sudo tar xJf "$tmp/rizin.tar.xz" -C "$PREFIX"

echo "Symlinking tools onto PATH (/usr/local/bin) ..."
for b in rizin rz-bin rz-asm rz-find rz-hash rz-ax rz-gg rz-run rz-diff rz-sign rz-ar; do
  if [ -x "$PREFIX/bin/$b" ]; then
    sudo ln -sf "$PREFIX/bin/$b" "/usr/local/bin/$b"
  fi
done

hash -r || true
echo "Verifying rizin -v ..."
rizin -v | head -2
echo "rizin install OK."
