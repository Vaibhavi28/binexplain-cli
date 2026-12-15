#!/usr/bin/env bash
# Reproducibly install the Ghidra headless decompiler for BinExplain's `explain` backend.
#
# `explain` sources real pseudocode from, in quality order: rz-ghidra's `pdg`, rizin's
# built-in `pdc`, then a full Ghidra distribution driven headless (core/engines/ghidra.py).
# The static rizin release we ship ships NEITHER `pdg` NOR `pdc`, so Ghidra headless is the
# backend that makes `explain` render its annotated-pseudocode mode instead of the degraded
# plain-language fallback. We never write a decompiler (CLAUDE.md principle 1) — we wrap one.
#
# We install the official public release zip from NationalSecurityAgency/ghidra, verified
# against the SHA-256 the release publishes, into /opt/ghidra and symlink analyzeHeadless
# onto PATH. core/engines/ghidra.py also honours $GHIDRA_INSTALL_DIR (set in
# devcontainer.json), so either discovery route works.
#
# Ghidra needs a JDK to launch; 12.2 requires JDK 21+ and in practice rejects 21 as too old
# (it wants a current LTS — 25 here), which the devcontainer `java` feature provides. This
# script does not install Java; it only reports what it finds so a missing/too-old JDK is
# visible at provision time rather than at first `explain`.
set -euo pipefail

GHIDRA_VERSION="${GHIDRA_VERSION:-12.2}"
GHIDRA_BUILD_DATE="${GHIDRA_BUILD_DATE:-20261016}"
GHIDRA_SHA256="${GHIDRA_SHA256:-2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67}"
PREFIX="/opt/ghidra"
INSTALL_DIR="$PREFIX/ghidra_${GHIDRA_VERSION}_PUBLIC"

if [ -x "$INSTALL_DIR/support/analyzeHeadless" ]; then
  echo "Ghidra already installed at $INSTALL_DIR"
  exit 0
fi

TAG="Ghidra_${GHIDRA_VERSION}_build"
ZIP="ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD_DATE}.zip"
URL="https://github.com/NationalSecurityAgency/ghidra/releases/download/${TAG}/${ZIP}"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ${URL} ..."
curl -fsSL -o "$tmp/ghidra.zip" "$URL"

echo "Verifying SHA-256 ..."
echo "${GHIDRA_SHA256}  $tmp/ghidra.zip" | sha256sum -c -

echo "Extracting to ${PREFIX} ..."
sudo mkdir -p "$PREFIX"
sudo unzip -q "$tmp/ghidra.zip" -d "$PREFIX"

if [ ! -x "$INSTALL_DIR/support/analyzeHeadless" ]; then
  echo "ERROR: analyzeHeadless not found under $INSTALL_DIR after extract." >&2
  exit 1
fi

echo "Symlinking analyzeHeadless onto PATH (/usr/local/bin) ..."
sudo ln -sf "$INSTALL_DIR/support/analyzeHeadless" /usr/local/bin/analyzeHeadless

hash -r || true
if command -v java >/dev/null 2>&1; then
  echo "JDK on PATH: $(java -version 2>&1 | head -1)"
else
  echo "WARNING: no 'java' on PATH — Ghidra headless will not launch until a JDK 25+ is installed." >&2
fi

echo "Ghidra install OK: $INSTALL_DIR"
