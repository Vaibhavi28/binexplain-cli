#!/usr/bin/env bash
# devcontainer postCreateCommand: provision the recon toolchain.
#   1. install rizin (static release) so `rizin -v` / `rz-bin` work and engine
#      tests run instead of skipping;
#   2. install the package (editable) plus the dev + rzpipe deps the hot path uses.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/.." && pwd)"

bash "$here/install-rizin.sh"

echo "Installing Python deps (editable package + dev + rzpipe) ..."
python -m pip install --upgrade pip
# Phase 0 recon only needs rzpipe at runtime; capstone/pwntools belong to later
# phases and are installed via `pip install -e '.[analysis]'` when those land.
python -m pip install -e "$repo" rzpipe
python -m pip install pytest ruff

echo "post-create done."
