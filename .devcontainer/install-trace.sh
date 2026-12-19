#!/usr/bin/env bash
# Provision the runtime tracers for BinExplain's plain-language `binexplain trace` command.
#
# `trace` runs the target under BOTH strace (syscalls) and ltrace (library calls) and
# translates what it observed into layman sentences. strace ships in the devcontainer base
# image; ltrace does NOT, so we install it here.
#
# Honest-degrading (CLAUDE.md principle 6): if a tracer cannot be installed we print exactly
# what blocked it and carry on — `trace` degrades to whichever tracer IS present and says so.
# This script never fails the devcontainer build.
set -uo pipefail

echo "[trace] installing strace + ltrace ..."
sudo apt-get update -qq || echo "[trace] WARNING: apt-get update failed; trying install anyway." >&2
sudo apt-get install -y strace ltrace \
  || echo "[trace] WARNING: could not install one/both tracers via apt — 'binexplain trace' will degrade to whichever is present." >&2

for tool in strace ltrace; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "[trace] $tool OK: $("$tool" --version 2>&1 | head -1)"
  else
    echo "[trace] WARNING: $tool not on PATH after install — 'binexplain trace' will run without it." >&2
  fi
done

echo "[trace] done."
