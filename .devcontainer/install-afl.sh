#!/usr/bin/env bash
# Provision the AFL++ fuzzing engine for BinExplain's discovery phase (`binexplain fuzz`).
#
# Two tiers, so a devcontainer build NEVER fails on the fuzzer:
#   1. REQUIRED — the AFL++ apt package (afl-fuzz, afl-cc, afl-showmap). This alone gives
#      black-box (-n) fuzzing of any source-less binary, plus afl-cc instrumentation.
#   2. BEST-EFFORT — build QEMU mode (afl-qemu-trace) from the AFL++ source tree. This is
#      what makes source-less fuzzing coverage-GUIDED (fast, reliable) instead of blind.
#      The apt package omits it, so we compile it. If that fails (network/compile limits),
#      we print exactly what blocked it and carry on with black-box mode — honest
#      degradation, never a silent gap (CLAUDE.md principle 6).
#
# Idempotent: re-running skips work already done.
set -uo pipefail

AFL_SRC="/opt/AFLplusplus"
QEMU_TRACE_DST="/usr/local/bin/afl-qemu-trace"

echo "[afl] installing AFL++ apt package + QEMU build prerequisites ..."
sudo apt-get update -qq || true
# afl++ = the fuzzer; the rest are what qemu_mode's build needs (ninja/glib) to compile.
sudo apt-get install -y afl++ ninja-build libglib2.0-dev pkg-config git build-essential \
  || { echo "[afl] ERROR: could not install the afl++ apt package — fuzzing unavailable." >&2; exit 1; }

if ! command -v afl-fuzz >/dev/null 2>&1; then
  echo "[afl] ERROR: afl-fuzz not on PATH after install — fuzzing unavailable." >&2
  exit 1
fi
echo "[afl] afl-fuzz OK: $(afl-fuzz 2>&1 | head -1)"

# QEMU mode's bundled meson (old) imports pkg_resources, dropped from Python >= 3.12's
# default install; provide it. Pinned < 81 because newer setuptools also drops it.
python -m pip install 'setuptools<81' >/dev/null 2>&1 || true

if command -v afl-qemu-trace >/dev/null 2>&1 || [ -x "$QEMU_TRACE_DST" ]; then
  echo "[afl] afl-qemu-trace already present — QEMU (coverage) mode ready."
  exit 0
fi

echo "[afl] building QEMU mode (afl-qemu-trace) — this takes a few minutes ..."
(
  set -e
  if [ ! -d "$AFL_SRC/.git" ]; then
    sudo rm -rf "$AFL_SRC"
    sudo git clone --depth 1 https://github.com/AFLplusplus/AFLplusplus.git "$AFL_SRC"
    sudo chown -R "$(id -u):$(id -g)" "$AFL_SRC"
  fi
  cd "$AFL_SRC"
  # The qemu build script sanity-checks for the AFL binaries beside it; the apt package
  # already provides them, so symlink rather than rebuild all of AFL++ from source.
  for b in afl-showmap afl-fuzz afl-cc afl-as; do
    [ -e "$b" ] || ln -sf "$(command -v "$b")" "$b"
  done
  # Fetch the pinned qemuafl (a QEMU fork) and build only the x86_64 user-mode trace tool.
  git submodule update --init qemu_mode/qemuafl
  cd qemu_mode
  CPU_TARGET=x86_64 NO_CHECKOUT=1 ./build_qemu_support.sh
  # Put afl-qemu-trace on PATH so afl-fuzz -Q finds it anywhere.
  sudo cp -f "$AFL_SRC/afl-qemu-trace" "$QEMU_TRACE_DST"
)
if [ $? -eq 0 ] && [ -x "$QEMU_TRACE_DST" ]; then
  echo "[afl] QEMU mode built: $("$QEMU_TRACE_DST" --version 2>&1 | head -1)"
  echo "[afl] source-less fuzzing will run coverage-guided (-Q)."
else
  echo "[afl] WARNING: QEMU-mode build failed (network/compile limits?)." >&2
  echo "[afl]          Fuzzing still works in black-box mode (-n), just blind/slower." >&2
  echo "[afl]          Re-run .devcontainer/install-afl.sh to retry the QEMU build." >&2
fi
exit 0
