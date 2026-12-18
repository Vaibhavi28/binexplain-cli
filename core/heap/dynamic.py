"""Optional runtime corroboration of a heap bug (out of the hot path, opt-in).

glibc ships its own heap-corruption detector: ``free()`` of an already-freed tcache chunk,
a corrupted chunk size on ``free``/``malloc``, or an invalid pointer all make glibc print a
named message to stderr and ``abort()`` (SIGABRT). Catching one of those lines when we run
the target is a strong, HONEST confirmation that a heap bug is genuinely reachable — and on
a hardened host it is direct evidence of the very mitigation that blocks the naive technique
(CLAUDE.md principle 4: a bug we OBSERVED, and an honest note about what stops the exploit).

This is NOT a solve and NOT in the static hot path (principle 5): the caller opts in, we
run the target once in the existing Phase-3 sandbox with a short timeout, and we only
read glibc's abort message back out. We never claim the bug is exploitable from this —
only that glibc itself flagged heap misuse at runtime.
"""

from __future__ import annotations

import re

from core.dynamic.sandbox import SandboxLimits, run_sandboxed

from .models import (
    BUG_DOUBLE_FREE,
    BUG_HEAP_OVERFLOW,
    BUG_USE_AFTER_FREE,
    HeapDynamic,
)

# glibc abort messages -> the bug class they corroborate. Matched case-insensitively as
# substrings of stderr. These are the stable, well-known malloc.c assertion strings.
_GLIBC_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("double free detected in tcache", BUG_DOUBLE_FREE),
    ("double free or corruption", BUG_DOUBLE_FREE),
    ("free(): double free", BUG_DOUBLE_FREE),
    ("invalid pointer", BUG_USE_AFTER_FREE),
    ("free(): invalid pointer", BUG_USE_AFTER_FREE),
    ("corrupted top size", BUG_HEAP_OVERFLOW),
    ("malloc(): corrupted", BUG_HEAP_OVERFLOW),
    ("corrupted size vs. prev_size", BUG_HEAP_OVERFLOW),
    ("invalid next size", BUG_HEAP_OVERFLOW),
    ("free(): invalid next size", BUG_HEAP_OVERFLOW),
    ("memory corruption", BUG_HEAP_OVERFLOW),
    ("tcache_thread_shutdown", BUG_DOUBLE_FREE),
)

_LINE_RE = re.compile(r"^.*(malloc|free|corrupt|double free|invalid).*$", re.IGNORECASE | re.M)


def corroborate(
    path: str, *, stdin_data: bytes = b"", timeout_s: float = 5.0
) -> HeapDynamic:
    """Run the target once and look for glibc's heap-corruption abort.

    Total: a missing/again-unrunnable target or a clean run both come back as a valid
    :class:`HeapDynamic` with ``confirms=None`` (never-fail floor)."""
    dyn = HeapDynamic(ran=True)
    try:
        outcome = run_sandboxed(
            [path],
            stdin_data=stdin_data,
            limits=SandboxLimits(wall_timeout_s=timeout_s, cpu_s=max(1, int(timeout_s))),
            aslr_off=True,
        )
    except Exception as exc:  # the sandbox is total, but stay defensive here too
        dyn.ran = False
        dyn.note = f"dynamic corroboration skipped ({exc.__class__.__name__})"
        return dyn

    dyn.signal = outcome.signal
    blob = f"{outcome.stderr}\n{outcome.stdout}"
    low = blob.lower()
    for sig, bug_class in _GLIBC_SIGNATURES:
        if sig in low:
            dyn.confirms = bug_class
            m = _LINE_RE.search(blob)
            dyn.glibc_error = (m.group(0).strip() if m else sig)[:200]
            dyn.note = (
                "glibc's own heap-corruption detector fired at runtime — the bug is "
                "reachable; on a hardened glibc this abort is ALSO the mitigation that "
                "blocks the naive technique (not a solve)"
            )
            return dyn

    if outcome.timed_out:
        dyn.note = "target did not abort within the timeout (may need input to reach the bug)"
    elif outcome.crashed:
        dyn.note = (
            f"target faulted ({outcome.signal_name}) but printed no glibc heap message — "
            "corruption not conclusively a heap-allocator abort"
        )
    else:
        dyn.note = (
            "no glibc heap abort on this run — the bug may need specific input to reach "
            "(static findings still stand; heap stays assist-only)"
        )
    return dyn
