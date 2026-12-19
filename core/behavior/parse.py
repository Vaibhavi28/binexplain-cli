"""Turn raw strace / ltrace log lines into structured calls.

We parse only what we need: the call name, the raw argument text, and the return value. We
do NOT fully decode argument grammar (strace/ltrace already rendered it); the translator
pulls the specific pieces it wants (quoted strings, an argv list, a sockaddr) with targeted
regexes. Unparseable lines — signal markers (``--- SIG... ---``), exit markers
(``+++ exited ... +++``), and ``<... call resumed>`` fragments — are simply skipped, so a
call split across unfinished/resumed lines is counted once (from the unfinished line, which
already carries the arguments we care about).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Optional "<pid> " prefix (strace -f) and optional "name->" prefix (ltrace -f), then the
# call name and everything after the opening paren.
_CALL_RE = re.compile(
    r"^(?:\d+\s+)?(?:[\w./-]+->)?(?P<call>[a-zA-Z_][\w@]*)\((?P<rest>.*)$"
)
# A finished call ends in ") = <ret>"; the greedy prefix eats up to the LAST ") =" so a
# ")" inside the arguments (htons(1337), /* 110 vars */) does not fool us.
_FIN_RE = re.compile(r"^(?P<args>.*)\)\s*=\s*(?P<ret>.+?)\s*$")
_UNFINISHED = ("<unfinished ...>", "<no return ...>")


@dataclass
class RawCall:
    tool: str
    seq: int
    call: str
    args: str  # raw argument text (best-effort; may be missing a closing paren)
    ret: str | None
    raw: str  # the original line


def _parse_line(tool: str, seq: int, line: str) -> RawCall | None:
    m = _CALL_RE.match(line)
    if m is None:
        return None
    call = m.group("call")
    rest = m.group("rest")

    fin = _FIN_RE.match(rest)
    if fin is not None:
        return RawCall(tool, seq, call, fin.group("args"), fin.group("ret"), line)

    stripped = rest.rstrip()
    for marker in _UNFINISHED:
        if stripped.endswith(marker):
            args = stripped[: -len(marker)].rstrip().rstrip(",").rstrip()
            return RawCall(tool, seq, call, args, None, line)

    # No return and no unfinished marker: an argument-less call with no "=" (rare) or a
    # fragment. Keep it only if it looks like a complete "name(...)" with a closing paren.
    if stripped.endswith(")"):
        return RawCall(tool, seq, call, stripped[:-1], None, line)
    return None


def parse_trace(tool: str, lines: list[str]) -> list[RawCall]:
    """Parse all lines from one tracer into :class:`RawCall`s, preserving order."""
    calls: list[RawCall] = []
    seq = 0
    for line in lines:
        rc = _parse_line(tool, seq, line)
        if rc is not None:
            calls.append(rc)
            seq += 1
    return calls
