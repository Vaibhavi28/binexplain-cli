"""Declarative allowlists and patterns for recon classification.

Kept data-only so the heuristics are auditable in one place and reused verbatim by
the web core. No logic here — just the tables the extractors consult.
"""

from __future__ import annotations

import re

# name -> (category, note). Category drives rendering + the dangerous-imports subset.
DANGEROUS_IMPORTS: dict[str, tuple[str, str]] = {
    # --- unbounded / overflow-prone input ---
    "gets": ("overflow", "unbounded stack read — classic overflow"),
    "strcpy": ("overflow", "no bounds check on copy"),
    "strcat": ("overflow", "no bounds check on concat"),
    "sprintf": ("overflow", "no bounds check on formatted write"),
    "vsprintf": ("overflow", "no bounds check on formatted write"),
    "scanf": ("overflow", "%s without width => overflow"),
    "__isoc99_scanf": ("overflow", "%s without width => overflow"),
    "fscanf": ("overflow", "%s without width => overflow"),
    "read": ("overflow", "size is attacker-influenced — check the bound"),
    "fgets": ("overflow", "bounded, but verify the size arg vs buffer"),
    "memcpy": ("overflow", "verify length is not attacker-controlled"),
    # --- format string ---
    "printf": ("format", "format string if arg 1 is user data"),
    "fprintf": ("format", "format string if the format arg is user data"),
    "snprintf": ("format", "format string if the format arg is user data"),
    "vprintf": ("format", "format string if the format arg is user data"),
    "vfprintf": ("format", "format string if the format arg is user data"),
    "syslog": ("format", "format string sink"),
    # --- command / code execution ---
    "system": ("exec", "command execution — ret2system target"),
    "execve": ("exec", "direct exec — shellcode/ROP target"),
    "execl": ("exec", "direct exec"),
    "execlp": ("exec", "direct exec"),
    "popen": ("exec", "command execution via shell"),
    # --- memory permissions (shellcode enablers) ---
    "mprotect": ("memperm", "can make memory RWX — shellcode enabler"),
    "mmap": ("memperm", "can map RWX memory"),
    "malloc": ("memperm", "heap presence — relevant to heap houses (smell only)"),
    "free": ("memperm", "heap presence — relevant to heap houses (smell only)"),
    # --- io smells ---
    "setvbuf": ("io", "buffer setup — common CTF scaffolding"),
    "setbuf": ("io", "buffer setup — common CTF scaffolding"),
    "alarm": ("io", "timeout — common in remote CTF services"),
}

# Imports that read attacker-controlled bytes INTO memory — the call sites worth
# disassembling for overflow evidence (CLAUDE.md principle 2). A subset of the
# dangerous imports: format-string sinks (printf) and pure exec targets (system) are
# not input readers and are covered elsewhere.
READER_IMPORTS: frozenset[str] = frozenset(
    {
        "gets",
        "fgets",
        "gets_s",
        "read",
        "fread",
        "scanf",
        "__isoc99_scanf",
        "fscanf",
        "__isoc99_fscanf",
        "recv",
        "recvfrom",
    }
)

# win()-ish function names worth surfacing as ret2win candidates.
# Matches win()-ish function names. Alternatives are kept specific enough not to fire
# on common libc/runtime names (e.g. bare "cat" would match "relo*cat*e").
WIN_RE = re.compile(
    r"(win|flag|shell|backdoor|secret|admin|give.?shell|get.?flag|magic|"
    r"cat.?flag|read.?flag|vuln|target|print.?flag|pwn)",
    re.IGNORECASE,
)

# Interesting-string categories, checked in order; first match wins.
_SHELL_RE = re.compile(r"(/bin/(?:sh|bash|dash)|\bsh\b|cat\s+flag|/bin/cat)")
_FLAG_RE = re.compile(r"(flag\{|ctf\{|flag\.txt|get.?flag|the flag)", re.IGNORECASE)
_FORMAT_RE = re.compile(r"%[0-9.$ #+-]*(?:ll?|h|hh|z|j|t|L)?[diouxXeEfFgGaAcspn]")
_LIBC_RE = re.compile(r"(\.so(?:\.\d+)?$|GLIBC_|libc\.so|__libc)")
_PATH_RE = re.compile(r"^/[\w./-]+$")


def categorize_string(value: str) -> str | None:
    """Return a category for an interesting string, or None to drop it (dense output)."""
    if _SHELL_RE.search(value):
        return "shell"
    if _FLAG_RE.search(value):
        return "flag"
    if "%n" in value or _FORMAT_RE.search(value):
        return "format"
    if _LIBC_RE.search(value):
        return "libc"
    if _PATH_RE.match(value):
        return "path"
    return None


# Curated ROP gadgets for the hot path: kind -> rizin /R search pattern.
# These are the gadgets that actually matter for ret2libc / plain ROP on x86(-64).
CURATED_GADGETS: list[tuple[str, str]] = [
    ("pop_rdi", "pop rdi"),
    ("pop_rsi", "pop rsi"),
    ("pop_rdx", "pop rdx"),
    ("pop_rcx", "pop rcx"),
    ("pop_rax", "pop rax"),
    ("pop_rsp", "pop rsp"),
    ("pop_rbp", "pop rbp"),
    ("leave_ret", "leave"),
    ("syscall", "syscall"),
    ("int80", "int 0x80"),
    ("ret", "ret"),
]
