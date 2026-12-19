"""Translate raw syscalls / library calls into plain layman sentences.

Each :class:`RawCall` becomes one :class:`TraceEvent` whose ``sentence`` a non-expert can
read, nailed to the concrete argument (CLAUDE.md principle 2). We lead with what matters for
CTF (principle 3): command execution, password/key compares, network, flag-shaped file
opens, input. Loader / libc / locale housekeeping is marked ``noise`` so it stays out of the
plain timeline (visible only under ``--raw``).

Interpretation is worded as interpretation ("looks like a password/key check"), never
asserted (principle 3/4) — the call and its arguments are the fact; the label is our read.
"""

from __future__ import annotations

import re

from .models import CATEGORY_PRIORITY, TraceEvent
from .parse import RawCall

# --- argument extraction ---------------------------------------------------------------

_STR_RE = re.compile(r'"((?:\\.|[^"\\])*)"')


def _strings(args: str) -> list[str]:
    """All double-quoted strings in an argument blob, escapes left as-is."""
    return _STR_RE.findall(args)


def _argv_list(args: str) -> list[str] | None:
    """The first ``[...]`` argv list rendered as its quoted elements."""
    m = re.search(r"\[(.*?)\]", args)
    if m is None:
        return None
    items = _STR_RE.findall(m.group(1))
    return items or None


def _first_fd(args: str) -> int | None:
    tok = args.split(",", 1)[0].strip()
    try:
        return int(tok)
    except ValueError:
        return None


def _clip(text: str, n: int = 80) -> str:
    text = text.replace("\n", "\\n")
    return text if len(text) <= n else text[: n - 1] + "…"


# --- noise / flag classification -------------------------------------------------------

_NOISE_PREFIXES = (
    "/etc/ld.so",
    "/etc/ld-",
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/local/lib/",
    "/usr/share/locale",
    "/proc/",
    "/sys/",
    "/run/",
    "/dev/",
)
_FLAGGY = re.compile(
    r"flag|secret|passw|\bpass\b|\bkey\b|token|cred|\.txt$|/home/|/root/|^/?flag", re.I
)


def _is_noise_path(path: str) -> bool:
    if any(path.startswith(p) for p in _NOISE_PREFIXES):
        return True
    base = path.rsplit("/", 1)[-1]
    return ".so" in base or base.endswith(".cache")


def _flaggy(name: str) -> bool:
    return bool(_FLAGGY.search(name))


# --- function/syscall name sets --------------------------------------------------------

_LT_COMPARE = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "strcoll"}
_LT_EXEC = {
    "system", "popen", "execl", "execlp", "execle",
    "execv", "execvp", "execvpe", "execve", "execveat",
}
_LT_INPUT = {
    "fgets", "gets", "fgetc", "getchar", "scanf", "__isoc99_scanf", "fscanf",
    "__isoc99_fscanf", "fread", "read", "recv", "recvfrom", "getline",
}
_LT_FILE = {"fopen", "freopen", "open", "open64", "fopen64", "openat"}
_LT_ENV = {"getenv", "secure_getenv"}
_LT_OUTPUT = {
    "printf", "fprintf", "puts", "fputs", "fwrite", "putchar", "perror",
    "sprintf", "snprintf", "vprintf", "vfprintf",
}


def _event(rc: RawCall, category: str, sentence: str, *, key: str = "",
           highlight: bool = False, noise: bool = False) -> TraceEvent:
    return TraceEvent(
        tool=rc.tool,
        seq=rc.seq,
        category=category,
        priority=CATEGORY_PRIORITY.get(category, CATEGORY_PRIORITY["other"]),
        call=rc.call,
        sentence=sentence,
        raw=rc.raw,
        key=key or sentence,
        highlight=highlight,
        noise=noise,
    )


# --- strace (syscall) translation ------------------------------------------------------

def _tr_open(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    name = strs[0] if strs else "?"
    if _is_noise_path(name):
        return _event(rc, "other", f'Opened a system/library file "{name}".', noise=True)
    writing = rc.call == "creat" or "O_WRONLY" in rc.args or "O_RDWR" in rc.args
    verb = "Created/opened" if rc.call == "creat" else "Opened"
    how = " for writing" if writing else ""
    flag = _flaggy(name)
    cat = "flag_file" if flag else "file"
    extra = "  ← looks like a flag/secret file" if flag else ""
    return _event(
        rc, cat, f'{verb} the file "{name}"{how}.{extra}',
        key=f"open:{name}", highlight=flag,
    )


def _tr_read(rc: RawCall) -> TraceEvent:
    fd = _first_fd(rc.args)
    strs = _strings(rc.args)
    data = strs[0] if strs else ""
    if data.startswith("\\177ELF"):  # the loader slurping an ELF — pure housekeeping
        return _event(rc, "other", "Read program/library bytes (loader).", noise=True)
    if fd == 0:
        shown = f' — it got: "{_clip(data)}"' if data else ""
        return _event(
            rc, "input", f"Read input from standard input (what you typed/piped){shown}.",
            key="input:read", highlight=True,
        )
    # A read from some other descriptor (an opened file / socket): implementation detail,
    # the open/connect already told the story. Keep it out of the plain timeline.
    return _event(rc, "other", f"Read from file descriptor {fd}.", noise=True)


def _tr_write(rc: RawCall) -> TraceEvent:
    fd = _first_fd(rc.args)
    strs = _strings(rc.args)
    data = strs[0] if strs else ""
    if fd in (1, 2):
        where = "the screen" if fd == 1 else "the error stream"
        return _event(rc, "output", f'Printed to {where}: "{_clip(data)}".')
    return _event(rc, "other", f"Wrote to file descriptor {fd}.", noise=True)


def _tr_connect(rc: RawCall) -> TraceEvent:
    unix = re.search(r'sun_path="([^"]+)"', rc.args)
    if unix is not None:
        return _event(
            rc, "network", f'Connected to the local socket "{unix.group(1)}".',
            key=f"connect:{unix.group(1)}", highlight=True,
        )
    ip = re.search(r'inet_addr\("([^"]+)"\)', rc.args) or re.search(
        r'inet_pton\([^,]+,\s*"([^"]+)"', rc.args
    )
    port = re.search(r"htons\((\d+)\)", rc.args)
    host = ip.group(1) if ip else "a remote host"
    pstr = f" port {port.group(1)}" if port else ""
    return _event(
        rc, "network", f"Connected out to {host}{pstr} over the network.",
        key=f"connect:{host}:{pstr}", highlight=True,
    )


def _tr_net_server(rc: RawCall) -> TraceEvent:
    port = re.search(r"htons\((\d+)\)", rc.args)
    if rc.call == "bind":
        pstr = f" to port {port.group(1)}" if port else ""
        return _event(
            rc, "network", f"Bound a network socket{pstr} (preparing to listen).",
            key=f"bind:{pstr}", highlight=True,
        )
    if rc.call == "listen":
        return _event(rc, "network", "Started listening for incoming network connections.",
                      key="listen", highlight=True)
    return _event(rc, "network", "Accepted an incoming network connection.",
                  key="accept", highlight=True)


def _tr_fsmod(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    name = strs[0] if strs else "?"
    verbs = {
        "unlink": "Deleted", "unlinkat": "Deleted", "rename": "Renamed",
        "renameat": "Renamed", "chmod": "Changed permissions on", "symlink": "Symlinked",
    }
    verb = verbs.get(rc.call, "Modified")
    flag = _flaggy(name)
    return _event(
        rc, "flag_file" if flag else "file", f'{verb} the file "{name}".',
        key=f"fsmod:{rc.call}:{name}", highlight=flag,
    )


# --- ltrace (library call) translation -------------------------------------------------

def _tr_compare(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    if len(strs) >= 2:
        a, b = _clip(strs[0], 40), _clip(strs[1], 40)
        sentence = (
            f'Compared "{a}" against "{b}" '
            f"(looks like a password/key check)."
        )
        key = "compare:" + ":".join(sorted((strs[0], strs[1])))
    else:
        sentence = f"Compared two strings with {rc.call} (a password/key check)."
        key = f"compare:{rc.call}:{rc.args}"
    return _event(rc, "compare", sentence, key=key, highlight=True)


def _tr_lt_exec(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    cmd = " ".join(strs) if strs else rc.args
    return _event(
        rc, "exec", f'Ran a command: {_clip(cmd, 100)}.',
        key=f"exec:{cmd}", highlight=True,
    )


def _tr_lt_input(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    got = f' — it got: "{_clip(strs[0])}"' if strs else ""
    return _event(
        rc, "input", f"Read input (via {rc.call}){got}.",
        key="input:read", highlight=True,
    )


def _tr_lt_file(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    name = strs[0] if strs else "?"
    if _is_noise_path(name):
        return _event(rc, "other", f'Opened a system/library file "{name}".', noise=True)
    flag = _flaggy(name)
    return _event(
        rc, "flag_file" if flag else "file",
        f'Opened the file "{name}".' + ("  ← looks like a flag/secret file" if flag else ""),
        key=f"open:{name}", highlight=flag,
    )


def _tr_lt_env(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    name = strs[0] if strs else "?"
    flag = _flaggy(name)
    return _event(
        rc, "env", f'Read the environment variable "{name}".'
        + ("  ← a flag is often planted in an env var" if flag else ""),
        key=f"env:{name}", highlight=flag,
    )


def _tr_lt_output(rc: RawCall) -> TraceEvent:
    strs = _strings(rc.args)
    msg = f': "{_clip(strs[0])}"' if strs else ""
    return _event(rc, "output", f"Printed a message{msg}.")


def _translate_one(rc: RawCall, *, skip_execve: bool) -> tuple[TraceEvent | None, bool]:
    """Translate one call. Returns (event, consumed_first_execve)."""
    c = rc.call
    if rc.tool == "strace":
        if c in {"open", "openat", "openat2", "creat"}:
            return _tr_open(rc), False
        if c in {"read", "pread64"}:
            return _tr_read(rc), False
        if c in {"write", "pwrite64"}:
            return _tr_write(rc), False
        if c in {"execve", "execveat"}:
            if skip_execve:  # the very first execve is the target launching itself
                return _event(rc, "other", "Started the target program.", noise=True), True
            argv = _argv_list(rc.args)
            strs = _strings(rc.args)
            cmd = " ".join(argv) if argv else (strs[0] if strs else rc.args)
            return _event(
                rc, "exec", f"Ran a command: {_clip(cmd, 100)}.",
                key=f"exec:{cmd}", highlight=True,
            ), False
        if c == "connect":
            return _tr_connect(rc), False
        if c in {"bind", "listen", "accept", "accept4"}:
            return _tr_net_server(rc), False
        if c == "socket":
            return _event(rc, "network", "Opened a network socket.", noise=True), False
        if c in {"sendto"}:
            return _event(rc, "network", "Sent data over the network.", key="net:send"), False
        if c in {"recvfrom"}:
            return _event(rc, "network", "Received data over the network.",
                          key="net:recv"), False
        if c in {"unlink", "unlinkat", "rename", "renameat", "chmod", "symlink"}:
            return _tr_fsmod(rc), False
        return _event(rc, "other", f"System call {c}.", noise=True), False

    # ltrace
    if c in _LT_COMPARE:
        return _tr_compare(rc), False
    if c in _LT_EXEC:
        return _tr_lt_exec(rc), False
    if c in _LT_INPUT:
        return _tr_lt_input(rc), False
    if c in _LT_FILE:
        return _tr_lt_file(rc), False
    if c in _LT_ENV:
        return _tr_lt_env(rc), False
    if c in _LT_OUTPUT:
        return _tr_lt_output(rc), False
    # Any other library call: show it plainly (that is ltrace's whole value), low priority.
    return _event(rc, "other", f"Called {c}({_clip(rc.args, 60)})."), False


def translate(calls: list[RawCall]) -> list[TraceEvent]:
    """Translate a tool's calls to events (order preserved). The first strace ``execve``
    is the target launching itself and is marked noise."""
    events: list[TraceEvent] = []
    first_execve_seen = False
    for rc in calls:
        is_execve = rc.tool == "strace" and rc.call in {"execve", "execveat"}
        skip = is_execve and not first_execve_seen
        ev, consumed = _translate_one(rc, skip_execve=skip)
        if consumed:
            first_execve_seen = True
        if ev is not None:
            events.append(ev)
    return events
