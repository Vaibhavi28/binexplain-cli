"""Static heap-bug detection — a lightweight, honest linear dataflow pass.

We stand on rizin for disassembly (CLAUDE.md principle 1) and add a small abstract
interpreter on top: walk each function that touches the allocator in straight-line order,
track which stack slot each ``malloc`` result lands in and which register currently points
at it, and watch for the four classic misuse shapes:

* **double free**  — the same slot handed to ``free`` twice with no re-assignment between;
* **use-after-free** — a freed slot's pointer passed to another call (printf/read/strcpy/…)
  or dereferenced, with no re-assignment between the free and the use;
* **heap overflow** — a reader (``read``/``fgets``/…) writes more bytes into a ``malloc(N)``
  buffer than ``N``;
* **dangling pointer** — a slot freed and never nulled/re-assigned before the function ends
  (a precursor, flagged low-confidence).

This is deliberately INTRA-FUNCTION and STRAIGHT-LINE: no branch/loop/alias modeling and no
cross-function flow. That is honest about what static code underdetermines (principle 3) and
is stated in every finding's ``unknowns`` — menu-driven CTF heap challenges (alloc in one
handler, free in another, use in a third) are exactly the cross-function case this pass
cannot see, which is why heap stays ASSIST-ONLY (principle 6). Each finding is nailed to the
concrete address that makes it a bug (principle 2).
"""

from __future__ import annotations

import re

from .models import (
    BUG_DANGLING_POINTER,
    BUG_DOUBLE_FREE,
    BUG_HEAP_OVERFLOW,
    BUG_USE_AFTER_FREE,
    HeapBug,
    HeapCallSite,
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

_ALLOC_FUNCS = ("malloc", "calloc", "realloc")
# Readers that write attacker bytes into a buffer, with (buffer_reg, size_reg) for the
# SysV AMD64 ABI. size_reg None => size not a register we can bound (e.g. gets is unbounded).
_READERS: dict[str, tuple[str, str | None]] = {
    "read": ("rsi", "rdx"),
    "recv": ("rsi", "rdx"),
    "fgets": ("rdi", "rsi"),
    "fread": ("rdi", "rsi"),  # size*nmemb — we bound on the per-item size (conservative)
    "gets": ("rdi", None),  # unbounded by definition
}
# Calls that CONSUME a pointer argument (a use). free is handled separately.
_CONSUMERS = (
    "printf", "fprintf", "sprintf", "snprintf", "puts", "fputs", "write",
    "memcpy", "memmove", "strcpy", "strncpy", "strcat", "atoi", "strlen", "send",
)
_ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")

# 32/16/8-bit register names -> their 64-bit container, so "mov edi, .." tracks "rdi".
_REG64 = {
    "rax": "rax", "eax": "rax", "ax": "rax", "al": "rax",
    "rbx": "rbx", "ebx": "rbx", "bx": "rbx", "bl": "rbx",
    "rcx": "rcx", "ecx": "rcx", "cx": "rcx", "cl": "rcx",
    "rdx": "rdx", "edx": "rdx", "dx": "rdx", "dl": "rdx",
    "rsi": "rsi", "esi": "rsi", "si": "rsi", "sil": "rsi",
    "rdi": "rdi", "edi": "rdi", "di": "rdi", "dil": "rdi",
    "r8": "r8", "r8d": "r8", "r9": "r9", "r9d": "r9",
}


def _op_text(op: dict) -> str:
    text = op.get("disasm") or op.get("opcode") or ""
    return _ANSI_RE.sub("", str(text)).strip()


def _norm_reg(tok: str) -> str | None:
    return _REG64.get(tok.strip().lower())


def _call_target(text: str) -> str | None:
    """For a ``call`` op, return the bare callee name (``malloc`` from ``sym.imp.malloc``)."""
    if not text.startswith("call "):
        return None
    tail = text[5:].strip()
    # Strip rizin flag prefixes and any trailing comment.
    tail = tail.split(";")[0].strip()
    name = tail.rsplit(".", 1)[-1]
    return name or None


_SLOT_RE = re.compile(r"\[([^\]]+)\]")
_MOV_RE = re.compile(r"^(?:mov|movzx|movsx|lea)\s+([^,]+),\s*(.+)$")
_IMM_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+)$")


def _slot_key(operand: str) -> str | None:
    """Normalize a memory operand to a stable slot identity.

    Rizin names locals (``qword [var_10h]``) and also prints raw ``[rbp - 0x10]`` forms;
    both collapse to the bracket contents, which is a stable per-function slot id.
    """
    m = _SLOT_RE.search(operand)
    if not m:
        return None
    inner = m.group(1).strip()
    # A bare register deref like [rax] is a pointer deref, not a storage slot.
    if _norm_reg(inner) is not None:
        return None
    return inner


def _imm_value(tok: str) -> int | None:
    tok = tok.strip()
    if _IMM_RE.match(tok):
        return int(tok, 0)
    return None


class _FuncState:
    """Abstract state while walking one function in straight-line order."""

    def __init__(self) -> None:
        self.reg_slot: dict[str, str] = {}  # reg -> slot it currently points at
        self.reg_imm: dict[str, int] = {}  # reg -> constant it currently holds
        self.slot_size: dict[str, int] = {}  # slot -> last malloc size seen for it
        self.slot_freed: dict[str, int] = {}  # slot -> vaddr of the free that left it dangling
        self.slot_live: set[str] = set()  # slots currently holding a live allocation
        self.pending_alloc: tuple[int, int | None] | None = None  # (addr, size) awaiting a store

    def clear_reg(self, reg: str) -> None:
        self.reg_slot.pop(reg, None)
        self.reg_imm.pop(reg, None)


def _analyze_function(
    fname: str | None, ops: list[dict]
) -> tuple[list[HeapCallSite], list[HeapBug]]:
    st = _FuncState()
    sites: list[HeapCallSite] = []
    bugs: list[HeapBug] = []

    def add_bug(bug_class: str, title: str, conf: str, vaddr: int, slot: str,
                pattern: str, evidence: list[str]) -> None:
        bugs.append(HeapBug(
            bug_class=bug_class, title=title, confidence=conf, func_name=fname,
            vaddr=vaddr, slot=slot, pattern=pattern, evidence=evidence,
        ))

    for op in ops:
        text = _op_text(op)
        addr = op.get("offset") if isinstance(op.get("offset"), int) else None
        callee = _call_target(text)

        if callee is not None:
            _handle_call(st, callee, addr, fname, sites, add_bug)
            continue

        mov = _MOV_RE.match(text)
        if mov is None:
            continue
        dst_raw, src_raw = mov.group(1).strip(), mov.group(2).strip()
        _handle_mov(st, text, dst_raw, src_raw, add_bug, addr, fname)

    _flag_dangling(st, fname, bugs)
    return sites, bugs


def _handle_call(st, callee, addr, fname, sites, add_bug) -> None:
    base = callee
    if base in _ALLOC_FUNCS:
        if base == "malloc":
            size = st.reg_imm.get("rdi")
        elif base == "realloc":  # realloc(ptr, size) — size in rsi
            size = st.reg_imm.get("rsi")
        else:  # calloc(nmemb, size) — total is the product when both are constant
            nmemb, elem = st.reg_imm.get("rdi"), st.reg_imm.get("rsi")
            size = nmemb * elem if nmemb is not None and elem is not None else None
        st.pending_alloc = (addr if addr is not None else -1, size)
        sites.append(HeapCallSite(func=base, call_vaddr=addr, func_name=fname, size=size))
        # The result lands in rax; a following store binds it to a slot.
        st.reg_slot.pop("rax", None)
        st.reg_imm.pop("rax", None)
        return

    if base == "free":
        slot = st.reg_slot.get("rdi")
        sites.append(HeapCallSite(func="free", call_vaddr=addr, func_name=fname, slot=slot))
        if slot is None:
            return
        if slot in st.slot_freed:
            first = st.slot_freed[slot]
            add_bug(
                BUG_DOUBLE_FREE, "Double free", "high", addr if addr is not None else -1, slot,
                f"free({slot}) at {_hx(addr)} after an earlier free({slot}) at {_hx(first)} "
                "with no re-assignment in between",
                [f"first free of {slot} at {_hx(first)}",
                 f"second free of {slot} at {_hx(addr)}"],
            )
        else:
            st.slot_freed[slot] = addr if addr is not None else -1
            st.slot_live.discard(slot)
        return

    # Any other call that consumes a pointer argument -> check for use-after-free.
    reader = base in _READERS
    consumer = base in _CONSUMERS
    if reader or consumer:
        _check_uses(st, base, addr, fname, add_bug)


def _check_uses(st, base, addr, fname, add_bug) -> None:
    # Heap overflow: a reader writing more than the buffer's malloc size.
    if base in _READERS:
        buf_reg, size_reg = _READERS[base]
        slot = st.reg_slot.get(buf_reg)
        if slot is not None and slot in st.slot_size:
            cap = st.slot_size[slot]
            nbytes = st.reg_imm.get(size_reg) if size_reg else None
            if size_reg is None:  # gets() — unbounded into a fixed chunk
                add_bug(
                    BUG_HEAP_OVERFLOW, "Heap overflow", "high",
                    addr if addr is not None else -1, slot,
                    f"gets() at {_hx(addr)} writes unbounded input into {slot} "
                    f"(a {cap}-byte chunk)",
                    [f"a {cap}-byte chunk -> {slot}", f"unbounded gets() at {_hx(addr)}"],
                )
            elif nbytes is not None and nbytes > cap:
                add_bug(
                    BUG_HEAP_OVERFLOW, "Heap overflow", "high",
                    addr if addr is not None else -1, slot,
                    f"{base}() at {_hx(addr)} reads {nbytes} bytes into {slot} "
                    f"(a {cap}-byte chunk) — {nbytes - cap} past the chunk",
                    [f"a {cap}-byte chunk -> {slot}",
                     f"{base}(..., {nbytes}) at {_hx(addr)} overflows by {nbytes - cap}"],
                )
    # Use-after-free: any argument register still pointing at a freed slot.
    for reg in _ARG_REGS:
        slot = st.reg_slot.get(reg)
        if slot is not None and slot in st.slot_freed:
            first = st.slot_freed[slot]
            add_bug(
                BUG_USE_AFTER_FREE, "Use-after-free", "high",
                addr if addr is not None else -1, slot,
                f"{slot} passed to {base}() at {_hx(addr)} after it was freed at "
                f"{_hx(first)}",
                [f"free({slot}) at {_hx(first)}",
                 f"{slot} used by {base}() at {_hx(addr)} (dangling)"],
            )
            break


def _handle_mov(st, text, dst_raw, src_raw, add_bug, addr, fname) -> None:
    dst_slot = _slot_key(dst_raw)
    dst_reg = _norm_reg(dst_raw)
    src_slot = _slot_key(src_raw)
    src_reg = _norm_reg(src_raw)
    src_imm = _imm_value(src_raw)

    # 1. Store into a slot: `mov [slot], rax` / `mov [slot], 0`.
    if dst_slot is not None:
        if st.pending_alloc is not None and src_reg == "rax":
            # Bind the just-returned malloc pointer to this slot.
            _addr, size = st.pending_alloc
            st.pending_alloc = None
            st.slot_live.add(dst_slot)
            st.slot_freed.pop(dst_slot, None)  # a fresh live allocation clears any stale free
            if size is not None:
                st.slot_size[dst_slot] = size
        else:
            # Any other store re-assigns the slot: it is no longer the freed chunk (safe).
            st.slot_freed.pop(dst_slot, None)
            st.slot_live.discard(dst_slot)
            st.slot_size.pop(dst_slot, None)
        return

    # 2. A dereference write/read through a register that points at a freed slot.
    for operand in (dst_raw, src_raw):
        m = _SLOT_RE.search(operand)
        if not m:
            continue
        inner = m.group(1).strip()
        base_reg = _norm_reg(inner.split()[0]) if inner else None
        if base_reg is not None and st.reg_slot.get(base_reg) in st.slot_freed:
            slot = st.reg_slot[base_reg]
            first = st.slot_freed[slot]
            add_bug(
                BUG_USE_AFTER_FREE, "Use-after-free", "medium",
                addr if addr is not None else -1, slot,
                f"dereference of freed {slot} at {_hx(addr)} (freed at {_hx(first)})",
                [f"free({slot}) at {_hx(first)}",
                 f"dangling deref at {_hx(addr)}: {text}"],
            )

    if dst_reg is None:
        return

    # 3. Load a slot pointer into a register: `mov rax, [slot]`.
    if src_slot is not None:
        st.reg_slot[dst_reg] = src_slot
        st.reg_imm.pop(dst_reg, None)
        return
    # 4. Reg-to-reg: propagate slot/imm (covers `mov rdi, rax`, `mov rsi, rax`).
    if src_reg is not None:
        if src_reg in st.reg_slot:
            st.reg_slot[dst_reg] = st.reg_slot[src_reg]
        else:
            st.reg_slot.pop(dst_reg, None)
        if src_reg in st.reg_imm:
            st.reg_imm[dst_reg] = st.reg_imm[src_reg]
        else:
            st.reg_imm.pop(dst_reg, None)
        return
    # 5. Immediate into a register: `mov edi, 0x40` (an allocation/read size).
    if src_imm is not None:
        st.reg_imm[dst_reg] = src_imm
        st.reg_slot.pop(dst_reg, None)
        return
    # Anything else clobbers the register's tracked meaning.
    st.clear_reg(dst_reg)


def _is_stack_local(slot: str) -> bool:
    """A rizin stack-var / frame-relative slot (``var_10h``, ``arg_8h``, ``rbp - 0x8``).

    A stack local freed just before the function returns is benign — the frame dies with
    it, so there is no exploitable dangling pointer. Only a NON-stack slot (a global
    pointer table, a struct field) is worth flagging as a dangling-pointer precursor."""
    s = slot.lower()
    return (
        s.startswith(("var_", "arg_", "local_"))
        or "rbp" in s
        or "rsp" in s
        or "ebp" in s
        or "esp" in s
    )


def _flag_dangling(st, fname, bugs) -> None:
    # A slot freed and never re-assigned/nulled before the function ended — a precursor.
    # Only non-stack slots (globals / struct fields) matter: a dying stack local is benign.
    already = {b.slot for b in bugs if b.bug_class in (BUG_USE_AFTER_FREE, BUG_DOUBLE_FREE)}
    for slot, first in st.slot_freed.items():
        if slot in already or _is_stack_local(slot):
            continue
        bugs.append(HeapBug(
            bug_class=BUG_DANGLING_POINTER, title="Dangling pointer", confidence="low",
            func_name=fname, vaddr=first, slot=slot,
            pattern=f"{slot} freed at {_hx(first)} and never set to NULL "
                    "(becomes a UAF if any later path reuses it)",
            evidence=[f"free({slot}) at {_hx(first)}", f"{slot} not nulled before return"],
        ))


def _hx(value: int | None) -> str:
    return "?" if value is None or value < 0 else f"0x{value:x}"


def detect_heap_bugs(engine, functions: list[dict]) -> tuple[list[HeapCallSite], list[HeapBug]]:
    """Walk every analyzed function and return ``(call_sites, bugs)``.

    ``functions`` is the output of ``engine.functions()`` (needs a prior ``analyze()``).
    Never raises: a bad function is skipped, not fatal (engine/orchestrator contract).
    """
    all_sites: list[HeapCallSite] = []
    all_bugs: list[HeapBug] = []
    for f in functions:
        addr = f.get("offset")
        if not isinstance(addr, int):
            continue
        fname = f.get("name")
        try:
            ops = engine.function_disasm(addr)
        except Exception:
            ops = []  # engine contract is total, but stay defensive; skip via the guard below
        if not ops:
            continue
        # Only bother with functions that actually touch the allocator.
        if not any(_call_target(_op_text(o)) in ("malloc", "calloc", "realloc", "free")
                   for o in ops):
            continue
        sites, bugs = _analyze_function(fname, ops)
        all_sites.extend(sites)
        all_bugs.extend(bugs)
    return all_sites, all_bugs
