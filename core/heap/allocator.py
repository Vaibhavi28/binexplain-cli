"""High-level glibc allocator model — what primitive a given heap bug yields.

This is the "conductor" layer (CLAUDE.md principle 1): we do NOT re-implement ptmalloc.
We encode, declaratively, the well-known cause -> primitive -> technique mapping that a
human heap exploiter carries in their head, plus an HONEST note about how modern glibc
(tcache key, safe-linking, alignment/size checks) blocks the naive version — the same
honesty the ``ret2dlresolve`` solver applies to its glibc-hardened technique.

Keyed on the bug classes in ``models.py``. Pure data + one lookup helper; no logic, no I/O.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import (
    BUG_DANGLING_POINTER,
    BUG_DOUBLE_FREE,
    BUG_HEAP_OVERFLOW,
    BUG_USE_AFTER_FREE,
)

# glibc hardening landed in rough order: tcache (2.26), tcache double-free KEY (2.29),
# safe-linking of fd pointers (2.32). Naive techniques below this are caught at runtime.
_TCACHE_KEY_SINCE = (2, 29)
_SAFE_LINKING_SINCE = (2, 32)


@dataclass(frozen=True)
class AllocatorModel:
    """What a bug class buys the attacker, and how glibc fights back."""

    primitive: str  # the capability the bug grants
    technique: str  # the canonical house-of / technique name
    # ``hardening`` is a format string with an optional {ver} placeholder for the host libc.
    hardening: str | None
    explanation: str  # plain-language "what it is + why exploitable"
    exploit_path: tuple[str, ...]  # the human exploit steps
    unknowns: tuple[str, ...]  # what static analysis genuinely cannot decide


_MODELS: dict[str, AllocatorModel] = {
    BUG_DOUBLE_FREE: AllocatorModel(
        primitive="arbitrary allocation — make malloc() hand back an attacker-chosen pointer",
        technique="tcache poisoning / fastbin dup",
        hardening=(
            "glibc {ver} stores a per-chunk tcache KEY and aborts on a naive double free "
            '("free(): double free detected in tcache 2"); the dup needs the key cleared '
            "first (e.g. via a UAF write or an overlapping chunk) before it poisons a list"
        ),
        explanation=(
            "The same chunk is freed twice. A freed small chunk goes on the tcache (or "
            "fastbin) singly-linked free list; freeing it again puts one address on the "
            "list twice. Two later mallocs then return the SAME chunk while it is still on "
            "the list, so writing a forward pointer (fd) into it makes a third malloc "
            "return any address you choose — a write-what-where over the whole address space."
        ),
        exploit_path=(
            "1. Trigger the double free on a tcache/fastbin-sized chunk.",
            "2. malloc() the chunk back; overwrite its fd with the target address "
            "(mangled for safe-linking on glibc >= 2.32).",
            "3. malloc() twice more; the second allocation lands on your target "
            "(e.g. __free_hook / a GOT entry / a stack return address).",
            "4. Write your payload (one_gadget / system) through that allocation and fire.",
        ),
        unknowns=(
            "which free-list bin the size falls in (tcache vs fastbin vs unsorted)",
            "whether the tcache key can be cleared to pass the double-free check",
            "the chunk size and target address — both depend on runtime heap layout",
        ),
    ),
    BUG_USE_AFTER_FREE: AllocatorModel(
        primitive=(
            "read: leak a heap/libc pointer from freed metadata; "
            "write: corrupt a free-list fd -> arbitrary allocation"
        ),
        technique="tcache poisoning (via UAF write) / fd leak (via UAF read)",
        hardening=(
            "freed-chunk fd pointers are mangled by safe-linking on glibc {ver} (>= 2.32), "
            "so a leaked or overwritten fd must be de/re-mangled with the heap base"
        ),
        explanation=(
            "A pointer is used after the chunk it points to was freed. The chunk's first "
            "bytes now hold allocator metadata (the free-list fd, and the tcache key). "
            "READING there leaks a heap or libc pointer (defeating ASLR); WRITING there "
            "overwrites the fd, so the next malloc of that size returns an attacker-chosen "
            "address — the same arbitrary-allocation primitive as a double free."
        ),
        exploit_path=(
            "1. Free the chunk, then use the dangling pointer.",
            "2. If you can READ through it: dump the fd/key to leak the heap base, and a "
            "libc pointer if the chunk was large enough to hit the unsorted bin.",
            "3. If you can WRITE through it: set fd to your target (mangled on >= 2.32); the "
            "next same-size malloc returns the target for a write-what-where.",
            "4. Point an allocation at __free_hook / a GOT entry / a saved RIP and fire.",
        ),
        unknowns=(
            "whether the dangling pointer is used for a READ, a WRITE, or both",
            "the chunk size (controls which bin, hence what metadata is leakable)",
            "whether the program re-allocates the slot before the use (would hide the bug)",
        ),
    ),
    BUG_HEAP_OVERFLOW: AllocatorModel(
        primitive=(
            "overwrite the adjacent chunk's header (size / fd) -> controlled free-list "
            "corruption or chunk overlap"
        ),
        technique="off-by-null / House of Einherjar, unsafe unlink, tcache/fastbin corruption",
        hardening=(
            "glibc {ver} checks chunk sizes on free ('malloc(): corrupted ...'), alignment, "
            "and (>= 2.32) mangles fd pointers; House of Force and classic unsafe-unlink are "
            "dead on modern glibc, so a current overflow aims at size-field / off-by-null tricks"
        ),
        explanation=(
            "A write past the end of a heap buffer spills into the NEXT chunk's header, "
            "which stores its size and (when free) its forward pointer. Corrupting the size "
            "makes free()/malloc() mis-measure the chunk so two allocations OVERLAP; "
            "corrupting the fd of a freed neighbour poisons the free list directly. Either "
            "way you gain control over where a future allocation lands."
        ),
        exploit_path=(
            "1. Groom the heap so a controllable chunk sits directly before the target chunk.",
            "2. Overflow out of the first chunk into the second chunk's size or fd field.",
            "3. Free/alloc to turn the corrupted metadata into overlapping chunks or a "
            "poisoned free list (off-by-null -> backward consolidation on modern glibc).",
            "4. Use the resulting overlap to overwrite a function pointer / hook and fire.",
        ),
        unknowns=(
            "the exact overflow length vs the chunk size (how far into the neighbour it reaches)",
            "the heap layout at the moment of overflow (which chunk is adjacent)",
            "whether a size field or an fd is the reachable target",
        ),
    ),
    BUG_DANGLING_POINTER: AllocatorModel(
        primitive="a stale pointer that MAY become a UAF if the program reuses it later",
        technique="(precursor) — becomes tcache poisoning / fd leak only if the slot is used",
        hardening=None,
        explanation=(
            "A pointer is freed but never set to NULL, so the variable still holds the old "
            "address. This is not yet a bug by itself — it becomes a use-after-free the "
            "moment any later code path reads or writes through that stale pointer. Flagged "
            "as a precursor so you know which slots to watch."
        ),
        exploit_path=(
            "1. Find a code path (often another menu action) that reads/writes the stale slot.",
            "2. If one exists, this is a use-after-free — follow that path's exploit route.",
            "3. If the slot is always re-assigned before use, it is safe; verify by hand.",
        ),
        unknowns=(
            "whether any reachable path actually dereferences the stale pointer",
            "static straight-line analysis cannot see cross-function / menu-driven reuse",
        ),
    ),
}


def _parse_glibc(ver: str | None) -> tuple[int, int] | None:
    if not ver:
        return None
    nums: list[int] = []
    cur = ""
    for ch in ver:
        if ch.isdigit():
            cur += ch
        elif cur:
            nums.append(int(cur))
            cur = ""
            if len(nums) >= 2:
                break
    if cur and len(nums) < 2:
        nums.append(int(cur))
    if len(nums) >= 2:
        return nums[0], nums[1]
    return None


def model_for(bug_class: str, glibc_version: str | None = None) -> AllocatorModel | None:
    """Return the allocator model for a bug class, with the hardening note resolved
    against the host glibc version (so the note names the real libc, like ret2dlresolve)."""
    base = _MODELS.get(bug_class)
    if base is None:
        return None
    hardening = base.hardening
    if hardening is not None:
        ver = glibc_version or "(unknown)"
        hardening = hardening.format(ver=ver)
        parsed = _parse_glibc(glibc_version)
        if parsed is not None and parsed < _TCACHE_KEY_SINCE:
            hardening += (
                " — NOTE: this host's glibc predates the tcache key, so the naive "
                "technique likely works as-is here"
            )
    return AllocatorModel(
        primitive=base.primitive,
        technique=base.technique,
        hardening=hardening,
        explanation=base.explanation,
        exploit_path=base.exploit_path,
        unknowns=base.unknowns,
    )
