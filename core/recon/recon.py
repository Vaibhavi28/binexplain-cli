"""Recon orchestrator.

``run_recon`` is the single entry point: it opens an engine, pulls facts, and assembles
a :class:`ReconReport`. It is total — it NEVER raises on a well-formed call. Non-ELF,
truncated, or engine-less inputs come back as a valid partial report with a ``notes``
entry explaining the gap (CLAUDE.md principle: works on 100% of inputs).
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass

from core.decode import scan_encoded
from core.engines.base import EngineUnavailable
from core.engines.rizin import open_engine

from .checksec import build_protections
from .disasm import find_reader_call_sites
from .gadgets import find_gadgets
from .imports import classify_imports, dangerous_subset
from .models import FileFacts, ReconReport
from .sections import extract_sections
from .strings import extract_strings
from .symbols import extract_symbols

# Auto-disasm needs basic analysis (`aa`), whose cost scales with code size. Above
# this many bytes we skip it by default to keep the hot path instant (principle 5);
# CTF pwn targets are far smaller. ``disasm_max_bytes`` on ReconOptions overrides it.
_DEFAULT_DISASM_MAX_BYTES = 512 * 1024


@dataclass
class ReconOptions:
    full_gadgets: bool = False
    prefer_engine: str | None = None
    disasm: bool = True
    disasm_max_bytes: int = _DEFAULT_DISASM_MAX_BYTES


def _endian(value) -> str | None:
    if not value:
        return None
    v = str(value).lower()
    if v in ("le", "little"):
        return "little"
    if v in ("be", "big"):
        return "big"
    return v


def _file_size(path: str) -> int | None:
    try:
        return os.stat(path).st_size
    except OSError:
        return None


def _analyzable_reason(path: str) -> str | None:
    """Return None if ``path`` is safe to hand to an engine, else why it is not.

    Guards the hot path against inputs that make rizin block forever instead of
    parsing: a missing path, a non-regular file (FIFO/device/directory), or an
    unreadable one. rizin opening such a target waits on a pipe that never fills,
    which would hang ``run_recon`` — so we refuse it here and degrade to a note.
    """
    try:
        st = os.stat(path)
    except OSError:
        return "file not found"
    if not stat.S_ISREG(st.st_mode):
        return "not a regular file (directory, device, or pipe)"
    if not os.access(path, os.R_OK):
        return "file is not readable"
    return None


def _populate_file_facts(file: FileFacts, info: dict) -> None:
    b = info.get("bin", {})
    core = info.get("core", {})
    file.format = core.get("format")
    file.bintype = b.get("bintype")
    file.arch = b.get("arch")
    file.bits = b.get("bits") if isinstance(b.get("bits"), int) else None
    file.endian = _endian(b.get("endian"))
    file.os = b.get("os")
    file.binclass = b.get("class")
    file.linking = "static" if b.get("static") else "dynamic"
    file.pie = b.get("pie") if b.get("pie") is not None else b.get("pic")
    file.stripped = b.get("stripped")
    file.lang = b.get("lang")
    file.interp = b.get("intrp") or b.get("interp")


def _guard(report: ReconReport, label: str, fn):
    """Run one extractor; on failure, degrade to a note instead of crashing."""
    try:
        return fn()
    except Exception as exc:  # one bad domain must not sink the report
        report.notes.append(f"{label}: extraction failed ({exc.__class__.__name__}); skipped")
        return None


def _run_disasm(report: ReconReport, eng, opts: ReconOptions) -> None:
    """Size-gated auto-disasm of input-reader call sites (principle 5)."""
    if not opts.disasm:
        return
    size = report.file.size if report.file else None
    if isinstance(size, int) and size > opts.disasm_max_bytes:
        report.notes.append(
            f"auto-disasm skipped: binary is {size // 1024} KiB "
            f"(> {opts.disasm_max_bytes // 1024} KiB hot-path limit)"
        )
        return
    result = _guard(report, "disasm", lambda: find_reader_call_sites(eng, report.imports))
    if result is None:
        return
    sites, searched = result
    report.reader_call_sites = sites
    report.disasm_searched = searched
    if not searched:
        report.notes.append("auto-disasm needs rzpipe (the rz-bin fallback cannot analyze)")


def run_recon(path: str, opts: ReconOptions | None = None) -> ReconReport:
    opts = opts or ReconOptions()
    report = ReconReport(file=FileFacts(path=path, size=_file_size(path)))

    unanalyzable = _analyzable_reason(path)
    if unanalyzable is not None:
        report.engine = "none"
        report.notes.append(f"{unanalyzable}; facts limited to file metadata")
        return report

    try:
        with open_engine(path, prefer=opts.prefer_engine) as eng:
            report.engine = eng.name
            info = _guard(report, "info", eng.info) or {}
            if not info or "bin" not in info:
                report.notes.append(
                    "not a recognized executable format; facts limited to file metadata"
                )
                return report

            _populate_file_facts(report.file, info)

            raw_imports = _guard(report, "imports", eng.imports) or []
            report.imports = classify_imports(raw_imports)
            report.dangerous_imports = dangerous_subset(report.imports)

            report.protections = build_protections(info.get("bin", {}), report.imports)

            syms = _guard(report, "symbols", eng.symbols) or []
            report.symbols, report.win_candidates = extract_symbols(syms)

            report.sections = extract_sections(_guard(report, "sections", eng.sections) or [])
            raw_strings = _guard(report, "strings", eng.strings) or []
            report.strings = extract_strings(raw_strings)
            # Scan the *raw* strings (not just the categorized subset) for encoded/keyed
            # content — a base64 blob is never in the "interesting" categories, so it would
            # otherwise be invisible. Deterministic + instant, so hot-path safe (principle 5).
            report.encoded_strings = _guard(
                report, "encoded-scan", lambda: scan_encoded(raw_strings)
            ) or []

            gadgets, searched = find_gadgets(eng, opts.full_gadgets)
            report.gadgets = gadgets
            report.gadgets_searched = searched
            if not searched:
                report.notes.append(
                    "gadget search needs rzpipe; install it with 'pip install rzpipe'"
                )

            _run_disasm(report, eng, opts)
    except EngineUnavailable as exc:
        report.engine = "none"
        report.notes.append(
            f"no analysis engine available ({exc}); install the rizin package or rzpipe"
        )

    return report
