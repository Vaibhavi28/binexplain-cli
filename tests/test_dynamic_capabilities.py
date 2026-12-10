"""Capability probe is total and self-consistent.

These run everywhere (they probe, they do not execute a target), so they assert the
*shape* and internal consistency of the probe rather than a specific host's answer.
"""

from __future__ import annotations

from core.dynamic.capabilities import probe_dynamic_capabilities
from core.dynamic.models import DynamicCapabilities


def test_probe_returns_capabilities_with_details():
    caps = probe_dynamic_capabilities()
    assert isinstance(caps, DynamicCapabilities)
    # Every capability flag is a bool and carries a one-line reason (honesty channel).
    for flag, detail in (
        (caps.gdb, caps.gdb_detail),
        (caps.ptrace, caps.ptrace_detail),
        (caps.aslr_off, caps.aslr_off_detail),
        (caps.angr, caps.angr_detail),
    ):
        assert isinstance(flag, bool)
        assert isinstance(detail, str) and detail


def test_can_probe_requires_gdb_and_ptrace():
    caps = probe_dynamic_capabilities()
    assert caps.can_probe == (caps.gdb and caps.ptrace)


def test_probe_is_cached():
    assert probe_dynamic_capabilities() is probe_dynamic_capabilities()


def test_ptrace_implies_gdb():
    # ptrace is only usable through a gdb we launch; it can never be True without gdb.
    caps = probe_dynamic_capabilities()
    if caps.ptrace:
        assert caps.gdb
