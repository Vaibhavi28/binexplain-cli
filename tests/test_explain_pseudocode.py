"""Feature 2 — richer explain: annotated decompiled pseudocode.

These tests drive the pseudocode layer with a FAKE decompiler backend so they run
deterministically on a box with no rz-ghidra / pdc / Ghidra installed (the logic — source
selection, line annotation, rendering — is what we verify, not any one decompiler). A
separate test covers honest degradation when no backend exists at all.
"""

from __future__ import annotations

from rich.console import Console

from cli.render import render_explain
from core.explain import ExplainReport, FunctionExplanation, run_explain
from core.explain.decompiler import PseudocodeSource
from core.explain.explain import _annotate
from core.explain.models import CallOut, MagicConstant

from .conftest import requires_engine, requires_gcc

_FAKE_MAIN = """\
undefined8 main(void)
{
  char local_48 [64];
  int local_c;
  puts("enter the key");
  __isoc99_scanf("%d",&local_c);
  if (local_c == 0xdeadbeef) {
    puts("nice try");
  }
  gets(local_48);
  printf(local_48);
  return 0;
}
"""


class _FakeEngine:
    """Minimal engine exposing just the decompiler hook resolve() probes."""

    name = "fake"

    def __init__(
        self, by_addr: dict[int, str], functions: list[dict] | None = None
    ) -> None:
        self._by_addr = by_addr
        self._functions = functions or []
        self.calls: list[int] = []

    def decompile(self, addr: int):
        self.calls.append(addr)
        text = self._by_addr.get(addr)
        return ("rz-ghidra (pdg)", text) if text else None

    def functions(self) -> list[dict]:
        return self._functions


def test_source_resolves_rizin_backend_and_is_lazy():
    engine = _FakeEngine({0x1000: _FAKE_MAIN})
    src = PseudocodeSource.resolve(engine, "/bin/true", probe_addr=0x1000)
    assert src.label == "rz-ghidra (pdg)"
    lines = src.for_function(0x1000)
    assert lines and any("gets(" in ln for ln in lines)
    # Probing main() already fetched it; a second lookup must not re-query the engine.
    assert engine.calls.count(0x1000) == 1
    # A function with no pseudocode returns None and is not retried.
    assert src.for_function(0x2000) is None
    assert src.for_function(0x2000) is None
    assert engine.calls.count(0x2000) == 1


def test_source_degrades_when_no_backend(monkeypatch):
    # Force the Ghidra fallback off too, so this deterministically exercises the
    # "no decompiler anywhere" path whether or not Ghidra is installed on the box.
    from core.engines import ghidra

    monkeypatch.setattr(ghidra, "decompile_all", lambda _path: None)
    engine = _FakeEngine({})  # decompile() always returns None
    src = PseudocodeSource.resolve(engine, "/bin/true", probe_addr=0x1000)
    assert src.label == ""  # no rizin decompiler and no Ghidra
    assert src.unusable_backend is None  # nothing even ran
    assert src.for_function(0x1000) is None


def test_ghidra_addresses_rebased_into_engine_space(monkeypatch):
    # Ghidra loads a PIE at image base 0x100000, so it reports main at 0x101229 while the
    # recon engine reports 0x1229. The source must rebase so for_function(engine_addr) hits
    # (the bug behind "decompiler: ghidra-headless" with no pseudocode rendered).
    from core.engines import ghidra

    dump = {
        0x101229: ("main", _FAKE_MAIN),
        0x101000: ("_init", "void _init(void)\n{\n  return;\n}\n"),
    }
    monkeypatch.setattr(ghidra, "decompile_all", lambda _path: dump)
    engine = _FakeEngine(
        {},  # no rizin decompiler -> falls through to Ghidra
        functions=[{"offset": 0x1229, "name": "main"}, {"offset": 0x1000, "name": "sym._init"}],
    )
    src = PseudocodeSource.resolve(engine, "/bin/true", probe_addr=0x1229)
    assert src.label == "ghidra-headless"
    lines = src.for_function(0x1229)  # engine-space address, not Ghidra's 0x101229
    assert lines and any("gets(" in ln for ln in lines)
    assert src.for_function(0x101229) is None  # Ghidra's raw address must NOT resolve


def test_ghidra_unusable_degrades_honestly(monkeypatch):
    # Ghidra produced pseudocode, but nothing aligns (a stripped binary: no shared names).
    # We must NOT claim the backend with an empty body — label stays "", and the honest
    # note is carried on unusable_backend.
    from core.engines import ghidra

    dump = {0x101229: ("FUN_00101229", _FAKE_MAIN)}
    monkeypatch.setattr(ghidra, "decompile_all", lambda _path: dump)
    engine = _FakeEngine({}, functions=[{"offset": 0x1229, "name": "fcn.00001229"}])
    src = PseudocodeSource.resolve(engine, "/bin/true", probe_addr=0x1229)
    assert src.label == ""
    assert src.unusable_backend == "ghidra-headless"
    assert src.for_function(0x1229) is None


def test_annotate_points_at_the_bug_lines():
    lines = _FAKE_MAIN.splitlines()
    exp = FunctionExplanation(name="main", vaddr=0x1000)
    exp.calls = [
        CallOut(target="gets", kind="reader",
                note="reads input from you using gets() — unbounded stack read"),
        CallOut(target="printf", kind="format",
                note="format-string SINK: printf() called with a non-constant format"),
    ]
    exp.magic_constants = [MagicConstant(value=0xDEADBEEF, context="cmp")]
    anns = _annotate(exp, lines)

    # gets() and printf() land on their real lines and are flagged as the bug.
    gets_ann = next(a for a in anns if "gets" in a.note)
    assert gets_ann.is_bug
    assert "gets(" in lines[gets_ann.line]
    printf_ann = next(a for a in anns if "SINK" in a.note)
    assert printf_ann.is_bug
    assert "printf(" in lines[printf_ann.line]
    # The magic constant is tied to the comparison line and marked as a gate (not a bug).
    gate = next(a for a in anns if a.kind == "gate")
    assert "0xdeadbeef" in lines[gate.line]
    assert not gate.is_bug


def test_render_shows_pseudocode_with_bug_marker():
    report = ExplainReport(path="/bin/x", engine="fake", decompiler="rz-ghidra (pdg)")
    f = FunctionExplanation(name="main", vaddr=0x1000, headline="reads your input")
    f.pseudocode = _FAKE_MAIN.splitlines()
    f.calls = [CallOut(target="gets", kind="reader",
                       note="reads input from you using gets() — unbounded stack read")]
    f.code_annotations = _annotate(f, f.pseudocode)
    report.functions.append(f)

    console = Console(record=True, width=100, force_terminal=False)
    render_explain(report, console)
    out = console.export_text()
    assert "decompiled (annotated)" in out
    assert "gets(local_48)" in out
    assert ">>>" in out  # the bug line is marked
    assert "decompiler: rz-ghidra (pdg)" in out


@requires_engine
@requires_gcc
def test_run_explain_degrades_without_backend_but_leads_with_exploit_path(vuln_elf):
    report = run_explain(str(vuln_elf))
    # On a box with no decompiler, every function has empty pseudocode and a note explains.
    if not report.decompiler:
        assert all(not f.pseudocode for f in report.functions)
        assert any("no decompiler backend" in n for n in report.notes)
    # Either way, explain now leads with the bug + exploit path from the shared classifier.
    assert report.exploit_path
    assert any("ret2win" in line.lower() for line in report.exploit_path)
