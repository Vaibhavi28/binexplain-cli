"""Graceful degradation: recon must work on 100% of inputs, never crash."""

from __future__ import annotations

import dataclasses
import json

from core.recon import run_recon


def _json_roundtrips(report) -> dict:
    """asdict(report) must serialize to JSON (guards model JSON-cleanliness)."""
    return json.loads(json.dumps(dataclasses.asdict(report)))


def test_non_elf_returns_valid_partial(text_file):
    r = run_recon(str(text_file))
    assert r.ok is True
    assert r.file.bintype is None
    assert r.notes  # explains the gap
    assert _json_roundtrips(r)["ok"] is True


def test_tiny_garbage_input(tiny_garbage):
    r = run_recon(str(tiny_garbage))
    assert r.ok is True
    assert r.file.bintype is None
    assert r.notes
    assert _json_roundtrips(r)  # does not raise


def test_missing_path_still_returns_report(tmp_path):
    # run_recon is total even if the path cannot be stat'd mid-run.
    r = run_recon(str(tmp_path / "does_not_exist"))
    assert r.ok is True
    assert _json_roundtrips(r)


def test_no_engine_available(monkeypatch):
    from core.engines import base, rizin
    from core.recon import recon as recon_mod

    fake = base.EngineProbe(rzpipe=False, rizin_bin=None, rzbin_bin=None)
    monkeypatch.setattr(rizin, "probe_engines", lambda: fake)
    monkeypatch.setattr(recon_mod, "open_engine", rizin.open_engine)

    r = run_recon("/bin/ls")
    assert r.ok is True
    assert r.engine == "none"
    assert any("no analysis engine" in n for n in r.notes)
    assert _json_roundtrips(r)


def test_json_serializes_on_real_binary():
    # whatever the engine, the report must be JSON-clean
    r = run_recon("/bin/ls")
    data = _json_roundtrips(r)
    assert "protections" in data
    assert "schema_version" in data
