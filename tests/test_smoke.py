"""Smoke tests — prove the CLI plumbing works end to end."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from cli.main import app

from .conftest import requires_engine

runner = CliRunner()


def test_version_runs() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "binexplain" in result.stdout


def test_analyze_rejects_missing_file() -> None:
    result = runner.invoke(app, ["analyze", "/no/such/binary"])
    assert result.exit_code != 0


def test_analyze_degrades_on_fake_elf(tmp_path) -> None:
    # A 16-byte fake ELF is not a real binary: recon must exit 0 and say so,
    # not crash and not pretend it parsed.
    f = tmp_path / "dummy"
    f.write_bytes(b"\x7fELF placeholder")
    result = runner.invoke(app, ["analyze", str(f)])
    assert result.exit_code == 0
    assert "partial" in result.stdout.lower() or "not a recognized" in result.stdout.lower()


def test_analyze_json_on_fake_elf_is_valid(tmp_path) -> None:
    f = tmp_path / "dummy"
    f.write_bytes(b"\x7fELF placeholder")
    result = runner.invoke(app, ["analyze", "--json", str(f)])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["ok"] is True
    assert data["schema_version"] == 1


@requires_engine
def test_analyze_json_on_real_binary() -> None:
    result = runner.invoke(app, ["analyze", "--json", "/bin/ls"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    # protections block exists; nx is a known checksec key
    assert "nx" in data["protections"]


def test_dynamic_rejects_missing_file() -> None:
    result = runner.invoke(app, ["dynamic", "/no/such/binary"])
    assert result.exit_code != 0


@requires_engine
def test_dynamic_json_is_valid_and_total() -> None:
    # /bin/true exits cleanly; the dynamic report must be valid JSON with the
    # capability block and a baseline run, even with probing off.
    result = runner.invoke(app, ["dynamic", "--json", "--no-probe", "/bin/true"])
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["schema_version"] == 1
    assert data["ran"] is True
    assert "capabilities" in data and "gdb" in data["capabilities"]
    assert data["baseline"]["exit_code"] == 0


def test_autopwn_rejects_missing_file() -> None:
    result = runner.invoke(app, ["autopwn", "/no/such/binary"])
    assert result.exit_code != 0


def test_autopwn_bad_remote_spec_errors(tmp_path) -> None:
    f = tmp_path / "x"
    f.write_bytes(b"\x7fELF not really")
    result = runner.invoke(app, ["autopwn", str(f), "--remote", "notaport"])
    assert result.exit_code != 0
