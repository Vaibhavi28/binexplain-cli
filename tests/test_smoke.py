"""Smoke tests — prove the CLI plumbing works before any real logic lands."""

from typer.testing import CliRunner

from cli.main import app

runner = CliRunner()


def test_version_runs() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "binexplain" in result.stdout


def test_analyze_rejects_missing_file() -> None:
    result = runner.invoke(app, ["analyze", "/no/such/binary"])
    assert result.exit_code != 0


def test_analyze_runs_on_a_real_file(tmp_path) -> None:
    f = tmp_path / "dummy"
    f.write_bytes(b"\x7fELF placeholder")
    result = runner.invoke(app, ["analyze", str(f)])
    assert result.exit_code == 0
